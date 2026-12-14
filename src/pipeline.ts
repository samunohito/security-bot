import { z } from 'zod';
import { aiBudgetLimits, type Config, type Environment, type SourceConfig, type TargetConfig } from './config';
import {
  classify,
  digest,
  type KevBatch,
  type PostIntent,
  type SourceItem,
  type Summary,
  type Validation,
} from './domain';
import { HttpError } from './http';
import { Monitor, type WebhookSender } from './monitor';
import { SHORTEN_SYSTEM, SUMMARY_SYSTEM, VERIFY_SYSTEM } from './llm/prompts';
import type { AiBinding, LlmProvider, LlmRequest } from './llm/provider';
import { createLlmProvider } from './llm';
import { evidencePrompt } from './llm/evidence';
import { summaryCandidateSchema, validateSummary, validateVerdict, verdictSchema, type Verdict } from './quality';
import { createSocialProvider } from './social';
import { PublishError, type PreparedPost, type SocialProvider } from './social/provider';
import { describePublishFailure } from './social/diagnostics';
import { sourceProvider } from './sources';
import type { SourceProvider } from './sources/provider';
import { fetchCveProducts, type AffectedProduct } from './sources/cve-record';
import { Store, type Job, type Revision, type Delivery } from './store';
import { digestWindow, kevBatch, severityLevel } from './publication';
import { formatHighDigest, formatKevDigest, type HighDigestItem } from './social/digest';
import { formatKevDigestEntry } from './social/format';
import { selectTags } from './social/tags';
import type { DigestMember } from './publication-store';

export interface BotEnv extends Environment {
  DB: D1Database;
  JOBS: {
    /** ジョブIDをQueuesへ送る。 */
    send(body: { id: string }): Promise<unknown>;
  };
  AI?: AiBinding;
}

export interface Providers {
  llm?: LlmProvider;
  /** 情報源設定に対応するプロバイダーを生成する。 */
  source?: (config: SourceConfig) => SourceProvider;
  /** 投稿先設定に対応するSNSプロバイダーを生成する。 */
  social?: (target: TargetConfig) => SocialProvider;
  /** CVE番号に対応するベンダー名と製品名を取得する。省略時はCVEレコードを取得する。 */
  products?: (cve: string) => Promise<AffectedProduct[]>;
  /** 自己監視の通知をWebhookへ送る。省略時はWebhook URLへJSONをPOSTする。 */
  notify?: WebhookSender;
}

class Deferred extends Error {
  constructor(
    public until: number,
    reason: string,
  ) {
    super(reason);
  }
}

const tomorrowUtc = (now: number) => Math.floor(now / 86400000) * 86400000 + 86400000;

function parseProducts(json: string | null): AffectedProduct[] {
  if (json === null) {
    return [];
  }

  // 保存時に検証済みでも、壊れた行1つでまとめ全体の作成を止めないよう、配列でない値は製品名なしとして扱う。
  try {
    const value: unknown = JSON.parse(json);
    return Array.isArray(value)
      ? value.filter(
          (product): product is AffectedProduct =>
            typeof product?.vendor === 'string' && typeof product?.product === 'string',
        )
      : [];
  } catch {
    return [];
  }
}

export class Bot {
  readonly store: Store;
  private llm: LlmProvider | undefined;

  /** 環境設定と任意の外部プロバイダーからボットを構成する。 */
  constructor(
    public env: BotEnv,
    public config: Config,
    public providers: Providers = {},
  ) {
    this.store = new Store(env.DB, config);
    this.llm = providers.llm ?? createLlmProvider(config.llm, env.AI);
  }

  private async analysisPolicy() {
    return digest(
      JSON.stringify({
        targets: this.config.targets,
        dryRun: this.config.dryRun,
        model: this.config.llm.model,
        llmProvider: this.config.llm.provider,
        // publishing全体を使うと、まとめの候補を絞るだけの下限スコアの変更でも全解析ジョブのキーが変わり、
        // 待機中のジョブが作り直される。導入前と同じハッシュになるよう、キーの順序も従来の設定値に合わせる。
        publishing: {
          mode: this.config.publishing.mode,
          digestIntervalSeconds: this.config.publishing.digestIntervalSeconds,
        },
      }),
    );
  }

  private async analyzeKey(revisionId: string, evidenceHash: string) {
    return `analyze:${revisionId}:${evidenceHash}:${await this.analysisPolicy()}`;
  }

  private hasKev(revision: Revision): boolean {
    return (
      !revision.snapshot.rejected &&
      revision.snapshot.evidence.some(
        (entry) =>
          entry.exploited &&
          entry.scope === 'cve' &&
          this.config.sources.some((source) => source.kind === 'kev' && source.id === entry.sourceId),
      )
    );
  }

  /** 定期実行として状態を同期し、作業をキューへ送ったあと、自己監視の点検と通知を行う。 */
  async tick(now = Date.now()) {
    // 途中の処理が毎回失敗する状態こそ通知が必要なため、監視は失敗時もfinallyで実行し、元の例外はそのまま返す。
    try {
      await this.schedule(now);
    } finally {
      await this.monitor(now);
    }
  }

  private async schedule(now: number) {
    await this.store.bootstrapTime(now);
    await this.store.publications.initialize(now);
    await this.store.recover(now);
    await this.store.syncTargets(this.config.targets);
    await this.store.syncSources(this.config.sources, now);
    await this.store.publications.reconcileDeliveries(now);

    for (const revision of await this.store.currentRevisions(50, await this.analysisPolicy())) {
      await this.store.enqueue(
        await this.analyzeKey(revision.id, revision.evidence_hash),
        'analyze',
        { revisionId: revision.id },
        now,
      );
    }

    if (this.store.publications.enabled) {
      await this.buildDigests(now);
    }
    await this.buildKevDigests(now);

    for (const delivery of await this.store.dueDeliveries(now)) {
      await this.store.enqueue(
        `publish:${delivery.id}:${delivery.available_at}`,
        'publish',
        { deliveryId: delivery.id },
        now,
      );
    }

    await this.flush(now);
    await this.store.cleanup(now, this.config.retentionDays);
  }

  private async monitor(now: number) {
    // 監視は通知だけを担うため、その例外で成功した定期実行を失敗にせず、失敗した定期実行の例外も置き換えない。
    try {
      await new Monitor(this.env.DB, this.config, this.env, this.providers.notify).run(now);
    } catch {
      console.warn(JSON.stringify({ event: 'monitor_failed' }));
    }
  }

  /** OutboxのジョブをQueuesへ送り、送信結果を記録する。 */
  async flush(now: number) {
    const started = Date.now();
    const currentTime = () => now + Math.max(0, Date.now() - started);
    await this.store.skipOldWork(now);
    await this.store.deferAiJobs(now, this.config.budget, this.config.llm.provider === 'fake' && !this.providers.llm);

    for (const job of await this.store.outbox(now)) {
      const token = await this.store.reserveDispatch(job.id, currentTime(), this.config.budget.queueOperations);
      if (!token) {
        continue;
      }

      if (!(await this.store.beginDispatch(job.id, token, currentTime()))) {
        continue;
      }
      let accepted = false;
      try {
        await this.env.JOBS.send({ id: job.id });
        accepted = true;
        await this.store.markDispatched(job.id, currentTime(), token);
      } catch (error) {
        // 送信成功後の記録失敗を、同じ文言のQueue拒否と混同しない。
        const rejected =
          !accepted &&
          error instanceof Error &&
          /(?:^|:\s*)(?:Too Many Requests|Storage Limit Exceeded)(?:\s+\(\d+\))?(?:$|[.!])/i.test(error.message);
        if (rejected) {
          await this.store.retryDispatch(job.id, token, currentTime() + 60000);
        }
        console.warn(
          JSON.stringify({ event: rejected ? 'queue_enqueue_rejected' : 'queue_enqueue_unknown', job: job.id }),
        );
        break;
      }
    }
  }

  /** 検証不合格を含む保存済み要約を取得し、未生成と改訂不存在を区別する。 */
  async summary(id: string) {
    const revision = await this.store.getRevision(id);
    if (!revision) {
      return null;
    }

    const cached = await this.store.getSummary(revision);

    return {
      revisionId: id,
      key: revision.threat_key,
      evidenceHash: revision.evidence_hash,
      status: cached ? 'generated' : 'not_generated',
      summary: cached?.summary ?? null,
      validation: cached?.validation ?? null,
    };
  }

  /** 保存済み根拠で要約を再生成・検証し、明示指定時だけ合格した現在改訂の要約を保存する。 */
  async generateSummary(id: string, now = Date.now(), options: { save?: boolean } = {}) {
    const revision = await this.store.getRevision(id);
    if (!revision) {
      throw new Error('revision_not_found');
    }

    const input = this.promptEvidence(revision);
    const priority = revision.priority <= 1;
    const summary = await this.generateSummaryCandidate({ system: SUMMARY_SYSTEM, data: input }, now, priority);
    const validation = validateSummary(summary, revision.snapshot.evidence, revision.threat_key, {
      requireActionKind: true,
    });
    let verdict: Verdict | null = null;
    if (this.config.llm.provider === 'fake' && !this.providers.llm) {
      validation.valid = false;
      validation.reasons.push('fake_provider');
    } else if (validation.valid) {
      verdict = await this.generate(
        { system: VERIFY_SYSTEM, data: { ...input, summary } },
        verdictSchema,
        now,
        priority,
      );
      validation.valid = validateVerdict(verdict);
      validation.reasons.push(
        ...verdict.contradictions,
        ...verdict.unsupportedClaims,
        ...(!verdict.supported ? ['unsupported_summary'] : []),
      );
    }

    const current = await this.store.getRevision(id);
    if (!current || current.evidence_hash !== revision.evidence_hash || !(await this.store.isCurrent(id))) {
      validation.valid = false;
      validation.reasons.push('evidence_changed');
    }

    let saved = false;
    if (options.save && validation.valid) {
      saved = await this.store.saveCurrentSummary(revision, summary, validation, now);
      if (!saved) {
        validation.valid = false;
        validation.reasons.push('evidence_changed');
      }
    }

    return {
      revisionId: id,
      key: revision.threat_key,
      evidenceHash: revision.evidence_hash,
      saved,
      provider: this.config.llm.provider,
      model: this.config.llm.provider === 'fake' ? null : this.config.llm.model,
      summary,
      validation,
      verdict,
    };
  }

  /** 改訂の保存済み要約から投稿先ごとの本文と投稿可否のプレビューを作る。 */
  async preview(id: string) {
    const delivery = await this.store.getDelivery(id);
    if (delivery?.mode === 'digest') {
      const current = await this.store.publications.digestCurrent(delivery);
      return [
        {
          targetId: delivery.target_id,
          allowed: current,
          members: await this.store.publications.members(id),
          ...JSON.parse(delivery.prepared ?? '{}'),
          reasons: current ? [] : ['digest_members_changed'],
        },
      ];
    }
    const revision = await this.store.getRevision(id);
    if (!revision) {
      throw new Error('revision_not_found');
    }

    const cached = await this.store.getSummary(revision);
    if (!cached) {
      throw new Error('verified_summary_not_available');
    }

    const results = [];
    for (const target of this.config.targets) {
      const intent: PostIntent = {
        kind: revision.kind,
        key: revision.threat_key,
        title: revision.snapshot.title,
        severity: classify(revision.snapshot).severity,
        kev: this.hasKev(revision),
        summary: cached.summary,
        sources: [...new Set(revision.snapshot.evidence.map((e) => e.url))].slice(0, 2),
        previousPost: await this.store.previousPost(target.id, revision.threat_key),
      };
      const provider = this.providers.social?.(target) ?? createSocialProvider(target);
      try {
        results.push({
          targetId: target.id,
          allowed: cached.validation.valid && (!target.qualityGate.enabled || cached.validation.complete),
          ...provider.prepare(intent),
          reasons: cached.validation.reasons,
        });
      } catch (error) {
        results.push({
          targetId: target.id,
          allowed: false,
          error: error instanceof Error ? error.message : 'format_error',
        });
      }
    }

    return results;
  }

  /** ジョブをリースし、種別ごとの処理と結果状態の記録を行う。 */
  async runJob(id: string, now = Date.now()) {
    const job = await this.store.claimJob(id, now);
    if (!job) {
      return;
    }

    try {
      const payload: unknown = JSON.parse(job.payload);

      if (job.type === 'collect') {
        await this.collect(job, z.object({ sourceId: z.string() }).parse(payload).sourceId, now);
      } else if (job.type === 'ingest') {
        const parsed = z.object({ sourceId: z.string(), item: z.unknown() }).parse(payload);
        const config = this.config.sources.find((s) => s.id === parsed.sourceId && s.enabled);
        if (config) {
          const provider =
            this.providers.source?.(config) ??
            sourceProvider(config, this.env, undefined, {
              initialLookbackSeconds: this.config.initialLookbackSeconds,
            });
          const item = parsed.item as Parameters<Store['ingest']>[0];
          const hydrated = provider.hydrate ? await provider.hydrate(item) : item;
          for (const revisionId of await this.store.ingest(hydrated, now)) {
            const revision = await this.store.getRevision(revisionId);
            if (revision && !this.store.publications.digestOnly(revision)) {
              await this.store.enqueue(
                await this.analyzeKey(revision.id, revision.evidence_hash),
                'analyze',
                { revisionId },
                now,
              );
            }
          }
          await this.recordProducts(config, hydrated, now);
        }
      } else if (job.type === 'analyze') {
        const { revisionId } = z.object({ revisionId: z.string() }).parse(payload);
        const policy = /^analyze:[0-9a-f]{64}:.+:([0-9a-f]{64})$/.exec(job.id)?.[1];
        if (policy && policy !== (await this.analysisPolicy())) {
          const revision = await this.store.getRevision(revisionId);
          if (revision && (await this.store.isCurrent(revision.id))) {
            await this.store.enqueue(
              await this.analyzeKey(revision.id, revision.evidence_hash),
              'analyze',
              { revisionId },
              now,
            );
            throw new Error('analysis_policy_changed');
          }
        }
        await this.analyze(revisionId, now);
      } else if (job.type === 'publish') {
        await this.publish(z.object({ deliveryId: z.string() }).parse(payload).deliveryId, now);
      } else {
        throw new Error('unknown_job_type');
      }

      await this.store.finishJob(job);
    } catch (error) {
      const reason = error instanceof Error ? error.message.slice(0, 300) : 'unknown_error';
      if (error instanceof Deferred) {
        await this.store.failJob(job, 'deferred', reason, error.until);
      } else {
        const retry =
          error instanceof HttpError
            ? error.retryable
            : error instanceof TypeError ||
              /network|fetch failed|temporarily|timeout|threat_concurrency_retry/i.test(reason);
        const state = retry && job.attempts < 5 ? 'deferred' : 'held';
        const delay =
          error instanceof HttpError
            ? Math.max(error.retryAfterMs, 60000 * 2 ** Math.min(job.attempts - 1, 6))
            : 60000 * 2 ** Math.min(job.attempts - 1, 6);
        await this.store.failJob(job, state, reason, now + delay);
        if (job.type === 'collect') {
          const p = JSON.parse(job.payload) as { sourceId: string };
          await this.store.sourceError(p.sourceId, reason, false, now, job);
        }
        console.warn(JSON.stringify({ event: 'job_held_or_deferred', id, state, reason }));
      }
    }
  }

  private async recordProducts(source: SourceConfig, item: SourceItem, now: number) {
    const cves = [...new Set(item.cves.filter((c) => /^CVE-\d{4}-\d{4,}$/i.test(c)).map((c) => c.toUpperCase()))];
    const maxScore = Math.max(0, ...item.scores.map((score) => score.score));
    const cve = cves.length === 1 ? cves[0] : undefined;
    // 9.0以上はまとめに載らないため、製品名を待つ意味がない。
    if (
      source.kind !== 'nvd' ||
      !this.store.publications.enabled ||
      item.rejected ||
      maxScore < 7 ||
      maxScore >= 9 ||
      !cve ||
      (await this.store.hasProducts(cve))
    ) {
      return;
    }

    // 製品名は表示の補足にすぎないため、取得失敗でジョブを再試行させて取り込み済みの版を巻き込まない。
    try {
      const products = await (this.providers.products ?? fetchCveProducts)(cve);
      await this.store.saveProducts(cve, products, now);
    } catch (error) {
      const reason = error instanceof Error ? error.message.slice(0, 300) : 'unknown_error';
      console.warn(JSON.stringify({ event: 'cve_products_unavailable', cve, reason }));
    }
  }

  private async collect(job: Job, id: string, now: number) {
    const source = this.config.sources.find((s) => s.id === id && s.enabled);
    const state = await this.store.sourceState(id);
    if (!state || state.active_job !== job.id) {
      return;
    }
    if (!source) {
      await this.store.sourceError(id, 'source_disabled', true, now, job);
      return;
    }

    const cursor = await this.store.sourceCursor(id);
    const batch = await (
      this.providers.source?.(source) ??
      sourceProvider(source, this.env, undefined, {
        initialLookbackSeconds: this.config.initialLookbackSeconds,
      })
    ).collect(cursor, now);

    const newKevIds = new Set(source.kind === 'kev' ? batch.kevNewIds : undefined);
    const group =
      newKevIds.size > 0
        ? { id: await digest(JSON.stringify([job.id, [...newKevIds].sort()])), size: newKevIds.size, collectedAt: now }
        : null;
    const kevIngests: { id: string; item: SourceItem }[] = [];
    for (const item of batch.items) {
      const hash = await digest(JSON.stringify({ ...item, fetchedAt: 0 }));
      const ingestId = `ingest:${source.id}:${hash}`;
      if (source.kind === 'kev') {
        kevIngests.push({ id: ingestId, item: group && newKevIds.has(item.id) ? { ...item, kevBatch: group } : item });
      } else {
        await this.store.enqueue(ingestId, 'ingest', { sourceId: source.id, item }, now);
      }
    }

    const continuation = batch.more
      ? {
          id: `collect:${id}:${await digest(JSON.stringify(batch.cursor))}`,
          payload: { sourceId: id },
        }
      : undefined;

    await this.store.completeSource(
      id,
      batch.cursor,
      now + source.pollIntervalSeconds * 1000,
      now,
      continuation,
      job,
      kevIngests,
    );
  }

  private promptEvidence(revision: Revision) {
    return evidencePrompt(revision.threat_key, revision.snapshot.evidence);
  }

  private async generateSummaryCandidate(request: LlmRequest, now: number, priority: boolean): Promise<Summary> {
    const summary = await this.generate(request, summaryCandidateSchema, now, priority);

    return { ...summary, tags: selectTags(summary.tags) };
  }

  private async generate<T>(request: LlmRequest, schema: z.ZodType<T>, now: number, priority: boolean): Promise<T> {
    if (!this.llm) {
      throw new Error('missing_AI_binding');
    }
    const input = JSON.stringify(request.data) + request.system;
    if (input.length > this.config.llm.maxInputCharacters) {
      throw new Error('resource_limit: LLM input');
    }

    const estimate =
      ((new TextEncoder().encode(input).length + 1024) * this.config.llm.inputNeuronsPerMillion) / 1e6 +
      ((request.maxOutputTokens ?? this.config.llm.maxOutputTokens) * this.config.llm.outputNeuronsPerMillion) / 1e6;
    const id = crypto.randomUUID();
    const limits = aiBudgetLimits(this.config.budget, priority);
    if (
      !(await this.store.reserveBudget(id, now, estimate, { ...limits, concurrency: this.config.budget.concurrency }))
    ) {
      const used = await this.store.budgetStatus(now);
      const exhausted = (used?.calls ?? 0) >= limits.maxCalls || (used?.neurons ?? 0) + estimate > limits.neurons;
      throw new Deferred(
        exhausted ? tomorrowUtc(now) : now + 60000,
        exhausted ? 'AI_daily_budget_exhausted' : 'AI_concurrency_limit',
      );
    }

    try {
      const response = await this.llm.generateStructured(request, schema);
      if (response.usage) {
        await this.store.settleBudget(
          id,
          (response.usage.inputTokens * this.config.llm.inputNeuronsPerMillion) / 1e6 +
            (response.usage.outputTokens * this.config.llm.outputNeuronsPerMillion) / 1e6,
        );
      }

      return schema.parse(response.value);
    } catch (error) {
      if (error instanceof Error && /quota|429|neurons|rate.limit/i.test(error.message)) {
        throw new Deferred(tomorrowUtc(now), 'AI_provider_quota');
      }
      throw error;
    }
  }

  private async analyze(id: string, now: number) {
    const revision = await this.store.getRevision(id);
    if (
      !revision ||
      !revision.eligible ||
      !(await this.store.isCurrent(id)) ||
      (!this.store.publications.enabled && (await this.store.isBeforeCutoff(revision.snapshot.eventAt)))
    ) {
      return;
    }
    if (this.store.publications.digestOnly(revision)) {
      return;
    }

    if (revision.evidence_hash.startsWith('updating:')) {
      throw new Deferred(now + 60000, 'evidence_updating');
    }

    const decisions = await Promise.all(
      this.config.targets
        .filter((target) => target.enabled || this.config.dryRun)
        .map((target) => this.store.publications.decision(revision, target.id)),
    );
    const eventAt = Math.max(0, ...decisions.flatMap((decision) => (decision ? [decision.eventAt] : [])));
    const pendingDecisions = await Promise.all(
      this.config.targets
        .filter((target) => target.enabled || this.config.dryRun)
        .map((target, index) =>
          decisions[index] ? null : this.store.publications.decision(revision, target.id, false),
        ),
    );
    const awaitingResult = pendingDecisions.some(Boolean);
    const pendingAt = Math.max(
      eventAt,
      ...pendingDecisions.flatMap((decision) => (decision ? [decision.eventAt] : [])),
    );
    if (this.store.publications.enabled && pendingAt > 0 && pendingAt < now - this.config.freshnessSeconds * 1000) {
      throw new Error('publication_event_expired');
    }
    if ((this.store.publications.enabled || decisions.length > 0) && !decisions.some(Boolean)) {
      if (awaitingResult) {
        throw new Deferred(now + 60000, 'publication_result_pending');
      }
      return;
    }
    const start = await this.store.bootstrapTime(now);
    const effectiveAt = this.store.publications.enabled ? eventAt : revision.snapshot.eventAt;
    if (
      effectiveAt < now - this.config.freshnessSeconds * 1000 ||
      (await this.store.isBeforeCutoff(effectiveAt)) ||
      (revision.kind === 'new' && effectiveAt < start - this.config.initialLookbackSeconds * 1000)
    ) {
      return;
    }

    let cached = await this.store.getSummary(revision);
    const fakeLlm = this.config.llm.provider === 'fake' && !this.providers.llm;
    const priority = revision.priority <= 1;
    if (cached?.validation.reasons.includes('fake_provider') && !fakeLlm) {
      cached = null;
    }

    if (!cached) {
      const summary = await this.generateSummaryCandidate(
        { system: SUMMARY_SYSTEM, data: this.promptEvidence(revision) },
        now,
        priority,
      );
      const validation = validateSummary(summary, revision.snapshot.evidence, revision.threat_key, {
        requireActionKind: true,
      });
      if (fakeLlm) {
        validation.reasons = ['fake_provider', ...validation.reasons];
      } else if (validation.valid) {
        validation.reasons = ['verification_pending'];
      }
      validation.valid = false;
      await this.store.saveSummary(revision, summary, validation, now);
      cached = { summary, validation };
    }

    if (cached.validation.reasons.includes('verification_pending')) {
      if (await this.store.isBeforeCutoff(effectiveAt)) {
        return;
      }
      const verdict = await this.generate(
        {
          system: VERIFY_SYSTEM,
          data: { ...this.promptEvidence(revision), summary: cached.summary },
        },
        verdictSchema,
        now,
        priority,
      );
      cached.validation = {
        ...cached.validation,
        valid: validateVerdict(verdict),
        reasons: [
          ...verdict.contradictions,
          ...verdict.unsupportedClaims,
          ...(!verdict.supported ? ['unsupported_summary'] : []),
        ],
      };
      await this.store.saveSummary(revision, cached.summary, cached.validation, now);
    }

    if (!(await this.store.isCurrent(id))) {
      return;
    }
    const current = await this.store.getRevision(id);
    if (current?.evidence_hash !== revision.evidence_hash) {
      throw new Deferred(now + 60000, 'evidence_changed');
    }

    for (const target of this.config.targets) {
      if (!target.enabled && !this.config.dryRun) {
        continue;
      }
      if (revision.snapshot.rejected && !(await this.store.previousPost(target.id, revision.threat_key))) {
        continue;
      }
      const decision = await this.store.publications.decision(revision, target.id);
      if (!decision) {
        continue;
      }
      const allowed = cached.validation.valid && (!target.qualityGate.enabled || cached.validation.complete);
      if (decision.route === 'digest' && (allowed || !revision.kev_batch)) {
        continue;
      }
      const deliveryId = await digest(`${target.id}:${id}`);
      await this.store.createDelivery(
        deliveryId,
        target.id,
        id,
        Boolean(revision.urgent),
        now,
        allowed ? 'ready' : 'held',
        allowed ? null : cached.validation.reasons.join(';') || 'incomplete_information',
        decision?.eventAt,
      );
      if (allowed) {
        await this.store.enqueue(`publish:${deliveryId}:${now}`, 'publish', { deliveryId }, now);
      }
    }
    if (awaitingResult) {
      throw new Deferred(now + 60000, 'publication_result_pending');
    }
  }

  private async prepare(
    provider: SocialProvider,
    intent: PostIntent,
    revision: Revision,
    deliveryId: string,
    strict: boolean,
    maxPostCharacters: number,
    now: number,
  ): Promise<PreparedPost> {
    try {
      return provider.prepare(intent);
    } catch (error) {
      if (!(error instanceof Error) || error.message !== 'post_too_long') {
        throw error;
      }
      let cached = await this.store.getShortened(deliveryId, revision.evidence_hash);
      const priority = revision.priority <= 1;
      if (!cached) {
        const shorter = await this.generateSummaryCandidate(
          {
            system: SHORTEN_SYSTEM,
            data: {
              ...this.promptEvidence(revision),
              previousSummary: intent.summary,
              maxPostCharacters,
            },
          },
          now,
          priority,
        );
        const check = validateSummary(shorter, revision.snapshot.evidence, revision.threat_key, {
          requireActionKind: true,
        });
        cached = {
          summary: shorter,
          validation: {
            ...check,
            valid: false,
            reasons: check.valid ? ['verification_pending'] : check.reasons,
          },
        };
        await this.store.saveShortened(deliveryId, revision.evidence_hash, cached.summary, cached.validation);
      }

      if (cached.validation.reasons.includes('verification_pending')) {
        const verdict = await this.generate(
          {
            system: VERIFY_SYSTEM,
            data: { ...this.promptEvidence(revision), summary: cached.summary },
          },
          verdictSchema,
          now,
          priority,
        );
        cached.validation = {
          ...cached.validation,
          valid: validateVerdict(verdict),
          reasons: [...verdict.contradictions, ...verdict.unsupportedClaims],
        };
        await this.store.saveShortened(deliveryId, revision.evidence_hash, cached.summary, cached.validation);
      }

      // 対策は情報充足の条件ではないため、completeだけでは短縮で既存の対策を落とした要約を通してしまう。
      const droppedAction = Boolean(intent.summary.action) && !cached.summary.action;
      if (!cached.validation.valid || (strict && (!cached.validation.complete || droppedAction))) {
        throw new Error('shortened_summary_quality_gate');
      }
      return provider.prepare({ ...intent, summary: cached.summary });
    }
  }

  private async publish(id: string, now: number) {
    const delivery = await this.store.getDelivery(id);
    if (!delivery || delivery.state !== 'ready') {
      return;
    }

    const target = this.config.targets.find((t) => t.id === delivery.target_id);
    if (delivery.mode === 'digest') {
      await this.publishDigest(delivery, target, now);
      return;
    }
    const revision = delivery.revision_id ? await this.store.getRevision(delivery.revision_id) : null;
    if (
      !target ||
      (!target.enabled && !this.config.dryRun) ||
      !revision ||
      !(await this.store.isCurrent(revision.id)) ||
      (await this.store.isBeforeCutoff(delivery.event_at ?? revision.snapshot.eventAt)) ||
      (delivery.event_at ?? revision.snapshot.eventAt) < now - this.config.freshnessSeconds * 1000
    ) {
      await this.store.holdDelivery(id, 'disabled_superseded_or_stale', now);
      return;
    }

    if (revision.evidence_hash.startsWith('updating:')) {
      // 予約前に送れないと分かった配信を送信可能のまま残すと、通常枠で先に送るCriticalとして後続の配信を止め続ける。
      const until = now + 60000;
      await this.store.deferDelivery(id, until, now);
      throw new Deferred(until, 'evidence_updating');
    }

    const decision = await this.store.publications.decision(revision, target.id);
    if (!decision || decision.route !== 'individual') {
      const digestReason = revision.kev_batch ? 'kev_to_digest' : 'individual_to_digest';
      await this.store.staleDelivery(
        id,
        decision?.route === 'digest' ? digestReason : 'publication_policy_changed',
        now,
      );
      return;
    }
    const cached = await this.store.getSummary(revision);
    if (!cached) {
      const key = await this.analyzeKey(revision.id, revision.evidence_hash);
      await this.store.enqueue(key, 'analyze', { revisionId: revision.id }, now);
      await this.store.reopenCompletedAnalysis(key, now);
      const analysis = await this.store.getJob(key);
      if (analysis?.state === 'held' || analysis?.state === 'failed') {
        await this.store.holdDelivery(id, 'summary_analysis_held', now);
        return;
      }
      const until = Math.max(now + 60000, analysis?.available_at ?? now);
      await this.store.deferDelivery(id, until, now);
      throw new Deferred(until, 'summary_not_current');
    }
    if (!cached.validation.valid || (target.qualityGate.enabled && !cached.validation.complete)) {
      await this.store.holdDelivery(id, 'quality_gate', now);
      return;
    }

    const provider = this.providers.social?.(target) ?? createSocialProvider(target, this.env);
    const previousPost = await this.store.previousPost(target.id, revision.threat_key);
    const intent: PostIntent = {
      kind: previousPost ? (revision.kind === 'correction' ? 'correction' : 'update') : 'new',
      key: revision.threat_key,
      title: revision.snapshot.title,
      severity: classify(revision.snapshot).severity,
      kev: this.hasKev(revision),
      summary: cached.summary,
      sources: [...new Set(revision.snapshot.evidence.map((e) => e.url))].slice(0, 2),
      previousPost,
    };
    let prepared: PreparedPost;
    try {
      prepared = await this.prepare(
        provider,
        intent,
        revision,
        id,
        target.qualityGate.enabled,
        target.maxCharacters,
        now,
      );
    } catch (error) {
      if (error instanceof Deferred) {
        await this.store.deferDelivery(id, error.until, now);
        throw error;
      }
      await this.store.holdDelivery(id, error instanceof Error ? error.message : 'format_error', now);
      return;
    }

    await this.sendPrepared(delivery, target, provider, prepared, now, revision.evidence_hash);
  }

  private async buildKevDigests(now: number) {
    if (!this.config.sources.some((source) => source.kind === 'kev') || !this.config.targets.length) {
      return;
    }

    const earliest = Math.max(await this.store.eventCutoff(), now - this.config.freshnessSeconds * 1000);
    for (const target of this.config.targets) {
      if (!target.enabled && !this.config.dryRun) {
        continue;
      }
      const rows = await this.store.publications.kevCandidates(target.id, earliest);
      const groups = new Map<string, { batch: KevBatch; rows: typeof rows }>();
      for (const row of rows) {
        const group = groups.get(row.kev_batch);
        if (group) {
          group.rows.push(row);
          continue;
        }
        const batch = kevBatch(JSON.parse(row.snapshot) as Revision['snapshot']);
        if (batch) {
          groups.set(batch.id, { batch, rows: [row] });
        }
      }
      for (const { batch, rows } of groups.values()) {
        const candidates = rows
          .filter((row) => !row.covered)
          .map((row) => ({
            row,
            validation: row.validation ? (JSON.parse(row.validation) as Validation) : null,
          }));
        // 要約の遅れで緊急通知を止めないよう、準備待ちには上限を設ける。
        if (
          now < batch.collectedAt + 300000 &&
          (rows.length < batch.size ||
            candidates.some(({ validation }) => !validation || validation.reasons.includes('verification_pending')))
        ) {
          continue;
        }
        const members = new Map<string, DigestMember>();
        const entries: { id: string; text: string }[] = [];
        for (const { row, validation } of candidates) {
          if (!row.summary || !validation?.valid || (target.qualityGate.enabled && !validation.complete)) {
            continue;
          }
          const revision: Revision = { ...row, snapshot: JSON.parse(row.snapshot) as Revision['snapshot'] };
          const summary = JSON.parse(row.summary) as Summary;
          const text = formatKevDigestEntry(revision.threat_key, revision.snapshot.title, summary);
          try {
            formatKevDigest([{ id: revision.id, text }], target.maxCharacters, batch.size);
          } catch {
            const id = await digest(`${target.id}:${revision.id}`);
            const delivery = await this.store.getDelivery(id);
            if (delivery?.state !== 'held' || delivery.error !== 'digest_item_too_long') {
              await this.store.createDelivery(
                id,
                target.id,
                revision.id,
                true,
                now,
                'held',
                'digest_item_too_long',
                revision.snapshot.eventAt,
              );
            }
            continue;
          }
          const decision = {
            route: 'digest' as const,
            level: severityLevel(revision.snapshot.scores),
            eventAt: revision.snapshot.eventAt,
            reason: 'KEV追加',
          };
          members.set(revision.id, { revision, decision, summary });
          entries.push({ id: revision.id, text });
        }
        for (const page of formatKevDigest(entries, target.maxCharacters)) {
          await this.store.publications.createKevDigest(
            target.id,
            batch.id,
            batch.collectedAt,
            { text: page.text, members: page.ids.map((id) => members.get(id)!) },
            now,
          );
        }
      }
    }
  }

  private async buildDigests(now: number) {
    const window = digestWindow(now, this.config.publishing.digestIntervalSeconds);
    for (const target of this.config.targets) {
      if (!target.enabled && !this.config.dryRun) {
        continue;
      }
      if (
        await this.env.DB.prepare('SELECT 1 FROM digest_windows WHERE target_id=? AND window_end=?')
          .bind(target.id, window.end)
          .first()
      ) {
        continue;
      }
      // Highは個別候補の上限とは別に取得し、既報の更新がまとめを圧迫しないようにする。
      // 鮮度切れ・cutoff前の検知を候補から外さず行ごとに記録すると、要約なしで溜まった大量のHighで
      // 1回の定期実行が上限を超え、まとめも送信も進まなくなる。
      const earliest = Math.max(await this.store.eventCutoff(), now - this.config.freshnessSeconds * 1000);
      const rows =
        await this.env.DB.prepare(`SELECT r.*,o.high_at,o.high_reason,p.products FROM revisions r JOIN threats t ON t.revision_id=r.id
        JOIN publication_observations o ON o.threat_key=r.threat_key
        LEFT JOIN cve_products p ON p.cve=r.threat_key
        WHERE o.nvd_only=1 AND o.high_at IS NOT NULL AND o.high_at>=? AND o.high_at<? AND r.priority=2 AND r.urgent=0
        AND json_extract(r.snapshot,'$.rejected')=0 AND r.evidence_hash NOT LIKE 'updating:%'
        AND (SELECT MAX(json_extract(value,'$.score')) FROM json_each(r.snapshot,'$.scores'))>=?
        AND NOT EXISTS(SELECT 1 FROM delivery_items i JOIN deliveries d ON d.id=i.delivery_id WHERE d.target_id=? AND i.threat_key=r.threat_key AND i.level>=2 AND (d.state IN ('sent','sending','unknown') OR (d.state IN ('ready','held','preview') AND i.revision_id=r.id AND i.evidence_hash=r.evidence_hash)))
        ORDER BY (SELECT MAX(json_extract(value,'$.score')) FROM json_each(r.snapshot,'$.scores')) DESC,o.high_at,r.threat_key`)
          .bind(earliest, window.end, this.config.publishing.highDigestMinimumScore, target.id)
          .all<
            Omit<Revision, 'snapshot'> & {
              snapshot: string;
              high_at: number;
              high_reason: string | null;
              products: string | null;
            }
          >();
      const members = new Map<string, DigestMember>();
      const items: HighDigestItem[] = [];
      for (const row of rows.results) {
        const revision: Revision = { ...row, snapshot: JSON.parse(row.snapshot) as Revision['snapshot'] };
        const decision = {
          route: 'digest' as const,
          level: 2,
          eventAt: row.high_at,
          reason: row.high_reason ?? 'High昇格',
        };
        members.set(revision.id, { revision, decision });
        items.push({
          id: revision.id,
          key: revision.threat_key,
          score: Math.max(...revision.snapshot.scores.map((value) => value.score)),
          detectedAt: decision.eventAt,
          products: parseProducts(row.products),
        });
      }

      const pages = formatHighDigest(items, window, target.maxCharacters).map((page) => ({
        text: page.text,
        members: page.ids.map((id) => members.get(id)!),
      }));
      await this.store.publications.createWindow(target.id, window, pages, now);
    }
  }

  private async publishDigest(delivery: Delivery, target: TargetConfig | undefined, now: number) {
    if (
      !target ||
      (!target.enabled && !this.config.dryRun) ||
      (delivery.kev_batch === null && !this.store.publications.enabled)
    ) {
      await this.store.holdDelivery(delivery.id, 'digest_disabled', now);
      return;
    }
    if (!(await this.store.publications.digestCurrent(delivery))) {
      await this.store.staleDelivery(delivery.id, 'digest_members_changed', now);
      return;
    }
    if (
      (await this.store.isBeforeCutoff(delivery.event_at ?? 0)) ||
      (delivery.event_at ?? 0) < now - this.config.freshnessSeconds * 1000
    ) {
      await this.store.holdDelivery(delivery.id, 'publication_event_expired', now);
      return;
    }
    const prepared = JSON.parse(delivery.prepared ?? '{}') as PreparedPost;
    if (typeof prepared.text !== 'string' || [...prepared.text].length > target.maxCharacters) {
      if (delivery.kev_batch) {
        await this.store.staleDelivery(delivery.id, 'digest_format_error', now);
      } else {
        await this.store.holdDelivery(delivery.id, 'digest_format_error', now);
      }
      return;
    }
    const provider = this.providers.social?.(target) ?? createSocialProvider(target, this.env);
    await this.sendPrepared(delivery, target, provider, prepared, now);
  }

  private async sendPrepared(
    delivery: Delivery,
    target: TargetConfig,
    provider: SocialProvider,
    prepared: PreparedPost,
    now: number,
    expectedEvidenceHash?: string,
  ) {
    const id = delivery.id;
    if (this.config.dryRun) {
      await this.store.previewDelivery(id, prepared, now);
      return;
    }

    const reservation = await this.store.reserveDelivery(id, target, now, expectedEvidenceHash, prepared);
    if (!reservation) {
      const until = await this.store.nextPublicationAt(delivery, target, now);
      await this.store.deferDelivery(id, until, now);
      throw new Deferred(until, 'publication_slot_or_current_evidence_unavailable');
    }

    let phase: 'request' | 'recording' = 'request';
    const started = Date.now();
    try {
      const post = await provider.publish(prepared);
      phase = 'recording';
      // SNSの受理とD1記録は同一トランザクションにできないため、この記録で失敗した場合も送信結果は不明として扱う。
      await this.store.finishDelivery(id, post, now, reservation.lease_token!);
    } catch (error) {
      const failure =
        error instanceof PublishError
          ? error
          : new PublishError(
              'unknown',
              'publication_or_recording_result_unknown',
              0,
              describePublishFailure(error, phase),
            );
      const detail = failure.diagnostics
        ? JSON.stringify({ reason: failure.message, diagnostics: failure.diagnostics })
        : failure.message;
      console.warn(
        JSON.stringify({
          event: 'publication_failed',
          deliveryId: id,
          targetId: target.id,
          revisionId: delivery.revision_id,
          kind: failure.kind,
          reason: failure.message,
          diagnostics: failure.diagnostics,
          elapsedMs: Date.now() - started,
        }),
      );

      await this.store.deliveryError(
        id,
        failure.kind === 'unknown' ? 'unknown' : failure.kind === 'retry' ? 'retry' : 'held',
        detail,
        now,
        now + Math.max(failure.retryAfterMs, 60000),
        reservation.lease_token!,
      );
      if (failure.kind === 'auth') {
        await this.store.pauseTarget(target.id, true, 'social_auth_failed', {
          deliveryId: id,
          token: reservation.lease_token!,
        });
      }
    }
  }
}
