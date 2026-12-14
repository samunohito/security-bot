import { env } from 'cloudflare:test';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { Bot } from '../src/pipeline';
import { adminRequest } from '../src/admin';
import { loadConfig } from '../src/config';
import { sourceProvider } from '../src/sources';
import { Store } from '../src/store';
import { PublishError } from '../src/social/provider';
import { UrlReferenceProvider } from '../src/social/url-reference';
import { SHORTEN_SYSTEM, SUMMARY_SYSTEM, VERIFY_SYSTEM } from '../src/llm/prompts';
import type { LlmProvider, LlmRequest } from '../src/llm/provider';
import type { PostIntent, SourceItem, SummaryTag } from '../src/domain';
import { otherKey, phpArticle, phpKey, phpMitigation } from './fixtures/evidence-articles';

const db = (env as unknown as { DB: D1Database }).DB;
const now = Date.parse('2026-10-27T00:00:00Z');
const item: SourceItem = {
  sourceId: 'jvn',
  id: '1',
  url: 'https://jvn.jp/1',
  title: 'Acme',
  text: 'Acme 1.0 allows remote execution. Upgrade to 2.0.',
  publishedAt: now,
  modifiedAt: now,
  fetchedAt: now,
  cves: ['CVE-2026-1111'],
  scores: [{ score: 8.1, version: '3.1', issuer: 'JVN' }],
  exploited: false,
  advisory: false,
  urgent: false,
  affected: 'Acme 1.0',
  remediation: 'Upgrade to 2.0',
  rejected: false,
};
const claim = (text: string, quote: string) => ({
  text,
  evidence: [{ id: 'jvn:1', quote }],
});
// 生成用Schemaはoverviewをnull不可にしているため、対象外の項目にも引用照合で落ちる概要を返す。
const unrelatedOverview = claim('対象外', '対象外');
const summary = {
  overview: claim('Acmeに脆弱性', 'Acme 1.0 allows remote execution.'),
  impact: claim('Acme 1.0が対象', 'Acme 1.0'),
  action: claim('2.0へ更新', 'Upgrade to 2.0.'),
  actionKind: 'routine_update' as const,
  uncertainties: [],
};
function makeConfig(dryRun = false) {
  return loadConfig({
    dryRun,
    sources: [],
    targets: [
      {
        id: 'main',
        enabled: true,
        baseUrl: 'https://social.example',
        tokenSecret: 'TOKEN',
      },
      {
        id: 'unsafe',
        enabled: true,
        baseUrl: 'https://social.example',
        tokenSecret: 'TOKEN',
        qualityGate: { enabled: false },
      },
    ],
  });
}
beforeEach(async () => {
  await db.batch(
    [
      'digest_windows',
      'delivery_items',
      'publication_observations',
      'source_versions',
      'shortened_summaries',
      'settings',
      'attempts',
      'deliveries',
      'summaries',
      'revisions',
      'evidence',
      'threats',
      'jobs',
      'sources',
      'targets',
      'quotas',
      'budget_reservations',
      'budgets',
      'monitor_alerts',
    ].map((t) => db.prepare(`DELETE FROM ${t}`)),
  );
});
function harness(
  options: {
    partial?: boolean;
    noAction?: boolean;
    shortenWithoutAction?: boolean;
    contradiction?: boolean;
    failure?: 'unknown' | 'auth';
    dryRun?: boolean;
  } = {},
) {
  const sent: PostIntent[] = [],
    queue: string[] = [];
  const llm: LlmProvider = {
    async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
      const dropAction = options.noAction || (options.shortenWithoutAction && request.system === SHORTEN_SYSTEM);
      const value = schema.safeParse(summary).success
        ? {
            ...summary,
            ...(options.partial ? { impact: null, action: null, actionKind: null } : {}),
            ...(dropAction ? { action: null, actionKind: null } : {}),
          }
        : {
            supported: !options.contradiction,
            contradictions: options.contradiction ? ['conflict'] : [],
            unsupportedClaims: [],
          };
      return {
        value: schema.parse(value),
        usage: { inputTokens: 100, outputTokens: 100 },
      };
    },
  };
  const bot = new Bot(
    {
      DB: db,
      JOBS: {
        async send(body: { id: string }) {
          queue.push(body.id);
        },
      },
    },
    makeConfig(options.dryRun),
    {
      llm,
      social: () => ({
        prepare(intent) {
          if (options.shortenWithoutAction && intent.summary.action) {
            throw new Error('post_too_long');
          }
          sent.push(intent);
          return new UrlReferenceProvider(500).prepare(intent);
        },
        async publish() {
          if (options.failure) {
            throw new PublishError(options.failure, 'test_failure');
          }
          return { id: 'note1', url: 'https://social.example/notes/note1' };
        },
      }),
    },
  );
  return { bot, queue, sent, store: new Store(db) };
}
async function processAll(bot: Bot, now: number) {
  for (let round = 0; round < 6; round++) {
    const rows = (
      await db
        .prepare("SELECT id FROM jobs WHERE state IN ('pending','deferred') AND available_at<=?")
        .bind(now)
        .all<{ id: string }>()
    ).results;
    if (!rows.length) {
      break;
    }

    for (const row of rows) {
      await bot.runJob(row.id, now);
    }
  }
}
describe('complete pipeline', () => {
  it('サイズ超過で保留されたNVD収集を再試行し縮小した件数と取得位置をD1へ保存する', async () => {
    const source = loadConfig().sources.find((source) => source.id === 'nvd')!;
    const config = loadConfig({ sources: [source], targets: [], llm: { provider: 'fake' } });
    const requests: URL[] = [];
    let rateLimited = true;
    const provider = sourceProvider(source, {}, async (input) => {
      const url = new URL(String(input));
      requests.push(url);
      const pageSize = Number(url.searchParams.get('resultsPerPage'));
      if (pageSize > 25) {
        return new Response('', { headers: { 'Content-Length': '1000001' } });
      }
      if (rateLimited) {
        rateLimited = false;

        return new Response('', { status: 429, headers: { 'Retry-After': '120' } });
      }

      const startIndex = Number(url.searchParams.get('startIndex'));
      const count = Math.min(pageSize, 76 - startIndex);
      return Response.json({
        totalResults: 76,
        resultsPerPage: count,
        startIndex,
        vulnerabilities: Array.from({ length: count }, (_, index) => ({
          cve: {
            id: `CVE-2026-${1100 + startIndex + index}`,
            published: '2026-10-26T00:00:00.000',
            lastModified: '2026-10-27T00:00:00.000',
            descriptions: [{ lang: 'en', value: 'Acme flaw' }],
          },
        })),
      });
    });
    const bot = new Bot({ DB: db, JOBS: { async send() {} } }, config, { source: () => provider });
    await bot.store.syncSources([source], now);
    const jobId = (await bot.store.sourceState(source.id))!.active_job!;
    const oldClaim = (await bot.store.claimJob(jobId, now))!;
    const cursor = { completedThrough: now - 86400000, windowStart: now - 3600000, windowEnd: now, startIndex: 50 };
    await db.prepare('UPDATE sources SET cursor=? WHERE id=?').bind(JSON.stringify(cursor), source.id).run();
    await bot.store.failJob(oldClaim, 'held', 'resource_limit: response too large', now);
    await bot.store.sourceError(source.id, 'resource_limit: response too large', false, now, oldClaim);

    await bot.store.retryJob(jobId, now + 1000);
    await bot.runJob(jobId, now + 1000);

    expect((await bot.store.getJob(jobId))?.state).toBe('done');
    const nextCursor = await bot.store.sourceCursor(source.id);
    expect(nextCursor).toEqual({ ...cursor, pageSize: 25 });
    const state = (await bot.store.sourceState(source.id))!;
    expect(state.last_error).toBeNull();
    expect(state.active_job).toBeTruthy();
    expect(state.active_job).not.toBe(jobId);
    expect((await bot.store.getJob(state.active_job!))?.state).toBe('pending');
    expect(requests.map((url) => url.searchParams.get('startIndex'))).toEqual(['50']);
    expect((await bot.store.list('jobs')).filter((job) => job.type === 'ingest')).toHaveLength(0);

    await bot.runJob(state.active_job!, now + 2000);

    expect((await bot.store.getJob(state.active_job!))?.state).toBe('deferred');
    expect(await bot.store.sourceCursor(source.id)).toEqual(nextCursor);
    expect((await bot.store.sourceState(source.id))?.active_job).toBe(state.active_job);
    await bot.runJob(state.active_job!, now + 122000);

    expect(await bot.store.sourceCursor(source.id)).toEqual({ ...cursor, startIndex: 75, pageSize: 25 });
    expect((await bot.store.list('jobs')).filter((job) => job.type === 'ingest')).toHaveLength(25);
    await bot.runJob((await bot.store.sourceState(source.id))!.active_job!, now + 123000);

    expect(await bot.store.sourceCursor(source.id)).toEqual({ completedThrough: now });
    expect((await bot.store.sourceState(source.id))?.active_job).toBeNull();
    expect(requests.at(-1)?.searchParams.get('resultsPerPage')).toBe('25');
    expect(requests.at(-1)?.searchParams.get('startIndex')).toBe('75');
    expect(requests.map((url) => url.searchParams.get('resultsPerPage'))).toEqual(['50', '25', '25', '25']);
    expect((await bot.store.list('jobs')).filter((job) => job.type === 'ingest')).toHaveLength(26);
  });

  it.each(['valid', 'foreign', 'unseen', 'unsupported'] as const)(
    '対象項目の番号なし引用を生成・短縮で照合し、帰属と再検品を省略しない: %s',
    async (outcome) => {
      const config = makeConfig();
      config.targets = config.targets.filter((target) => target.id === 'main');
      const requests: LlmRequest[] = [];
      const quotedImpact = '任意のコードを実行される可能性があります。';
      const mitigation = `${phpKey}:\n${phpMitigation.split('\n')[1]}`;
      const foreign = `${otherKey}: ${phpKey}と異なり、認証を無効化する。`;
      const unseen = `${phpKey}: 未送信の被害説明。`;
      let verifications = 0;
      const articleClaim = (text: string, quote: string) => ({ text, evidence: [{ id: 'jvn:1', quote }] });
      const bot = new Bot({ DB: db, JOBS: { async send() {} } }, config, {
        llm: {
          async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
            if (z.object({ key: z.string() }).parse(request.data).key !== phpKey) {
              return {
                value: schema.parse({ overview: unrelatedOverview, impact: null, action: null, uncertainties: [] }),
                usage: { inputTokens: 100, outputTokens: 100 },
              };
            }
            requests.push(request);
            const shortening = request.system === SHORTEN_SYSTEM;
            if (request.system === VERIFY_SYSTEM) {
              verifications++;
            }
            const value =
              request.system === VERIFY_SYSTEM
                ? {
                    supported: !(outcome === 'unsupported' && verifications === 2),
                    contradictions: [],
                    unsupportedClaims: [],
                  }
                : {
                    overview: articleClaim(
                      shortening ? '脆弱性' : '脆弱性'.repeat(200),
                      `${phpKey}についての注意喚起。`,
                    ),
                    impact: articleClaim(
                      '任意のコードを実行される可能性',
                      shortening && outcome === 'foreign'
                        ? foreign
                        : shortening && outcome === 'unseen'
                          ? unseen
                          : quotedImpact,
                    ),
                    action: articleClaim('設定を無効にし、すべてのワーカーを再起動', mitigation.split('\n')[1]!),
                    actionKind: 'workaround',
                    uncertainties: [],
                  };
            return { value: schema.parse(value), usage: { inputTokens: 100, outputTokens: 100 } };
          },
        },
        social: () => ({
          prepare: (intent) => new UrlReferenceProvider(500).prepare(intent),
          publish: async () => ({ id: 'fixture', url: 'https://social.example/notes/fixture' }),
        }),
      });
      await bot.store.ingest(
        {
          ...item,
          text: `${phpArticle.replace(phpMitigation, mitigation).replace(`${phpKey}についての注意喚起。`, `${phpKey}についての注意喚起。\n${foreign}`)}\nImpact\n${phpKey}:\n${quotedImpact}\nReferences\n${'補足。'.repeat(500)}\n${unseen}`,
          cves: [phpKey, otherKey],
          advisory: true,
          affected: null,
          remediation: null,
        },
        now,
      );
      await bot.tick(now);
      await processAll(bot, now);

      expect(requests).toHaveLength(outcome === 'foreign' || outcome === 'unseen' ? 3 : 4);
      expect(requests.slice(0, 3).map((request) => request.system)).toEqual([
        SUMMARY_SYSTEM,
        VERIFY_SYSTEM,
        SHORTEN_SYSTEM,
      ]);
      for (const request of requests) {
        expect(request.data).toMatchObject({
          key: phpKey,
          evidence: [
            {
              scope: 'article',
              sections: { impact: `${phpKey}:\n${quotedImpact}`, remediation: mitigation },
            },
          ],
        });
      }
      const deliveries = await bot.store.list('deliveries');
      expect(deliveries.some((delivery) => delivery.state === 'sent')).toBe(outcome === 'valid');
      expect(deliveries[0]?.state).toBe(outcome === 'valid' ? 'sent' : 'held');
      if (outcome !== 'valid') {
        const revision = (await bot.store.getRevision(deliveries[0]!.revision_id!))!;
        expect((await bot.store.getShortened(deliveries[0]!.id, revision.evidence_hash))?.validation.valid).toBe(false);
      }
    },
  );

  it('通常投稿枠が空くまでジョブと配信を延期し毎分再投入しない', async () => {
    const { bot, store } = harness();
    const [id] = await store.ingest(item, now);
    const revision = (await store.getRevision(id!))!;
    await store.saveSummary(revision, summary, { valid: true, complete: true, reasons: [] }, now);
    await store.syncTargets(bot.config.targets);
    await db.prepare('UPDATE targets SET last_normal_at=? WHERE id=?').bind(now, 'main').run();
    await store.createDelivery('waiting-slot', 'main', id!, false, now);
    await store.enqueue('publish:waiting-slot', 'publish', { deliveryId: 'waiting-slot' }, now);

    await bot.runJob('publish:waiting-slot', now);

    expect(await store.getJob('publish:waiting-slot')).toMatchObject({
      state: 'deferred',
      available_at: now + 3600000,
    });
    expect(await store.getDelivery('waiting-slot')).toMatchObject({ state: 'ready', available_at: now + 3600000 });
    expect(await store.dueDeliveries(now + 60000)).toHaveLength(0);
    expect(await store.dueDeliveries(now + 3600000)).toHaveLength(0);
  });

  it.each([null, undefined])('対策を原則表示しても新規生成の種別必須検査を維持する: %s', async (actionKind) => {
    const { bot: original, store } = harness();
    const bot = new Bot(original.env, original.config, {
      ...original.providers,
      llm: {
        async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
          if (request.system === SUMMARY_SYSTEM) {
            return {
              value: schema.parse({ ...summary, subject: claim('Acme', 'Acme 1.0'), actionKind }),
              usage: { inputTokens: 100, outputTokens: 100 },
            };
          }
          return original.providers.llm!.generateStructured(request, schema);
        },
      },
    });
    await store.ingest(item, now);
    await bot.tick(now);
    await processAll(bot, now);
    expect((await store.list('deliveries')).map((delivery) => delivery.state)).toEqual(['held', 'held']);
  });

  it.each(['routine_update', 'workaround'] as const)(
    '対象・分類と対策種別を保存して意味検証し、投稿へ反映する: %s',
    async (actionKind) => {
      const { bot: original, store } = harness();
      const quoted = 'Acme is a VPN product. Disable its management interface as a workaround.';
      const metadata = {
        ...summary,
        subject: claim('Acme', 'Acme 1.0'),
        overview: claim('任意コード実行の脆弱性', 'Acme 1.0 allows remote execution.'),
        actionKind,
        action: actionKind === 'workaround' ? claim('管理画面を無効にしてください。', quoted) : summary.action,
        tags: [
          { kind: 'usage', ...claim('ネットワーク', quoted) },
          { kind: 'product', ...claim('Acme', 'Acme 1.0') },
        ],
      };
      const texts: string[] = [];
      const verified: unknown[] = [];
      const bot = new Bot(original.env, original.config, {
        llm: {
          async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
            if (request.system === VERIFY_SYSTEM) {
              verified.push(request.data);
            } else {
              expect(request.system).toBe(SUMMARY_SYSTEM);
            }
            return {
              value: schema.parse(
                request.system === VERIFY_SYSTEM
                  ? { supported: true, contradictions: [], unsupportedClaims: [] }
                  : metadata,
              ),
              usage: { inputTokens: 100, outputTokens: 100 },
            };
          },
        },
        social: () => ({
          prepare: (intent) => new UrlReferenceProvider(500).prepare(intent),
          async publish(post) {
            texts.push(post.text);
            return { id: 'metadata', url: 'https://social.example/notes/metadata' };
          },
        }),
      });
      const [id] = await store.ingest({ ...item, text: `${item.text} ${quoted}` }, now);
      await bot.tick(now);
      await processAll(bot, now);

      expect(texts).toHaveLength(2);
      expect(texts[0]).toContain('[High] CVE-2026-1111\nAcme\n任意コード実行の脆弱性');
      expect(texts[0]).toContain('#ネットワーク #ACME');
      expect(texts[0]).toContain(`対策: ${metadata.action.text}`);
      expect(verified).toEqual([expect.objectContaining({ summary: metadata })]);
      const revision = (await store.getRevision(id!))!;
      expect((await store.getSummary(revision))?.summary).toEqual(metadata);
      expect((await store.budgetStatus(now))?.calls).toBe(2);
    },
  );

  it.each(['valid', 'invalid_quote', 'unsupported'] as const)(
    'タグ候補の重複と個数を整理しても採用タグの根拠・意味検証を維持する: %s',
    async (outcome) => {
      const { bot: original, store } = harness();
      const tags: SummaryTag[] = [
        { kind: 'usage', ...claim('ネットワーク', 'Acme 1.0') },
        { kind: 'theme', ...claim('認証', 'Acme 1.0') },
        { kind: 'theme', ...claim('暗号', 'Acme 1.0') },
        { kind: 'product', ...claim('Acme', outcome === 'invalid_quote' ? '架空の引用' : 'Acme 1.0') },
      ];
      const candidate = {
        ...summary,
        tags: [tags[0], { kind: 'usage', ...claim('OS', 'Acme 1.0') }, tags[1], tags[1], tags[2], tags[3]],
      };
      const published: string[] = [];
      const verified: unknown[] = [];
      const bot = new Bot(original.env, original.config, {
        llm: {
          async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
            if (request.system === VERIFY_SYSTEM) {
              verified.push(request.data);
            }
            return {
              value: schema.parse(
                request.system === VERIFY_SYSTEM
                  ? {
                      supported: outcome !== 'unsupported',
                      contradictions: [],
                      unsupportedClaims: outcome === 'unsupported' ? ['tag_not_supported'] : [],
                    }
                  : candidate,
              ),
              usage: { inputTokens: 100, outputTokens: 100 },
            };
          },
        },
        social: () => ({
          prepare: (intent) => new UrlReferenceProvider(500).prepare(intent),
          async publish(post) {
            published.push(post.text);
            return { id: 'normalized-tags', url: 'https://social.example/notes/normalized-tags' };
          },
        }),
      });
      const [id] = await store.ingest(item, now);
      await bot.tick(now);
      await processAll(bot, now);

      const revision = (await store.getRevision(id!))!;
      const saved = await store.getSummary(revision);
      expect(saved?.summary.tags).toEqual(tags);
      expect(saved?.validation.valid).toBe(outcome === 'valid');
      expect((await store.list('deliveries')).map((delivery) => delivery.state)).toEqual(
        outcome === 'valid' ? ['sent', 'sent'] : ['held', 'held'],
      );
      expect(verified).toEqual(
        outcome === 'invalid_quote' ? [] : [expect.objectContaining({ summary: { ...summary, subject: null, tags } })],
      );
      expect((await store.budgetStatus(now))?.calls).toBe(outcome === 'invalid_quote' ? 1 : 2);
      expect(published).toHaveLength(outcome === 'valid' ? 2 : 0);
      if (outcome === 'valid') {
        expect(published[0]).toContain('#ネットワーク #認証 #暗号 #ACME');
      }

      const diagnostic = await bot.generateSummary(id!, now);
      expect(diagnostic.summary.tags).toEqual(tags);
      expect(diagnostic.validation.valid).toBe(outcome === 'valid');
      expect(diagnostic.saved).toBe(false);
    },
  );

  it('生成タグ候補が上限を超えたときは選別で救済せず、診断でも保存・投稿しない', async () => {
    const { bot: original, store } = harness();
    const published: string[] = [];
    const bot = new Bot(original.env, original.config, {
      llm: {
        async generateStructured<T>(request: LlmRequest, _schema: z.ZodType<T>) {
          // Provider側の検証を通らない応答でも、呼び出し側の構造検証で投稿を防ぐ。
          const value =
            request.system === VERIFY_SYSTEM
              ? { supported: true, contradictions: [], unsupportedClaims: [] }
              : { ...summary, tags: Array(7).fill({ kind: 'product', ...claim('Acme', 'Acme 1.0') }) };
          return { value: value as T, usage: { inputTokens: 100, outputTokens: 100 } };
        },
      },
      social: () => ({
        prepare: (intent) => new UrlReferenceProvider(500).prepare(intent),
        async publish(post) {
          published.push(post.text);
          return { id: 'unexpected', url: 'https://social.example/notes/unexpected' };
        },
      }),
    });
    const [id] = await store.ingest(item, now);

    await bot.tick(now);
    await expect(bot.generateSummary(id!, now, { save: true })).rejects.toMatchObject({
      issues: [expect.objectContaining({ code: 'too_big', path: ['tags'], maximum: 6 })],
    });
    await processAll(bot, now);

    const revision = (await store.getRevision(id!))!;
    expect(await store.getSummary(revision)).toBeNull();
    expect(await store.list('deliveries')).toEqual([]);
    expect(published).toEqual([]);
  });

  it('改訂の保存日時が古くても最新更新が新しければ要約して投稿する', async () => {
    const { bot, store } = harness();
    const [id] = await store.ingest(item, now);
    await db
      .prepare('UPDATE revisions SET event_at=? WHERE id=?')
      .bind(now - 5 * 86400000, id)
      .run();
    await store.skipBefore(now - 6 * 3600000, now);
    await bot.tick(now);

    await processAll(bot, now);

    expect((await store.list('deliveries')).filter((delivery) => delivery.state === 'sent')).toHaveLength(2);
    expect((await store.budgetStatus(now))?.calls).toBe(2);
  });

  it('改訂の保存日時が新しくても最新更新が鮮度期限より古ければ要約しない', async () => {
    const { bot, store } = harness();
    const old = now - 5 * 86400000;
    const [id] = await store.ingest({ ...item, publishedAt: old, modifiedAt: old }, now);
    await db.prepare('UPDATE revisions SET event_at=? WHERE id=?').bind(now, id).run();
    await bot.tick(now);

    await processAll(bot, now);

    expect(await store.list('deliveries')).toEqual([]);
    expect((await store.budgetStatus(now))?.calls ?? 0).toBe(0);
  });

  it('足切りAPIは固定境界を保存し古いQueue配送を無視して新しい更新は処理する', async () => {
    const { bot, store } = harness();
    const clock = Date.now();
    const [oldId] = await store.ingest({ ...item, modifiedAt: clock - 7 * 3600000 }, clock);
    const response = await adminRequest(
      new Request('https://bot.example/admin/backlog/skip', {
        method: 'POST',
        headers: { Authorization: 'Bearer token' },
        body: JSON.stringify({ hours: 6 }),
      }),
      bot,
      'token',
    );
    expect(response?.status).toBe(200);
    const result = (await response!.json()) as { cutoff: number };
    expect(result.cutoff).toBeGreaterThanOrEqual(clock - 6 * 3600000);
    await store.enqueue('old-queued', 'analyze', { revisionId: oldId }, clock);
    await bot.runJob('old-queued', clock);
    expect(await store.getJob('old-queued')).toMatchObject({ state: 'done', error: 'skipped_before_cutoff' });
    expect(await store.budgetStatus(clock)).toBeNull();
    const [newId] = await store.ingest({ ...item, modifiedAt: clock, remediation: 'Upgrade to 3.0' }, clock);
    expect(newId).toBeDefined();
    await store.enqueue('new-queued', 'analyze', { revisionId: newId }, clock);
    await bot.runJob('new-queued', clock);
    expect((await store.budgetStatus(clock))?.calls).toBeGreaterThan(0);
  });

  it('要約生成中に境界が進んだら意味検証や配信作成へ進まない', async () => {
    const { bot: original, store } = harness();
    const [id] = await store.ingest({ ...item, modifiedAt: now - 2 }, now);
    let calls = 0;
    const bot = new Bot(original.env, original.config, {
      ...original.providers,
      llm: {
        async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
          calls++;
          await store.skipBefore(now - 1, now);
          return original.providers.llm!.generateStructured(request, schema);
        },
      },
    });
    await store.enqueue('running-cutoff', 'analyze', { revisionId: id }, now);

    await bot.runJob('running-cutoff', now);

    expect(calls).toBe(1);
    expect(await store.list('deliveries')).toEqual([]);
    expect(await store.getJob('running-cutoff')).toMatchObject({ state: 'done' });
  });

  it.each([0, -1, '6', null])('足切りAPIは不正な時間数を拒否し境界を保存しない: %s', async (hours) => {
    const { bot, store } = harness();
    const response = await adminRequest(
      new Request('https://bot.example/admin/backlog/skip', {
        method: 'POST',
        headers: { Authorization: 'Bearer token' },
        body: JSON.stringify({ hours }),
      }),
      bot,
      'token',
    );
    expect(response?.status).toBe(400);
    expect(await store.eventCutoff()).toBe(0);
  });

  it('収集と要約が先に大量登録されても投稿を先にキューへ送る', async () => {
    const { bot, store, queue } = harness();
    bot.config.budget.queueOperations = 3;
    for (let index = 0; index < 25; index++) {
      await store.enqueue(`analyze:${index}`, 'analyze', { revisionId: 'missing' }, now - 1000);
    }
    await store.enqueue('collect:first', 'collect', { sourceId: 'jvn' }, now - 2000);
    await store.enqueue('publish:first', 'publish', { deliveryId: 'ready' }, now);

    await bot.flush(now);

    expect(queue).toEqual(['publish:first']);
    expect((await store.budgetStatus(now))?.queue_ops).toBe(3);
  });

  it.each(['calls', 'neurons'] as const)('AIの%s上限では未生成の要約を配送せず翌UTC日まで延期する', async (limit) => {
    const { bot, store, queue } = harness();
    const [id] = await store.ingest(item, now);
    await store.enqueue('analyze:waiting', 'analyze', { revisionId: id }, now);
    await db
      .prepare('INSERT INTO budgets(day,calls,neurons) VALUES(?,?,?)')
      .bind(
        '2026-10-27',
        limit === 'calls' ? bot.config.budget.maxCalls : 0,
        limit === 'neurons' ? bot.config.budget.neurons : 0,
      )
      .run();

    await bot.flush(now);
    await bot.flush(now + 60000);

    expect(queue).toEqual([]);
    expect(await store.getJob('analyze:waiting')).toMatchObject({
      state: 'deferred',
      attempts: 0,
      error: 'AI_daily_budget_exhausted',
      available_at: now + 86400000,
    });
    expect((await store.budgetStatus(now))?.queue_ops).toBe(0);
    await bot.flush(now + 86400000);
    expect(queue).toEqual(['analyze:waiting']);
  });

  it('AI予算切れでも検証済み要約から配信を作り実行中と直近配送済みの所有権を維持する', async () => {
    const { bot, store, queue } = harness();
    const [id] = await store.ingest(item, now);
    const revision = (await store.getRevision(id!))!;
    await store.saveSummary(revision, summary, { valid: true, complete: true, reasons: [] }, now);
    const [uncachedId] = await store.ingest({ ...item, id: '2', cves: ['CVE-2026-2222'] }, now);
    await store.enqueue('cached', 'analyze', { revisionId: id }, now);
    await store.enqueue('running', 'analyze', { revisionId: uncachedId }, now);
    const running = await store.claimJob('running', now);
    await store.enqueue('dispatched', 'analyze', { revisionId: uncachedId }, now);
    const dispatchToken = (await bot.store.reserveDispatch('dispatched', now, bot.config.budget.queueOperations))!;
    await bot.store.beginDispatch('dispatched', dispatchToken, now);
    await bot.store.markDispatched('dispatched', now, dispatchToken);
    await db
      .prepare('INSERT INTO budgets(day,calls) VALUES(?,?) ON CONFLICT(day) DO UPDATE SET calls=excluded.calls')
      .bind('2026-10-27', bot.config.budget.maxCalls)
      .run();

    await bot.flush(now);
    expect(queue).toEqual(['cached']);
    await bot.runJob('cached', now);
    expect((await store.list('deliveries')).map((delivery) => delivery.state)).toEqual(['ready', 'ready']);
    expect(await store.getJob('running')).toEqual(running);
    expect(await store.getJob('dispatched')).toMatchObject({ state: 'pending', dispatched_at: now, error: null });
    await bot.flush(now + 120001);
    expect(await store.getJob('dispatched')).toMatchObject({ state: 'pending', attempts: 0 });
    expect(await store.getJob('running')).toEqual(running);
  });

  it('古い根拠のキャッシュとFake由来のキャッシュはAI予算切れで延期する', async () => {
    const { bot, store, queue } = harness();
    const [id] = await store.ingest(item, now);
    const revision = (await store.getRevision(id!))!;
    await store.saveSummary(
      { ...revision, evidence_hash: 'old' },
      summary,
      { valid: true, complete: true, reasons: [] },
      now,
    );
    await store.enqueue('stale', 'analyze', { revisionId: id }, now);
    const [fakeId] = await store.ingest({ ...item, id: '2', cves: ['CVE-2026-2222'] }, now);
    await store.saveSummary(
      (await store.getRevision(fakeId!))!,
      summary,
      { valid: false, complete: true, reasons: ['fake_provider'] },
      now,
    );
    await store.enqueue('fake', 'analyze', { revisionId: fakeId }, now);
    await db.prepare('INSERT INTO budgets(day,calls) VALUES(?,?)').bind('2026-10-27', bot.config.budget.maxCalls).run();

    await bot.flush(now);

    expect(queue).toEqual([]);
    expect(await store.getJob('stale')).toMatchObject({ state: 'deferred', attempts: 0 });
    expect(await store.getJob('fake')).toMatchObject({ state: 'deferred', attempts: 0 });
  });

  it('AI予算を使わないFake LLMのジョブは日次予算切れでも配送する', async () => {
    const { bot, store, queue } = harness();
    bot.config.llm.provider = 'fake';
    delete bot.providers.llm;
    const [id] = await store.ingest(item, now);
    await store.enqueue('fake', 'analyze', { revisionId: id }, now);
    await db.prepare('INSERT INTO budgets(day,calls) VALUES(?,?)').bind('2026-10-27', bot.config.budget.maxCalls).run();

    await bot.flush(now);

    expect(queue).toEqual(['fake']);
  });

  it('意味検証待ちのキャッシュはAI予算切れで配送前に延期する', async () => {
    const { bot, store, queue } = harness();
    const [id] = await store.ingest(item, now);
    await store.saveSummary(
      (await store.getRevision(id!))!,
      summary,
      { valid: false, complete: true, reasons: ['verification_pending'] },
      now,
    );
    await store.enqueue('verify', 'analyze', { revisionId: id }, now);
    await db.prepare('INSERT INTO budgets(day,calls) VALUES(?,?)').bind('2026-10-27', bot.config.budget.maxCalls).run();

    await bot.flush(now);

    expect(queue).toEqual([]);
    expect(await store.getJob('verify')).toMatchObject({ state: 'deferred', attempts: 0 });
  });

  it('AI予算が確保分まで減っていても、緊急の版は当日中に解析する', async () => {
    const { bot: original, store, queue } = harness();
    const requests: LlmRequest[] = [];
    const bot = new Bot(
      original.env,
      { ...original.config, budget: { ...original.config.budget, maxCalls: 10, priorityReservePercent: 20 } },
      {
        ...original.providers,
        llm: {
          async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
            requests.push(request);
            return original.providers.llm!.generateStructured(request, schema);
          },
        },
      },
    );
    await db.prepare('INSERT INTO budgets(day,calls) VALUES(?,?)').bind('2026-10-27', 8).run();
    // 8.1の解析を先に登録し、緊急の版より前に実行される並びにする。
    const [highId] = await store.ingest({ ...item, id: '2', cves: ['CVE-2026-2222'] }, now);
    await bot.tick(now);
    const [urgentId] = await store.ingest({ ...item, exploited: true }, now);

    await bot.tick(now);
    await processAll(bot, now);

    const urgentSummary = await store.getSummary((await store.getRevision(urgentId!))!);
    expect(urgentSummary?.validation.valid).toBe(true);
    expect(await store.getSummary((await store.getRevision(highId!))!)).toBeNull();
    const highJob = (await store.list('jobs')).find((job) => String(job.id).startsWith(`analyze:${highId}:`));
    expect(highJob).toMatchObject({
      state: 'deferred',
      attempts: 0,
      error: 'AI_daily_budget_exhausted',
      available_at: now + 86400000,
    });
    expect(queue).not.toContain(highJob?.id);
    expect(requests.map((request) => request.system)).toEqual([SUMMARY_SYSTEM, VERIFY_SYSTEM]);
    expect(requests.every((request) => JSON.stringify(request.data).includes('CVE-2026-1111'))).toBe(true);
    expect((await store.budgetStatus(now))?.calls).toBe(10);
  });

  it('設定のFake LLMで要約を生成し、意味検証を通過したことにはしない', async () => {
    const config = loadConfig({ sources: [], llm: { provider: 'fake' }, targets: [{ id: 'local', provider: 'fake' }] });
    const bot = new Bot(
      {
        DB: db,
        JOBS: { async send() {} },
        AI: {
          async run() {
            throw new Error('unexpected_AI_call');
          },
        },
      },
      config,
    );
    const [id] = await bot.store.ingest(item, now);
    await bot.tick(now);
    await processAll(bot, now);

    const revision = await bot.store.getRevision(id!);
    const cached = await bot.store.getSummary(revision!);
    expect(cached?.summary.overview?.text).toContain('Acme');
    expect(cached?.summary.uncertainties.join('')).toContain('Fake LLM');
    expect(cached?.validation.valid).toBe(false);
    expect((await bot.store.budgetStatus(now))?.neurons).toBe(0);
    expect((await bot.store.list('deliveries')).map((delivery) => delivery.state)).toEqual(['held']);
  });

  it('設定のFake投稿先はSecretなしでstdoutへ出力し配信を完了する', async () => {
    const { bot: original } = harness();
    const config = loadConfig({
      sources: [],
      dryRun: false,
      targets: [{ id: 'local', provider: 'fake', enabled: true }],
    });
    const bot = new Bot(original.env, config, { llm: original.providers.llm });
    const output: string[] = [];
    const log = vi.spyOn(console, 'log').mockImplementation((text) => {
      output.push(String(text));
    });
    try {
      await bot.store.ingest(item, now);
      await bot.tick(now);
      await processAll(bot, now);
      expect(output).toHaveLength(1);
      expect(output[0]).toContain('CVE-2026-1111');
      expect((await bot.store.list('deliveries')).map((delivery) => delivery.state)).toEqual(['sent']);
    } finally {
      log.mockRestore();
    }
  });

  it('Fakeから実LLMへ切り替えた場合はFake要約を再生成して品質検証する', async () => {
    const config = loadConfig({ sources: [], llm: { provider: 'fake' }, targets: [{ id: 'local', provider: 'fake' }] });
    const fake = new Bot({ DB: db, JOBS: { async send() {} } }, config);
    const [id] = await fake.store.ingest(item, now);
    await fake.tick(now);
    await processAll(fake, now);

    const { bot: real } = harness({ dryRun: true });
    await real.tick(now + 1000);
    await processAll(real, now + 1000);
    const cached = await real.store.getSummary((await real.store.getRevision(id!))!);
    expect(cached?.validation.valid).toBe(true);
    expect(cached?.summary.overview?.text).toBe('Acmeに脆弱性');
  });

  it('検証済みの要約を投稿先間で共有し各投稿先に一度だけ投稿する', async () => {
    const { bot, store } = harness();
    await store.ingest(item, now);
    await bot.tick(now);
    await processAll(bot, now);

    const deliveries = await store.list('deliveries');
    expect(deliveries.map((d) => d.state)).toEqual(['sent', 'sent']);
    expect((await store.budgetStatus(now))?.calls).toBe(2);
    await bot.tick(now + 60000);
    await processAll(bot, now + 60000);
    expect((await store.list('deliveries')).filter((d) => d.state === 'sent')).toHaveLength(2);
  });

  it('不完全な内容は通常の投稿先では保留し緩和した投稿先では注記して投稿する', async () => {
    const { bot, store, sent } = harness({ partial: true });
    await store.ingest(item, now);
    await bot.tick(now);
    await processAll(bot, now);

    const deliveries = await store.list('deliveries');
    expect(deliveries.find((d) => d.target_id === 'main')?.state).toBe('held');
    expect(deliveries.find((d) => d.target_id === 'unsafe')?.state).toBe('sent');
    expect(sent[0]?.summary.impact).toBeNull();
  });

  it('対策だけが不明な要約は、厳格な品質ゲートの投稿先でも投稿する', async () => {
    const { bot, store, sent } = harness({ noAction: true });
    await store.ingest(item, now);
    await bot.tick(now);
    await processAll(bot, now);

    const deliveries = await store.list('deliveries');
    expect(deliveries.find((d) => d.target_id === 'main')?.state).toBe('sent');
    expect(deliveries.find((d) => d.target_id === 'unsafe')?.state).toBe('sent');
    expect(sent.every((intent) => intent.summary.action === null)).toBe(true);
  });

  it('短縮で元の対策が消えた要約は、厳格な品質ゲートの投稿先では保留する', async () => {
    const { bot, store, sent } = harness({ shortenWithoutAction: true });
    await store.ingest(item, now);
    await bot.tick(now);
    await processAll(bot, now);

    const deliveries = await store.list('deliveries');
    expect(deliveries.find((d) => d.target_id === 'main')?.state).toBe('held');
    expect(deliveries.find((d) => d.target_id === 'unsafe')?.state).toBe('sent');
    expect(sent).toHaveLength(1);
  });

  it('矛盾する内容を両方のアカウントで保留する', async () => {
    const { bot, store } = harness({ contradiction: true });
    await store.ingest(item, now);
    await bot.tick(now);
    await processAll(bot, now);

    expect((await store.list('deliveries')).every((d) => d.state === 'held')).toBe(true);
    expect(await db.prepare('SELECT COUNT(*) AS n FROM attempts').first<{ n: number }>()).toEqual({ n: 0 });
  });

  it('dry-runでは送信や投稿枠の消費をせずプレビューを作成する', async () => {
    const { bot, store } = harness({ dryRun: true });
    await store.ingest(item, now);
    await bot.tick(now);
    await processAll(bot, now);

    expect((await store.list('deliveries')).map((d) => d.state)).toEqual(['preview', 'preview']);
    expect(await db.prepare('SELECT COUNT(*) AS n FROM quotas').first<{ n: number }>()).toEqual({ n: 0 });
  });

  it('古い初期基準の情報を要約しない', async () => {
    const { bot, store } = harness();
    await store.ingest({ ...item, publishedAt: now - 864000000, modifiedAt: now - 864000000 }, now);
    await bot.tick(now);
    await processAll(bot, now);
    expect((await store.budgetStatus(now))?.calls ?? 0).toBe(0);
  });

  it.each(['request', 'recording'] as const)(
    '配信失敗の段階と安全な診断情報をD1・ログに残し、unknownを再送しない: %s',
    async (phase) => {
      const { bot: original, store } = harness();
      let calls = 0;
      const bot = new Bot(original.env, original.config, {
        ...original.providers,
        social: (target) => ({
          ...original.providers.social!(target),
          async publish() {
            calls++;
            if (phase === 'request') {
              throw new PublishError('unknown', 'send_result_unknown', 0, {
                phase,
                reason: 'dns',
                exception: 'TypeError',
                code: 'ENOTFOUND',
              });
            }
            return { id: 'posted', url: 'https://social.example/notes/posted' };
          },
        }),
      });
      if (phase === 'recording') {
        vi.spyOn(bot.store, 'finishDelivery').mockRejectedValue(
          new Error('sensitive SQL or secret-token private-post'),
        );
      }
      const log = vi.spyOn(console, 'warn').mockImplementation(() => {});
      try {
        await store.ingest(item, now);
        await bot.tick(now);
        await processAll(bot, now);
        const rows = await store.list('deliveries');
        for (const row of rows) {
          expect(row.state).toBe('unknown');
          expect(JSON.parse(row.error!)).toMatchObject({
            reason: phase === 'request' ? 'send_result_unknown' : 'publication_or_recording_result_unknown',
            diagnostics: {
              phase,
              ...(phase === 'request' ? { reason: 'dns', code: 'ENOTFOUND' } : { exception: 'Error' }),
            },
          });
        }
        const messages = log.mock.calls.map(([text]) => JSON.parse(String(text)));
        expect(messages).toHaveLength(2);
        expect(messages[0]).toMatchObject({ event: 'publication_failed', kind: 'unknown', diagnostics: { phase } });
        expect(JSON.stringify(messages)).not.toContain('secret-token');
        expect(JSON.stringify(rows)).not.toContain('sensitive SQL');
        const attempts = await db.prepare('SELECT error FROM attempts').all<{ error: string }>();
        expect(attempts.results.map((row) => JSON.parse(row.error).diagnostics.phase)).toEqual([phase, phase]);
        await bot.tick(now + 400000);
        await processAll(bot, now + 400000);
        expect(calls).toBe(2);
      } finally {
        log.mockRestore();
      }
    },
  );

  it('Cronは結果不明の送信を再送せず、期限後に別の配信を開始する', async () => {
    const { bot: original, store } = harness();
    const publish = vi
      .fn()
      .mockRejectedValueOnce(new PublishError('unknown', 'send_result_unknown'))
      .mockResolvedValue({ id: 'second', url: 'https://social.example/notes/second' });
    const bot = new Bot(
      original.env,
      { ...original.config, targets: original.config.targets.slice(0, 1) },
      {
        ...original.providers,
        social: (target) => ({ ...original.providers.social!(target), publish }),
      },
    );
    await store.ingest(item, now);
    await bot.tick(now);
    await processAll(bot, now);

    const [first] = await store.list('deliveries');
    expect(first?.state).toBe('unknown');
    const expiresAt = first!.lease_until!;
    const secondAt = now + 60000;
    const [secondId] = await store.ingest(
      {
        ...item,
        id: '2',
        url: 'https://jvn.jp/2',
        cves: ['CVE-2026-2222'],
        publishedAt: secondAt,
        modifiedAt: secondAt,
      },
      secondAt,
    );
    const secondRevision = (await store.getRevision(secondId!))!;
    const secondSummary = {
      ...summary,
      overview: { ...summary.overview, evidence: [{ ...summary.overview.evidence[0]!, id: 'jvn:2' }] },
      impact: { ...summary.impact, evidence: [{ ...summary.impact.evidence[0]!, id: 'jvn:2' }] },
      action: { ...summary.action, evidence: [{ ...summary.action.evidence[0]!, id: 'jvn:2' }] },
    };
    await store.saveSummary(secondRevision, secondSummary, { valid: true, complete: true, reasons: [] }, secondAt);
    await bot.tick(secondAt);
    await processAll(bot, secondAt);
    expect(publish).toHaveBeenCalledTimes(1);
    expect((await store.list('deliveries')).find((delivery) => delivery.id !== first!.id)).toMatchObject({
      state: 'ready',
      available_at: expiresAt,
    });

    await bot.tick(expiresAt);
    await processAll(bot, expiresAt);

    expect(publish).toHaveBeenCalledTimes(2);
    expect(await store.getDelivery(first!.id)).toMatchObject({ state: 'unknown', error: 'send_result_unknown' });
    expect((await store.list('deliveries')).find((delivery) => delivery.id !== first!.id)).toMatchObject({
      state: 'sent',
      post_id: 'second',
    });
  });

  it('期限切れの試行Aが古い認証エラーを返しても再試行Bを停止しない', async () => {
    let rejectSend: ((reason: unknown) => void) | undefined;
    const config = { ...makeConfig(), targets: [makeConfig().targets[0]!] };
    const base = harness();
    const bot = new Bot(base.bot.env, config, {
      llm: base.bot.providers.llm,
      social: () => ({
        prepare: (intent) => new UrlReferenceProvider(500).prepare(intent),
        publish: () =>
          new Promise((_resolve, reject) => {
            rejectSend = reject;
          }),
      }),
    });
    const store = new Store(db);
    await store.ingest(item, now);
    await bot.tick(now);
    const analyze = (await store.list('jobs')).find((j) => j.type === 'analyze')!;
    await bot.runJob(String(analyze.id), now);
    const publish = (await store.list('jobs')).find((j) => j.type === 'publish')!;
    const running = bot.runJob(String(publish.id), now);
    const deliveryId = String((await store.list('deliveries'))[0]!.id);
    for (let i = 0; i < 50 && !rejectSend; i++) {
      await db.prepare('SELECT 1').first();
    }
    expect(rejectSend).toBeDefined();
    await store.recover(now + 301000);
    await store.retryDelivery(deliveryId, now + 302000);
    expect(await store.reserveDelivery(deliveryId, config.targets[0]!, now + 302000)).not.toBeNull();
    rejectSend!(new PublishError('auth', 'old_token_error'));
    await running;
    expect((await store.list('targets'))[0]?.paused).toBe(0);
  });

  it('AIの日次予算を使い切った場合はQueue内で再試行せず延期する', async () => {
    const { bot, store } = harness();
    const budgetBot = new Bot(bot.env, { ...bot.config, budget: { ...bot.config.budget, maxCalls: 1 } }, bot.providers);
    await store.ingest(item, now);
    await budgetBot.tick(now);
    await processAll(budgetBot, now);
    expect((await store.list('jobs')).some((j) => j.state === 'deferred')).toBe(true);
    expect((await store.list('deliveries')).filter((d) => d.state === 'sent')).toHaveLength(0);
  });

  it('有効な投稿を短縮する際も厳格な品質ゲートを維持する', async () => {
    const config = makeConfig();
    const llm: LlmProvider = {
      async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
        const value = schema.safeParse(summary).success
          ? request.system.includes('at most 45')
            ? { ...summary, impact: null }
            : {
                ...summary,
                overview: { ...summary.overview, text: '脆弱性'.repeat(200) },
              }
          : { supported: true, contradictions: [], unsupportedClaims: [] };
        return {
          value: schema.parse(value),
          usage: { inputTokens: 100, outputTokens: 100 },
        };
      },
    };
    const bot = new Bot(
      {
        DB: db,
        JOBS: {
          async send() {},
        },
      },
      config,
      {
        llm,
        social: () => ({
          prepare: (intent) => new UrlReferenceProvider(500).prepare(intent),
          publish: async () => ({
            id: 'p',
            url: 'https://social.example/notes/p',
          }),
        }),
      },
    );
    const store = new Store(db);
    await store.ingest(item, now);
    await bot.tick(now);
    await processAll(bot, now);
    expect((await store.list('deliveries')).find((d) => d.target_id === 'main')?.state).toBe('held');
  });

  it.each(['valid', 'invalid_quote', 'unsupported', 'too_long'] as const)(
    '通常更新の表示で文字数を超えたときは対策を短縮し、検査と上限を維持する: %s',
    async (outcome) => {
      const config = makeConfig();
      config.targets = config.targets.filter((target) => target.id === 'main');
      const longAction = 'バックアップを取得し、設定を確認して、バージョン2.0へ更新してください。'.repeat(5);
      config.targets[0]!.maxCharacters = 250;
      const texts: string[] = [];
      const shorteningInputs: unknown[] = [];
      let shortenings = 0;
      let verifications = 0;
      const bot = new Bot({ DB: db, JOBS: { async send() {} } }, config, {
        llm: {
          async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
            if (request.system === VERIFY_SYSTEM) {
              verifications++;
              return {
                value: schema.parse({
                  supported: !(outcome === 'unsupported' && verifications === 2),
                  contradictions: [],
                  unsupportedClaims: [],
                }),
                usage: { inputTokens: 100, outputTokens: 100 },
              };
            }
            const shortening = request.system === SHORTEN_SYSTEM;
            if (shortening) {
              shortenings++;
              shorteningInputs.push(request.data);
            }
            return {
              value: schema.parse({
                ...summary,
                action:
                  !shortening || outcome === 'too_long'
                    ? claim(longAction, longAction)
                    : outcome === 'invalid_quote'
                      ? claim('2.0へ更新', 'This sentence was never supplied.')
                      : summary.action,
              }),
              usage: { inputTokens: 100, outputTokens: 100 },
            };
          },
        },
        social: () => ({
          prepare: (intent) => new UrlReferenceProvider(250).prepare(intent),
          async publish(post) {
            texts.push(post.text);
            return { id: 'short-action', url: 'https://social.example/notes/short-action' };
          },
        }),
      });
      await bot.store.ingest({ ...item, text: `${item.text} ${longAction}` }, now);
      await bot.tick(now);
      await processAll(bot, now);

      expect(shortenings).toBe(1);
      expect(shorteningInputs).toEqual([expect.objectContaining({ maxPostCharacters: 250 })]);
      expect(verifications).toBe(outcome === 'invalid_quote' ? 1 : 2);
      const delivery = (await bot.store.list('deliveries'))[0]!;
      if (outcome === 'valid') {
        expect(delivery.state).toBe('sent');
        expect(texts).toHaveLength(1);
        expect(texts[0]).toContain('対策: 2.0へ更新');
        expect([...texts[0]!].length).toBeLessThanOrEqual(250);
      } else {
        expect(delivery.state).toBe('held');
        expect(texts).toEqual([]);
      }
    },
  );

  it.each([360, 500])(
    '短縮時に投稿先の全体上限を渡し、45文字を超える条件と全手順を表示に残す: %i',
    async (maxCharacters) => {
      const config = makeConfig();
      config.targets = config.targets.filter((target) => target.id === 'main');
      config.targets[0]!.maxCharacters = maxCharacters;
      const impactQuote =
        'Acme versions before 2.0 allow authenticated administrators to execute code when importing a crafted file.';
      const actionQuote =
        'Set mode=0 and restart all workers. Discontinue use of the product if mitigations are unavailable.';
      const impactText =
        'Acme 2.0未満で、認証済みの管理者が細工したファイルをインポートした場合に任意のコードを実行される可能性があります。';
      const actionText =
        'mode=0に設定し、すべてのワーカーを再起動する。緩和策を利用できない場合は製品の使用を中止する。';
      const shortened = {
        overview: claim('任意コード実行の脆弱性', impactQuote),
        impact: claim(impactText, impactQuote),
        action: claim(actionText, actionQuote),
        actionKind: 'additional_steps',
        uncertainties: [],
      };
      const texts: string[] = [];
      const shorteningInputs: unknown[] = [];
      const bot = new Bot({ DB: db, JOBS: { async send() {} } }, config, {
        llm: {
          async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
            if (request.system === VERIFY_SYSTEM) {
              return {
                value: schema.parse({ supported: true, contradictions: [], unsupportedClaims: [] }),
                usage: { inputTokens: 100, outputTokens: 100 },
              };
            }
            if (request.system === SHORTEN_SYSTEM) {
              shorteningInputs.push(request.data);
              return { value: schema.parse(shortened), usage: { inputTokens: 100, outputTokens: 100 } };
            }
            return {
              value: schema.parse({
                ...shortened,
                overview: claim('Acmeの任意コード実行についての説明。'.repeat(40), impactQuote),
              }),
              usage: { inputTokens: 100, outputTokens: 100 },
            };
          },
        },
        social: () => ({
          prepare: (intent) => new UrlReferenceProvider(maxCharacters).prepare(intent),
          async publish(post) {
            texts.push(post.text);
            return { id: 'conditions', url: 'https://social.example/notes/conditions' };
          },
        }),
      });
      await bot.store.ingest(
        {
          ...item,
          text: `${impactQuote}\n${actionQuote}`,
          impact: impactQuote,
          affected: null,
          remediation: actionQuote,
        },
        now,
      );
      await bot.tick(now);
      await processAll(bot, now);

      expect(shorteningInputs).toHaveLength(1);
      expect(shorteningInputs[0]).toMatchObject({
        maxPostCharacters: maxCharacters,
        previousSummary: { impact: shortened.impact, action: shortened.action },
      });
      expect((await bot.store.list('deliveries'))[0]?.state).toBe('sent');
      expect(texts).toHaveLength(1);
      expect(texts[0]).toContain(`影響: ${impactText}`);
      expect(texts[0]).toContain(`対策: ${actionText}`);
      expect([...texts[0]!].length).toBeLessThanOrEqual(maxCharacters);
    },
  );

  it.each([null, 'routine_update', 'workaround'] as const)(
    '短縮後も対策種別を検証し、分類にかかわらず対策本文を再送準備で再利用する: %s',
    async (shortenedActionKind) => {
      const config = makeConfig();
      config.targets = config.targets.filter((target) => target.id === 'main');
      const quoted = 'Disable the management interface as a workaround.';
      const metadata = {
        ...summary,
        subject: claim('Acme', 'Acme 1.0'),
        action: claim('管理画面を無効にしてください。', quoted),
        actionKind: 'workaround',
        tags: [{ kind: 'product', ...claim('Acme', 'Acme 1.0') }],
      };
      const texts: string[] = [];
      const bot = new Bot({ DB: db, JOBS: { async send() {} } }, config, {
        llm: {
          async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
            const value =
              request.system === VERIFY_SYSTEM
                ? { supported: true, contradictions: [], unsupportedClaims: [] }
                : request.system === SHORTEN_SYSTEM
                  ? { ...metadata, actionKind: shortenedActionKind, tags: Array(6).fill(metadata.tags[0]) }
                  : { ...metadata, overview: claim('脆弱性'.repeat(200), 'Acme 1.0 allows remote execution.') };
            return { value: schema.parse(value), usage: { inputTokens: 100, outputTokens: 100 } };
          },
        },
        social: () => ({
          prepare: (intent) => new UrlReferenceProvider(250).prepare(intent),
          async publish(post) {
            texts.push(post.text);
            if (texts.length === 1) {
              throw new PublishError('retry', 'test_rate_limit', 60000);
            }
            return { id: 'short', url: 'https://social.example/notes/short' };
          },
        }),
      });
      const [id] = await bot.store.ingest({ ...item, text: `${item.text} ${quoted}` }, now);
      await bot.tick(now);
      await processAll(bot, now);
      const delivery = (await bot.store.list('deliveries'))[0]!;
      const revision = (await bot.store.getRevision(id!))!;
      const shortened = await bot.store.getShortened(delivery.id, revision.evidence_hash);

      if (shortenedActionKind === null) {
        expect(delivery.state).toBe('held');
        expect(shortened?.validation).toMatchObject({ valid: false, reasons: ['action: missing action kind'] });
        expect(texts).toEqual([]);
        return;
      }

      expect(shortened?.summary).toEqual({ ...metadata, actionKind: shortenedActionKind });
      expect(texts).toHaveLength(1);
      expect(texts[0]).toContain('対策: 管理画面を無効にしてください。');
      expect(texts[0]).toContain('#ACME');
      const calls = (await bot.store.budgetStatus(now))?.calls;
      await bot.tick(now + 3600000);
      await processAll(bot, now + 3600000);
      expect(texts).toEqual([texts[0], texts[0]]);
      expect((await bot.store.budgetStatus(now))?.calls).toBe(calls);
      expect((await bot.store.list('deliveries'))[0]?.state).toBe('sent');
    },
  );
});

describe('management boundary', () => {
  it.each(['valid', 'foreign', 'unseen', 'unsupported'] as const)(
    '診断と通常生成で同じ引用帰属を検証し、不合格は保存成功や配信にしない: %s',
    async (outcome) => {
      const config = makeConfig();
      config.targets = config.targets.filter((target) => target.id === 'main');
      const key = item.cves[0]!;
      const foreign = `${otherKey}: ${key}と異なり、認証を無効化する。`;
      const unseen = `${key}: 未送信の被害説明。`;
      const valid = 'Acmeの注意喚起。';
      const quote = outcome === 'foreign' ? foreign : outcome === 'unseen' ? unseen : valid;
      const candidate = {
        overview: claim('Acmeの脆弱性', quote),
        impact: claim('任意コード実行の可能性', '任意コード実行の可能性。'),
        action: claim('設定を無効にする', '設定を無効にする。'),
        actionKind: 'workaround',
        uncertainties: [],
      };
      let verifications = 0;
      const published: string[] = [];
      const bot = new Bot({ DB: db, JOBS: { async send() {} } }, config, {
        llm: {
          async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
            const target = z.object({ key: z.string() }).parse(request.data).key;
            if (target !== key) {
              return {
                value: schema.parse({ overview: unrelatedOverview, impact: null, action: null, uncertainties: [] }),
                usage: { inputTokens: 100, outputTokens: 100 },
              };
            }
            if (request.system === VERIFY_SYSTEM) {
              verifications++;
              return {
                value: schema.parse({
                  supported: outcome !== 'unsupported',
                  contradictions: [],
                  unsupportedClaims: [],
                }),
              };
            }
            return { value: schema.parse(candidate), usage: { inputTokens: 100, outputTokens: 100 } };
          },
        },
        social: () => ({
          prepare: (intent) => new UrlReferenceProvider(500).prepare(intent),
          async publish(post) {
            published.push(post.text);
            return { id: 'fixture', url: 'https://social.example/notes/fixture' };
          },
        }),
      });
      const ids = await bot.store.ingest(
        {
          ...item,
          advisory: true,
          cves: [key, otherKey],
          text: `影響\n${key}:\n${valid}\n任意コード実行の可能性。\n設定を無効にする。\n${foreign}\n参考情報\n${'背景。'.repeat(500)}\n${unseen}`,
        },
        now,
      );
      await bot.tick(now);
      const id = (await Promise.all(ids.map((value) => bot.store.getRevision(value)))).find(
        (revision) => revision?.threat_key === key,
      )!.id;

      const result = await bot.generateSummary(id, now, { save: true });
      expect(result.saved).toBe(outcome === 'valid');
      expect(result.validation.valid).toBe(outcome === 'valid');
      expect(result.verdict === null).toBe(outcome === 'foreign' || outcome === 'unseen');
      if (outcome !== 'valid') {
        expect(await bot.store.getSummary((await bot.store.getRevision(id))!)).toBeNull();
      }
      await processAll(bot, now);
      expect(published.length > 0).toBe(outcome === 'valid');
      expect(verifications > 0).toBe(outcome === 'valid' || outcome === 'unsupported');
      if (outcome === 'foreign' || outcome === 'unseen') {
        expect((await bot.store.getSummary((await bot.store.getRevision(id))!))?.validation).toMatchObject({
          valid: false,
          reasons: expect.arrayContaining([
            `overview: ${outcome === 'foreign' ? 'ambiguous multi-CVE evidence' : 'evidence not supplied'}`,
          ]),
        });
      }
    },
  );

  it('保存済み要約を新しい順に直近50件返し、未生成と古い根拠の要約を除外する', async () => {
    const { bot, store } = harness();
    const get = () =>
      adminRequest(
        new Request('https://bot.example/admin/summaries', { headers: { Authorization: 'Bearer token' } }),
        bot,
        'token',
      );
    expect(await (await get())?.json()).toEqual([]);

    const ids: string[] = [];
    const invalid = { valid: false, complete: false, reasons: ['overview_missing'] };
    for (let index = 0; index < 53; index++) {
      const [id] = await store.ingest({ ...item, id: String(index), cves: [`CVE-2026-${1000 + index}`] }, now + index);
      ids.push(id!);
      if (index !== 52) {
        await store.saveSummary(
          (await store.getRevision(id!))!,
          summary,
          index === 50 ? invalid : { valid: true, complete: true, reasons: [] },
          now + index,
        );
      }
    }
    await db.prepare('UPDATE revisions SET evidence_hash=? WHERE id=?').bind('updated', ids[51]).run();

    const response = await get();
    expect(response?.status).toBe(200);
    expect(response?.headers.get('Cache-Control')).toBe('no-store');
    const rows = (await response?.json()) as { revisionId: string }[];
    expect(rows).toHaveLength(50);
    expect(rows.map((row) => row.revisionId)).toEqual(ids.slice(1, 51).reverse());
    expect(rows[0]).toMatchObject({
      revisionId: ids[50],
      key: 'CVE-2026-1050',
      evidenceHash: (await store.getRevision(ids[50]!))!.evidence_hash,
      status: 'generated',
      summary,
      validation: invalid,
      createdAt: now + 50,
    });
  });

  it('不合格の生成結果も取得でき、未生成と改訂不存在を区別する', async () => {
    const { bot, store } = harness();
    const [id] = await store.ingest(item, now);
    const get = (revisionId: string) =>
      adminRequest(
        new Request(`https://bot.example/admin/summaries/${revisionId}`, {
          headers: { Authorization: 'Bearer token' },
        }),
        bot,
        'token',
      );

    expect((await get('missing'))?.status).toBe(404);
    const empty = await get(id!);
    expect(empty?.status).toBe(200);
    expect(await empty?.json()).toMatchObject({
      revisionId: id,
      status: 'not_generated',
      summary: null,
      validation: null,
    });

    const generated = { overview: null, impact: null, action: null, uncertainties: ['未確認'] };
    await store.saveSummary(
      (await store.getRevision(id!))!,
      generated,
      { valid: false, complete: false, reasons: ['overview_missing'] },
      now,
    );
    const saved = await get(id!);
    expect(await saved?.json()).toMatchObject({
      revisionId: id,
      status: 'generated',
      summary: generated,
      validation: { valid: false, reasons: ['overview_missing'] },
    });
  });

  it('生成結果の取得と診断には管理認証を要求する', async () => {
    const { bot } = harness();
    expect((await adminRequest(new Request('https://bot.example/admin/summaries'), bot, 'token'))?.status).toBe(401);
    expect((await adminRequest(new Request('https://bot.example/admin/summaries/id'), bot, 'token'))?.status).toBe(401);
    expect(
      (
        await adminRequest(
          new Request('https://bot.example/admin/summaries/generate', { method: 'POST' }),
          bot,
          'token',
        )
      )?.status,
    ).toBe(401);
  });

  it('生成診断では保存済み不合格要約を再利用せず、配信やキャッシュを変更しない', async () => {
    const { bot, store } = harness();
    const [id] = await store.ingest(item, now);
    const revision = (await store.getRevision(id!))!;
    const saved = { overview: null, impact: null, action: null, uncertainties: [] };
    await store.saveSummary(revision, saved, { valid: false, complete: false, reasons: ['overview_missing'] }, now);
    const response = await adminRequest(
      new Request('https://bot.example/admin/summaries/generate', {
        method: 'POST',
        headers: { Authorization: 'Bearer token' },
        body: JSON.stringify({ id }),
      }),
      bot,
      'token',
    );
    expect(response?.status).toBe(200);
    expect(await response?.json()).toMatchObject({
      revisionId: id,
      summary,
      validation: { valid: true, complete: true },
      verdict: { supported: true },
      saved: false,
    });
    expect((await store.getSummary(revision))?.summary).toEqual(saved);
    expect(await store.list('jobs')).toEqual([]);
    expect(await store.list('deliveries')).toEqual([]);
  });

  it.each([false, true])(
    '保存を明示した合格要約を新規保存または上書きし、ジョブと配信を変更しない: 既存=%s',
    async (existing) => {
      const { bot, store } = harness();
      const [id] = await store.ingest(item, now);
      const revision = (await store.getRevision(id!))!;
      if (existing) {
        await store.saveSummary(
          revision,
          { ...summary, overview: null },
          { valid: false, complete: false, reasons: ['overview_missing'] },
          now,
        );
      }
      await store.enqueue('held-analysis', 'analyze', { revisionId: id }, now);
      await db.prepare("UPDATE jobs SET state='held' WHERE id='held-analysis'").run();
      await store.createDelivery('unknown-delivery', 'main', id!, false, now);
      await db.prepare("UPDATE deliveries SET state='unknown' WHERE id='unknown-delivery'").run();
      const jobsBefore = await store.list('jobs');
      const deliveriesBefore = await store.list('deliveries');

      const response = await adminRequest(
        new Request('https://bot.example/admin/summaries/generate', {
          method: 'POST',
          headers: { Authorization: 'Bearer token' },
          body: JSON.stringify({ id, save: true }),
        }),
        bot,
        'token',
      );
      expect(response?.status).toBe(200);
      expect(await response?.json()).toMatchObject({ saved: true, validation: { valid: true } });
      expect((await store.list('summaries'))[0]).toMatchObject({
        revisionId: id,
        summary,
        validation: { valid: true },
      });
      expect(await store.list('jobs')).toEqual(jobsBefore);
      expect(await store.list('deliveries')).toEqual(deliveriesBefore);
    },
  );

  it('意味検証が不合格なら保存を要求しても以前の要約を残す', async () => {
    const { bot, store } = harness({ contradiction: true });
    const [id] = await store.ingest(item, now);
    const revision = (await store.getRevision(id!))!;
    const previous = { ...summary, overview: null };
    await store.saveSummary(revision, previous, { valid: false, complete: false, reasons: ['overview_missing'] }, now);
    const result = await bot.generateSummary(id!, now + 1, { save: true });
    expect(result).toMatchObject({ saved: false, validation: { valid: false } });
    expect((await store.getSummary(revision))?.summary).toEqual(previous);
  });

  it('Fakeの診断結果は保存を要求しても保存しない', async () => {
    const { bot: original, store } = harness();
    const [id] = await store.ingest(item, now);
    const bot = new Bot(original.env, loadConfig({ llm: { provider: 'fake' } }));
    const result = await bot.generateSummary(id!, now, { save: true });
    expect(result).toMatchObject({
      saved: false,
      validation: { valid: false, reasons: expect.arrayContaining(['fake_provider']) },
    });
    expect(await store.getSummary((await store.getRevision(id!))!)).toBeNull();
  });

  it.each(['hash', 'current'])('事前確認後に根拠または現在改訂が変わっても保存時に拒否する: %s', async (change) => {
    const { bot, store } = harness();
    const [id] = await store.ingest(item, now);
    const revision = (await store.getRevision(id!))!;
    const previous = { ...summary, overview: null };
    await store.saveSummary(revision, previous, { valid: false, complete: false, reasons: [] }, now);
    const save = bot.store.saveCurrentSummary.bind(bot.store);
    vi.spyOn(bot.store, 'saveCurrentSummary').mockImplementationOnce(async (...args) => {
      if (change === 'hash') {
        await db.prepare('UPDATE revisions SET evidence_hash=? WHERE id=?').bind('changed', id).run();
      } else {
        await db.prepare('UPDATE threats SET revision_id=NULL WHERE revision_id=?').bind(id).run();
      }
      return save(...args);
    });
    const result = await bot.generateSummary(id!, now + 1, { save: true });
    expect(result).toMatchObject({
      saved: false,
      validation: { valid: false, reasons: expect.arrayContaining(['evidence_changed']) },
    });
    expect((await store.getSummary(revision))?.summary).toEqual(previous);
  });

  it('診断の予算が枯渇している場合はLLMを呼ばない', async () => {
    const { bot, store } = harness();
    const [id] = await store.ingest(item, now);
    await store.reserveBudget('exhausted', now, bot.config.budget.neurons, bot.config.budget);
    await expect(bot.generateSummary(id!, now)).rejects.toThrow('AI_daily_budget_exhausted');
    expect(await store.getSummary((await store.getRevision(id!))!)).toBeNull();
  });

  it('診断でも捏造引用を不合格にし、意味検証の呼び出しを行わない', async () => {
    const { bot: original, store } = harness();
    const [id] = await store.ingest(item, now);
    let calls = 0;
    const bot = new Bot(original.env, original.config, {
      llm: {
        async generateStructured<T>(_request: LlmRequest, schema: z.ZodType<T>) {
          calls++;
          return {
            value: schema.parse({ ...summary, overview: claim('不正な主張', '原文にない引用') }),
            usage: { inputTokens: 1, outputTokens: 1 },
          };
        },
      },
    });
    const result = await bot.generateSummary(id!, now);
    expect(result.validation.valid).toBe(false);
    expect(result.validation.reasons).toContain('overview: fabricated evidence');
    expect(result.verdict).toBeNull();
    expect(calls).toBe(1);
  });

  it('診断中に根拠が更新された場合は結果を有効と扱わない', async () => {
    const { bot: original, store } = harness();
    const [id] = await store.ingest(item, now);
    const llm = original.providers.llm!;
    let updated = false;
    const bot = new Bot(original.env, original.config, {
      llm: {
        async generateStructured<T>(request: LlmRequest, schema: z.ZodType<T>) {
          if (!updated) {
            updated = true;
            await store.ingest({ ...item, text: item.text + ' More information.', modifiedAt: now + 1000 }, now + 1000);
          }
          return llm.generateStructured(request, schema);
        },
      },
    });
    const result = await bot.generateSummary(id!, now, { save: true });
    expect(result.saved).toBe(false);
    expect(result.validation.valid).toBe(false);
    expect(result.validation.reasons).toContain('evidence_changed');
    expect(await store.list('deliveries')).toEqual([]);
  });

  it('IDでジョブと配信の詳細を返しレコードが存在しない場合は通知する', async () => {
    const { bot, store } = harness();
    const id = "quoted:'id";
    await store.enqueue(id, 'analyze', { revisionId: 'r' }, now);
    await store.createDelivery(id, 'main', 'r', false, now);

    for (const table of ['jobs', 'deliveries']) {
      const request = new Request(`https://bot.example/admin/${table}/${encodeURIComponent(id)}`, {
        headers: { Authorization: 'Bearer token' },
      });
      const response = await adminRequest(request, bot, 'token');
      expect(response?.status).toBe(200);
      expect(await response?.json()).toMatchObject({ id, lease_token: null, error: null });

      const missing = await adminRequest(
        new Request(`https://bot.example/admin/${table}/missing`, {
          headers: { Authorization: 'Bearer token' },
        }),
        bot,
        'token',
      );
      expect(missing?.status).toBe(404);
      expect(await missing?.json()).toEqual({ error: 'not_found' });
    }
  });

  it('認証のない要求を拒否し認証済みの状態取得を許可する', async () => {
    const { bot } = harness();
    expect((await adminRequest(new Request('https://bot.example/admin/status'), bot, 'token'))?.status).toBe(401);
    const response = await adminRequest(
      new Request('https://bot.example/admin/status', {
        headers: { Authorization: 'Bearer token' },
      }),
      bot,
      'token',
    );
    expect(response?.status).toBe(200);
    expect(await response?.json()).toHaveProperty('budget');
  });

  it('結果不明の送信を再試行するには明示的な確認を要求する', async () => {
    const { bot, store } = harness({ failure: 'unknown' });
    await store.ingest(item, now);
    await bot.tick(now);
    await processAll(bot, now);
    const id = String((await store.list('deliveries'))[0]!.id);
    const response = await adminRequest(
      new Request('https://bot.example/admin/deliveries/retry', {
        method: 'POST',
        headers: { Authorization: 'Bearer token' },
        body: JSON.stringify({ id }),
      }),
      bot,
      'token',
    );
    expect(response?.status).toBe(409);
    expect((await store.getDelivery(id))?.state).toBe('unknown');
  });

  it('本番モードでも送信試行を作らずキャッシュ済み内容をプレビューする', async () => {
    const { bot, store } = harness();
    const [id] = await store.ingest(item, now);
    const revision = (await store.getRevision(id!))!;
    await store.saveSummary(revision, summary, { valid: true, complete: true, reasons: [] }, now);
    const response = await adminRequest(
      new Request(`https://bot.example/admin/dry-run?id=${id}`, {
        headers: { Authorization: 'Bearer token' },
      }),
      bot,
      'token',
    );
    expect(response?.status).toBe(200);
    expect(await db.prepare('SELECT COUNT(*) AS n FROM attempts').first<{ n: number }>()).toEqual({ n: 0 });
  });
});

describe('self monitoring', () => {
  function monitoredBot(notify: () => Promise<void>) {
    const config = loadConfig({
      dryRun: false,
      sources: [],
      targets: [{ id: 'main', enabled: true, baseUrl: 'https://social.example', tokenSecret: 'TOKEN' }],
      monitoring: { webhookSecret: 'MONITOR_WEBHOOK_URL' },
    });

    return new Bot(
      { DB: db, JOBS: { async send() {} }, MONITOR_WEBHOOK_URL: 'https://hooks.example/abc-secret' },
      config,
      { notify },
    );
  }

  async function putUrgentStall() {
    await db
      .prepare('INSERT INTO targets(id,last_urgent_at) VALUES(?,?)')
      .bind('main', now - 2 * 3600000)
      .run();
    await db
      .prepare(
        "INSERT INTO deliveries(id,target_id,revision_id,urgent,state,available_at,created_at,updated_at) VALUES('stalled','main','stalled',1,'ready',?,?,?)",
      )
      .bind(now + 600000, now - 31 * 60000, now - 31 * 60000)
      .run();
  }

  it('監視の通知が失敗しても、定期実行は失敗しない', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    let notified = 0;
    const bot = monitoredBot(async () => {
      notified += 1;
      throw new Error('webhook_down');
    });
    await putUrgentStall();

    try {
      await expect(bot.tick(now)).resolves.toBeUndefined();
      expect(notified).toBe(1);
      expect(await db.prepare("SELECT state FROM deliveries WHERE id='stalled'").first('state')).toBe('ready');
    } finally {
      warn.mockRestore();
    }
  });

  it('定期実行の途中で失敗しても監視は通知し、元の例外を返す', async () => {
    let notified = 0;
    const bot = monitoredBot(async () => {
      notified += 1;
    });
    const failure = new Error('recover_failed');
    vi.spyOn(bot.store, 'recover').mockRejectedValue(failure);
    await putUrgentStall();

    await expect(bot.tick(now)).rejects.toBe(failure);
    expect(notified).toBe(1);
  });

  it('定期実行の途中の失敗と監視の通知の失敗が重なっても、定期実行の元の例外を返す', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    let notified = 0;
    const bot = monitoredBot(async () => {
      notified += 1;
      throw new Error('webhook_down');
    });
    const failure = new Error('recover_failed');
    vi.spyOn(bot.store, 'recover').mockRejectedValue(failure);
    await putUrgentStall();

    try {
      await expect(bot.tick(now)).rejects.toBe(failure);
      expect(notified).toBe(1);
    } finally {
      warn.mockRestore();
    }
  });
});
