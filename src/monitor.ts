import { drizzle, type DrizzleD1Database } from 'drizzle-orm/d1';
import * as tables from './db/schema';
import type { Config, Environment } from './config';
import { publicationDay, utcDay } from './domain';
import type { Fetcher } from './http';

export interface MonitorFinding {
  key: string;
  kind: 'state' | 'event';
  /** 解消通知に使う短い名前。 */
  label: string;
  /** 条件・件数・時刻・IDだけを含む1行。 */
  text: string;
}

export type WebhookSender = (url: string, payload: unknown) => Promise<void>;

type MonitorAlert = typeof tables.monitorAlerts.$inferSelect;

const MESSAGE_LIMIT = 1900;
const UNKNOWN_WINDOW_MS = 86400000;
const EVENT_RETENTION_MS = 7 * 86400000;
const WEBHOOK_TIMEOUT_MS = 5000;
const JST_OFFSET_MS = 9 * 3600000;
const DAY_MS = 86400000;

class WebhookError extends Error {
  constructor(reason: 'timeout' | 'redirect' | 'network' | `http_${number}`) {
    super(reason);
  }
}

function japaneseTime(time: number): string {
  return `${new Date(time + 9 * 3600000).toISOString().slice(0, 16).replace('T', ' ')} JST`;
}

function isTimeout(error: unknown): boolean {
  return error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError');
}

/** WebhookへJSONをPOSTする。2xx以外・タイムアウト・リダイレクトは例外にする。 */
export async function postWebhook(url: string, payload: unknown, fetcher: Fetcher = fetch): Promise<void> {
  let response: Response;
  try {
    response = await fetcher(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(WEBHOOK_TIMEOUT_MS),
      redirect: 'manual',
    });
  } catch (error) {
    // 実行環境の例外メッセージにはURLが入ることがあるため、原文を引き継がず分類だけを返す。
    throw new WebhookError(isTimeout(error) ? 'timeout' : 'network');
  }

  // 応答本文はWebhook側の任意の内容で、URLやトークンを含みうるため読まずに破棄する。
  await response.body?.cancel();
  if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
    throw new WebhookError('redirect');
  }
  if (!response.ok) {
    throw new WebhookError(`http_${response.status}`);
  }
}

function composeMessage(lines: string[]): string {
  const length = (text: string) => [...text].length;
  const omitted = (count: number) => `ほか${count}行を省略`;
  const full = lines.join('\n');
  if (length(full) <= MESSAGE_LIMIT) {
    return full;
  }

  let kept = 0;
  let used = 0;
  for (const line of lines) {
    const next = used + (kept ? 1 : 0) + length(line);
    if (next + 1 + length(omitted(lines.length - kept - 1)) > MESSAGE_LIMIT) {
      break;
    }
    used = next;
    kept += 1;
  }

  return [...lines.slice(0, kept), omitted(lines.length - kept)].join('\n');
}

export class Monitor {
  private orm: DrizzleD1Database<typeof tables>;

  /** D1の状態と監視設定を点検し、環境のSecretにあるWebhookへ通知する監視を構成する。 */
  constructor(
    private db: D1Database,
    private config: Config,
    private env: Environment,
    private send: WebhookSender = postWebhook,
  ) {
    this.orm = drizzle(db, { schema: tables });
  }

  /** 現在成立している条件を返す。 */
  async findings(now: number): Promise<MonitorFinding[]> {
    const targets = this.config.dryRun
      ? []
      : this.config.targets.filter((target) => target.enabled).map((target) => target.id);

    return [
      ...(targets.length ? await this.deliveryFindings(targets, now) : []),
      ...(await this.analysisFindings(now)),
      ...(await this.sourceFindings(now)),
      ...(await this.budgetFindings(now)),
    ];
  }

  /** 新規・継続・解消を1通にまとめて送り、送信に成功したときだけ通知状態を更新する。 */
  async run(now: number): Promise<void> {
    try {
      await this.notify(now);
    } catch {
      // D1の例外にはSQLや値が含まれるため、原文を出さず事象名だけを残す。
      console.warn(JSON.stringify({ event: 'monitor_failed' }));
    }
  }

  private webhookUrl(): string | null {
    const secret = this.config.monitoring.webhookSecret;
    const value = secret ? this.env[secret] : undefined;
    if (typeof value !== 'string' || value === '') {
      return null;
    }

    if (!URL.canParse(value) || new URL(value).protocol !== 'https:') {
      console.warn(JSON.stringify({ event: 'monitor_webhook_invalid', secret }));
      return null;
    }

    return value;
  }

  private async notify(now: number) {
    const url = this.webhookUrl();
    if (!url) {
      return;
    }

    const findings = await this.findings(now);
    const alerts = await this.orm.select().from(tables.monitorAlerts).all();
    const known = new Map(alerts.map((alert) => [alert.key, alert]));
    const current = new Set(findings.map((finding) => finding.key));
    const renotifyBefore = now - this.config.monitoring.renotifySeconds * 1000;
    const opened = findings.filter((finding) => !known.has(finding.key));
    const continued = findings.filter(
      (finding) => finding.kind === 'state' && (known.get(finding.key)?.notified_at ?? Infinity) <= renotifyBefore,
    );
    const resolved = alerts.filter((alert) => alert.kind === 'state' && !current.has(alert.key));
    const expired = alerts.filter(
      (alert) => alert.kind === 'event' && !current.has(alert.key) && alert.first_at <= now - EVENT_RETENTION_MS,
    );

    const lines = [
      ...opened.map((finding) => `【発生】${finding.text}`),
      ...continued.map((finding) => `【継続】${finding.text}`),
      ...resolved.map((alert) => `【解消】${alert.label}`),
    ];
    if (!lines.length) {
      await this.saveAlerts([], expired, now);
      return;
    }

    const content = composeMessage(lines);
    const payload =
      this.config.monitoring.format === 'slack' ? { text: content } : { content, allowed_mentions: { parse: [] } };
    try {
      await this.send(url, payload);
    } catch (error) {
      // 差し替えた送信関数や実行環境の例外はURLを含みうるため、postWebhookの分類以外は固定の理由にする。
      const reason = error instanceof WebhookError ? error.message : 'send_failed';
      console.warn(JSON.stringify({ event: 'monitor_webhook_failed', reason }));
      return;
    }

    await this.saveAlerts([...opened, ...continued], [...resolved, ...expired], now);
  }

  private async saveAlerts(notified: MonitorFinding[], removed: MonitorAlert[], now: number) {
    // 行ごとの文ではD1の1回の実行あたりのクエリ数とバインド数の上限に達しうるため、JSON配列で一括更新する。
    const statements: D1PreparedStatement[] = [];
    if (notified.length) {
      statements.push(
        this.db
          .prepare(
            `INSERT INTO monitor_alerts(key,kind,label,first_at,notified_at)
            SELECT json_extract(value,'$.key'),json_extract(value,'$.kind'),json_extract(value,'$.label'),?,?
            FROM json_each(?) WHERE true
            ON CONFLICT(key) DO UPDATE SET kind=excluded.kind,label=excluded.label,notified_at=excluded.notified_at`,
          )
          .bind(now, now, JSON.stringify(notified.map(({ key, kind, label }) => ({ key, kind, label })))),
      );
    }
    if (removed.length) {
      statements.push(
        this.db
          .prepare('DELETE FROM monitor_alerts WHERE key IN (SELECT value FROM json_each(?))')
          .bind(JSON.stringify(removed.map((alert) => alert.key))),
      );
    }
    if (statements.length) {
      await this.db.batch(statements);
    }
  }

  private async deliveryFindings(targets: string[], now: number): Promise<MonitorFinding[]> {
    const { urgentStallSeconds, normalStallSeconds, backlogCount } = this.config.monitoring;
    const targetIds = JSON.stringify(targets);
    const urgentBefore = now - urgentStallSeconds * 1000;
    const normalBefore = now - normalStallSeconds * 1000;

    // 送信できない配信のavailable_atは予約の失敗ごとに先送りされるため、作成時刻と同じ枠の最終成功時刻で判定する。
    const stalls = await this.db
      .prepare(
        `SELECT d.target_id AS target,d.urgent AS urgent,COUNT(*) AS count,MIN(d.created_at) AS oldest,
          CASE WHEN d.urgent=1 THEN t.last_urgent_at ELSE t.last_normal_at END AS lastSuccess
        FROM deliveries d LEFT JOIN targets t ON t.id=d.target_id
        WHERE d.state='ready' AND d.target_id IN (SELECT value FROM json_each(?))
        AND ((d.urgent=1 AND d.created_at<=? AND (t.last_urgent_at IS NULL OR t.last_urgent_at<=?))
          OR (d.urgent=0 AND d.created_at<=? AND (t.last_normal_at IS NULL OR t.last_normal_at<=?)))
        GROUP BY d.target_id,d.urgent ORDER BY d.urgent DESC,d.target_id`,
      )
      .bind(targetIds, urgentBefore, urgentBefore, normalBefore, normalBefore)
      .all<{ target: string; urgent: number; count: number; oldest: number; lastSuccess: number | null }>();
    const normalStalled = stalls.results.filter((row) => !row.urgent).map((row) => row.target);
    const waitingForQuota = normalStalled.length
      ? await this.waitingForNormalQuota(normalStalled, normalBefore, now)
      : new Set<string>();
    const backlogs = await this.db
      .prepare(
        `SELECT target_id AS target,COUNT(*) AS count,MIN(created_at) AS oldest FROM deliveries
        WHERE state='ready' AND target_id IN (SELECT value FROM json_each(?))
        GROUP BY target_id HAVING COUNT(*)>=? ORDER BY target_id`,
      )
      .bind(targetIds, backlogCount)
      .all<{ target: string; count: number; oldest: number }>();
    const paused = await this.db
      .prepare('SELECT id FROM targets WHERE paused=1 AND id IN (SELECT value FROM json_each(?)) ORDER BY id')
      .bind(targetIds)
      .all<{ id: string }>();
    const unknown = await this.db
      .prepare(
        `SELECT id,target_id AS target,updated_at AS updatedAt FROM deliveries
        WHERE state='unknown' AND updated_at>=? AND target_id IN (SELECT value FROM json_each(?))
        ORDER BY updated_at,id`,
      )
      .bind(now - UNKNOWN_WINDOW_MS, targetIds)
      .all<{ id: string; target: string; updatedAt: number }>();

    return [
      ...stalls.results
        .filter((row) => row.urgent || !waitingForQuota.has(row.target))
        .map((row): MonitorFinding => {
          const label = `送信停止（${row.urgent ? '緊急' : '通常'}）${row.target}`;
          const last = row.lastSuccess === null ? 'なし' : japaneseTime(row.lastSuccess);
          return {
            key: `stall:${row.urgent ? 'urgent' : 'normal'}:${row.target}`,
            kind: 'state',
            label,
            text: `${label}：待ち${row.count}件、最古 ${japaneseTime(row.oldest)}、最終成功 ${last}`,
          };
        }),
      ...backlogs.results.map((row): MonitorFinding => {
        const label = `送信待ちの滞留 ${row.target}`;
        return {
          key: `backlog:${row.target}`,
          kind: 'state',
          label,
          text: `${label}：${row.count}件、最古 ${japaneseTime(row.oldest)}`,
        };
      }),
      ...paused.results.map(
        (row): MonitorFinding => ({
          key: `paused:${row.id}`,
          kind: 'state',
          label: `投稿先の停止 ${row.id}`,
          text: `投稿先の停止 ${row.id}`,
        }),
      ),
      ...unknown.results.map((row): MonitorFinding => {
        const label = `結果不明の配信 ${row.id.slice(0, 12)}`;
        return {
          key: `unknown:${row.id}`,
          kind: 'event',
          label,
          text: `${label}：${row.target}、${japaneseTime(row.updatedAt)}`,
        };
      }),
    ];
  }

  // 通常枠の日次上限による待ちは設定どおりの待機で、毎日誤った送信停止を出さないよう除く。
  // 緊急枠は上限到達でも緊急の通知が出ないことを運用者が知る必要があるため、同じ扱いにしない。
  private async waitingForNormalQuota(targets: string[], normalBefore: number, now: number): Promise<Set<string>> {
    const dayStart = Math.floor((now + JST_OFFSET_MS) / DAY_MS) * DAY_MS - JST_OFFSET_MS;
    const today = publicationDay(now);
    const yesterday = publicationDay(dayStart - 1);
    const quotas = await this.db
      .prepare(
        `SELECT target_id AS target,day,used FROM quotas
        WHERE bucket='normal' AND day IN (?,?) AND target_id IN (SELECT value FROM json_each(?))`,
      )
      .bind(today, yesterday, JSON.stringify(targets))
      .all<{ target: string; day: string; used: number }>();
    const used = (target: string, day: string) =>
      quotas.results.find((quota) => quota.target === target && quota.day === day)?.used ?? 0;

    const waiting = new Set<string>();
    for (const target of targets) {
      const limit = this.config.targets.find((candidate) => candidate.id === target)?.normalDailyLimit;
      if (limit === undefined) {
        continue;
      }

      // 最終送信成功だけで数えると、前日の上限待ちの時間まで含まれ、枠が戻った直後に送信停止になる。
      const reachedToday = used(target, today) >= limit;
      const resetRecently = used(target, yesterday) >= limit && dayStart > normalBefore;
      if (reachedToday || resetRecently) {
        waiting.add(target);
      }
    }

    return waiting;
  }

  private async analysisFindings(now: number): Promise<MonitorFinding[]> {
    const row = await this.db
      .prepare(
        `SELECT COUNT(DISTINCT r.id) AS count,MIN(j.created_at) AS oldest FROM jobs j
        JOIN revisions r ON r.id=json_extract(CASE WHEN json_valid(j.payload) THEN j.payload ELSE '{}' END,'$.revisionId')
        JOIN threats t ON t.revision_id=r.id
        WHERE j.type='analyze' AND j.state IN ('pending','deferred','running','held') AND j.created_at<=?
        AND r.urgent=1 AND r.created_at>=?
        AND NOT EXISTS(SELECT 1 FROM summaries s WHERE s.revision_id=r.id AND s.evidence_hash=r.evidence_hash
          AND NOT EXISTS(SELECT 1 FROM json_each(s.validation,'$.reasons') WHERE value='verification_pending'))`,
      )
      .bind(now - this.config.monitoring.urgentAnalysisSeconds * 1000, now - this.config.freshnessSeconds * 1000)
      .first<{ count: number; oldest: number | null }>();
    if (!row?.count || row.oldest === null) {
      return [];
    }

    const label = '緊急の解析の滞留';
    return [
      {
        key: 'analysis:urgent',
        kind: 'state',
        label,
        text: `${label}：${row.count}件、最古 ${japaneseTime(row.oldest)}`,
      },
    ];
  }

  private async sourceFindings(now: number): Promise<MonitorFinding[]> {
    const sources = this.config.sources.filter((source) => source.enabled);
    if (!sources.length) {
      return [];
    }

    const rows = await this.db
      .prepare('SELECT id,last_success_at AS lastSuccess FROM sources WHERE id IN (SELECT value FROM json_each(?))')
      .bind(JSON.stringify(sources.map((source) => source.id)))
      .all<{ id: string; lastSuccess: number | null }>();
    const started = await this.db
      .prepare("SELECT CAST(value AS INTEGER) AS value FROM settings WHERE key='started_at'")
      .first<{ value: number }>();
    const lastSuccess = new Map(rows.results.map((row) => [row.id, row.lastSuccess]));
    const { sourceStaleIntervals, sourceStaleMinimumSeconds } = this.config.monitoring;

    const findings: MonitorFinding[] = [];
    for (const source of sources) {
      const succeeded = lastSuccess.get(source.id) ?? null;
      const since = succeeded ?? started?.value ?? null;
      const staleMs = Math.max(sourceStaleIntervals * source.pollIntervalSeconds, sourceStaleMinimumSeconds) * 1000;
      if (since === null || since > now - staleMs) {
        continue;
      }

      const label = `収集の停止 ${source.id}`;
      const detail = succeeded === null ? `成功なし、起動 ${japaneseTime(since)}` : `最終成功 ${japaneseTime(since)}`;
      findings.push({ key: `source:${source.id}`, kind: 'state', label, text: `${label}：${detail}` });
    }

    return findings;
  }

  private async budgetFindings(now: number): Promise<MonitorFinding[]> {
    const row = await this.db
      .prepare(
        `SELECT COUNT(*) AS count FROM jobs WHERE type='analyze' AND state='deferred'
        AND error='AI_daily_budget_exhausted' AND available_at>?`,
      )
      .bind(now)
      .first<{ count: number }>();
    if (!row?.count) {
      return [];
    }

    const day = utcDay(now);
    const label = `AI予算の枯渇 ${day}`;
    return [{ key: `budget:${day}`, kind: 'event', label, text: `${label}：延期した解析${row.count}件` }];
  }
}
