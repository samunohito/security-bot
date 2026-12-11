import { env } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { loadConfig, type Environment } from '../src/config';
import { Monitor, postWebhook, type WebhookSender } from '../src/monitor';

const db = (env as unknown as { DB: D1Database }).DB;
const now = Date.parse('2026-12-11T03:00:00Z');
const MINUTE = 60000;
const HOUR = 3600000;
const DAY = 86400000;
const webhookUrl = 'https://hooks.example/abc-secret';

let warn: MockInstance<typeof console.warn>;

beforeEach(async () => {
  warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
  await db.batch(
    [
      'deliveries',
      'targets',
      'jobs',
      'summaries',
      'revisions',
      'threats',
      'sources',
      'settings',
      'monitor_alerts',
      'quotas',
    ].map((table) => db.prepare(`DELETE FROM ${table}`)),
  );
});

afterEach(() => {
  warn.mockRestore();
});

function harness(
  options: {
    dryRun?: boolean;
    env?: Environment;
    send?: WebhookSender;
    monitoring?: Record<string, unknown>;
    sources?: Record<string, unknown>[];
    target?: Record<string, unknown>;
  } = {},
) {
  const sent: unknown[] = [];
  const config = loadConfig({
    dryRun: options.dryRun ?? false,
    sources: options.sources ?? [],
    targets: [
      { id: 'main', enabled: true, baseUrl: 'https://social.example', tokenSecret: 'TOKEN', ...options.target },
    ],
    monitoring: { webhookSecret: 'MONITOR_WEBHOOK_URL', ...options.monitoring },
  });
  const send: WebhookSender =
    options.send ??
    (async (_url, payload) => {
      sent.push(payload);
    });
  const monitor = new Monitor(db, config, options.env ?? { MONITOR_WEBHOOK_URL: webhookUrl }, send);

  return { monitor, sent };
}

function text(payload: unknown): string {
  const body = payload as { content?: string; text?: string };

  return body.content ?? body.text ?? '';
}

async function keys(monitor: Monitor, at = now) {
  return (await monitor.findings(at)).map((finding) => finding.key);
}

async function putTarget(values: { paused?: number; active?: string; lastNormal?: number; lastUrgent?: number } = {}) {
  await db
    .prepare(
      'INSERT INTO targets(id,paused,active_delivery,last_normal_at,last_urgent_at) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET paused=excluded.paused,active_delivery=excluded.active_delivery,last_normal_at=excluded.last_normal_at,last_urgent_at=excluded.last_urgent_at',
    )
    .bind('main', values.paused ?? 0, values.active ?? null, values.lastNormal ?? null, values.lastUrgent ?? null)
    .run();
}

function deliveryStatement(row: {
  id: string;
  urgent?: number;
  state?: string;
  createdAt?: number;
  availableAt?: number;
  updatedAt?: number;
}) {
  return db
    .prepare(
      'INSERT INTO deliveries(id,target_id,revision_id,urgent,state,available_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)',
    )
    .bind(
      row.id,
      'main',
      row.id,
      row.urgent ?? 0,
      row.state ?? 'ready',
      row.availableAt ?? now,
      row.createdAt ?? now,
      row.updatedAt ?? now,
    );
}

async function putDelivery(row: Parameters<typeof deliveryStatement>[0]) {
  await deliveryStatement(row).run();
}

async function putUrgentStall() {
  await putTarget({ lastUrgent: now - 2 * HOUR, active: 'other-delivery' });
  await putDelivery({ id: 'urgent-1', urgent: 1, createdAt: now - 31 * MINUTE, availableAt: now + 10 * MINUTE });
}

async function putUrgentRevision(id: string) {
  await db.batch([
    db
      .prepare(
        'INSERT INTO revisions(id,threat_key,snapshot,evidence_hash,kind,event_at,priority,urgent,eligible,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
      )
      .bind(id, 'CVE-2026-1111', '{}', 'hash-1', 'new', now - HOUR, 0, 1, 1, now - HOUR),
    db.prepare('INSERT INTO threats(key,revision_id) VALUES(?,?)').bind('CVE-2026-1111', id),
  ]);
}

async function putAnalysisJob(values: { id: string; revisionId: string; state: string; createdAt: number }) {
  await db
    .prepare('INSERT INTO jobs(id,type,payload,state,available_at,created_at) VALUES(?,?,?,?,?,?)')
    .bind(
      values.id,
      'analyze',
      JSON.stringify({ revisionId: values.revisionId }),
      values.state,
      values.createdAt,
      values.createdAt,
    )
    .run();
}

async function putQuota(day: string, bucket: 'normal' | 'urgent', used: number) {
  await db
    .prepare('INSERT INTO quotas(target_id,day,bucket,used) VALUES(?,?,?,?)')
    .bind('main', day, bucket, used)
    .run();
}

async function alertCount() {
  return db.prepare('SELECT COUNT(*) AS n FROM monitor_alerts').first('n');
}

function warnings() {
  return JSON.stringify(warn.mock.calls);
}

describe('Monitor', () => {
  it('予約の失敗で先送りされ続ける緊急配信の停止を、1回だけ通知し、継続と解消も通知する', async () => {
    const { monitor, sent } = harness();
    await putUrgentStall();

    await monitor.run(now);
    expect(sent).toHaveLength(1);
    expect(text(sent[0])).toContain('【発生】送信停止（緊急）main');

    await monitor.run(now + MINUTE);
    expect(sent).toHaveLength(1);

    await monitor.run(now + DAY);
    expect(text(sent[1])).toContain('【継続】送信停止（緊急）main');
    expect(
      await db.prepare('SELECT first_at,notified_at FROM monitor_alerts WHERE key=?').bind('stall:urgent:main').first(),
    ).toEqual({ first_at: now, notified_at: now + DAY });

    await db
      .prepare('UPDATE targets SET last_urgent_at=? WHERE id=?')
      .bind(now + DAY, 'main')
      .run();
    await monitor.run(now + DAY + MINUTE);
    expect(text(sent[2])).toContain('【解消】送信停止（緊急）main');

    await monitor.run(now + DAY + 2 * MINUTE);
    expect(sent).toHaveLength(3);
  });

  it('送信成功が続いている間は、古い通常配信が待っていても送信停止にしない', async () => {
    const { monitor } = harness();
    await putTarget({ lastNormal: now - 5 * MINUTE });
    await putDelivery({ id: 'normal-1', createdAt: now - 7 * HOUR });

    expect(await keys(monitor)).not.toContain('stall:normal:main');
  });

  it('通常の配信が6時間以上待ち、その間に通常枠の送信成功がないと送信停止にする', async () => {
    const { monitor } = harness();
    await putTarget({ lastNormal: now - 7 * HOUR });
    await putDelivery({ id: 'normal-1', createdAt: now - 6 * HOUR });

    expect(await keys(monitor)).toContain('stall:normal:main');
  });

  it('当日の通常枠を日次上限まで使い切っている間は、通常配信が待っていても送信停止にしない', async () => {
    const { monitor } = harness();
    await putTarget({ lastNormal: now - 7 * HOUR });
    await putDelivery({ id: 'normal-1', createdAt: now - 6 * HOUR });
    await putQuota('2026-12-11', 'normal', 10);

    expect(await keys(monitor)).not.toContain('stall:normal:main');
  });

  it('前日に通常枠を使い切った場合は、日付が変わった直後に送信停止にせず、日の始まりから期間が過ぎると送信停止にする', async () => {
    const { monitor } = harness();
    const dayStart = Date.parse('2026-12-10T15:00:00Z');
    await putTarget({ lastNormal: dayStart - 15 * HOUR });
    await putDelivery({ id: 'normal-1', createdAt: dayStart - 14 * HOUR });
    await putQuota('2026-12-10', 'normal', 10);

    expect(await keys(monitor, dayStart + MINUTE)).not.toContain('stall:normal:main');
    expect(await keys(monitor, dayStart + 6 * HOUR - MINUTE)).not.toContain('stall:normal:main');
    expect(await keys(monitor, dayStart + 6 * HOUR)).toContain('stall:normal:main');
  });

  it('通常枠の日次上限が0なら、通常配信が待っていても送信停止にしない', async () => {
    const { monitor } = harness({ target: { normalDailyLimit: 0 } });
    await putTarget();
    await putDelivery({ id: 'normal-1', createdAt: now - 3 * DAY });

    expect(await keys(monitor)).not.toContain('stall:normal:main');
    expect(await keys(monitor, now + DAY)).not.toContain('stall:normal:main');
  });

  it('緊急枠の日次上限に達していても、緊急配信が待っていれば送信停止にする', async () => {
    const { monitor } = harness();
    await putUrgentStall();
    await putQuota('2026-12-11', 'urgent', 10);

    expect(await keys(monitor)).toContain('stall:urgent:main');
  });

  it('Webhookが失敗しても例外を出さず、次回に同じ通知を送り直す', async () => {
    let calls = 0;
    const sent: unknown[] = [];
    const { monitor } = harness({
      send: async (_url, payload) => {
        calls += 1;
        if (calls === 1) {
          throw new Error('webhook down');
        }
        sent.push(payload);
      },
    });
    await putUrgentStall();

    await expect(monitor.run(now)).resolves.toBeUndefined();
    expect(await alertCount()).toBe(0);
    expect(warnings()).toContain('monitor_webhook_failed');

    await monitor.run(now + MINUTE);
    expect(sent).toHaveLength(1);
    expect(text(sent[0])).toContain('【発生】送信停止（緊急）main');
  });

  it('Secretが未登録なら何も送らず、通知状態も作らない', async () => {
    await putUrgentStall();

    for (const { monitor, sent } of [harness({ env: {} }), harness({ monitoring: { webhookSecret: undefined } })]) {
      await monitor.run(now);
      expect(sent).toHaveLength(0);
    }
    expect(await alertCount()).toBe(0);
    expect(warn).not.toHaveBeenCalled();
  });

  it('SecretがHTTPSのURLでなければ送らず、警告に値を含めない', async () => {
    const { monitor, sent } = harness({ env: { MONITOR_WEBHOOK_URL: 'http://hooks.example/x' } });
    await putUrgentStall();

    await monitor.run(now);

    expect(sent).toHaveLength(0);
    expect(await alertCount()).toBe(0);
    expect(warnings()).toContain('monitor_webhook_invalid');
    expect(warnings()).not.toContain('hooks.example');
  });

  it('通知本文とログにWebhook URLを含めない', async () => {
    const { monitor, sent } = harness();
    await putUrgentStall();

    await monitor.run(now);
    const failing = harness({
      send: async (url) => {
        throw new Error(`request to ${url} failed`);
      },
    });
    await db.prepare('DELETE FROM monitor_alerts').run();
    await failing.monitor.run(now + MINUTE);

    expect(sent).toHaveLength(1);
    expect(JSON.stringify(sent)).not.toContain('abc-secret');
    expect(warnings()).toContain('monitor_webhook_failed');
    expect(warnings()).not.toContain('abc-secret');
    const rows = await db.prepare('SELECT * FROM monitor_alerts').all();
    expect(JSON.stringify(rows.results)).not.toContain('abc-secret');
  });

  it('dry-runでは配信に関する条件を点検しない', async () => {
    const { monitor } = harness({ dryRun: true });
    await putUrgentStall();
    await db.prepare('UPDATE targets SET paused=1 WHERE id=?').bind('main').run();
    await putDelivery({ id: 'unknown-1', state: 'unknown', updatedAt: now });

    const found = await keys(monitor);

    expect(found.filter((key) => /^(stall|backlog|unknown|paused):/.test(key))).toEqual([]);
  });

  it('停止した投稿先を通知する', async () => {
    const { monitor } = harness();
    await putTarget({ paused: 1 });

    expect(await keys(monitor)).toContain('paused:main');
  });

  it('送信待ちが100件以上になると滞留を通知する', async () => {
    const { monitor } = harness();
    await putTarget({ lastNormal: now });
    await db.batch(Array.from({ length: 99 }, (_, i) => deliveryStatement({ id: `ready-${i}` })));

    expect(await keys(monitor)).not.toContain('backlog:main');

    await putDelivery({ id: 'ready-99' });
    expect(await keys(monitor)).toContain('backlog:main');
  });

  it('結果不明の配信は1回だけ通知し、継続も解消も送らない', async () => {
    const { monitor, sent } = harness();
    await putDelivery({ id: '0123456789abcdef-unknown', state: 'unknown', updatedAt: now });

    await monitor.run(now);
    expect(sent).toHaveLength(1);
    expect(text(sent[0])).toContain('【発生】結果不明の配信 0123456789ab');
    expect(text(sent[0])).not.toContain('0123456789abcdef-unknown');

    await monitor.run(now + DAY);
    await db.prepare("UPDATE deliveries SET state='sent' WHERE id=?").bind('0123456789abcdef-unknown').run();
    await monitor.run(now + DAY + MINUTE);

    expect(sent).toHaveLength(1);
    expect(await alertCount()).toBe(1);

    await monitor.run(now + 7 * DAY);
    expect(await alertCount()).toBe(0);
    expect(sent).toHaveLength(1);
  });

  it('導入前から残る古い結果不明の配信は通知しない', async () => {
    const { monitor } = harness();
    await putDelivery({ id: 'old-unknown', state: 'unknown', updatedAt: now - 25 * HOUR });

    expect(await keys(monitor)).not.toContain('unknown:old-unknown');
  });

  it('通知しきれない行は件数だけを示し、1,900コードポイント以内に収める', async () => {
    const { monitor, sent } = harness();
    await db.batch(
      Array.from({ length: 200 }, (_, i) =>
        deliveryStatement({ id: `unknown-${String(i).padStart(4, '0')}`, state: 'unknown', updatedAt: now }),
      ),
    );

    await monitor.run(now);

    const content = text(sent[0]);
    expect([...content].length).toBeLessThanOrEqual(1900);
    expect(content.split('\n').at(-1)).toMatch(/^ほか\d+行を省略$/);
    expect(await alertCount()).toBe(200);
  });

  it('収集の停止は、取得間隔の6倍と3時間の長いほうで判定する', async () => {
    const { monitor } = harness({
      sources: [
        { id: 'fast', kind: 'rss', url: 'https://feed.example/fast', pollIntervalSeconds: 1800 },
        { id: 'slow', kind: 'rss', url: 'https://feed.example/slow', pollIntervalSeconds: 3600 },
      ],
    });
    const setSuccess = async (id: string, at: number) => {
      await db
        .prepare(
          'INSERT INTO sources(id,last_success_at) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET last_success_at=excluded.last_success_at',
        )
        .bind(id, at)
        .run();
    };

    await setSuccess('fast', now - 3 * HOUR);
    await setSuccess('slow', now - 6 * HOUR);
    expect(await keys(monitor)).toEqual(expect.arrayContaining(['source:fast', 'source:slow']));

    await setSuccess('fast', now - 2 * HOUR - 59 * MINUTE);
    await setSuccess('slow', now - 5 * HOUR - 59 * MINUTE);
    const found = await keys(monitor);
    expect(found).not.toContain('source:fast');
    expect(found).not.toContain('source:slow');
  });

  it('一度も収集に成功していない情報源は、初回起動時刻から判定する', async () => {
    const { monitor } = harness({
      sources: [{ id: 'fast', kind: 'rss', url: 'https://feed.example/fast', pollIntervalSeconds: 1800 }],
    });
    await db
      .prepare('INSERT INTO settings(key,value) VALUES(?,?)')
      .bind('started_at', String(now - 3 * HOUR))
      .run();

    expect(await keys(monitor)).toContain('source:fast');
    expect(await keys(monitor, now - MINUTE)).not.toContain('source:fast');
  });

  it('緊急の版の解析が30分以上終わらないと通知する', async () => {
    const { monitor } = harness();
    await putUrgentRevision('rev-1');
    await putAnalysisJob({ id: 'analyze:rev-1', revisionId: 'rev-1', state: 'deferred', createdAt: now - 31 * MINUTE });

    expect(await keys(monitor)).toContain('analysis:urgent');

    const saveSummary = async (reasons: string[]) => {
      await db
        .prepare(
          'INSERT INTO summaries(revision_id,evidence_hash,summary,validation,created_at) VALUES(?,?,?,?,?) ON CONFLICT(revision_id) DO UPDATE SET validation=excluded.validation',
        )
        .bind('rev-1', 'hash-1', '{}', JSON.stringify({ valid: true, reasons }), now)
        .run();
    };
    await saveSummary(['verification_pending']);
    expect(await keys(monitor)).toContain('analysis:urgent');

    await saveSummary([]);
    expect(await keys(monitor)).not.toContain('analysis:urgent');
  });

  it('作成から30分未満の解析ジョブは緊急の解析の滞留にしない', async () => {
    const { monitor } = harness();
    await putUrgentRevision('rev-1');
    await putAnalysisJob({ id: 'analyze:rev-1', revisionId: 'rev-1', state: 'pending', createdAt: now - 29 * MINUTE });

    expect(await keys(monitor)).not.toContain('analysis:urgent');
  });

  it('AI予算の枯渇は、UTC日ごとに1回だけ通知する', async () => {
    const { monitor, sent } = harness();
    const deferBudget = async (id: string, until: number) => {
      await db
        .prepare(
          "INSERT INTO jobs(id,type,payload,state,error,available_at,created_at) VALUES(?,'analyze','{}','deferred','AI_daily_budget_exhausted',?,?)",
        )
        .bind(id, until, now)
        .run();
    };
    await deferBudget('analyze:a', Date.parse('2026-12-12T00:00:00Z'));

    await monitor.run(now);
    await monitor.run(now + MINUTE);
    expect(sent).toHaveLength(1);
    expect(text(sent[0])).toContain('【発生】AI予算の枯渇 2026-12-11');

    await deferBudget('analyze:b', Date.parse('2026-12-13T00:00:00Z'));
    await monitor.run(now + DAY);
    await monitor.run(now + DAY + MINUTE);
    expect(sent).toHaveLength(2);
    expect(text(sent[1])).toContain('【発生】AI予算の枯渇 2026-12-12');
    expect(text(sent[1])).not.toContain('【解消】');
  });

  it('通知形式に合わせて本文を包む', async () => {
    await putTarget({ paused: 1 });
    const discord = harness();
    await discord.monitor.run(now);
    await db.prepare('DELETE FROM monitor_alerts').run();
    const slack = harness({ monitoring: { format: 'slack' } });
    await slack.monitor.run(now);

    expect(discord.sent[0]).toEqual({
      content: expect.stringContaining('投稿先の停止 main'),
      allowed_mentions: { parse: [] },
    });
    expect(slack.sent[0]).toEqual({ text: expect.stringContaining('投稿先の停止 main') });
  });
});

describe('postWebhook', () => {
  it('Webhookの2xx以外の応答とリダイレクトは失敗として扱う', async () => {
    const requests: { url: string; init: RequestInit | undefined }[] = [];
    const respond = (response: Response) =>
      (async (input: RequestInfo | URL, init?: RequestInit) => {
        requests.push({ url: String(input), init });
        return response;
      }) as typeof fetch;

    for (const response of [
      new Response('server error', { status: 500 }),
      new Response(null, { status: 302, headers: { location: 'https://elsewhere.example/' } }),
    ]) {
      const error = await postWebhook(webhookUrl, { text: 'x' }, respond(response)).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(Error);
      expect(String((error as Error).message)).not.toContain('abc-secret');
      expect(String((error as Error).message)).not.toContain('server error');
    }
    await expect(postWebhook(webhookUrl, { text: 'x' }, respond(new Response(null, { status: 204 })))).resolves.toBe(
      undefined,
    );

    expect(requests[0]?.init).toMatchObject({ method: 'POST', redirect: 'manual', body: '{"text":"x"}' });
    expect(requests[0]?.init?.signal).toBeInstanceOf(AbortSignal);
  });

  it('通信の例外はURLを含まない理由に置き換える', async () => {
    const fetcher = (async (input: RequestInfo | URL) => {
      throw new TypeError(`fetch failed: ${String(input)}`);
    }) as typeof fetch;

    await expect(postWebhook(webhookUrl, {}, fetcher)).rejects.toThrow(/^network$/);
  });
});
