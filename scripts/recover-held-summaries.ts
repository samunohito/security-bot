/**
 * 要約の欠落で保留された個別配信を、管理APIで要約を再生成してから保留解除する運用スクリプト。
 *
 * 既定は対象を表示するだけで何も変更しない。`--apply` を付けたときだけ管理APIを呼ぶ。
 *   npx tsx scripts/recover-held-summaries.ts                 # 対象の確認
 *   npx tsx scripts/recover-held-summaries.ts --apply --limit 10
 *
 * 対象の抽出はリモートD1へのSELECTだけで行う。管理APIの一覧は新しい順に50件までしか返さないため。
 * 変更は管理APIの要約再生成（保存付き）と保留解除だけで行い、D1へ直接書き込まない。
 */
import { execFileSync } from 'node:child_process';
import { parseArgs } from 'node:util';
import { z } from 'zod';
import { loadConfig } from '../src/config';

const { values } = parseArgs({
  options: {
    apply: { type: 'boolean', default: false },
    limit: { type: 'string', default: '20' },
    reasons: { type: 'string', default: 'overview_missing,incomplete_information' },
    database: { type: 'string', default: 'security-bot' },
  },
});

const limit = Number(values.limit);
if (!Number.isInteger(limit) || limit < 1) {
  throw new Error('--limit must be a positive integer');
}
const reasons = values.reasons.split(',').filter(Boolean);
if (!reasons.length || reasons.some((reason) => !/^[a-z_]+$/.test(reason))) {
  throw new Error('--reasons must be comma-separated snake_case words');
}

const candidateSchema = z.object({
  deliveryId: z.string(),
  revisionId: z.string(),
  key: z.string(),
  priority: z.number(),
  error: z.string().nullable(),
  eventAt: z.number(),
});
type Candidate = z.infer<typeof candidateSchema>;

const generatedSchema = z.object({
  saved: z.boolean(),
  summary: z.object({ overview: z.unknown() }).passthrough(),
  validation: z.object({ valid: z.boolean(), complete: z.boolean(), reasons: z.array(z.string()) }),
});

/** 掲載期限内で、現在版のまま要約の欠落で保留された個別配信を、緊急・Critical・その他の順に返す。 */
function findCandidates(now: number): Candidate[] {
  const earliest = now - loadConfig().freshnessSeconds * 1000;
  const reasonCondition = reasons.map((reason) => `d.error LIKE '%${reason}%'`).join(' OR ');
  // 解析時の掲載判定時刻（event_at）を優先し、未記録の旧配信だけ版の時刻で代用する。
  const sql = `SELECT d.id AS deliveryId, d.revision_id AS revisionId, r.threat_key AS key, r.priority,
      d.error, COALESCE(d.event_at, r.event_at) AS eventAt
    FROM deliveries d
    JOIN revisions r ON r.id = d.revision_id
    JOIN threats t ON t.key = r.threat_key AND t.revision_id = r.id
    WHERE d.state = 'held' AND d.mode = 'individual' AND (${reasonCondition})
      AND COALESCE(d.event_at, r.event_at) >= ${earliest}
    ORDER BY r.priority, eventAt DESC`;
  const output = execFileSync(
    'npx',
    ['wrangler', 'd1', 'execute', values.database, '--remote', '--json', '--command', sql],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] },
  );
  const [result] = z.array(z.object({ results: z.array(z.unknown()) })).parse(JSON.parse(output));

  return z.array(candidateSchema).parse(result?.results ?? []);
}

/** 管理APIの接続先と認証を環境変数から読み、CLIと同じくHTTPS（ローカルのみHTTP）に限る。 */
function adminClient() {
  const base = process.env.SECURITY_BOT_URL;
  const token = process.env.SECURITY_BOT_ADMIN_TOKEN;
  if (!base || !token) {
    throw new Error('Set SECURITY_BOT_URL and SECURITY_BOT_ADMIN_TOKEN');
  }
  const url = new URL(base);
  if (
    url.protocol !== 'https:' &&
    !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))
  ) {
    throw new Error('SECURITY_BOT_URL must use HTTPS (or local HTTP)');
  }

  return async (path: string, body: Record<string, unknown>, timeoutMs: number): Promise<unknown> => {
    const response = await fetch(new URL(path, url), {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
      redirect: 'error',
    });
    if (!response.ok) {
      throw new Error(`Management API ${response.status} ${path}: ${(await response.text()).slice(0, 200)}`);
    }

    return response.json();
  };
}

const now = Date.now();
const candidates = findCandidates(now);
const urgentCount = candidates.filter((candidate) => candidate.priority === 0).length;
const criticalCount = candidates.filter((candidate) => candidate.priority === 1).length;
console.log(
  `対象 ${candidates.length}件（緊急 ${urgentCount}・Critical ${criticalCount}・その他 ${
    candidates.length - urgentCount - criticalCount
  }）`,
);
for (const candidate of candidates.slice(0, limit)) {
  const hoursLeft = (candidate.eventAt + loadConfig().freshnessSeconds * 1000 - now) / 3600000;
  console.log(
    `  ${candidate.key}\tpriority=${candidate.priority}\t期限まで${hoursLeft.toFixed(1)}h\t${candidate.error?.slice(0, 80)}`,
  );
}

if (!values.apply) {
  console.log(`確認のみ。先頭${limit}件を処理するには --apply を付けて実行してください。`);
  process.exit(0);
}

const post = adminClient();
const tally = { released: 0, stillHeld: 0, failed: 0 };
for (const candidate of candidates.slice(0, limit)) {
  try {
    // 生成はWorkers AIの呼び出しを2回含むため、CLIのgenerate-summaryと同じ120秒まで待つ。
    const generated = generatedSchema.parse(
      await post('/admin/summaries/generate', { id: candidate.revisionId, save: true }, 120000),
    );
    if (generated.summary.overview === null) {
      // 概要を必須にする修正の前のコードが動いていると、再生成しても同じ欠落を繰り返してAI予算だけを使う。
      throw new Error('overview_still_missing: 修正版がデプロイされているか確認してください');
    }
    if (!generated.saved || !generated.validation.valid || !generated.validation.complete) {
      tally.stillHeld++;
      console.log(`保留のまま ${candidate.key}: ${generated.validation.reasons.join(';') || 'incomplete'}`);
      continue;
    }

    await post('/admin/deliveries/retry', { id: candidate.deliveryId }, 30000);
    tally.released++;
    console.log(`保留解除 ${candidate.key}`);
  } catch (error) {
    tally.failed++;
    console.error(`失敗 ${candidate.key}: ${error instanceof Error ? error.message : String(error)}`);
    if (error instanceof Error && error.message.startsWith('overview_still_missing')) {
      break;
    }
  }
}
console.log(`保留解除 ${tally.released}件・保留のまま ${tally.stillHeld}件・失敗 ${tally.failed}件`);
