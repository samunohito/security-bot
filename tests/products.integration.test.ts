import { env } from 'cloudflare:test';
import { beforeEach, expect, it, vi } from 'vitest';
import { Bot, type Providers } from '../src/pipeline';
import { loadConfig } from '../src/config';
import type { SourceItem } from '../src/domain';
import type { AffectedProduct } from '../src/sources/cve-record';

const db = (env as unknown as { DB: D1Database }).DB;
const now = Date.parse('2026-12-11T00:00:00Z');
const item: SourceItem = {
  sourceId: 'nvd',
  id: 'CVE-2026-1111',
  url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111',
  title: 'CVE-2026-1111',
  text: 'Acme Widget allows remote execution.',
  publishedAt: now,
  modifiedAt: now,
  fetchedAt: now,
  cves: ['CVE-2026-1111'],
  scores: [{ score: 8, version: '3.1', issuer: 'nvd' }],
  exploited: false,
  advisory: false,
  urgent: false,
  affected: null,
  remediation: null,
  rejected: false,
};
const widget: AffectedProduct[] = [{ vendor: 'Acme', product: 'Widget' }];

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
      'cve_products',
    ].map((t) => db.prepare(`DELETE FROM ${t}`)),
  );
});

function harness(
  products: NonNullable<Providers['products']>,
  mode: 'nvd-high-digest' | 'individual' = 'nvd-high-digest',
) {
  const config = loadConfig({
    publishing: { mode },
    sources: [{ id: 'nvd', kind: 'nvd', enabled: true, url: 'https://services.nvd.nist.gov/rest/json/cves/2.0' }],
  });

  return new Bot({ DB: db, JOBS: { async send() {} } }, config, {
    source: () => ({
      async collect(cursor) {
        return { items: [], cursor, more: false };
      },
    }),
    products,
  });
}

async function ingest(bot: Bot, ingested: SourceItem, jobId = 'ingest:nvd:1') {
  await bot.store.enqueue(jobId, 'ingest', { sourceId: 'nvd', item: ingested }, now);
  await bot.runJob(jobId, now);
}

async function savedProducts() {
  return (await db.prepare('SELECT cve, products FROM cve_products').all<{ cve: string; products: string }>()).results;
}

it('最大CVSSが7.0以上のNVD項目を取り込むと製品名を保存する', async () => {
  const products = vi.fn(async () => widget);
  const bot = harness(products);

  await ingest(bot, item);

  expect(products).toHaveBeenCalledWith('CVE-2026-1111');
  expect(await savedProducts()).toEqual([{ cve: 'CVE-2026-1111', products: JSON.stringify(widget) }]);
});

it('製品名の取得に失敗しても取り込みは完了する', async () => {
  const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
  const bot = harness(async () => {
    throw new Error('http_503');
  });

  await ingest(bot, item);

  expect((await bot.store.getJob('ingest:nvd:1'))?.state).toBe('done');
  expect(await bot.store.list('revisions')).toHaveLength(1);
  expect(await savedProducts()).toEqual([]);
  expect(warn).toHaveBeenCalledWith(
    JSON.stringify({ event: 'cve_products_unavailable', cve: 'CVE-2026-1111', reason: 'http_503' }),
  );
  warn.mockRestore();
});

it('製品名の取得より先に解析ジョブを登録する', async () => {
  let analyzeJobs = -1;
  const bot = harness(async () => {
    analyzeJobs = (await bot.store.list('jobs')).filter((job) => job.type === 'analyze').length;
    return widget;
  });

  await ingest(bot, { ...item, exploited: true });

  expect(analyzeJobs).toBe(1);
});

it.each<[string, SourceItem, 'nvd-high-digest' | 'individual']>([
  ['CVSS 7.0未満', { ...item, scores: [{ score: 6.9, version: '3.1', issuer: 'nvd' }] }, 'nvd-high-digest'],
  ['CVSS 9.0以上', { ...item, scores: [{ score: 9.8, version: '3.1', issuer: 'nvd' }] }, 'nvd-high-digest'],
  ['却下済み', { ...item, rejected: true }, 'nvd-high-digest'],
  ['発信方式がindividual', item, 'individual'],
])('%sでは製品名を取得しない', async (_, ingested, mode) => {
  const products = vi.fn(async () => widget);
  const bot = harness(products, mode);

  await ingest(bot, ingested);

  expect(products).not.toHaveBeenCalled();
  expect(await savedProducts()).toEqual([]);
});

it('製品名を保存済みのCVEは、再取り込みで取得し直さない', async () => {
  const products = vi.fn(async () => widget);
  const bot = harness(products);

  await ingest(bot, item, 'ingest:nvd:1');
  await ingest(bot, item, 'ingest:nvd:2');

  expect(products).toHaveBeenCalledTimes(1);
  expect(await savedProducts()).toEqual([{ cve: 'CVE-2026-1111', products: JSON.stringify(widget) }]);
});

it('製品名が後から付いても版と根拠ハッシュを変えない', async () => {
  const products = vi.fn<(cve: string) => Promise<AffectedProduct[]>>().mockResolvedValueOnce([]);
  products.mockResolvedValueOnce(widget);
  const bot = harness(products);

  await ingest(bot, item, 'ingest:nvd:1');
  const [first] = await bot.store.list('revisions');
  await ingest(bot, item, 'ingest:nvd:2');

  expect(products).toHaveBeenCalledTimes(2);
  const revisions = await bot.store.list('revisions');
  expect(revisions).toHaveLength(1);
  expect(revisions[0]?.evidence_hash).toBe(first?.evidence_hash);
  expect(await savedProducts()).toEqual([{ cve: 'CVE-2026-1111', products: JSON.stringify(widget) }]);
});
