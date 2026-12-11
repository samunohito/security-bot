import { describe, expect, it } from 'vitest';
import { formatDigest, formatHighDigest, type HighDigestItem } from '../src/social/digest';

it('期間・分割番号・出典を含めて文字数内に項目単位で分割する', () => {
  const entries = ['a', 'b', 'c'].map((id) => ({ id, text: `${id} ${'影響'.repeat(35)} https://example.com/${id}` }));
  const pages = formatDigest(entries, { start: 0, end: 21600000 }, 240);
  expect(pages.length).toBeGreaterThan(1);
  expect(pages.flatMap((page) => page.ids)).toEqual(['a', 'b', 'c']);
  expect(pages.every((page) => [...page.text].length <= 240)).toBe(true);
  expect(pages[0]?.text).toContain('1/');
  expect(pages[0]?.text).toContain('https://example.com/a');
});
it('単独でも収まらない項目を黙って切り捨てない', () => {
  expect(() => formatDigest([{ id: 'a', text: '長'.repeat(1000) }], { start: 0, end: 21600000 }, 200)).toThrow(
    'digest_item_too_long:a',
  );
});
it('項目のない期間は投稿を作らない', () => {
  expect(formatDigest([], { start: 0, end: 21600000 }, 200)).toEqual([]);
});
it('全体の分割数を考慮した事前検査で番号の桁増加を検知する', () => {
  const entry = { id: 'a', text: 'a'.repeat(135) };
  expect(formatDigest([entry], { start: 0, end: 21600000 }, 200)).toHaveLength(1);
  expect(() => formatDigest([entry], { start: 0, end: 21600000 }, 200, 10)).toThrow('digest_item_too_long:a');
});

it('上限ちょうどの項目を受け付け、1文字超過は保留対象にする', () => {
  const entry = { id: 'a', text: '😀'.repeat(136) };
  const expected = `NVD Highまとめ 1970-01-01 09:00〜1970-01-01 15:00 JST (1/1)\n\n・${entry.text}\n\n#NVD`;
  expect([...expected]).toHaveLength(200);
  expect(formatDigest([entry], { start: 0, end: 21600000 }, 200)).toEqual([{ ids: ['a'], text: expected }]);
  expect(() => formatDigest([{ ...entry, text: `${entry.text}超` }], { start: 0, end: 21600000 }, 200)).toThrow(
    'digest_item_too_long:a',
  );
});

it('4件で打ち切らず上限まで詰め、同じ項目でも小さい上限では分割する', () => {
  const entries = Array.from({ length: 6 }, (_, index) => ({ id: String(index), text: '項'.repeat(90) }));
  const window = { start: 0, end: 21600000 };
  expect(formatDigest(entries, window, 800).map((page) => page.ids)).toEqual([['0', '1', '2', '3', '4', '5']]);
  expect(formatDigest(entries, window, 300).map((page) => page.ids)).toEqual([
    ['0', '1'],
    ['2', '3'],
    ['4', '5'],
  ]);
});

describe('formatHighDigest', () => {
  const window = { start: Date.parse('2026-12-09T21:00:00Z'), end: Date.parse('2026-12-10T03:00:00Z') };
  const link = (key: string) => `[${key}](https://nvd.nist.gov/vuln/detail/${key})`;
  const ms = (product: string) => ({ vendor: 'Microsoft', product });
  const completeLink = /\[CVE-\d{4}-\d+\]\(https:\/\/nvd\.nist\.gov\/vuln\/detail\/CVE-\d{4}-\d+\)/g;
  const item = (index: number, vendor: string, score = 7.5): HighDigestItem => ({
    id: `v${index}`,
    key: `CVE-2026-${String(100000 + index)}`,
    score,
    detectedAt: index,
    products: [{ vendor, product: `Product ${index}` }],
  });

  it('ベンダーごとに束ね、製品名は先頭3つ、各CVEを1回だけリンクで載せる', () => {
    const pages = formatHighDigest(
      [
        { id: 'd', key: 'CVE-2026-0004', score: 7.1, detectedAt: 4, products: [] },
        {
          id: 'b',
          key: 'CVE-2026-0002',
          score: 7.5,
          detectedAt: 2,
          products: [ms('Windows 11'), ms('Office'), ms('Edge')],
        },
        {
          id: 'c',
          key: 'CVE-2026-0003',
          score: 8.8,
          detectedAt: 3,
          products: [{ vendor: 'InHand Networks', product: 'ER805' }],
        },
        { id: 'a', key: 'CVE-2026-0001', score: 8.8, detectedAt: 1, products: [ms('Windows 10'), ms('Windows 11')] },
      ],
      window,
      2000,
    );
    expect(pages).toEqual([
      {
        ids: ['a', 'b', 'c', 'd'],
        text: [
          'NVD Highまとめ 2026-12-10 06:00〜2026-12-10 12:00 JST (1/1)',
          '',
          '・Microsoft｜2件｜最大8.8',
          'Windows 10、Windows 11、Office ほか1製品',
          `${link('CVE-2026-0001')} ${link('CVE-2026-0002')}`,
          '',
          '・InHand Networks｜1件｜8.8',
          'ER805',
          link('CVE-2026-0003'),
          '',
          '・製品名未取得｜1件｜7.1',
          link('CVE-2026-0004'),
          '',
          '#NVD',
        ].join('\n'),
      },
    ]);
  });

  it('1つの束が収まらない場合はリンクの区切りで分け、リンクを途中で切らない', () => {
    const items = Array.from({ length: 100 }, (_, index) => item(index, 'Acme'));
    const pages = formatHighDigest(items, window, 500);

    expect(pages.length).toBeGreaterThan(1);
    expect(pages.every((page) => [...page.text].length <= 500)).toBe(true);
    expect(pages.flatMap((page) => page.ids)).toEqual(items.map((entry) => entry.id));
    for (const page of pages.slice(1)) {
      expect(page.text.split('\n')[2]).toBe('・Acme（続き）');
    }
    for (const page of pages) {
      const rest = page.text.replace(completeLink, '');
      expect(rest).not.toContain('[CVE-');
      expect(rest).not.toContain('https://');
    }
    expect(pages.map((page) => page.text.split('\n')[0]?.match(/\((\d+\/\d+)\)$/)?.[1])).toEqual(
      pages.map((_, index) => `${index + 1}/${pages.length}`),
    );
  });

  it('1,500件でも全件を1回ずつ載せて上限内に分割する', () => {
    const items = Array.from({ length: 1500 }, (_, index) => item(index, `Vendor ${index % 30}`, 7 + (index % 4) / 2));
    const pages = formatHighDigest(items, window, 2000);
    const ids = pages.flatMap((page) => page.ids);

    expect(pages.every((page) => [...page.text].length <= 2000)).toBe(true);
    expect(ids).toHaveLength(1500);
    expect(new Set(ids).size).toBe(1500);
  });

  it('上限200文字で名前が長くても例外を投げずリンクを保つ', () => {
    const vendor = 'V'.repeat(80);
    const products = ['A', 'B', 'C'].map((letter) => ({ vendor, product: letter.repeat(80) }));
    const pages = formatHighDigest(
      [{ id: 'a', key: 'CVE-2026-123456', score: 8.8, detectedAt: 1, products }],
      window,
      200,
    );

    expect(pages).toHaveLength(1);
    expect([...(pages[0]?.text ?? '')].length).toBeLessThanOrEqual(200);
    expect(pages[0]?.text).toContain(link('CVE-2026-123456'));
    expect(pages[0]?.ids).toEqual(['a']);
  });

  it('ベンダー名と製品名の記法を無効化し、改行を1行にまとめる', () => {
    const pages = formatHighDigest(
      [
        {
          id: 'a',
          key: 'CVE-2026-0001',
          score: 8.8,
          detectedAt: 1,
          products: [{ vendor: '@admin', product: '[x](https://evil.example) **b**\nline2' }],
        },
      ],
      window,
      2000,
    );
    const text = pages[0]?.text ?? '';
    const productLine = text.split('\n').find((line) => line.includes('evil.example'));

    expect(text).toContain('@\u200badmin');
    expect(text).not.toContain('[x](https://evil.example)');
    expect(productLine).toContain('line2');
  });

  it('束はスコア・件数・名前の順、束の中はスコア・検知時刻・CVE番号の順に並べる', () => {
    const entry = (id: string, key: string, score: number, detectedAt: number, vendor?: string): HighDigestItem => ({
      id,
      key,
      score,
      detectedAt,
      products: vendor ? [{ vendor, product: '' }] : [],
    });
    const pages = formatHighDigest(
      [
        entry('none', 'CVE-2026-0009', 9.8, 1),
        entry('beta-1', 'CVE-2026-0005', 7.5, 1, 'Beta'),
        entry('alpha', 'CVE-2026-0006', 7.5, 1, 'Alpha'),
        entry('gamma-low', 'CVE-2026-0004', 7.5, 9, 'Gamma'),
        entry('gamma-late', 'CVE-2026-0003', 8.8, 5, 'Gamma'),
        entry('gamma-key-b', 'CVE-2026-0002', 8.8, 2, 'Gamma'),
        entry('gamma-key-a', 'CVE-2026-0001', 8.8, 2, 'Gamma'),
        entry('beta-2', 'CVE-2026-0007', 7, 1, 'Beta'),
        entry('zeta', 'CVE-2026-0010', 7.1, 1, 'Zeta'),
        entry('eta', 'CVE-2026-0011', 7.1, 1, 'Eta'),
      ],
      window,
      2000,
    );
    const text = pages[0]?.text ?? '';
    const headings = text.split('\n').filter((line) => line.startsWith('・'));

    expect(pages.map((page) => page.ids)).toEqual([
      ['gamma-key-a', 'gamma-key-b', 'gamma-late', 'gamma-low', 'beta-1', 'beta-2', 'alpha', 'eta', 'zeta', 'none'],
    ]);
    expect(headings).toEqual([
      '・Gamma｜4件｜最大8.8',
      '・Beta｜2件｜最大7.5',
      '・Alpha｜1件｜7.5',
      '・Eta｜1件｜7.1',
      '・Zeta｜1件｜7.1',
      '・製品名未取得｜1件｜9.8',
    ]);
    expect(text).toContain(`・Alpha｜1件｜7.5\n${link('CVE-2026-0006')}`);
  });

  it('項目のない期間は投稿を作らない', () => {
    expect(formatHighDigest([], window, 2000)).toEqual([]);
  });
});
