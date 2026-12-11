import { describe, expect, it } from 'vitest';
import { formatHighDigest, formatKevDigest, type HighDigestItem } from '../src/social/digest';

describe('formatKevDigest', () => {
  const footer = '出典: https://www.cisa.gov/known-exploited-vulnerabilities-catalog';

  it('単独でも収まらない項目を黙って切り捨てない', () => {
    expect(() => formatKevDigest([{ id: 'a', text: '長'.repeat(1000) }], 200)).toThrow('digest_item_too_long:a');
  });

  it('項目のない収集は投稿を作らない', () => {
    expect(formatKevDigest([], 200)).toEqual([]);
  });

  it('掲載件数と全体の分割数を考慮した事前検査で番号の桁増加を検知する', () => {
    // 104文字にしないのは、10件では見出しの件数も1文字伸び、番号の桁を予約しなくても例外になってしまうため。
    // 103文字なら、番号を2桁分予約した場合だけ上限を超える。
    const entry = { id: 'a', text: 'a'.repeat(103) };
    expect(formatKevDigest([entry], 200)).toHaveLength(1);
    expect(() => formatKevDigest([entry], 200, 10)).toThrow('digest_item_too_long:a');
  });

  it('上限ちょうどの項目を受け付け、1文字超過は保留対象にする', () => {
    const entry = { id: 'a', text: '😀'.repeat(104) };
    const expected = `CISA KEV追加 1件（悪用確認済み） (1/1)\n\n・${entry.text}\n\n${footer}`;
    expect([...expected]).toHaveLength(200);
    expect(formatKevDigest([entry], 200)).toEqual([{ ids: ['a'], text: expected }]);
    expect(() => formatKevDigest([{ ...entry, text: `${entry.text}超` }], 200)).toThrow('digest_item_too_long:a');
  });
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

  it.each([
    ['URL', 'https://evil.example'],
    ['MFMリンク', '[x](https://evil.example)'],
    ['カスタム絵文字', ':blobcat:'],
    ['メンション', '@admin'],
    ['ハッシュタグ', '#tag'],
    ['U+202Eを含む名前', 'Evil\u202egnp.exe'],
  ])(
    'ベンダー名・製品名の%sを、リンク・絵文字・メンション・ハッシュタグ・表示順の反転として働かない形で載せる',
    (_, name) => {
      const pages = formatHighDigest(
        [{ id: 'a', key: 'CVE-2026-0001', score: 8.8, detectedAt: 1, products: [{ vendor: name, product: name }] }],
        window,
        2000,
      );
      const text = pages.map((page) => page.text).join('\n');
      const outsideNvdLinks = text.replace(/\]\(https:\/\/nvd\.nist\.gov\/vuln\/detail\/CVE-\d{4}-\d+\)/g, '');

      expect(text).toContain(link('CVE-2026-0001'));
      expect(outsideNvdLinks).not.toContain('://');
      expect(text).not.toContain(':blobcat:');
      expect(text).not.toContain('@admin');
      expect(text).not.toContain('#tag');
      expect(text).not.toContain('\u202e');
    },
  );

  it('製品名の改行で行を分けない', () => {
    const pages = formatHighDigest(
      [
        {
          id: 'a',
          key: 'CVE-2026-0001',
          score: 8.8,
          detectedAt: 1,
          products: [{ vendor: 'Acme', product: 'Widget\nline2' }],
        },
      ],
      window,
      2000,
    );
    const productLine = pages[0]?.text.split('\n').find((line) => line.startsWith('Widget'));

    expect(productLine).toContain('line2');
  });

  it('無効化で増える文字も数え、コロンの多い名前でも上限内に収めてリンクを保つ', () => {
    const vendor = ':'.repeat(80);
    const products = ['A', 'B', 'C'].map((letter) => ({ vendor, product: `${letter}:`.repeat(40) }));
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
