import type { AffectedProduct } from '../sources/cve-record';
import { escapeText } from './format';

function japaneseTime(time: number): string {
  return new Date(time + 9 * 3600000).toISOString().slice(0, 16).replace('T', ' ');
}

/** 検証済みの項目を、期間・分割番号を含む文字数上限内のまとめ本文にする。 */
export function formatDigest(
  entries: { id: string; text: string }[],
  window: { start: number; end: number },
  maxCharacters: number,
  maxEntries = entries.length,
): { ids: string[]; text: string }[] {
  const header = `NVD Highまとめ ${japaneseTime(window.start)}〜${japaneseTime(window.end)} JST`;
  return paginateDigest(entries, header, '#NVD', maxCharacters, maxEntries);
}

/** KEVの追加件数と悪用確認を明示し、投稿先の上限内に分割する。 */
export function formatKevDigest(
  entries: { id: string; text: string }[],
  maxCharacters: number,
  maxEntries = entries.length,
): { ids: string[]; text: string }[] {
  return paginateDigest(
    entries,
    `CISA KEV追加 ${maxEntries}件（悪用確認済み）`,
    '出典: https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    maxCharacters,
    maxEntries,
  );
}

export interface HighDigestItem {
  id: string;
  key: string;
  score: number;
  detectedAt: number;
  /** 空なら製品名未取得の束に入る。 */
  products: AffectedProduct[];
}

interface HighDigestGroup {
  vendor: string;
  productsMissing: boolean;
  items: HighDigestItem[];
  maxScore: number;
}

interface HighDigestPage {
  ids: string[];
  blocks: string[];
}

const PRODUCTS_MISSING_LABEL = '製品名未取得';
const SHOWN_PRODUCT_LIMIT = 3;

function codePointLength(text: string): number {
  return [...text].length;
}

function compareText(left: string, right: string): number {
  if (left === right) {
    return 0;
  }
  return left < right ? -1 : 1;
}

function cveLink(key: string): string {
  return `[${key}](https://nvd.nist.gov/vuln/detail/${key})`;
}

function groupHighDigestItems(items: HighDigestItem[]): HighDigestGroup[] {
  // ベンダー名「製品名未取得」の実在ベンダーと混ざらないよう、未取得の束はMapの外で持つ。
  const byVendor = new Map<string, HighDigestItem[]>();
  const missing: HighDigestItem[] = [];
  for (const item of items) {
    const vendor = item.products[0]?.vendor;
    if (vendor === undefined) {
      missing.push(item);
      continue;
    }
    const members = byVendor.get(vendor);
    if (members) {
      members.push(item);
    } else {
      byVendor.set(vendor, [item]);
    }
  }

  const toGroup = (vendor: string, members: HighDigestItem[], productsMissing: boolean): HighDigestGroup => {
    const sorted = members.toSorted(
      (a, b) => b.score - a.score || a.detectedAt - b.detectedAt || compareText(a.key, b.key),
    );
    return { vendor, productsMissing, items: sorted, maxScore: sorted[0]?.score ?? 0 };
  };
  const groups = [...byVendor]
    .map(([vendor, members]) => toGroup(vendor, members, false))
    .sort((a, b) => b.maxScore - a.maxScore || b.items.length - a.items.length || compareText(a.vendor, b.vendor));
  if (missing.length) {
    groups.push(toGroup(PRODUCTS_MISSING_LABEL, missing, true));
  }
  return groups;
}

function formatProductLine(group: HighDigestGroup): string | undefined {
  if (group.productsMissing) {
    return undefined;
  }

  const names = new Set<string>();
  for (const item of group.items) {
    for (const product of item.products) {
      const name = escapeText(product.product);
      if (product.vendor === group.vendor && name) {
        names.add(name);
      }
    }
  }
  if (!names.size) {
    return undefined;
  }

  const shown = [...names].slice(0, SHOWN_PRODUCT_LIMIT).join('、');
  const hidden = names.size - SHOWN_PRODUCT_LIMIT;
  return hidden > 0 ? `${shown} ほか${hidden}製品` : shown;
}

function countFittingLinks(items: HighDigestItem[], room: number): number {
  let used = -1;
  let count = 0;
  for (const item of items) {
    used += 1 + codePointLength(cveLink(item.key));
    if (used > room) {
      break;
    }
    count += 1;
  }
  return count;
}

function truncateVendor(vendor: string, fits: (vendorText: string) => boolean): string {
  // エスケープ後の文字列を切ると記号とゼロ幅空白が離れて記法が有効になり得るため、元の文字列を切ってからエスケープする。
  const chars = [...vendor];
  for (let length = chars.length - 1; length > 0; length -= 1) {
    const vendorText = `${escapeText(chars.slice(0, length).join(''))}…`;
    if (fits(vendorText)) {
      return vendorText;
    }
  }
  return '…';
}

/** NVD Highをベンダーごとに束ね、CVEリンクを途中で切らずに文字数上限内の投稿へ分割する。 */
export function formatHighDigest(
  items: HighDigestItem[],
  window: { start: number; end: number },
  maxCharacters: number,
): { ids: string[]; text: string }[] {
  if (!items.length) {
    return [];
  }

  const header = `NVD Highまとめ ${japaneseTime(window.start)}〜${japaneseTime(window.end)} JST`;
  // 投稿数はリンク数を超えないため、項目数の桁を番号に予約すれば確定後に上限を超えない。
  const digits = String(items.length).length;
  const bodyLimit =
    maxCharacters - codePointLength(`${header} (${'9'.repeat(digits)}/${'9'.repeat(digits)})\n\n\n\n#NVD`);
  const pages: HighDigestPage[] = [];
  let page: HighDigestPage = { ids: [], blocks: [] };

  for (const group of groupHighDigestItems(items)) {
    let remaining = group.items;
    let title = (vendorText: string) =>
      group.items.length === 1
        ? `・${vendorText}｜1件｜${group.maxScore}`
        : `・${vendorText}｜${group.items.length}件｜最大${group.maxScore}`;
    let productLine = formatProductLine(group);

    while (remaining.length) {
      const used = page.blocks.reduce((total, block) => total + codePointLength(block) + 2, 0);
      const room = bodyLimit - used;
      let heading = [title(escapeText(group.vendor)), productLine].filter((line) => line !== undefined);
      let count = countFittingLinks(remaining, room - codePointLength(heading.join('\n')) - 1);

      if (!count && page.blocks.length) {
        pages.push(page);
        page = { ids: [], blocks: [] };
        continue;
      }
      if (!count) {
        heading = [title(escapeText(group.vendor))];
        count = countFittingLinks(remaining, room - codePointLength(heading[0] ?? '') - 1);
      }
      if (!count) {
        const linkLength = codePointLength(cveLink(remaining[0]?.key ?? ''));
        heading = [
          title(truncateVendor(group.vendor, (text) => codePointLength(title(text)) + 1 + linkLength <= room)),
        ];
        count = 1;
      }

      const placed = remaining.slice(0, count);
      page.blocks.push([...heading, placed.map((item) => cveLink(item.key)).join(' ')].join('\n'));
      page.ids.push(...placed.map((item) => item.id));
      remaining = remaining.slice(count);

      if (remaining.length) {
        pages.push(page);
        page = { ids: [], blocks: [] };
        title = (vendorText: string) => `・${vendorText}（続き）`;
        productLine = undefined;
      }
    }
  }
  if (page.blocks.length) {
    pages.push(page);
  }

  return pages.map((draft, index) => ({
    ids: draft.ids,
    text: `${header} (${index + 1}/${pages.length})\n\n${draft.blocks.join('\n\n')}\n\n#NVD`,
  }));
}

function paginateDigest(
  entries: { id: string; text: string }[],
  header: string,
  footer: string,
  maxCharacters: number,
  maxEntries: number,
) {
  const groups: (typeof entries)[] = [];
  let group: typeof entries = [];
  // 分割数の最大桁数を先に予約し、番号の確定で上限を超えないようにする。
  const digits = String(Math.max(entries.length, maxEntries)).length;
  const overhead = `${header} (${'9'.repeat(digits)}/${'9'.repeat(digits)})\n\n\n\n${footer}`.length;

  for (const entry of entries) {
    if ([...entry.text].length + overhead + 1 > maxCharacters) {
      throw new Error(`digest_item_too_long:${entry.id}`);
    }
    const next = [...group, entry];
    if ([...next.map((item) => `・${item.text}`).join('\n\n')].length + overhead > maxCharacters) {
      groups.push(group);
      group = [entry];
    } else {
      group = next;
    }
  }
  if (group.length) {
    groups.push(group);
  }

  return groups.map((items, index) => ({
    ids: items.map((item) => item.id),
    text: `${header} (${index + 1}/${groups.length})\n\n${items.map((item) => `・${item.text}`).join('\n\n')}\n\n${footer}`,
  }));
}
