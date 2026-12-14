import type { PostIntent, Summary } from '../domain';
import { formatHashtags } from './tags';

/** 外部由来の文字列を1行にまとめ、MFMの記法として解釈される記号の直後にゼロ幅空白を入れて無効化する。 */
export function escapeText(text: string): string {
  return text
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/[@#$*`<>\[\]\\]/g, (s) => `${s}\u200b`);
}

// CVEの投稿では対策の有無を常に示す。段落ごと省くと、対策がないのか書き忘れなのかを読者が区別できない。
function formatAction(summary: Summary, showUnknown: boolean): string {
  if (summary.action) {
    return `対策: ${escapeText(summary.action.text)}`;
  }

  return showUnknown ? '対策: 未確認' : '';
}

/** 新規KEVのCVE・対象製品・対策を検証済み要約から整形する。 */
export function formatKevDigestEntry(key: string, title: string, summary: Summary): string {
  return [
    `${key}｜${escapeText(summary.subject?.text ?? title)}`,
    formatAction(summary, true),
    summary.uncertainties.length ? `未確認事項: ${escapeText(summary.uncertainties.join('／'))}` : '',
  ]
    .filter(Boolean)
    .join('\n');
}

/** 投稿意図を日本語のセキュリティ告知文に整形する。 */
export function formatPost(intent: PostIntent): string {
  const summary = intent.summary;
  const label = intent.kind === 'new' ? '' : intent.kind === 'correction' ? '[訂正] ' : '[更新] ';
  const hasCve = /^CVE-\d{4}-\d{4,}$/.test(intent.key);
  const subject = escapeText(summary.subject?.text ?? intent.title);
  const overview = summary.overview ? escapeText(summary.overview.text) : '概要: 未確認';
  const severity = intent.kev && intent.severity === '未評価' ? '' : `[${escapeText(intent.severity)}] `;
  const kev = intent.kev ? '[悪用確認済み（CISA KEV）] ' : '';
  const heading = [
    ...(hasCve ? [`${label}${severity}${kev}${intent.key}`] : []),
    `${hasCve ? '' : label}${subject}`,
    ...(overview !== subject ? [overview] : []),
  ].join('\n');

  return [
    heading,
    hasCve
      ? `影響: ${escapeText(summary.impact?.text ?? '未確認')}`
      : summary.impact
        ? escapeText(summary.impact.text)
        : '',
    formatAction(summary, hasCve),
    summary.uncertainties.length ? `未確認事項: ${escapeText(summary.uncertainties.join('／'))}` : '',
    `出典: ${intent.sources.join('\n')}`,
    formatHashtags(summary.tags ?? []),
  ]
    .filter(Boolean)
    .join('\n\n');
}
