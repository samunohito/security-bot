import { describe, expect, it } from 'vitest';
import type { PostIntent, SummaryTag } from '../src/domain';
import { formatKevDigestEntry, formatPost } from '../src/social/format';

const claim = (text: string) => ({ text, evidence: [{ id: 'jvn:1', quote: text }] });
const tag = (kind: SummaryTag['kind'], text: string): SummaryTag => ({ kind, ...claim(text) });
const intent: PostIntent = {
  kind: 'new',
  key: 'CVE-2026-97860',
  title: '製品名を含む元記事の長い見出し',
  severity: 'High',
  summary: {
    subject: claim('ヤマハ YMS-VPN8／YMS-VPN8-CP'),
    overview: claim('Windowsサービスのファイルパスの引用符不備'),
    impact: claim('書き込み権限を持つユーザーにより、SYSTEM権限でコードが実行される可能性があります。'),
    action: claim('アップデートしてください。'),
    actionKind: 'routine_update',
    uncertainties: [],
    tags: [
      tag('product', 'YMS-VPN8'),
      tag('vendor', 'ヤマハ'),
      tag('theme', 'パス処理'),
      tag('usage', 'ネットワーク'),
      tag('product', 'YMS-VPN8-CP'),
    ],
  },
  sources: ['https://jvn.jp/jp/JVN30675482/'],
};

describe('投稿本文', () => {
  it('CVEと深刻度を先頭に置き、対象・問題・影響・対策・出典・タグを重複なく段落にする', () => {
    expect(formatPost(intent)).toBe(
      '[High] CVE-2026-97860\n' +
        'ヤマハ YMS-VPN8／YMS-VPN8-CP\n' +
        'Windowsサービスのファイルパスの引用符不備\n\n' +
        '影響: 書き込み権限を持つユーザーにより、SYSTEM権限でコードが実行される可能性があります。\n\n' +
        '対策: アップデートしてください。\n\n' +
        '出典: https://jvn.jp/jp/JVN30675482/\n\n' +
        '#ネットワーク #パス処理 #ヤマハ #YMS_VPN8 #YMS_VPN8_CP',
    );
  });

  it('CVEのない話題では内部キーと深刻度を出さず、対象から始める', () => {
    const text = formatPost({ ...intent, key: 'jpcert:news-1' });
    expect(text.startsWith('ヤマハ YMS-VPN8／YMS-VPN8-CP\n')).toBe(true);
    expect(text).not.toContain('jpcert:news-1');
    expect(text).not.toContain('High');
    expect(text).not.toContain('影響:');
    expect(text).toContain(intent.summary.impact!.text);
  });

  it.each(['routine_update', 'unpatched', 'workaround', 'additional_steps', 'patch_warning', null, undefined] as const)(
    '対策種別にかかわらず使用中止の条件を本文に表示する: %s',
    (actionKind) => {
      const text = formatPost({
        ...intent,
        summary: {
          ...intent.summary,
          actionKind,
          action: claim('緩和策が利用できない場合は製品の使用を中止してください。'),
        },
      });
      expect(text).toContain('\n\n対策: 緩和策が利用できない場合は製品の使用を中止してください。\n\n出典:');
    },
  );

  it('CVEの対策自体が不明なら「対策: 未確認」と示し、分類から定型文や未提供の断定を補わない', () => {
    for (const actionKind of ['routine_update', 'unpatched', null, undefined] as const) {
      const text = formatPost({ ...intent, summary: { ...intent.summary, action: null, actionKind } });
      expect(text).toContain('\n\n対策: 未確認\n\n出典:');
      expect(text).not.toContain('修正版未提供');
    }
  });

  it('CVEのない話題で対策が不明なら、対策の段落を出さない', () => {
    const text = formatPost({ ...intent, key: 'jpcert:news-1', summary: { ...intent.summary, action: null } });
    expect(text).not.toContain('対策:');
  });

  it('KEVまとめの項目でも、対策が不明なら「対策: 未確認」と示す', () => {
    const summary = { ...intent.summary, action: null, actionKind: null };
    expect(formatKevDigestEntry('CVE-2026-97860', intent.title, summary)).toBe(
      'CVE-2026-97860｜ヤマハ YMS-VPN8／YMS-VPN8-CP\n対策: 未確認',
    );
  });

  it.each(['update', 'correction'] as const)('更新・訂正の表示をCVEの有無によらず維持する: %s', (kind) => {
    const label = kind === 'update' ? '更新' : '訂正';
    expect(formatPost({ ...intent, kind })).toMatch(new RegExp(`^\\[${label}\\] \\[High\\] CVE-`));
    expect(formatPost({ ...intent, kind, key: 'jvn:news' })).toMatch(new RegExp(`^\\[${label}\\] ヤマハ`));
  });

  it('旧要約では元の見出しを使い、影響と未確認事項を失わず、タグを捏造しない', () => {
    const text = formatPost({
      ...intent,
      summary: { overview: claim('問題の概要'), impact: null, action: null, uncertainties: ['対象バージョン未確認'] },
    });
    expect(text).toContain(`${intent.title}\n問題の概要`);
    expect(text).toContain('影響: 未確認');
    expect(text).toContain('未確認事項: 対象バージョン未確認');
    expect(text).not.toContain('#');
  });

  it('本文のメンション・MFM・任意タグを無効化し、抽出製品タグだけを安全に正規化する', () => {
    const text = formatPost({
      ...intent,
      summary: {
        ...intent.summary,
        subject: claim('Acme\n@everyone #任意タグ $[spin x]'),
        tags: [tag('product', 'Ａｃｍｅ-Server'), tag('product', 'acme-server'), tag('vendor', '@everyone')],
      },
    });
    expect(text).not.toContain('@everyone');
    expect(text).not.toContain('#任意タグ');
    expect(text).not.toContain('$[spin');
    expect(text).toContain('Acme @\u200beveryone');
    expect(text.split('\n\n').at(-1)).toBe('#ACME_SERVER');
  });

  it('固定候補にない分類・数値だけの名前・過剰な分類をタグとして出さない', () => {
    const text = formatPost({
      ...intent,
      summary: {
        ...intent.summary,
        tags: [
          tag('usage', '不明な分類'),
          tag('usage', 'ネットワーク'),
          tag('usage', 'OS'),
          tag('product', '12345'),
          tag('theme', '認証'),
          tag('theme', '暗号'),
          tag('theme', 'パス処理'),
        ],
      },
    });
    expect(text.split('\n\n').at(-1)).toBe('#ネットワーク #認証 #暗号');
  });

  it.each([
    ['.NET', '#NET'],
    ['AT&T', '#AT_T'],
    ['C++', '#C_PLUS_PLUS'],
    ['C#', '#C_SHARP'],
  ])('名称の記号を安全に変換し、C系の別製品を同じタグに潰さない: %s', (name, expected) => {
    const text = formatPost({ ...intent, summary: { ...intent.summary, tags: [tag('product', name)] } });
    expect(text.split('\n\n').at(-1)).toBe(expected);
  });
});

it('個別の対策内の改行・メンション・任意タグ・MFMを安全に表示する', () => {
  const text = formatPost({
    ...intent,
    summary: { ...intent.summary, action: claim('設定を無効化\n@everyone #任意 $[spin x]') },
  });
  expect(text).toContain('対策: 設定を無効化 @\u200beveryone #\u200b任意 $\u200b[\u200bspin x]\u200b');
  expect(text).not.toContain('\n@everyone');
  expect(text).not.toContain('#任意');
  expect(text).not.toContain('$[spin');
});
