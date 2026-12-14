# Security Bot

JVN・JPCERT/CC・CISA KEV・NVDを収集し、日本語で脆弱性や公的な注意喚起を要約してSNSへ発信するCloudflare
Workersアプリです。D1を処理状態の正本にし、Queuesで収集・記事取得・要約・投稿を分離します。初期対応はWorkers
AIとMisskeyです。

設定例の初期状態は **`dryRun: true`、投稿先無効** です。リポジトリをビルドしただけでは投稿しません。

仕様書・補助資料・履歴・一時メモの分類と資料の索引は [`docs/README.md`](docs/README.md) を参照してください。
投稿の見出し・対策欄・分類タグの仕様は [`投稿本文とハッシュタグ`](docs/specs/post-format.md) にまとめています。

## 開発と検証

Node.js 22以上を使用します（開発・検証はNode.js 24）。

初回は設定例からローカル設定を作成します。`cp -n`は既存ファイルを上書きしません。

```sh
cp -n bot.config.example.jsonc bot.config.jsonc
cp -n wrangler.example.jsonc wrangler.jsonc
```

`bot.config.jsonc`と`wrangler.jsonc`はGit管理対象外です。運用先・実投稿の設定はローカル設定に記述し、
共有する設定例には実際の投稿先やD1データベースIDを含めないでください。

```sh
pnpm ci
pnpm test
pnpm run typecheck
pnpm run format:check
pnpm run build
pnpm run cli -- config validate
```

`pnpm test`は実際のWorkersランタイムとローカルD1を使う統合テストを含みます。外部情報源・LLM・SNSへのアクセスはテストでは置き換え、SNSへの実送信は行いません。`pnpm run build`もWranglerのdry-runです。

フォーマットにはBiomeを使用します。`pnpm run format`で対応ファイル全体を整形し、`pnpm run format:check`で確認します。設定は`biome.json`で管理し、インデントはスペース2つ、行幅は120文字です。生成物・Gitの無視対象・`package-lock.json`・`pnpm-lock.yaml`は整形対象から除外します。

## AIエージェント向けの開発環境

作業規約は [`AGENTS.md`](AGENTS.md) にまとめています。外部skillsは、Cloudflare Workers・D1・Queues・Workers
AIを使う現在の構成に合わせ、[Cloudflare公式](https://github.com/cloudflare/skills)から次の3つを選定しています。

| Skill                                                                                | 主な用途                                            | 累計インストール数（2026-10-27調査） |
| ------------------------------------------------------------------------------------ | --------------------------------------------------- | -----------------------------------: |
| [cloudflare](https://skills.sh/cloudflare/skills/cloudflare)                         | D1・Queues・Workers AI・Cronなどの参照資料          |                             約138.7K |
| [workers-best-practices](https://skills.sh/cloudflare/skills/workers-best-practices) | Workersの実装・レビュー、非同期処理、bindingsの扱い |                             約127.1K |
| [wrangler](https://skills.sh/cloudflare/skills/wrangler)                             | 既存Wrangler環境のローカル開発、設定・リソース操作  |                             約130.4K |

Cloudflare公式リポジトリは調査時点で約3.2K starsです。各skillの本文と参照資料の構成を確認したうえで選定しました。
`antfu/skills` のVitest用skillも調査しましたが、現行版はVitest
5.1のベータ版を前提としているため、このプロジェクトのVitest 4.1系には導入していません。フロントエンドやDurable
Objects向けのskillsも、現在の構成では使用しないため対象外です。

Node.js 22以上、pnpm（pnpx）、Git、GitHubとnpmへのネットワーク接続が必要です。

```sh
sh scripts/install-skills.sh
```

スクリプトの場所を基準にリポジトリルートへ移動するため、別のディレクトリから絶対パスで実行することもできます。
導入先はこのリポジトリ内の `.agents/skills/` のみで、グローバル環境やアプリの依存関係は変更しません。
導入したskillsは次のターンから利用できます。

外部skills本体とCLIが生成する `skills-lock.json` は `.gitignore` で除外しています。
自作の [`review-pipeline-consistency`](.agents/skills/review-pipeline-consistency/SKILL.md) はGit管理し、
ジョブ・配信・収集・根拠データの整合性を確認する際に利用します。外部skillsの再インストールでは上書きされません。
コミットする導入定義は [`scripts/install-skills.sh`](scripts/install-skills.sh) です。
再現性のため、Skills CLIは `1.7.4`、Cloudflareの導入元はコミット
[`86505e44f87d801aa1864a3c4109e9a8ae5c409f`](https://github.com/cloudflare/skills/tree/86505e44f87d801aa1864a3c4109e9a8ae5c409f)
に固定しています。更新する際は内容を確認してスクリプトの固定値を変更し、再実行してください。
再実行すると選定した3つのskillsを固定リビジョンの内容で上書きするため、外部skillsへのローカル編集は避けてください。

## セットアップ

以下のリソース作成とデプロイは、運用者がCloudflareアカウントで行います。

```sh
pnpm wrangler login
pnpm wrangler d1 create security-bot
pnpm wrangler queues create security-bot-jobs
```

作成結果のdatabase IDを`wrangler.jsonc`のプレースホルダーと置き換えてください。

```sh
pnpm run db:migrate:local
pnpm run db:migrate:remote
pnpm wrangler secret put ADMIN_TOKEN
pnpm wrangler secret put MISSKEY_TOKEN
# NVDのAPIキーを使う場合
pnpm wrangler secret put NVD_API_KEY
# 自己監視の通知を受け取る場合（DiscordまたはSlackのWebhook URL）
pnpm wrangler secret put MONITOR_WEBHOOK_URL
```

### DBスキーマとマイグレーション

スキーマの正本は [`src/db/schema.ts`](src/db/schema.ts) です。通常のDBアクセスにはDrizzle ORMを使い、
配信枠・予算・リースなどの複雑な原子更新にはD1のSQLとbatchを併用します。

スキーマを変更したら、Drizzle Kitで差分SQLを生成し、内容を確認してからWranglerで適用します。
初回セットアップでは生成済みの初期SQLをそのまま適用でき、再生成は不要です。

```sh
# src/db/schema.tsを編集した後
pnpm run db:generate -- --name describe_change
# migrations/の生成SQLをレビューしてからローカルD1へ適用
pnpm run db:migrate:local
pnpm test
# 運用者がリモートD1へ適用する場合
pnpm run db:migrate:remote
```

`migrations/` のSQLと `migrations/meta/` のスナップショット・生成履歴は一緒にGit管理します。
適用履歴はWranglerの `d1_migrations` で管理し、`drizzle-kit migrate` や `push` は併用しません。
統合テストも同じディレクトリのマイグレーション一式をローカルD1に適用します。
`0007_index_current_revision.sql` は、解析候補の選出と配信方式の再調整で現在改訂を照合する `threats.revision_id`
にインデックスを追加します。SQLの判定条件は変えず、脅威表の繰り返し走査を抑えます。
既存環境にもこのmigrationの適用が必要です。改訂の更新時にはインデックスの更新分が加わります。
生成にCloudflareの認証情報は不要です。操作の根拠は
[Drizzle Kitの生成手順](https://orm.drizzle.team/docs/drizzle-kit-generate)と
[D1のマイグレーション仕様](https://developers.cloudflare.com/d1/reference/migrations/)です（確認日：2026-10-27）。

### 投稿先とSecrets

`ADMIN_TOKEN`は長いランダムな値にします。Misskeyのトークンはボットアカウントの設定から作成し、ノート投稿に必要な`write:notes`権限を与えます。通常版とunsafe版を別アカウントで運用する場合は、別のSecretを登録してください。

`bot.config.jsonc`に投稿先を追加します。全項目の例は[`bot.config.example.jsonc`](bot.config.example.jsonc)です。

```json
{
  "mode": "free",
  "dryRun": true,
  "targets": [
    {
      "id": "main",
      "baseUrl": "https://your-misskey.example",
      "tokenSecret": "MISSKEY_TOKEN",
      "enabled": false,
      "qualityGate": { "enabled": true }
    }
  ]
}
```

設定はJSONC形式で、`//`・`/* ... */`コメントと末尾カンマを使用できます。CLIの`--config path`では従来のJSONも読み込めます。各項目の意味・入力可能な値・省略時の既定値は設定例のコメントを参照してください。

設定ファイルはWorkerへバンドルされます。変更を反映するには再デプロイします。

```sh
pnpm wrangler deploy
```

最初はdry-runのまま動かし、CLIで`preview`状態の投稿本文と検証結果を確認します。実投稿を始める際に`dryRun: false`と対象アカウントの`enabled: true`を設定してデプロイしてください。CLIで停止したアカウントは`resume`も必要です。

ローカル起動には`.dev.vars.example`を`.dev.vars`へコピーして値を設定し、`pnpm run dev`を使用します。Workers
AIの呼び出しはローカル起動でもクラウド側の推論・利用量を伴うため、オフラインでの検証にはテストを使ってください。

## 発信方法

プロジェクト設定では `publishing.mode: "nvd-high-digest"` を選択します。
JVN・JPCERT・NVD Criticalは個別、NVDのみのHighは新規公表・初評価・昇格を6時間ごとにまとめます。
NVD HighのまとめはLLMで要約せず、CVEレコードから取得した製品名とNVDの個別ページへのリンクをベンダーごとに並べます。
`publishing.highDigestMinimumScore`（7.0〜8.9、既定7.0）未満のHighは載せず、後でCriticalや悪用確認になれば個別投稿します。
日本時間0・6・12・18時に作成し、文字数を超える場合は分割します。送信には通常の間隔・日次上限を適用します。
High→Criticalと悪用確認は個別通知します。同帯域のスコア変動や翻訳追加だけではNVDを再掲載しません。
方式を省略するとNVD Highも個別投稿します。CISA KEVは、同じ収集で複数の新規掲載を検知した場合に緊急枠でまとめます。
単独の掲載や、更新通知の条件を満たす既存項目の変更は個別です。詳細は[発信方法と掲載理由](docs/specs/publishing-policy.md)を参照してください。

導入前に追加migrationを適用します。初回実行では既存CVEを観測の基準にし、古いHighを一括投稿しません。
`list publications` は観測と要約の品質状態、`show deliveries ID` はまとめの所属、`dry-run ID`
はまとめ配信IDの本文を確認できます。
結果不明の配信は既存どおり確認・解決し、明示的に重複リスクを承認しない限り再送しません。
個別投稿とKEVのまとめにはCVE単位の要約・検証が必要です。AI予算不足・品質不合格・期限超過では掲載が保留されます。

## 設定

適用順は、既定値 → モードのプリセット → `bot.config.jsonc` →
対応する環境変数です。Secretsの値は設定ファイルへ書かず、名前だけを参照します。

| モード         | LLM呼び出し/UTC日 | LLM並列数 | 推定Neurons/UTC日 |
| -------------- | ----------------: | --------: | ----------------: |
| `free`（既定） |                20 |         1 |             8,000 |
| `balanced`     |               100 |         2 |            30,000 |
| `performance`  |               500 |         5 |           100,000 |

モードはCloudflareの契約プランやSNS側の制限を変更しません。モデルと品質ゲートも自動変更しません。上限は最大処理量であり、投稿件数の保証ではありません。

`budget.maxCalls`、`budget.concurrency`、`budget.neurons`を個別に上書きできます。
`budget.priorityReservePercent`（0〜90、既定20）は、緊急・Criticalの解析専用に確保するAI予算の割合です。
それ以外の解析は、呼び出し数（端数切り捨て）とneuronsのそれぞれからこの割合を差し引いた範囲までしか使えません。
緊急・Criticalの解析は設定した上限まで使えます。キュー送信は通常配送1件を3操作として概算し、`budget.queueOperations`（既定8,000/UTC日）で抑制します。プラットフォーム側の再配送や他アプリの利用量、D1のアカウント合計利用量・保存容量まで保証するものではありません。

LLMは呼び出し前に入力のバイト数と最大出力数から予算を予約し、利用量を取得できれば精算します。不明・中断時は予約額を残します。日次上限では翌UTC日までD1で待機し、処理中の並列数制限では後で再実行します。通常版とunsafe版は要約を共有します。

対応する環境変数は以下です。WorkerではWranglerのvars等、CLIの設定確認ではシェルの環境変数を使います。

| 変数                    | 用途                                |
| ----------------------- | ----------------------------------- |
| `BOT_MODE`              | `free` / `balanced` / `performance` |
| `POLL_INTERVAL_SECONDS` | 全体の収集間隔（整数、60以上）      |
| `DRY_RUN`               | `true` / `false`のみ                |
| `LLM_MODEL`             | Workers AIモデル名                  |
| `LLM_MAX_CALLS`         | LLMの日次呼び出し上限               |
| `LLM_NEURON_BUDGET`     | 推定Neuronsの日次上限               |

既定モデルは`@cf/meta/llama-3.3-70b-instruct-fp8-fast`です。変更時は`llm.inputNeuronsPerMillion`と`llm.outputNeuronsPerMillion`にモデルの料金係数を明示します。`LlmProvider`を実装することで別プロバイダにも拡張できます。

LLMは `llm.provider` に `workers-ai`（省略時）または `fake`、投稿先は `provider` に `misskey`（省略時）または `fake`
を指定できます。Fakeの最小設定例は以下です。

```json
{
  "dryRun": true,
  "llm": { "provider": "fake" },
  "targets": [{ "id": "local", "provider": "fake", "enabled": false }]
}
```

Fake LLMではAIバインディング・モデル指定・料金係数の指定は不要です。Fake投稿先は `StdoutSocialProvider` を使い、
`baseUrl` と `tokenSecret` は不要です。投稿先の文字数・品質ゲートなどの共通設定は引き続き検証します。
Misskeyでは接続先とSecret名を引き続き必須とし、未知のProviderは拒否します。
通常パイプラインも設定に従ってProviderを選びますが、Fake LLMは意味検証を実装せず、品質ゲートを通過しません。
取得から投稿本文までを手軽に確認する用途には下記の単発 `preview` を使います。`preview` は設定に関わらずFake固定です。
Fake投稿先も `dryRun: true` の間は送信処理を行わず、配信を `preview` として記録します。

### 収集・配信

- RSS/KEVは900秒、NVDは1,800秒。`sources[].pollIntervalSeconds`で情報源別に上書きできます。`sources`を指定すると既定リスト全体を置き換えるので、利用する情報源をすべて記載します。
- Cronは毎分です。90秒設定の場合、90秒経過後の最初のCronで取得するため、正確な秒間隔の実行ではありません。
- 通常は3,600秒間隔・日本時間で10件/日。緊急は別枠で10件/日、全投稿間の最低間隔は300秒です。
- 悪用確認・公的な緊急情報を優先し、Criticalだけでは緊急枠にしません。投稿頻度・上限はアカウント別に設定します。
- 初回は直近24時間を対象にし、古い情報の一斉投稿を避けます。未投稿候補はイベントから72時間で期限切れになります。
- KEVの過去項目はカーソル内の基準情報として保持し、初回に全件の要約ジョブを作りません。
- 影響範囲・対策・悪用確認などの重要変更は新しい改訂を作ります。取得時刻やLLMの言い換えだけでは再投稿しません。

RSSの保持件数には上限があるため、長期停止中にフィードから消えた記事の完全な取り戻しは保証しません。NVDはページ取得をD1のカーソルから再開します。

NVDは通常50件ずつ取得し、応答が1MBを超えた場合は件数を半減し、同じ検索期間・開始位置を継続ジョブで再取得します。
縮小した件数は同じ検索期間の継続カーソルへ保存し、全ページの取得が終わるまで期間を進めません。
1件でも1MBを超える場合は、項目を飛ばさず `resource_limit: response too large` で収集を保留します。
サイズ超過で既に保留されたジョブは、修正版の反映後に `list sources` の `active_job` を確認し、
`show jobs JOB_ID` で状態・エラーを確認してから `retry-job JOB_ID` を実行すると、保存済みカーソルから再開できます。

### 自己監視

定期実行の最後に、送信停止・送信待ちの滞留・投稿先の停止・緊急の解析の滞留・収集の停止・AI予算の枯渇・結果不明の配信を
点検し、該当があればDiscordまたはSlackのWebhookへ1通にまとめて通知します。Webhook URLはSecretに登録し、
設定には `monitoring.webhookSecret` でSecret名だけを書きます。Secretが未登録なら何も送りません。

```sh
pnpm wrangler secret put MONITOR_WEBHOOK_URL
```

```json
{
  "monitoring": { "webhookSecret": "MONITOR_WEBHOOK_URL", "format": "discord" }
}
```

しきい値（既定は緊急の送信停止30分、通常の送信停止6時間、滞留100件、緊急の解析30分、収集は取得間隔の6倍と3時間の長いほう、
再通知24時間）は `monitoring` の各項目で変更できます。項目は[`bot.config.example.jsonc`](bot.config.example.jsonc)を、
条件・通知の回数・本文の制限は[自己監視とWebhook通知](docs/specs/monitoring.md)を参照してください。
`dryRun: true` の間は配信に関する条件を点検しません。Webhookの失敗は警告ログに残し、定期実行は止めません。

### 正確性とunsafe版

`qualityGate.enabled: true`では概要・影響の根拠が揃った投稿だけを許可します。対策が原文にない場合は「対策:
未確認」と表示して投稿します。`false`では同じ収集情報から、不足欄を「未確認」と明記した投稿も許可します。

どちらも原文にない引用・数値・バージョン、出典の矛盾、不正な構造の出力は保留します。LLMには外部操作やSecretsを与えず、取得本文を非信頼データとして渡します。別の呼び出しによる照合も行いますが、生成AIによる正確性の完全保証ではありません。導入時には実際の要約品質を確認してください。

更新投稿の過去参照はSNSアダプタが組み立てます。Misskeyは引用Renoteを使い、対象削除など明確な引用拒否が返ればURL参照へ切り替えます。HTTPタイムアウトや5xxでは、受理された可能性があるためURL形式で再送しません。

## 管理CLI

### ローカルで1件をプレビュー

```sh
pnpm run cli -- preview --source jvn
pnpm run cli -- preview --source jvn --item ITEM_ID --key CVE-2026-1111
```

設定済み情報源を1回収集し、先頭1件（`--item` 指定時はIDが一致する項目）について、記事取得→Fake要約→
根拠検証→投稿プレビューを実行します。RSSは記事本文も取得するため、HTTPリクエストは複数回になる場合があります。
複数CVEを含む記事では正規化後の先頭キーを使用し、`--key` で変更できます。
`--config path` で設定ファイルを指定できます。

`FakeLlmProvider` は本文を引用付きで抜粋し、`StdoutSocialProvider` が投稿本文を含む診断結果をJSONで出力します。
管理API認証・Cloudflare・D1・Queues・SNSトークンは不要で、実SNS投稿や永続状態の更新は行いません。
情報源の取得にはネットワーク接続が必要です。ページ巡回は行わず、KEV・NVDの対象期間は設定の `initialLookbackSeconds`
に従います。対象がなければ非ゼロ終了します。

出力の `mode: "fake"` と `semanticVerification: "not_performed"` が示すとおり、実際のAI要約や意味的な裏付け検証は
未実施です。`validation` は既存の引用・数値・複数CVEの根拠照合の結果で、不合格なら診断結果とともに非ゼロ終了します。
日付・予算・配信間隔など本番の投稿可否は判定せず、文字数上限はstdout用の3000文字です。

### 管理APIの操作

```sh
export SECURITY_BOT_URL=https://security-bot.your-subdomain.workers.dev
export SECURITY_BOT_ADMIN_TOKEN='your-admin-token'

pnpm run cli -- config validate
pnpm run cli -- config show
pnpm run cli -- status
pnpm run cli -- list sources
pnpm run cli -- list jobs --state held
pnpm run cli -- list deliveries --state unknown
pnpm run cli -- list revisions
pnpm exec tsx src/cli.ts list summaries
pnpm run cli -- show jobs JOB_ID
pnpm run cli -- show deliveries DELIVERY_ID
pnpm run cli -- show revisions REVISION_ID
pnpm run cli -- show summaries REVISION_ID
pnpm run cli -- generate-summary REVISION_ID
pnpm run cli -- dry-run REVISION_ID
pnpm run cli -- pause main
pnpm run cli -- resume main
pnpm run cli -- retry-job JOB_ID
```

`list summaries` は保存済み要約を保存日時が新しい順に直近50件返します。
各項目には `revisionId`、`key`（CVE等の脅威キー）、`evidenceHash`、`status: "generated"`、
`summary`（本文・引用根拠）、`validation`（品質検証結果）、`createdAt`（保存日時、Unixミリ秒）が含まれます。
検証不合格の要約も含むため、`validation.valid` を確認してください。
未生成の改訂と、改訂の根拠が更新されてハッシュが一致しなくなった要約は除外します。該当がなければ `[]` を返します。
管理APIでは認証付きの `GET /admin/summaries` で同じ一覧を取得できます。新規の推論・投稿は行いません。

`show revisions REVISION_ID` は収集した記事本文や出典、`show summaries REVISION_ID` は保存済みの構造化要約と
引用根拠・品質検証結果を表示します。不合格の生成結果も確認できます。要約が未生成なら `status: "not_generated"` と
`summary: null` を返し、改訂そのものが存在しない場合は404になります。

`generate-summary REVISION_ID`
は保存済み根拠を使って現在の設定で新しく生成し、要約と引用検証・意味検証の結果を返す診断操作です。
実LLMでは生成に加え、引用検証を通過した場合に意味検証も呼び出すため、最大2回の推論と利用量が発生し、既存の日次予算と並列数制限が適用されます。
Fakeの場合は本文抜粋とFakeを示す不合格結果を返し、実AIによる意味検証は行いません。
`validation.valid`
を確認してください。HTTP成功でも生成品質の合格を意味せず、生成中に根拠が更新された結果も不合格になります。
`--save`を省略すると診断のみで、保存済み要約は上書きしません。返却される`saved`は`false`です。
結果を残す場合は `pnpm exec tsx src/cli.ts generate-summary REVISION_ID > result.json` のように保存できます。

再生成した要約を保存して`list summaries`へ反映する場合は、`--save`を指定します。

```sh
pnpm cli generate-summary REVISION_ID --save
pnpm cli list summaries
```

引用検証と意味検証に合格し、保存時点でも現在改訂と根拠ハッシュが一致する場合だけ新規保存・上書きします。
保存成功時は`saved: true`、不合格・Fake・根拠更新などで保存しなかった場合は`saved: false`となり、以前の保存内容を残します。
`--save`指定時に保存できなければ、診断結果を表示してCLIは終了コード1を返します。
管理APIは`POST /admin/summaries/generate`の本文に`{"id":"REVISION_ID","save":true}`を指定します。
HTTP成功だけでは保存成功を意味しないため、`saved`と`validation`を確認してください。
この操作ではジョブ・配信の状態変更や送信を行わず、保留中の処理も自動再開しません。

`dry-run REVISION_ID` は保存済み要約を各投稿先の形式でプレビューする読み取り操作です。新規収集・推論・送信は行いません。
要約が未生成の場合は先に通常のdry-runパイプラインを動かしてください。一覧は直近50件で、詳細はIDで指定します。

要約生成では各項目の意味と引用条件を明示し、本文の概要・影響・対策の原文抜粋を優先して入力します。
JSON Modeだけで内容の正しさを保証せず、構造と引用・裏付けの検証を併用します。
参考：[Workers AI JSON Mode](https://developers.cloudflare.com/workers-ai/features/json-mode/)・
[Prompting](https://developers.cloudflare.com/workers-ai/features/prompting/)（確認日：2026-10-27）。

### 送信結果不明の復旧

SNSでの投稿とD1への記録は同一トランザクションにできません。送信開始後の応答喪失・記録失敗・処理期限切れは`unknown`として記録します。
送信開始から5分のリースが切れると、次のCronで投稿先の占有を解除し、後続の配信を通常の間隔と日次枠に従って処理します。
結果不明だった配信を解決する場合は、まずSNS上で実投稿を確認してください。

実際には投稿されていた場合:

```sh
pnpm run cli -- resolve DELIVERY_ID --post-id NOTE_ID --post-url https://your-misskey.example/notes/NOTE_ID
```

未投稿と確認して再送する場合:

```sh
pnpm run cli -- retry-delivery DELIVERY_ID --ack-duplicate-risk
```

429など明確な未受理は待機後に再試行します。認証エラーは投稿先を停止します。トークンを修正して再デプロイした後、対象アカウントを再開し、保留した配信を再処理してください。再送時も現行の根拠・品質ゲート・鮮度を再確認します。

送信失敗時には、構造化ログ`publication_failed`に配信ID・投稿先ID・改訂ID・送信結果の分類・経過時間を残します。
`diagnostics`はD1の配信・送信試行の`error`にもJSON文字列として保存され、`status`や`show deliveries ID`から確認できます。
既存のエラーは従来の文字列のままです。

| 診断項目            | 内容                                                                                                            |
| ------------------- | --------------------------------------------------------------------------------------------------------------- |
| `phase`             | `request`（送信呼び出し）/ `response`（HTTP応答）/ `response_body`（応答解析）/ `recording`（投稿成功のD1記録） |
| `reason`            | `illegal_invocation` / `timeout` / `aborted` / `dns` / `tls` / `connection` / `network` / `unknown`             |
| `exception`・`code` | 許可した例外名と既知の通信エラーコード。実行環境から取得できる場合に記録                                        |
| `status`・`apiCode` | HTTPステータスと既知のMisskeyエラーコード。未知のAPIコードは`unrecognized`                                      |

例外メッセージ・スタック・応答本文・投稿本文・認証情報は診断ログへコピーしません。
分類できない原因は`unknown`として扱い、診断情報だけで送信済み・未送信を断定しません。
送信・応答解析・D1記録の結果が不明な配信は引き続き`unknown`となり、自動再送しません。
過去の`send_result_unknown`には診断情報を遡って追加できないため、修正版を反映した後の失敗から確認できます。

ジョブはキューへ送る前にD1へ保存し、配送権と操作予算を原子的に確保します。
送信開始前に中断した配送は3分後に回収します。送信開始後は、Queueで待機中か結果不明かを問わず、保持期間と15分の猶予が過ぎるまで追加投入しません。
送信成功の記録は所有トークンで保護し、consumerが先に処理したジョブを古いsenderの応答で待機状態へ戻しません。
この修正の導入前にmigration `0005_queue_dispatch_ownership.sql` と `0006_publish_job_lookup.sql` を適用してください。

`queue.messageRetentionSeconds`（既定86400秒）は実Queueのメッセージ保持期間に合わせて設定します。
この設定自体はCloudflare側の保持期間を変更しません。既存の送信記録にも同じ待機期間を適用します。
送信開始後に応答や記録が失われた場合、未受理であってもこの期間は回復が遅れます。
Queueが`Too Many Requests`または`Storage Limit Exceeded`として明示的に拒否した場合は、所有トークンを確認して1分後に再試行します。
送信後の記録失敗や、それ以外の結果不明なエラーは短周期に再送しません。拒否・結果不明の試行も予算の概算から返却しません。
短周期の重複投入を避けながら、保持期限切れや失われた配送をCronで回収するための制約です。
繰り返し処理期限が切れたジョブは、CPU上限などを確認できるよう`held`に止めます。
Queueの保持期限とconsumerの最大実行時間は[公式の制限](https://developers.cloudflare.com/queues/platform/limits/)を参照しています（確認日：2026-10-29）。

キューへの配送は、投稿ジョブ、収集・取り込みジョブ、緊急の版の解析、Criticalの版の解析、それ以外の解析の順に行い、同じ優先度では実行可能時刻が早い順に行います。
解析の順序付けで収集・取り込みを滞らせないよう、解析は緊急・Criticalでも収集・取り込みより後に送ります。
版の優先度は配送時点の版から判定します。Queueへ送った後は順序を変えられないため、1回の配送処理（Cronと各Queueバッチの処理後）で送るジョブを最大20件に抑え、先に送られた解析の後ろで緊急の解析が待つ量を制限します。
AIの日次呼び出し数またはneuronsが上限に達すると、未生成・意味検証待ちの要約ジョブは配送前に翌UTC日（日本時間9時）までまとめて延期します。
緊急・Critical以外の解析は、`budget.priorityReservePercent`の確保分を差し引いた上限で延期を判定します。
検証済み要約から配信を作る処理は続行し、実行中・配送権の確保中・Queue待機中のジョブは一括延期の対象から外します。
残予算では個別リクエストの見積もりが収まらない場合も、従来どおり実行時の原子的な予算予約で延期します。
この優先処理もキュー操作予算の範囲内で行うため、すでに使い切った予算はデプロイで回復しません。
投稿間隔や日次枠による待機は、ジョブと配信を次の予約可能時刻まで延期します。日次枠はJST
0時に切り替わり、通常枠と緊急枠を分けて判定します。
投稿先停止中など、解除時刻が分からない場合は少なくとも5分待って再確認します。

### 古い処理待ちを対象外にする

初回の大量検知や投稿停止からの復旧で古い候補を処理対象から外す場合は、管理API認証を設定した端末で実行します。
滞留分を除外してから投稿を再開する場合は、先に鮮度の境界を設定します。

```sh
pnpm cli skip-before --hours 6
```

サーバーでの実行時点から6時間前を固定境界としてD1に保存し、対象件数を返します。これは常に直近6時間だけに制限する設定ではありません。
改訂のイベント日時（根拠の最新更新日時）と取り込み待ち記事の更新日時が境界より古ければ、未実行ジョブを`done`、未送信配信を`stale`にして、`skipped_before_cutoff`を記録します。境界と同時刻は処理対象です。
後から届いた古いQueueメッセージも処理せず終了し、再投入も抑制します。Queue内のメッセージ数が減るまでの読み取り・削除操作は発生します。
実行中ジョブは強制終了せず、処理途中と配信作成・送信予約時にも境界を確認します。すでに送信中・送信結果不明・投稿成功の配信、保存済み根拠・要約、収集カーソルと消費済み予算は変更しません。
同じ脆弱性でも境界より新しい更新は通常処理できます。境界は`status`の`eventCutoff`（Unixミリ秒）で確認できます。再実行は境界を前進させる操作であり、過去へ戻すことはできません。

## CPU計測とログ

```sh
pnpm run benchmark -- --source kev --save benchmark-data/kev.json
pnpm run benchmark -- --source jvn --save benchmark-data/jvn.rdf
pnpm run benchmark -- --source kev --file benchmark-data/kev.json
```

公式データを使ってローカルNode.jsのCPU時間を計測します。Cloudflare本番のCPU時間を再現・保証する測定ではありません。無料Workersの10ms制限に対しては、実際のInvocation
Metricsも確認してください。

開発時の参考値では、KEV約1.81MB/1,758件の解析中央値が約3.8ms、取得結果の処理と基準情報作成を含むローカルCPU時間が約14.8msでした。JVN約16.8KB/20件の解析中央値は約7.4msでした。無料プランで余裕があると断定できないため、初回はdry-runで実測してください。処理が継続的に上限を超える場合は、対象ソースを停止して間隔・処理方法・契約プランを見直します。有料契約へ自動切り替えはしません。

状態・保留理由はCLI、CPU超過などのランタイム障害はCloudflare Logs/Invocation
Metricsで確認します。ログに認証トークンやLLMへの入力全文は出しません。`retentionDays`（既定90）は完了ジョブと非現行の証拠レコードの整理期間です。改訂スナップショット・要約・投稿履歴は監査用に残すため、D1の容量も継続監視してください。
