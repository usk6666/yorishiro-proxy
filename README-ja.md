<p align="center">
  <img src="docs/images/yorishiro-proxy-logo.svg" alt="Yorishiro Proxy" width="600">
</p>

<p align="center">
  <strong>AI-First MITM プロキシツール</strong><br>
  AI エージェントのためのネットワークプロキシ — MCP を通じてトラフィックを傍受・記録・リプレイ
</p>

<p align="center">
  <a href="https://github.com/usk6666/yorishiro-proxy/actions/workflows/ci.yml"><img src="https://github.com/usk6666/yorishiro-proxy/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/usk6666/yorishiro-proxy"><img src="https://api.scorecard.dev/projects/github.com/usk6666/yorishiro-proxy/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://www.npmjs.com/package/@usk6666/yorishiro-proxy"><img src="https://img.shields.io/npm/v/@usk6666/yorishiro-proxy" alt="npm version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
</p>

<p align="center">
  <a href="README.md">English</a>
</p>

> **Beta** — yorishiro-proxy は開発中です. APIs, configuration formats, and protocol など、マイナーバージョン間でも変更される可能性があります。Non-HTTP/HTTPS プロトコル (gRPC, WebSocket, Raw TCP, SOCKS5など) も実験的な機能提供段階です。

---

Yorishiro Proxy は [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) サーバとして動作し、11 個の MCP ツールを通じて AI エージェントにプロキシ操作の完全な制御を提供します。Claude Code やその他の MCP 対応エージェントと組み合わせることで、手動の UI 操作なしに自動化されたセキュリティテストワークフローを実現します。ビジュアル確認やインタラクティブな操作のための組み込み Web UI も利用できます。

<p align="center">
  <img src="docs/images/yorishiro-proxy_webui_flows.png" alt="Web UI - Flows" width="800">
</p>

## 機能

- **トラフィック傍受・記録** -- 自動 CA 証明書管理付き MITM プロキシ
- **Resender** -- ヘッダ/ボディ/URL のオーバーライド、JSON パッチ、生 HTTP 編集によるリクエストリプレイ
- **Fuzzer** -- シーケンシャル/パラレルモードと非同期実行による自動ペイロードインジェクション
- **Macro** -- 変数抽出とテンプレート置換によるマルチステップリクエストシーケンス
- **Intercept** -- リクエスト/レスポンスをリアルタイムで保持・検査し、リリース・変更・ドロップ
- **Auto-Transform** -- マッチするトラフィックへの自動リクエスト/レスポンス変更ルール
- **Target Scope** -- 到達可能なホストを制限する 2 層セキュリティ境界（Policy + Agent）
- **マルチプロトコル** -- HTTP/1.x, HTTPS (MITM), HTTP/2 (h2c/h2), gRPC, WebSocket, Raw TCP, SOCKS5
- **マルチリスナ** -- 異なるポートで複数のプロキシリスナを同時実行
- **mTLS クライアント証明書** -- ホスト単位のクライアント証明書による相互 TLS 認証
- **TLS 検証制御** -- ホスト単位の TLS 検証設定とカスタム CA 指定
- **フロータイミング** -- フェーズ別タイミング記録（DNS、接続、TLS ハンドシェイク、リクエスト、レスポンス）
- **フローエクスポート/インポート** -- JSONL、HAR 1.2、cURL エクスポート形式
- **SOCKS5 リスナ** -- proxychains 連携のための SOCKS5 プロキシ（オプションのユーザ名/パスワード認証付き）
- **上流プロキシ** -- HTTP または SOCKS5 プロキシ経由のチェーン接続
- **Streamable HTTP MCP** -- Bearer トークン認証によるマルチエージェント共有アクセス
- **Comparer** -- 2 フロー間の構造化 diff（ステータスコード、ヘッダ、ボディ長、タイミング、JSON キーレベル diff）
- **AI Safety** -- SafetyFilter の Input Filter が破壊的ペイロード（DROP TABLE、rm -rf 等）をブロック。Output Filter がレスポンス内の PII（クレジットカード番号、メールアドレス、電話番号等）を AI エージェントへの返却前にマスク（生データは Flow Store に保存）。レート制限（グローバル/ホスト別 RPS）と診断バジェット（リクエスト数/時間制限）による 2 層 Policy+Agent アーキテクチャ
- **プラグインシステム** -- [Starlark](https://github.com/google/starlark-go) スクリプトでプロキシのリクエスト/レスポンスパイプラインを拡張
- **Web UI** -- ビジュアル確認とインタラクティブテストのための組み込み React/Vite ダッシュボード

## クイックスタート

### 1. バイナリの取得

[GitHub Releases](https://github.com/usk6666/yorishiro-proxy/releases) ページからビルド済みバイナリをダウンロードするか、ソースからビルド:

```bash
git clone https://github.com/usk6666/yorishiro-proxy.git
cd yorishiro-proxy
make build    # bin/yorishiro-proxy に出力
```

#### リリースのバイナリを検証する

v0.25.0 以降は、GitHub Release の全バイナリと `checksums.txt` に、リリースのワークフローが build provenance attestation（ビルドの出所の証明）を付けます。[GitHub CLI](https://cli.github.com/) で、手元のファイルがこのリポジトリのリリースワークフローで作られたものかを確かめられます:

```bash
gh attestation verify yorishiro-proxy-v0.25.0-linux-amd64 \
  --repo usk6666/yorishiro-proxy \
  --signer-workflow usk6666/yorishiro-proxy/.github/workflows/release.yml
```

`--source-ref refs/tags/v0.25.0` を足すと、そのタグから作られたことも条件にできます。`checksums.txt` だけで分かるのは、ダウンロードの破損までです。リリースのバイナリを差し替えられる人は、チェックサムも差し替えられます。

npm の OS 別パッケージにも同じバイナリが入っているので、中のバイナリ（`bin/yorishiro-proxy`、Windows では `bin/yorishiro-proxy.exe`）も同じコマンドで検証できます。npm の provenance はこれとは別のもので、バイナリではなく公開されたパッケージを対象にします。プロジェクトに入れたパッケージの分は `npm audit signatures` で検証できます。`yorishiro-proxy upgrade` は `checksums.txt` と照合するだけで、attestation は確かめません。

### 2. MCP の設定

`install` サブコマンドで MCP 連携を簡単にセットアップできます:

```bash
# 現在のプロジェクト用に設定（.mcp.json を生成）
yorishiro-proxy install mcp

# ユーザレベルで設定（~/.claude/settings.json）
yorishiro-proxy install mcp --user-scope
```

Claude Code などの MCP クライアントに最適な設定（stdio MCP トランスポート有効、ログ出力をファイルにリダイレクト）が自動生成されます。

CA 証明書は初回実行時に自動生成され、`~/.yorishiro-proxy/ca/` に保存されます。

### 3. サーバの単独起動

サーバを直接起動することもできます。デフォルトではランダムなループバックポートで HTTP MCP サーバが起動し、接続情報が `~/.yorishiro-proxy/server.json` に書き込まれます:

```bash
# デフォルト設定で起動
yorishiro-proxy server

# 固定ポートでブラウザ自動オープン
yorishiro-proxy server -mcp-http-addr 127.0.0.1:3000 -open-browser
```

起動時にログに Web UI の URL が出力されます:

```
WebUI available url=http://127.0.0.1:3000/
```

認証トークンは `~/.yorishiro-proxy/server.json` に書き込まれ、デバッグログレベル（`-log-level debug`）では URL に含まれた形でも出力されます。

平文の HTTP MCP はループバックにしか bind できません。別のホストから MCP に接続するには、HTTPS の口を足します（TLS 1.3、証明書は運用者が用意、Bearer token は引き続き必須、`-mcp-tools` も同じように効きます）:

```bash
export YP_MCP_HTTP_TOKEN="$(openssl rand -hex 32)"
yorishiro-proxy server -mcp-https-addr 0.0.0.0:8443 \
  -mcp-https-cert /etc/yp/mcp.crt -mcp-https-key /etc/yp/mcp.key
```

環境変数は `YP_MCP_HTTPS_ADDR`・`YP_MCP_HTTPS_CERT`・`YP_MCP_HTTPS_KEY` です。`-no-http-mcp` を付けると HTTPS の口だけで動きます。このときは `server.json` が書かれないため、`-mcp-http-token` を明示してください。token は `-mcp-http-token` ではなく `YP_MCP_HTTP_TOKEN` で渡してください（コマンドライン引数はプロセス一覧から他のローカルユーザーにも読めます）。値は 32 文字以上のランダムな文字列にしてください（短いと起動時に警告が出ます）。詳しくは `yorishiro-proxy docs getting-started` を参照してください。

CLI から HTTPS の口のツールを呼ぶときは、`https://` の接続先と、証明書に署名した CA の PEM ファイルを渡します（token は `YP_CLIENT_TOKEN` で渡します。https では server.json を読みません。CA は `YP_CLIENT_CA` でも指定できますが、`host:port` / `http://` の接続先（server.json の自動検出を含む）では拒否されるため、シェルで全体に export せず、`https://` の `YP_CLIENT_ADDR` と組で設定してください。指定しなければシステムの CA で検証し、検証を飛ばすオプションはありません）:

```bash
yorishiro-proxy client query resource=status \
  -server-addr https://mcp.example.internal:8443 -server-ca /etc/yp/mcp-ca.crt
```

### 4. 最初のキャプチャ

MCP サーバが起動したら、AI エージェントからトラフィックキャプチャを開始できます:

```
1. プロキシを起動        -> proxy_start で listen_addr "127.0.0.1:8080"
2. HTTP_PROXY を設定     -> 対象アプリケーションをプロキシに向ける
3. CA 証明書をインストール -> query ca_cert で証明書パスを取得
4. トラフィックを発生     -> query flows でキャプチャされたフローを確認
5. 検査・リプレイ        -> resend で変更を加えてリプレイ
```

## MCP ツール

すべてのプロキシ操作は型付き MCP ツールとして公開されます:

| ツール | 用途 |
|--------|------|
| `proxy_start` | キャプチャスコープ、TLS パススルー、インターセプトルール、Auto-Transform、TCP フォワーディング、プロトコル設定付きでプロキシリスナを起動 |
| `proxy_stop` | 1 つまたはすべてのリスナのグレースフルシャットダウン |
| `configure` | ランタイム設定変更（上流プロキシ、キャプチャスコープ、TLS パススルー、インターセプトルール、Auto-Transform、接続制限） |
| `query` | 統合情報取得: フロー、フロー詳細、メッセージ、プロキシステータス、設定、CA 証明書、インターセプトキュー、マクロ、Fuzz ジョブ/結果。Protocol family フィルタ（`http`/`ws`/`grpc`/`grpc-web`/`sse`/`raw`/`tls-handshake`）に対応 |
| `resend_http` / `resend_ws` / `resend_grpc` / `resend_raw` | 記録されたフローをプロトコル型付きスキーマ（HTTPMessage / WSMessage / GRPC{Start,Data,End}Message / RawMessage）でリプレイ。ヘッダ/ボディ/URL のオーバーライド、JSON パッチ、生バイトパッチ、ドライランに対応 |
| `fuzz_http` / `fuzz_ws` / `fuzz_grpc` / `fuzz_raw` | ポジション駆動のペイロード Fuzz。バリアントごとに Safety ゲートを適用 |
| `macro` | 変数抽出、ガード、フック付きのマルチステップマクロワークフローを定義・実行 |
| `intercept` | インターセプトされたリクエストに対してリリース、変更して転送、またはドロップ |
| `manage` | フローデータの管理（削除/エクスポート/インポート）と CA 証明書の再生成 |
| `security` | Target Scope ルール、レート制限、診断バジェットの設定（Policy Layer + Agent Layer） |
| `plugin_introspect` | ロード済み Starlark プラグインと、その `(protocol, event, phase)` フック登録の読み取り専用一覧 |
| `grpc_schema` | gRPC ペイロードのデコード/エンコードに使う protobuf descriptor set の登録・一覧・解除・クリア |
| `docs` | 全ツールのセルフサービス・リファレンス: トピック一覧、全文、または見出し単位の 1 セクション |

## Web UI

組み込み Web UI は HTTP MCP アドレスで提供されます（デフォルトで有効）。

| ページ | 説明 |
|--------|------|
| **Flows** | プロトコル、メソッド、ステータスコード、URL パターンによるフィルタリング付きフロー一覧 |
| **Dashboard** | リアルタイムトラフィックサマリー付きフロー統計概要 |
| **Intercept** | インライン編集付きリアルタイムリクエスト/レスポンスインターセプト |
| **Resender** | オーバーライド、JSON パッチ、生 HTTP 編集、ドライランプレビュー付きリクエストリプレイ |
| **Fuzz** | ペイロードセットと結果分析付きの Fuzz キャンペーン作成・管理 |
| **Macros** | 変数抽出付きマルチステップリクエストワークフロー |
| **Security** | URL テスト付き Target Scope 設定（Policy + Agent Layer） |
| **Settings** | プロキシ制御、TLS パススルー、Auto-Transform ルール、CA 管理など |

Web UI は Streamable HTTP MCP でバックエンドと通信します — AI エージェントと同じプロトコルです。

## 対応プロトコル

| プロトコル | 検出方式 | 備考 |
|-----------|---------|------|
| HTTP/1.x | 自動 | フォワードプロキシモード |
| HTTPS | CONNECT | 動的証明書発行による MITM |
| HTTP/2 | h2c / ALPN | クリアテキスト・TLS 両対応、ストリーム単位のフロー表示 |
| gRPC | HTTP/2 content-type | サービス/メソッド抽出、ストリーミング対応、構造化メタデータ表示 |
| WebSocket | HTTP Upgrade | メッセージ単位の記録・表示 |
| Raw TCP | フォールバック | 認識されないプロトコルをキャプチャ、TCP フォワーディングマッピング対応 |

## CLI

yorishiro-proxy は以下のサブコマンドを提供します:

| サブコマンド | 説明 |
|------------|------|
| `server` | プロキシサーバを起動（サブコマンド省略時のデフォルト） |
| `client` | 実行中のサーバに対して CLI で MCP ツールを呼び出し |
| `docs` | 組み込みのツールドキュメントを表示（オフライン動作。サーバ起動不要） |
| `install` | コンポーネントのインストール・設定（MCP, CA, Playwright） |
| `upgrade` | GitHub Releases からアップデートを確認・インストール |
| `version` | バージョン情報を表示 |
| `help` | トップレベルの使い方を表示（`-h` と同じ） |

サブコマンドを付けずにフラグだけを渡すとサーバが起動します（`yorishiro-proxy -db pentest-2026`）。それ以外の場合、最初の単語は上記いずれかのサブコマンドでなければなりません。未知のサブコマンド（例: `serevr` のようなタイプミス）はサーバを黙って起動せず、エラーになります。サーバはフラグしか受け付けないため、真偽値はフラグに連結して渡してください（`-insecure false` ではなく `-insecure=false`）。

`client` サブコマンドは実行中のサーバに接続し、`key=value` パラメータで MCP ツールを呼び出します。スクリプティングやアドホックなペンテストワークフローに便利です:

```bash
yorishiro-proxy client query resource=status
yorishiro-proxy client proxy_start listen_addr=127.0.0.1:8080
yorishiro-proxy client query resource=flows limit=10
```

`docs` サブコマンドは MCP の `docs` ツールと同じリファレンスをバイナリから直接出力します。サーバもネットワークも不要です:

```bash
yorishiro-proxy docs                  # トピック一覧
yorishiro-proxy docs macro            # macro ツールのリファレンス全文
yorishiro-proxy docs macro --section "Variable substitution syntax"
```

全サブコマンドのフラグ（サーバフラグ、クライアントの接続オプション）と環境変数の一覧は、フラグ定義から生成した [`docs/help/cli.md`](docs/help/cli.md) にあります。同じ内容は `yorishiro-proxy docs cli` でも表示できます。

## アーキテクチャ

```
Layer 4 TCP リスナ
  → プロトコル検出 (peek bytes / ALPN)
    → コネクションスタック (TCP → TLS → HTTP/1 | HTTP/2 → WS | gRPC | gRPC-Web | SSE | Raw)
      → Pipeline (HostScope → HTTPScope → Safety → PluginPre → Intercept → Transform → PluginPost → Record [→ UpgradeStep])
        → フロー記録 (L7 Message + L4 Envelope.Raw)
          → MCP ツール (傍受 / リプレイ / 検索 / Plugin Introspect)
```

- Layer 4 (TCP) でコネクションを受け取り、コネクションごとに `Layer` スタックを構築
- 外部プロキシライブラリ不使用 — Go 標準ライブラリベースで構築
- MCP-first: すべての操作は MCP ツールとして排他的に公開
- React/Vite で構築された組み込み Web UI を Streamable HTTP 経由で提供

設計の根拠とデータモデルは [RFC-001 Envelope + Layered Connection Model](docs/rfc/envelope.md) を参照してください。

## ドキュメント

ドキュメントはこのリポジトリにあります。目次の [`docs/README.md`](docs/README.md) から読んでください。ヘルプのトピックはバイナリにも入っているので、`yorishiro-proxy docs` で一覧を、`yorishiro-proxy docs <topic>` で各トピックを、サーバを起動せずに読めます。エージェントは同じトピックを MCP の `docs` ツールで読みます。

## コントリビューション

コントリビューションを歓迎します！変更を加える前に、まず Issue を開いて議論してください。

### 開発用の hook

clone ごとに一度 `make install-hooks` を実行してください。共有の git ディレクトリに pre-commit hook が入り、その clone のすべての worktree で動きます。hook は次の 2 つを検査します。

- **gitleaks**: stage された差分を調べ、認証情報らしきものを加える commit を止めます。
- **gofmt**: stage された `.go` ファイルの、stage された中身（作業ツリーではありません）を調べ、gofmt で整形されていなければ commit を止めます。メッセージにファイル名と直し方のコマンドが出ます。PATH に `go` がなければ、警告を出してこの検査を飛ばします。CI の `lint` ジョブが同じ検査をします。

`git commit --no-verify` は両方の検査を飛ばします。使ってよいのは次の場合だけです。

- gitleaks をダウンロード・インストールできないとき（オフラインなど）。CI の `secrets-scan` ジョブが PR を検査します。
- 手元の Go の gofmt が、あるファイルについて CI の Go（1.25）と食い違うとき。先に Go 1.25 の gofmt でそのファイルを確かめてください。

gitleaks の誤検知には使わず、その行に `gitleaks:allow` のコメントを付けてください。整形していないコードを commit するためにも使わないでください。

## ライセンス

Apache License, Version 2.0 の下でライセンスされています。全文は [LICENSE](LICENSE) を参照してください。

バイナリには、第三者の Go モジュールと npm パッケージも含まれています。v0.25.0 より後のリリースでは、そのライセンスを `THIRD_PARTY_LICENSES.txt` として GitHub Release に添付し、npm の OS 別パッケージにも同梱しています。
