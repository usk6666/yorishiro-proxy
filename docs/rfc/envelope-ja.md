# RFC-001: Envelope + Layered Connection Model (日本語版)

**Status:** Accepted
**Authors:** usk6666, Claude
**Created:** 2026-04-12
**Accepted:** 2026-04-12
**Supersedes:** `docs/architecture-rewrite.md` (M36–M44)
**Companion docs:**
- `docs/rfc/envelope.md` — 英語原文 (これが正)
- `docs/rfc/envelope-implementation.md` — 実装戦略、ファイルコピー表、疑似コード friction 一覧、設計根拠の相互参照

> **Note:** この文書は `docs/rfc/envelope.md` (英語) の日本語訳です。原文との齟齬が生じた場合、英語版が正とします。

## TL;DR

HTTP に偏った単一の `Exchange` 構造体と、平坦な `Codec` 抽象を廃止し、以下に置き換える:

1. **`Envelope` + 型付き `Message` interface** — identity / raw bytes / 型付き payload を持つ最小限の protocol-agnostic な外枠。各プロトコルは自分の `Message` 実装を定義する (HTTPMessage, WSMessage, GRPCMessage, RawMessage, SSEMessage, TLSHandshakeMessage)
2. **`Layer` + `Channel` stack** — 接続を明示的な layer の積み重ねとして表現する (TCP → TLS → HTTP/1 または HTTP/2 → WebSocket/gRPC/SSE)。各 layer は 1 つ以上の `Channel` を yield する。Pipeline は接続ではなく `Channel` 上で動く
3. **Pipeline は型によって protocol-agnostic なまま残る** — Step は「Envelope-only」(identity/raw/context のみ使用) か「Message-typed」(`env.Message` で type-switch) のどちらか。Intercept/Transform/Safety の rule engine はプロトコルごとに split する

これによりデータモデルから HTTP bias を取り除き、HTTP request smuggling 診断 (raw-over-TLS) を実現可能にし、HTTP/2 多重化と gRPC/WebSocket のラッピングを構造的に正直な形にし、既存の M36–M39 実装の **約 70% をそのまま流用** できる。

---

## 1. 動機

### 1.1 `Exchange` における HTTP bias

現在の `exchange.Exchange` 構造体 (`internal/exchange/exchange.go` 定義) には以下の L7 フィールドが含まれる:

```go
Method   string       // HTTP verb
URL      *url.URL     // HTTP target
Status   int          // HTTP status code
Headers  []KeyValue   // HTTP 形式のヘッダ KV
Trailers []KeyValue   // HTTP/gRPC trailers
Body     []byte       // 非構造化 byte 列
```

これらは HTTP にとっては自然だが、他のプロトコルにとっては概念的に誤りである:

| フィールド | WebSocket | gRPC message | TCP | SSE |
|-------|-----------|--------------|-----|-----|
| `Method` | 該当概念なし | `/service/method` は path であり verb ではない | なし | なし |
| `URL` | 初回 Upgrade 時のみ | `service+method` のほうが近い | なし | URL + event 名 |
| `Status` | close code (4xx/5xx ではない) | `grpc-status` (HTTP status と別物) | なし | なし |
| `Headers` | フレームレベルのヘッダなし (`Opcode` のみ) | trailers は HTTP/2 layer の責務で gRPC message のものではない | なし | event フィールド |
| `Body` | 型付き (text vs binary) | length-prefixed な単一 message | raw chunk | 構造化イベント |

HTTP 以外のすべてのプロトコルは、多くのフィールドを空のまま放置するか `Metadata map[string]any` にデータを押し込むかのどちらかになっている。これは **型システム上の嘘** である: `Exchange` 構造体は protocol-agnostic を謳いながら、実態は「optional フィールド付きの HTTP」でしかない。

### 1.2 Pipeline Step における HTTP bias

`internal/pipeline/` の Step 実装もこの bias を受け継いでいる:

- `ScopeStep.Process` は `ex.URL` でマッチ判定する → 非 HTTP プロトコルでは絶対にマッチしない
- `InterceptStep.MatchRequestRules(ex.Method, ex.URL, ex.Headers)` → HTTP シグネチャ
- `TransformStep` は `rules.Pipeline.TransformRequest(Method, URL, Headers, Body)` に委譲する → HTTP シグネチャ
- `SafetyStep` は header+body をチェックする → header のないプロトコルでは no-op

結果: **Pipeline は全プロトコルで「動いている」が、非 HTTP に対しては事実上何もしない**。L4-capable 原則は README に書かれているがコードには存在しない。

### 1.3 `Codec` における Layer の融合

現行の `Codec` interface は「1 接続 = 1 Codec = 1 プロトコル」を前提としている。これが以下で破綻する:

- **HTTP request smuggling 診断** — ユーザーは TLS 終端された接続に対して HTTP パーサを介さずに任意の bytes を書きたい。現在は HTTP/1.x Codec を強制せずに TLS 済みチャネルを取得する手段がない
- **HTTP/2 多重化** — 現行設計では「多重化は Codec 内部で吸収する」としている。1 つの Codec インスタンスが内部で N 本の並行 stream を管理しつつ、単一の `Next()/Send()` 表面を露出することを要求する、構造的なミスマッチ
- **WebSocket Upgrade** — 現行計画では「Codec が内部的に parser を切り替える」。下層の byte 列は同じだが、抽象化が遷移を隠し、buffered-reader の引き継ぎが暗黙になる
- **gRPC over HTTP/2** — gRPC は本質的に「1 本の HTTP/2 stream を wrap するもの」。HTTP/2 と兄弟の `Codec` として並べるのはカテゴリーエラー
- **TLS メタデータの観察** — SNI / ALPN / peer cert / fingerprint は TLS 層の概念だが、現在は `Connector` と `DialOpts` に埋もれていて first-class な surface がない

### 1.4 MITM 診断ツールが本当に必要としているもの

第一原理に戻って考えると、プロトコルに関係なく MITM 観察が本質的に共有すべきものは極めて少ない:

1. **Identity** — stream/flow/sequence/direction。メッセージを時系列で位置付けるため
2. **Wire fidelity** — 観測された raw bytes を正確に保持
3. **Provenance** — どのプロトコル層がこの message を生成したか
4. **Recording hook** — すべてを永続化する統一的な経路
5. **Mutation trace** — variant recording 用の before/after snapshot

**共有すべきものはこれだけ**。それ以外 (Method, URL, Status, Headers, Opcode, grpc-status, CloseCode, SSE イベントフィールド) はすべてプロトコル固有であり、プロトコル固有の型に属すべきである。

---

## 2. Non-Goals

この RFC では以下は **扱わない**:

1. **HTTP/2 flow-control × Pipeline latency** — Intercept step が AI 応答待ちで数分ブロックしている間、HTTP/2 の connection-level WINDOW が埋まる問題。Open Question #1 (§9.1) として追跡
2. **gRPC message granularity** — headers/messages/trailers が別々の Envelope になるか 1 RPC = 1 Envelope になるか。Open Question #2 (§9.2) として追跡
3. **Upstream HTTP/2 connection pooling** — coalesced-connection の扱い、idle timeout、max streams per connection。§9.1 決着後の別設計書に委ねる
4. **MCP tool API 再設計** — protocol ごとに `resend_*` tool が split されるのは自然な帰結として記載するが、tool surface の再設計は別 deliverable

これらはすべて重要だが、データモデルと layer 構造からは直交している。

---

## 3. 主要概念

### 3.1 Envelope

外側の container。protocol-agnostic。identity、raw bytes、provenance、cross-layer context、型付き Message を保持する。

```go
package envelope

type Envelope struct {
    // --- Identity (全プロトコル共有) ---
    StreamID  string     // 接続/RPC レベルのグループ化
    FlowID    string     // 個別 message の unique id
    Sequence  int        // stream 内の順序 (0-origin)
    Direction Direction  // Send (client→server) | Receive (server→client)

    // --- Provenance ---
    Protocol Protocol    // どの layer がこの envelope を生成したか

    // --- Wire fidelity (Pipeline にとって read-only のビュー; authoritative な bytes) ---
    Raw []byte

    // --- プロトコル固有の構造化ビュー ---
    Message Message      // interface; Protocol によって型付けされる

    // --- 任意の Step がアクセスできる接続スコープの context ---
    Context EnvelopeContext

    // --- layer 内部の状態; Pipeline は type-assert してはならない ---
    Opaque any
}

type EnvelopeContext struct {
    ConnID     string        // client TCP 接続ごとに一意
    ClientAddr net.Addr      // 元の client アドレス
    TargetHost string        // CONNECT 先または SOCKS5 target
    TLS        *TLSSnapshot  // TLS layer が stack にあれば non-nil
    ReceivedAt time.Time     // Next() 時の wall-clock
}

type TLSSnapshot struct {
    SNI               string
    ALPN              string
    PeerCertificate   *x509.Certificate
    ClientFingerprint string // client ClientHello の JA3 または JA4 ハッシュ
    Version           uint16
    CipherSuite       uint16
}
```

**設計ルール:** `Envelope` (`Message` ではなく) の任意のフィールドは、raw TCP を含む *すべての* プロトコルにとって意味を持たねばならない。HTTP 形状のフィールドは `Envelope` ではなく `HTTPMessage` に属する。

### 3.2 Message

プロトコル固有の payload 型。最小限の interface を実装することで、`Envelope.Clone()` と汎用 Step コードが統一的に動作する。

```go
type Message interface {
    // Protocol はプロトコル識別子を返す。Envelope.Protocol と一致する必要がある
    Protocol() Protocol

    // CloneMessage は variant snapshot 用の deep copy を返す
    CloneMessage() Message
}
```

#### 3.2.1 HTTPMessage

1 つの HTTP リクエストまたはレスポンスを表す。HTTP/1.x と HTTP/2 の両方の layer で使用する。

```go
type HTTPMessage struct {
    // Request 側フィールド (Envelope.Direction == Send のとき有効)
    Method    string
    Scheme    string   // "http" | "https"
    Authority string   // Host ヘッダまたは :authority
    Path      string
    RawQuery  string

    // Response 側フィールド (Envelope.Direction == Receive のとき有効)
    Status       int
    StatusReason string  // "OK", "Not Found" (HTTP/1.x wire fidelity 用)

    // 双方向
    Headers    []KeyValue  // 順序保持・ケース保持
    Trailers   []KeyValue
    Body       []byte
    BodyBuffer *bodybuf.BodyBuffer // ディスク spill された body (Body == nil)
    BodyStream *BodyStream         // 読みながら転送される body (Body == nil, BodyBuffer == nil)
}
```

**注:** HTTP/2 と HTTP/1.x がこの型を共有する。wire 固有の表現との変換は下位の layer の責務。`HTTPMessage` は両者にとって *自然な* 形。

**HTTP body streaming (USK-1409 / USK-1414 / USK-1401):** body は **buffered** (`Body` / `BodyBuffer`: 全体を読んでから Envelope を出す) か **streamed** (`BodyStream`: ヘッダ部の直後に Envelope を出し、消費側が転送しながら body を読む) のいずれか。`BodyStream` は `io.Reader` の素通しフィールドではなく、`internal/envelope/bodystream.go` の具象の one-shot 型 (`Observe` / `OnComplete` / `BodyResult` / 冪等な `Close`) である。HTTP/1.x と HTTP/2 はリクエスト・レスポンスの両方向で、何かが body 全体を必要とする場合 (Intercept 一致、`replace_body` 一致、リクエストの Safety body-target ルール、plugin の http hook は `BufferUpTo`) を除いて stream する。HTTP/2 では受信した DATA フレーム 1 つを DATA 1 つとして転送し (再チャンクしない)、上流の RST_STREAM はそれまでの DATA を届けた後に同じコードでクライアントへ伝わる。buffered のレスポンスが END_STREAM 前に切れた場合 (RST_STREAM・接続断) は、クライアントへは何も送らずリセットだけを伝え、途中までの body を `AnomalyTruncatedBody` 付きで記録して Stream を `error` にする (USK-1424)。HTTP/2 上の gRPC-Web (常に buffered) もクライアントへはリセットだけを送るが、リセットのコードは常に CANCEL、gRPC-Web の Flow に切断の anomaly は付かず、Stream は `complete` と記録される (既知の差)。詳細・状態遷移・記録は英語版 [RFC-001 §3.2.1 "HTTP body streaming"](envelope.md) を正とする。

#### 3.2.2 WSMessage

1 つの WebSocket フレームを表す。message 単位ではなくフレーム単位 — 制御フレーム (Ping/Pong/Close) はそれぞれ独自の Envelope として surface される。

```go
type WSOpcode uint8

const (
    WSContinuation WSOpcode = 0x0
    WSText         WSOpcode = 0x1
    WSBinary       WSOpcode = 0x2
    WSClose        WSOpcode = 0x8
    WSPing         WSOpcode = 0x9
    WSPong         WSOpcode = 0xA
)

type WSMessage struct {
    Opcode  WSOpcode
    Fin     bool
    Masked  bool
    Mask    [4]byte
    Payload []byte

    // Close フレームのみ
    CloseCode   uint16
    CloseReason string

    // Per-message-deflate (RFC 7692)
    Compressed bool
}
```

#### 3.2.3 gRPC Messages

gRPC RPC は単一の Channel 上で **3 つの event 型のストリーム**として surface する。各 event 型は独自の Message 実装を持つ。メタデータと trailers も専用型を持ち、HTTPMessage は gRPC には **流用しない**。決定と根拠は §9.2 を参照。

```go
// GRPCStartMessage は gRPC metadata (HEADERS フレーム) を持つ。request 側・response
// 側それぞれの開始時に 1 回ずつ発火する。
type GRPCStartMessage struct {
    // request 側では :path から導出; response 側では mirror
    Service string
    Method  string

    // gRPC metadata — custom + reserved。HTTP/2 pseudo-header (:method,
    // :path, :status, ...) は含まない (transport 層の所管、Envelope.Context 経由で
    // 必要なら観察できる)
    Metadata []KeyValue

    // 便宜のための parsed metadata。wire コピーは Metadata にも残る (wire fidelity)
    Timeout        time.Duration // grpc-timeout parsed (0 = 未設定)
    ContentType    string        // application/grpc[+proto|+json|...]
    Encoding       string        // grpc-encoding (identity, gzip, deflate, ...)
    AcceptEncoding []string      // grpc-accept-encoding
}

// GRPCDataMessage は 1 つの length-prefixed gRPC message (LPM) を持つ。LPM 境界は
// HTTP/2 DATA フレーム境界とは独立に reassembly される。
type GRPCDataMessage struct {
    // 関連する GRPCStartMessage からの denormalization (read-only)
    Service string
    Method  string

    // wire-level フィールド (5-byte LPM prefix 由来)
    Compressed bool   // 5-byte prefix の 1 byte 目
    WireLength uint32 // 5-byte prefix の uint32 length

    // Compressed flag の値に関わらず、常に decompressed bytes (観察容易性のため)。
    // Send 時、Layer が Compressed + 交渉済み grpc-encoding に従って再圧縮する。
    // 意図的に malformed な圧縮 bytes を inject したい場合は Envelope.Raw を直書きする。
    Payload []byte
}

// GRPCEndMessage は gRPC RPC を終了させる trailer HEADERS フレーム (END_STREAM 付き)
// を持つ。常に Direction=Receive。
type GRPCEndMessage struct {
    Status        uint32   // grpc-status parsed (codes.OK, codes.Canceled, ...)
    Message       string   // grpc-message parsed (percent-decoded)
    StatusDetails []byte   // grpc-status-details-bin (raw protobuf Status)
    Trailers      []KeyValue // 上記 3 つを除く残りの trailer metadata
}
```

**gRPC envelope の Envelope.Raw** は当該 event の wire bytes を持つ:
- `GRPCStartMessage`: HEADERS フレームの HPACK エンコード済み block (HTTP/2 フレームラッパーは含まない)
- `GRPCDataMessage`: 5-byte LPM prefix + compressed payload の wire そのまま
- `GRPCEndMessage`: trailer HEADERS フレームの HPACK エンコード済み block

HTTP/2 frame レベルの bytes (frame header, SETTINGS, WINDOW_UPDATE 等) は HTTP/2 Layer の所管であり gRPC envelope には露出しない。観察したい場合は HTTP/2 Layer の event stream を直接 attach する (§3.3.2 参照)。

#### 3.2.4 RawMessage

TCP、raw モード TLS passthrough、および任意の byte chunk チャネル用。

```go
type RawMessage struct {
    Bytes []byte  // 1 回の Read() (または Write()) で受信した bytes そのまま
}
```

#### 3.2.5 SSEMessage

Server-Sent Events (RFC 8895)。

```go
type SSEMessage struct {
    Event string
    Data  string
    ID    string
    Retry time.Duration
}
```

#### 3.2.6 TLSHandshakeMessage

TLS 接続ごとに handshake 完了直後に **1 回だけ** 発火する。Pipeline Step が TLS メタデータを first-class イベントとして観察できるようにする (fingerprint ベースの scope ルールなど用)。

```go
type TLSHandshakeMessage struct {
    Side              TLSSide  // Client | Server
    SNI               string
    ALPN              string
    NegotiatedVersion uint16
    NegotiatedCipher  uint16
    PeerCertificate   *x509.Certificate
    ClientHelloRaw    []byte   // JA3/JA4 計算用
    Fingerprint       string
}
```

### 3.3 Layer と Channel

**Layer** は接続レベルのコンポーネントで、下位の layer を消費し、1 つ以上の **Channel** を上方向に生成する。**Channel** は Pipeline の入出力 surface — 1 つの Channel が 1 回の `session.RunSession` 呼び出しを駆動する。

```go
package layer

// Layer は下位 layer を消費し、上方向に Channel を yield する
// Byte-stream layer (TCP, TLS) はより簡単な interface を実装する; §3.3.1 参照
type Layer interface {
    // Channels は Channel が利用可能になるたびに yield する
    // 単一チャネル layer (HTTP/1.x, WS, gRPC wrapper) では 1 つだけ yield
    // して受信側を close する。多チャネル layer (HTTP/2) では stream ごと
    // に 1 つずつ yield する
    Channels() <-chan Channel

    // Close は layer をティアダウンする。layer が所有していない限り
    // 下位 layer を close しない。所有権は構築時に確立する
    Close() error
}

// Channel は Pipeline が動作する単位
type Channel interface {
    // StreamID はこのチャネルの生存期間中の stable な識別子を返す
    StreamID() string

    // Next はチャネルから次の Envelope を読む。通常終了では io.EOF、
    // 異常終了ではその他のエラーを返す
    Next(ctx context.Context) (*envelope.Envelope, error)

    // Send は Envelope をチャネルを通じて書き戻す
    Send(ctx context.Context, env *envelope.Envelope) error

    // Close はこのチャネルだけを close する。下位 layer のライフサイクル
    // とは別
    Close() error
}
```

#### 3.3.1 Byte-Stream Layer (TCP, TLS)

TCP と TLS は Pipeline に直接参加しない。これらは `net.Conn` を別の `net.Conn` に変換する:

```go
package tcp  // パッケージレベル — Layer 型は不要
// TCP は no-op: 呼び出し側が net.Conn を直接、それを消費する layer に渡す

package tlslayer
// Server は plain に対してサーバー側 TLS handshake を実行する
// *tls.Conn (または uTLS) でもある net.Conn を返す
func Server(ctx context.Context, plain net.Conn, cfg *tls.Config) (net.Conn, *TLSSnapshot, error)

// Client は upstream に向けてクライアント側 TLS handshake を実行する
func Client(ctx context.Context, plain net.Conn, opts ClientOpts) (net.Conn, *TLSSnapshot, error)
```

Byte-stream layer を Pipeline に対して *観察* または *公開* するには、`ByteChunkLayer` で wrap する:

```go
package bytechunk

// New は conn を単一チャネルの Layer で wrap し、Read() ごとに RawMessage
// envelope を yield する。raw TCP passthrough と TLS-terminate-only 診断
// モード (HTTP request smuggling) で使用する
func New(conn net.Conn, streamID string) layer.Layer
```

これは本質的に今日の `internal/codec/tcp/` を Layer として再パッケージしたもの。

#### 3.3.2 Message-Stream Layer

HTTP/1.x、HTTP/2、WebSocket、gRPC、SSE はすべて `Layer` を実装する。それぞれが自分の入力を受け取る:

```go
package http1layer
// New は net.Conn を HTTP/1.x layer で wrap する。keep-alive 順で
// request-response pair ごとに HTTPMessage envelope を生成する
// 単一の Channel をちょうど 1 つ yield する
func New(conn net.Conn, role Role) layer.Layer

// DetachStream は Upgrade レスポンス後に HTTP/1 layer をティアダウンし、
// buffered reader、writer、underlying closer を返す。これにより次の
// layer (WebSocket) を同じ wire 上に構築できる
// 呼び出し側がこれらのリソースの所有権を取得し、Layer は使用不可になる
func (l *Layer) DetachStream() (io.Reader, io.Writer, io.Closer, error)
```

**HTTP/1.x keep-alive ルール (USK-1229)。** HTTP/1.1 は request の順に応答する (RFC 9112 §9.3) ため、client 側の HTTP/1.x Layer は、request を渡したのに完全な final response (status ≥ 200、`101`、または raw-authoritative response) を書かなかった exchange の後、その connection で次の request を parse しない。upstream が応答前または応答途中で close した場合や、Pipeline が request を drop した場合がこれにあたる。代わりに connection を close して upstream の FIN を写す。response は合成しない。upstream 側では、request 送信後・response head 完成前の close は aborted `StreamError` になり、途中で切れた body (Content-Length 不足、終端 chunk のない chunked body) は受信したとおりに `TruncatedBody` anomaly 付きで渡し、その後 aborted `StreamError` を返す。

```go
package http2layer
// New は net.Conn を HTTP/2 layer で wrap する。HTTP/2 stream ごとに
// Channel を 1 本 yield する。返される Layer は HPACK 状態、接続レベル
// フロー制御、SETTINGS ネゴシエーション、stream ライフサイクルを管理する
//
// 各 stream の Channel は EVENT-GRANULAR: Next() は H2HeadersEvent、
// H2DataEvent (各 DATA フレーム、または BodyBuffer drain chunk ごと)、
// H2TrailersEvent を yield する。HTTPMessage に集約したい Pipeline 消費者は
// HTTPAggregatorLayer で wrap する必要がある (下記)。gRPC 消費者は GRPCLayer
// で wrap する。根拠は §9.1 再起草版 resolution を参照。
//
// フロー制御: 接続レベルの WINDOW_UPDATE は DATA フレームの到着ごとに送る
// (接続 WINDOW は Pipeline レイテンシから decouple)。stream ごとに event を
// メモリ上の queue に積み、frame reader はそこで block しない。stream レベル
// の WINDOW_UPDATE は consumer が event を取り出した分だけ (advertise した
// stream window の半分単位で batch して) 送るので、止まった consumer が
// 止めるのは自 stream だけで、queue は advertise した window で上限が
// 決まる。window 超過の DATA → RST_STREAM(FLOW_CONTROL_ERROR)、未読 queue が
// max(1024, window/1024) event (小さな DATA を含む全 event) または window
// bytes 分の header block に達したら → RST_STREAM(ENHANCE_YOUR_CALM)。§9.1
// (USK-1399) 参照。
func New(conn net.Conn, role Role) layer.Layer
```

```go
package httpaggregator
// Wrap は event-granular な HTTP/2 (または HTTP/1.x event-granular) stream
// Channel を消費し、request/response ごとに 1 つの HTTPMessage envelope を
// 生成する。plain HTTP/2 トラフィックを event stream ではなく request-response
// ペアとして扱いたい場合 (完全メッセージに対する intercept/transform) に使う。
//
// 集約は N6.5 BodyBuffer を流用する: 小さな body は HTTPMessage.Body、大きな body
// は HTTPMessage.BodyBuffer に格納され、materialize セマンティクスは HTTP/1.x と同一。
//
// gRPC stream (content-type: application/grpc) では呼び出し側が代わりに
// GRPCLayer.Wrap を使う必要がある。HTTPAggregatorLayer では streaming を表現できない。
func Wrap(stream layer.Channel, role Role) layer.Channel
```

```go
package wslayer
// New は upgrade 済みの双方向 byte stream を WebSocket layer で wrap する
// reader は HTTP/1 layer detach 時の upgrade 前にバッファされた bytes を
// 保持する bufio.Reader である可能性がある
func New(reader io.Reader, writer io.Writer, closer io.Closer, role Role) layer.Layer
```

```go
package grpclayer
// Wrap は event-granular な HTTP/2 stream Channel を受け取り、その event を
// gRPC envelope として surface する。マッピングは:
//   H2HeadersEvent  → GRPCStartMessage envelope
//   H2DataEvent*    → GRPCDataMessage envelope (LPM ごとに 1 つ。LPM 再組立は
//                     wrapper 内部で行い、DATA フレーム境界とは独立)
//   H2TrailersEvent → GRPCEndMessage envelope
//
// 呼び出し側は Wrap 呼び出し前に、content-type 検出のために最初の H2HeadersEvent
// を peek しておく必要がある。peek した event は Wrap によって消費され、wrap 済
// Channel の最初の envelope として再発出される。
func Wrap(stream layer.Channel, firstHeaders *envelope.Envelope, role Role) layer.Channel
```

### 3.4 ConnectionStack

layer stack を表す接続ごとのランタイムオブジェクト。接続が生きている間は Connector が保持し、`RunSession` の期間は Session が所有する。

```go
package connector

type ConnectionStack struct {
    ConnID string
    Client struct {
        Layers  []layer.Layer  // bottom-up
        Topmost layer.Layer
    }
    Upstream struct {
        Layers  []layer.Layer
        Topmost layer.Layer
    }
}

// Push は新しい top layer を追加し、それを現在の topmost にする
func (s *ConnectionStack) PushClient(l layer.Layer)
func (s *ConnectionStack) PushUpstream(l layer.Layer)

// Replace は topmost layer をアトミックに入れ替える (Upgrade 遷移で使用)
func (s *ConnectionStack) ReplaceClientTop(l layer.Layer) (old layer.Layer)
func (s *ConnectionStack) ReplaceUpstreamTop(l layer.Layer) (old layer.Layer)
```

stack は mutable — WebSocket Upgrade は `ReplaceClientTop(wsLayer)` として表現する。Session は各イテレーションの開始時に現在の topmost channel を観察する; 置き換えが発生したとき、既存の goroutine はティアダウンし、新しい channel 上で再開する必要がある (§4.3 参照)。

### 3.5 Pipeline Step の分類

Pipeline interface は変更なし:

```go
package pipeline

type Step interface {
    Process(ctx context.Context, env *envelope.Envelope) Result
}

type Pipeline struct { steps []Step }
func (p *Pipeline) Run(ctx, *Envelope) (*Envelope, Action, *Envelope)  // 変更なし
```

**Step → RecordStep の annotations (USK-1109)。** envelope を通しつつ観測結果を記録 Stream に残したい Step は `Result.Annotations` (`map[string]string`) を設定する。`Pipeline.Run` は Continue した全 Step の annotations を `ctx` 内の Run ごとの bag にマージし (キー衝突時は後の Step が勝つ。後続 Step が envelope を差し替えても残る)、`RecordStep` が Stream 行の存在後に `flow.StreamUpdate.AppendTags` で Stream に追記する — stream の最初の Send に付いた annotation も記録される。annotations はメタデータであって wire データではない: `env` / `env.Raw` / `env.Message` を変更せず、variant 記録も起こさない。Drop / Respond を返した Step 自身の annotations は無視される。それより前に Continue した Step の annotations は `Pipeline.RunDetailed` が `RunOutcome.Annotations` として返し、session が `pipeline.WithBlockAnnotations(ctx, …)` で block 記録側 (`OnPipelineDrop`) に渡して監査 Stream の tags に載せる — 先行する `log_only` の観測は後段の intercept drop や scope 再チェックでも失われない。`RecordStep` は (Stream, キー, 値) ごとにプロセス内で 1 回だけ書く: ストリーミングプロトコルで frame ごとに一致しても追加の store 書き込みは発生しない。現在の producer は `log_only` モードの `SafetyStep` (§3.7)。

変わるのは、Step が明示的に 2 種類に *分類* されること。

#### 3.5.1 Envelope-Only Step (protocol-agnostic)

これらの Step は `Envelope` と `Envelope.Context` のフィールドのみにアクセスする。`env.Message` に対して type-assert しない。すべてのプロトコルで同一に動作する。

例:
- **RecordStep** — envelope を永続化する (Raw + Message を opaque blob としてシリアライズ + identity)
- **RateLimitStep** — `Context.ConnID` または `Context.TargetHost` ごとに envelope をカウント
- **HostScopeStep** — `Context.TargetHost` を scope ポリシーに対して検証。HTTP 固有のパスベース scope とは分離

#### 3.5.2 Message-Typed Step (protocol-aware)

これらの Step は `env.Message` で type-switch し、プロトコル固有エンジンに dispatch する。

```go
type InterceptStep struct {
    http  *httprules.InterceptEngine
    ws    *wsrules.InterceptEngine
    grpc  *grpcrules.InterceptEngine
    raw   *rawrules.InterceptEngine  // byte パターンマッチ
}

func (s *InterceptStep) Process(ctx context.Context, env *envelope.Envelope) Result {
    switch m := env.Message.(type) {
    case *HTTPMessage:
        return s.http.Process(ctx, env, m)
    case *WSMessage:
        return s.ws.Process(ctx, env, m)
    case *GRPCMessage:
        return s.grpc.Process(ctx, env, m)
    case *RawMessage:
        return s.raw.Process(ctx, env, m)
    default:
        return Result{} // 未知の Message: そのまま通過
    }
}
```

各ブランチは独自のマッチ DSL、独自の intercept UI surface、独自の編集操作を持つ独自のルールエンジンを持つ。これは **重複ではない** — 「HTTP リクエストを intercept する」ことと「WebSocket フレームを intercept する」ことが本質的に異なる操作であることを認めるものである。

共有できる関心事 (ブロッキングキュー調整、タイムアウト処理、ルールコンパイル用ユーティリティ) は helper パッケージに切り出し、プロトコル別エンジンから呼び出す。

### 3.6 Rule Engine の分割

現在の `internal/safety/`、`internal/proxy/intercept/`、`internal/proxy/rules/` (transform) は HTTP を中心に構造化されている。これらをプロトコルごとに分割する:

```
internal/rules/
  http/       HTTP 固有のマッチ DSL、編集操作、UI surface
  ws/         WebSocket フレームのマッチ + 編集
  grpc/       gRPC service/method/message のマッチ + 編集
  raw/        byte パターンマッチ (正規表現、バイナリパターン、オフセットベース)
  common/     共有: ルールコンパイルユーティリティ、ブロッキングキュー基本機能
```

各 `internal/rules/<proto>/` は `InterceptEngine`、`TransformEngine`、`SafetyEngine` を protocol-typed に公開する。Pipeline Step (例: `InterceptStep`) はプロトコルごとに 1 つのエンジンを保持し、dispatch する。

### 3.7 Safety Architecture: Input vs Output

SafetyFilter は **目的・層・保護対象が完全に異なる 2 つのフィルター** を持つ。両者を混同することが最も多い設計ミスなので、ここに正典として整理する。

#### Input Filter (Send 方向、ライブ wire)

- **目的**: AI Agent が破壊的な脆弱性診断ペイロード (SQL injection / OS command injection / 上流データ破壊) を upstream server に送信するのを防ぐ。
- **層**: ライブデータパス — `internal/pipeline/safety_step.go` がプロトコル別の `internal/rules/{http,ws,grpc}/safety.go` エンジンに dispatch する。Send 方向のみ評価 (`safety_step.go` で `env.Direction != envelope.Send` のとき早期 `Result{}`)。
- **挙動**: wire 上で block。HTTPMessage 違反は synthetic 403 (`Action=Respond`)。native gRPC の Start/Data 違反は Receive 方向の synthetic `GRPCEndMessage` (grpc-status 7 PERMISSION_DENIED、`grpc-message: blocked by safety_filter`、`server: yorishiro-proxy`、`x-yorishiro-matched-rules`) で `Action=Respond` し、`internal/layer/grpc` が Trailers-Only 応答 (レスポンス HEADERS 中継済みなら trailers) として描画、session はその RPC を終了して dial 済みの upstream stream を閉じる (USK-1202)。保留中の Send 方向 native gRPC Start/Data への intercept `drop` も同じ終端を `BlockedBy=intercept_drop` で返す。gRPC-Web の Start/Data 違反 (と intercept drop) も同じ `GRPCEndMessage` を返す。`internal/layer/grpcweb` はレスポンス Start より前に送られた End を、リクエストの content-type (`-text` なら base64) で、本文がトレーラフレーム 1 つだけの HTTP 200 として描画する。session は Layer の Send End センチネルが転送される前に RPC を終了するので、そのセンチネルまでリクエストをバッファする upstream Channel は何も書かず、バッファは cascade-close で破棄される (USK-1220)。Data のブロックでは、転送済みの Start による遅延 dial で upstream に接続済みのことがあるが、リクエストのバイトは書かれない。WS フレームは引き続き `Action=Drop`。記録された flow には `BlockedBy=safety_filter` がスタンプされる。
- **`log_only` モード (USK-1109)**: `safety_filter.input.action` はセクション単位 (既定 `block`、または `log_only`)。`log_only` では一致してもどちらの経路でも block しない。ライブの `SafetyStep` (`WithLogOnly`、`PerProtocolSafetyEngines.LogOnly` → `proxybuild.Deps.SafetyInputLogOnly` で配線) は Info で `safety: match observed (log_only, not blocked)` を出力し (`filter=safety_filter`、`rule_id`、`rule_name`、`target`、`match` は `hmac:… len=N` のダイジェストで生の断片は出さない。プロセスごとのランダム鍵による HMAC-SHA256 なので低エントロピーな一致もログから総当たりできない。同一プロセス内では安定して相関に使えるが、再起動をまたいでは一致しない)、envelope を無改変で転送し (ライブ経路はプロトコル別の `CheckInputAll` で全ルールを評価するため、一致したルールごとに 1 エントリ。先頭のうるさいルールが後続を隠さない。block モードは従来どおり最初の一致のみ)、`Result.Annotations{"safety_log_only:<rule_id>": <target>}` を返す。`RecordStep` はこれを Stream の tags に追記する (`query` の `flows` / `flow` の `tags` で見える)。MCP plane (`safety.Engine.CheckInput`、resend / fuzz / macro が使用) も同じメッセージをログに出してリクエストを通す。リスト後方の block ルールは引き続き block する。intercept の modify_and_forward 再チェックは同じ `*SafetyStep` を使うためモードを継承する。block モードのログも同じ redact 済みダイジェストを出す。
- **保護対象**: **upstream server**。
- **modify_and_forward 再チェック (USK-702)**: `InterceptStep.holdAndDispatch` の Send 方向 modify_and_forward 経路は、operator が書き換えた envelope に対して同じ `SafetyStep.Process` を再実行する。これにより「AI Agent が SafetyFilter を通る無害なリクエストを送らせ → hold 中に destructive payload に書き換えて release」という迂回経路を塞ぐ。

#### Output Filter (MCP control plane、AI 返却時)

- **目的**: AI Agent が機微情報を **入力** として受け取るのを防ぐ。動機は 2 つ:
  1. **LLM 学習データ流出防止** — AI Agent の context window に流れ込んだ機微情報は、上流 LLM 事業者側で保持される可能性がある。
  2. **企業の LLM Input Security Policy コンプライアンス** — 多くの組織で「AI ツールに取り込んでよい情報カテゴリ」が規定されている。
- **層**: MCP control plane — `internal/safety.Engine` が `FilterOutput` / `FilterOutputHeaders` を公開し、`internal/mcp/safety_helper.go` から query / resend / fuzz / replay 等の MCP tool が AI クライアントへレスポンスを serialize する瞬間に呼ばれる。
- **挙動**: 一致したバイトをマスク (redact)。`log_only` もサポート (output セクションの `block` は config 検証で拒否される)。wire 上で記録された元バイト (`flow.Store` 内) は **mutate しない** — Output Filter は MCP transport 境界で コピーに対してのみ作用する。
- **保護対象**: **AI Agent 自身**。

#### 重要な帰結: wire ≠ MCP plane

- DB / ブラウザ / 次ホップ client は **生の wire バイト** を観測通り受け取る (機微情報を含む)。Output Filter は wire に触らない。
- マスクは **AI Agent が MCP tool 経由で記録 flow を取得した瞬間にだけ** 適用される。
- この分離は実装上の事故ではなく、意図的な役割分担:

| 質問 | Input Filter | Output Filter |
|------|--------------|---------------|
| どこで発火するか? | ライブ wire (Send のみ) | MCP transport 境界 (AI 返却時) |
| 何を生むか? | wire 上で block / drop | MCP レスポンス内で mask / redact |
| 誰を守るか? | upstream server | AI Agent |
| デフォルト preset | `destructive-sql`, `destructive-os-command` | PII preset (credit-card, my-number, email, phone) |

#### Anti-patterns (採用しない設計)

以下の発想は繰り返し出てくるが、意図的に却下している:

- **「Output Safety を wire 上で適用」「upstream 由来 Receive payload を SafetyStep で block」** — wire fidelity の意図に反する。記録は faithful、次ホップに届ける wire コピーは観測通りであるべき。DB やブラウザに機微情報が届くこと自体はスコープ外で、SafetyFilter の保護対象は「記録 flow を読む AI Agent」であり、任意の下流コンシューマではない。
- **「Receive 方向 SafetyStep」「direction-aware Input filter」** — Receive 方向の modify_and_forward (HTTP response / WS server frame / SSE event) は browser-side レンダリングや AI 消費に影響するだけで、upstream server を破壊することはできない。browser-side の XSS / prompt injection / token 差し替えは SafetyFilter の脅威モデル外。必要なら別 layer (例: MCP-side confirmation prompt) で扱う。`safety_step.go` の `Direction != Send` 早期 return は **意図的なスコープ境界**。
- **「`internal/safety` と `internal/rules/*/safety.go` を 1 つのエンジンに統合」** — 両者は層 (MCP plane vs ライブ wire) も脅威モデルも異なる。Preset *定義* は共有可能 (`internal/rules/common/preset.go`) だが、エンジン本体と呼び出し面は別のまま保つ。`internal/safety/doc.go` がデータパスパッケージからの `internal/safety` import を明示的に禁止しているのはこのため。

#### 承認記録

- USK-702 (Done, 2026-05-04) — Input Filter の modify_and_forward 再チェックを `InterceptStep.holdAndDispatch` に配線。Send 方向のみ。
- USK-894 (Canceled, 2026-05-15) — Receive 方向 modify_and_forward は upstream server を破壊しないため SafetyEngine 再チェックは不要、browser-side 影響は SafetyFilter のスコープ外、という結論。本サブセクションがその根拠を残し、将来同じ議論が再浮上したときに辿れるようにする。

### 3.8 TargetScope `schemes`: transport の機密性を表す述語

> この日本語版は §3.8 のうち USK-1130 で追加された「`path_prefix` にも同じ構造」サブセクションのみを訳している。`schemes` 部分の本文・Anti-patterns・承認記録は英語版 (`envelope.md` §3.8) を参照。

#### `path_prefix` にも同じ構造 (USK-1130)

すべての接続レベルのチェック — CONNECT / SOCKS5 / plain-HTTP forward / `tcp_forwards` の各ゲート、その live-connection 述語 (USK-1160)、そして `HostScopeStep` — はリクエストパスが分かる前に走る。`CheckTarget(…, path "")` は `Schemes` と同様に `PathPrefix` についても AND 論理なので、パスが不明だと 2 つのリストが逆方向に壊れる: パス限定の **allow** は決してマッチせず (誤ブロック — `HTTPScopeStep` がパスを見る前に、そのホストへの接続がすべて "not in policy allow list" で拒否されていた)、パス限定の **deny** も決してマッチしない (接続は許可され、deny はリクエストごとに適用される)。blank scheme と同じく、両方のリストに対して正しい単一の「パス不明」セマンティクスは存在しない。パス限定 allow をマッチ扱いにすると、TLS passthrough relay や raw トンネルがパスチェックなしでホストに到達でき、オペレータが書いたより広くなる。

したがって修正はやはり呼び出し側で行い、`CheckTarget` は変更しない:

- `TargetScope.CheckHost(scheme, host, port)` は deny ルールを `CheckTarget(…, "")` とまったく同じに評価し、各 allow レイヤーは `PathPrefix` を無視して評価する。マッチがパス限定ルールだけのレイヤーは *条件付き* で通過する (`pathPending`)。同じレイヤー内ではパスなしのマッチが条件付きマッチに勝つ。
- **暫定ゲート** — Pipeline がすべてのリクエストを見る経路: TLS passthrough リストにも `raw_passthrough_hosts` にも含まれないターゲットへの CONNECT / SOCKS5、plain-HTTP forward、`tcp_forwards` の `http` / `http2` / `websocket` / `sse` / `grpc` / `auto` — は `CheckHost` で許可する (経路の分類は接続ごとに 1 回だけ計算するので、許可判定・live-connection 述語・passthrough 判定が一致する)。
- **厳格ゲート** — パスを決して生まない経路: TLS passthrough relay、`raw_passthrough_hosts`、`tcp_forwards` の `raw` — は `CheckOpaqueTarget` (= `CheckTarget(…, "")`、パス限定 allow だけがマッチした場合の理由は `ReasonPathRequired`) を使う。SOCKS5 は `SOCKS5Negotiator.OpaqueRoute` 経由で `REP=0x02` で拒否する。
- `HostScopeStep` はエンベロープごとにステートレスに `CheckHost` を再計算する (USK-1159 のリリース時再チェックと USK-1192 の revoke 経路に追加の状態は不要): `pathPending` のとき `http` エンベロープは `HTTPScopeStep` へ進み、`ws` エンベロープも進む (フレームはパスチェック済みの upgrade に乗っている)。`grpc` / `grpc-web` エンベロープも進む (その RPC の Send `GRPCStartMessage` を `HTTPScopeStep` が判定する、USK-1236)。`raw` はブロックされ、fail closed となる。
- **raw relay の拒否 (レビュー S-1)。** `HostScopeStep` は Send エンベロープしか見ないため、暫定許可された経路が raw バイトに確定した場合、server-first の upstream はチェックが発火する前に黙っているクライアントへ届いてしまう。そこで raw relay はすべて 1 つの継ぎ目 (`proxybuild.runRawRelaySession`) に集約し、1 バイトも中継する前に、許可したゲートのチェックをゲート自身の scheme で厳格に再実行し (`LiveConn.AdmitOpaque` → `CheckOpaqueTarget`)、最初のクライアントチャンクについて Pipeline の `HostScopeStep` に問い合わせる (`Pipeline.AdmitsRawRelay`)。拒否はペイロードを含まない `blocked_by: target_scope` の監査 Stream として記録され、接続は閉じられる。同じ呼び出し (`LiveConnHandle.ResolveOpaque`) は厳格チェックの実行前に live connection を「確定済み」とマークするため、以降の再評価 (`Reconcile` / `Settle`) もすべて `AdmitOpaque` を使う: ホストのみの allow をパス限定の allow に狭めると、既に動いている raw relay も、同一の新規接続が拒否されるのと同じく閉じられる (USK-1283)。経路が HTTP のままの接続は暫定的な述語のままで、リクエストごとに判定される。
- `HTTPScopeStep` はリクエストパスを、クライアントが書いた authority と `Context.TargetHost` (upstream レッグが束縛されているホスト) の両方に対してチェックする。2 つ目のチェックがないと、X への暫定 CONNECT に `Host: Z` (Z はホストのみで allow) を付けると任意のパスで X に到達でき、X へのパス deny が別ホスト名を名乗るだけで回避されていた。deny については厳密に厳しくなるだけで、`path_prefix` を持たないルールの判定は変わらない。
- gRPC / gRPC-Web は `HTTPMessage` として Pipeline に届くことがない (h1 / h2 のディスパッチャが先にラップする) ため、`HTTPScopeStep` は Send の `GRPCStartMessage` を同じプロトコル中立なリクエストビューで判定する (USK-1376, USK-1236): `Authority` (`:authority`、または HTTP/1.x gRPC-Web リクエストの最初の `Host`)、`Metadata` 中のすべての `host` 値、`Context.AbsoluteFormAuthority`、そして Layer が実際に書き出すパス (`envelope.GRPCStartWirePath`、両 Layer の `pathForStart` と共有)。レッグ・Option B・透過モードの DNS バインディングは変わらない。`TransformStep` はルールが変更した Start を再判定する。ネイティブ gRPC と gRPC-Web のブロックは `grpc-status 7` を返す (`grpcPolicyDropResult`、Safety / intercept と同じ形。gRPC-Web は HTTP 200 + トレーラフレームとして描画、USK-1220)。session は終端を届けた時点で呼び出しを終了するので、ここでブロックされた Start の後に Data / End が続くことはなく、その呼び出しのために upstream が dial されることもない。クライアント接続は引き続き使える (HTTP/1.x keep-alive、HTTP/2 の他ストリーム)。

MCP control plane のアドレスチェック (`resend_raw`、`fuzz_raw`、`resend_grpc`、gRPC スキーマ探索、`resend_ws`) は厳格な `CheckTarget(…, "")` のまま。URL を扱うツールは既にパスを渡している (`CheckURL`)。残る制限は §11 に記録する。

---

## 4. 典型シナリオ

このセクションでは、本 RFC のもとで 4 つの典型シナリオがどう end-to-end で動くかを示す。これらはこの設計の動機となったシナリオであり、すべてが自然に表現できなければならない。

### 4.1 HTTPS MITM, 通常の HTTP/1.1

```
Client TCP conn
  → tlslayer.Server(cfg) が *tls.Conn を yield
    → http1layer.New(tlsConn, ServerRole)
      → HTTPMessage envelope を生成する単一 Channel

Upstream:
  DialUpstream(target) が *tls.Conn を返す
    → http1layer.New(upstreamTLS, ClientRole)
      → HTTPMessage envelope を消費する単一 Channel

Session.RunSession(clientChan, dialFunc, pipeline)
  HTTPMessage envelope を Pipeline 経由で反復処理
```

型名を除けば現行モデルから変更なし。これがベースライン。

### 4.2 HTTP Request Smuggling 診断

```
Client TCP conn
  → tlslayer.Server(cfg) が *tls.Conn を yield
    → bytechunk.New(tlsConn)
      → RawMessage envelope を生成する単一 Channel

Upstream:
  DialUpstreamRaw(target) が *tls.Conn を返す (Codec は attach しない)
    → bytechunk.New(upstreamTLS)
      → RawMessage envelope を消費する単一 Channel

Pipeline:
  - RecordStep が Raw bytes + RawMessage を記録
  - HostScopeStep が Context.TargetHost を検証
  - Intercept/Transform/Safety はなし — これらは HTTP に対するもので raw bytes には無効
```

**設定メカニズム:** ホストごとの passthrough モードは設定で指定する。Connector は client stack を構築する *前に* CONNECT target を passthrough リストと照合する。passthrough リストに含まれるホストは `bytechunk` を top layer に持ち、その他はネゴシエートされた ALPN に応じて `http1` または `http2` を持つ。

意図的に不正な bytes (重複 Content-Length / Transfer-Encoding、難読化された chunk サイズ) は解釈されずにそのまま流れる。上流のパーサはクライアントの正確な bytes を見る。front-end と back-end のパーサ差は観測可能になる。

### 4.3 WebSocket Upgrade

```
初期 stack:
  Client:   [TCP → TLS → HTTP/1.x]
  Upstream: [TCP → TLS → HTTP/1.x]

HTTPMessage (request) が Upgrade: websocket ヘッダ付きで到着
Pipeline が転送; HTTPMessage (response) が Status: 101 で到着

Session が upgrade 成功を検出して以下を実行:
  1. http1Client.DetachStream() を呼ぶ → (bufReader, writer, closer)
  2. http1Upstream.DetachStream() を呼ぶ → (bufReader, writer, closer)
  3. detach した stream を使って各側で wslayer.New(...) を構築
  4. Stack.ReplaceClientTop(wsClient)
     Stack.ReplaceUpstreamTop(wsUpstream)
  5. 現在の RunSession をキャンセル、両 goroutine の終了を待つ
  6. 新しい topmost channel 上で新しい RunSession を開始
```

HTTP/1.x layer が保持していた bufio.Reader はそのまま WebSocket layer に渡されるので、HTTP/1.x layer が 101 レスポンスの `\r\n\r\n` を超えて読んだ bytes は WS フレームパーサで利用可能になる。

ステップ 5 (cancel-and-restart) は醜い部分。代替案として `RunSession` をループ観測可能にすることも考えられるが、cancel-and-restart のほうが単純で正しい。perf が問題になったら再検討。

### 4.4 HTTP/2 多重化 + gRPC 検出

```
初期 stack:
  Client:   [TCP → TLS(ALPN=h2) → HTTP/2]  (event-granular)
  Upstream: [TCP → TLS(ALPN=h2) → HTTP/2]  (event-granular、プール)

HTTP/2 layer の Channels() は新しい stream ごとに 1 つの event-granular Channel を yield:
  for clientStreamChan := range clientH2.Channels():
    go handleStream(clientStreamChan)

handleStream(clientStreamChan):
  // raw H2 Channel で最初の event (H2HeadersEvent) を peek
  firstHeaders := clientStreamChan.Next(ctx)

  upstreamStreamChan := upstreamH2.OpenStream(ctx)

  if isGRPC(firstHeaders):
    // 両側を GRPCLayer で wrap: GRPCStart + GRPCData* + GRPCEnd
    clientGRPC   := grpclayer.Wrap(clientStreamChan, firstHeaders, ServerRole)
    upstreamGRPC := grpclayer.Wrap(upstreamStreamChan, firstHeaders, ClientRole)
    Session.RunSession(clientGRPC, staticDial(upstreamGRPC), pipeline)
  else:
    // plain HTTP/2: HTTPAggregatorLayer で request/response ごとに 1 つの
    // HTTPMessage にまとめる (HTTP/1.x と同じユーザ可視挙動)
    clientHTTP   := httpaggregator.Wrap(clientStreamChan, ServerRole, firstHeaders)
    upstreamHTTP := httpaggregator.Wrap(upstreamStreamChan, ClientRole, nil)
    Session.RunSession(clientHTTP, staticDial(upstreamHTTP), pipeline)
```

HTTP/2 layer は内部的に以下を処理する:
- HPACK エンコーダ/デコーダ状態 (接続ごと)
- SETTINGS と WINDOW_UPDATE フレーム
- stream ごと + 接続ごとのフロー制御
- stream をまたぐ write 直列化 (単一の write goroutine + キュー)

上流 `http2.Layer.OpenStream()` は Session/Job が既存の上流接続上に新しい outbound stream を要求するための API。接続プールのキーは `(target_host, tls_config_hash)`; プール管理はこの RFC のスコープ外 (§2)。

---

## 5. Variant Snapshot (変更なし)

Pipeline.Run はエントリ時に `env.Clone()` を取得して context に格納する。RecordStep が snapshot を読んで Envelope のフィールド *および* Message のフィールド (`CloneMessage` 経由) を比較して変更を検出する。すべての Message 実装が `CloneMessage` を提供するので snapshot 機構は統一的に動作する。

```go
// internal/pipeline/snapshot.go (更新)
func withSnapshot(ctx context.Context, env *envelope.Envelope) context.Context {
    snap := &envelope.Envelope{
        StreamID: env.StreamID, FlowID: env.FlowID, Sequence: env.Sequence,
        Direction: env.Direction, Protocol: env.Protocol,
        Raw:     cloneBytes(env.Raw),
        Message: env.Message.CloneMessage(),
        Context: env.Context,
        // Opaque はクローンしない — Layer の責務
    }
    return context.WithValue(ctx, snapshotKey, snap)
}
```

---

## 6. 現行コードからの移行

現在のファイル/パッケージを RFC-001 構造にマッピング:

| 現状 | RFC-001 移行先 | 流用率 |
|---------|----------------|---------|
| `internal/exchange/exchange.go` (Exchange struct) | `internal/envelope/envelope.go` (フィールドを削減した Envelope struct) + `internal/envelope/message.go` (Message interface + HTTPMessage/WSMessage/...) | 60% |
| `internal/pipeline/pipeline.go` (Pipeline.Run, snapshot) | `internal/pipeline/pipeline.go` (変更なし) | 95% |
| `internal/pipeline/scope_step.go`, `intercept_step.go`, `transform_step.go`, `safety_step.go` | `env.Message` で type-switch してプロトコル別エンジンに dispatch する形に書き直し | 40% |
| `internal/pipeline/record_step.go`, `ratelimit_step.go` | Envelope-Only Step に昇格; マイナー調整 | 80% |
| `internal/codec/http1/parser/` | `internal/layer/http1/parser/` に移動、byte レベルのパーサロジックは変更なし | 100% |
| `internal/codec/http1/codec.go` | `internal/layer/http1/layer.go` (Layer interface) + `channel.go` (Channel interface) として書き直し。raw-first patching と `opaqueHTTP1` diff ロジックは新しい Channel の `Send` パスに移動 | 50% |
| `internal/codec/tcp/tcp.go` | `internal/layer/bytechunk/layer.go` として書き直し | 90% |
| `internal/codec/codec.go` (Codec interface) | **削除。** `internal/layer/layer.go` (Layer + Channel interface) に置き換え | 0% |
| `internal/layer/http2/` (N6/N6.5/N6.6 で in-layer aggregation として実装済み) | **分割**: `internal/layer/http2/` (event-granular Channel: H2HeadersEvent/H2DataEvent/H2TrailersEvent、BodyBuffer 駆動フロー制御) + `internal/layer/httpaggregator/` (plain HTTP/2 向けに HTTPMessage を生成する wrapper)。aggregation アルゴリズムと BodyBuffer integration は **そのまま流用**、API 境界のみ移動。N6.7 aftermath として追跡 | 85% |
| `internal/rules/grpc/` (新規) | gRPC-typed engine: GRPCStartMessage / GRPCDataMessage / GRPCEndMessage 上で動作する InterceptEngine/TransformEngine/SafetyEngine。LPM reassembly は Layer で、engine は論理 event を見る | 0% (新規) |
| `internal/connector/dial.go` (DialUpstream) | ほぼ変更なし; raw モード用に `DialUpstreamRaw` を追加し、stack 構築 helper を公開。TLS/uTLS/mTLS handshake コードは保持 | 90% |
| `internal/connector/listener.go`, `detect.go`, `tunnel.go`, `socks5.go` (USK-561 経由) | 構造的にはほぼ変更なし; 単一 Codec を選ぶ代わりに `ConnectionStack` を構築するよう更新 | 70% |
| `internal/session/session.go` | Codec → Channel に名前変更; `Stack.ReplaceClientTop` 駆動の session 再起動サポートを追加 | 70% |
| `internal/job/job.go` | `ExchangeSource` → `EnvelopeSource` に名前変更。L7 resend のソースは `HTTPMessage` envelope を構築; L4 resend のソースは `RawMessage` envelope を構築して `DialUpstreamRaw` を呼ぶ | 60% |
| `internal/safety/`, `internal/proxy/intercept/`, `internal/proxy/rules/` | `internal/rules/http/`, `internal/rules/ws/`, `internal/rules/grpc/`, `internal/rules/raw/` に分割。既存のルールコンパイルコードはほぼ流用 | 55% |
| `internal/flow/` (Store) | Message interface のシリアライズを追加; それ以外は変更なし | 85% |
| `internal/mcp/` (resend_tool.go など) | `resend` アクションを `resend_http`、`resend_ws`、`resend_grpc`、`resend_raw` に分割。各々が protocol-typed な schema を取る | 30% |
| `internal/plugin/` (Starlark hook) | hook シグネチャを `HTTPMessage`/`WSMessage`/等に更新。既存の hook インフラは保持 | 60% |

**加重流用率見積: 約 70%。** 削除部分 (Codec interface、HTTP 偏重の Step シグネチャ、統一ルールエンジン) はまさにこの RFC で議論した設計摩擦の原因そのもの。

---

## 7. 提案マイルストーン

M36–M44 を置き換える。現在の M36–M44 Linear issue はすべて **Cancelled** に移し、新しいマイルストーン下で再作成する。

```
N1: Foundation Types
    Envelope, Message interface, HTTPMessage, RawMessage
    Layer と Channel interface
    ConnectionStack 型
    Pipeline.Run snapshot を Message.CloneMessage 用に更新
    成果物: interface がコンパイルできること; ランタイムはまだなし

N2: TCP + TLS + ByteChunk + raw smuggling E2E
    tlslayer パッケージ (uTLS/mTLS 込みで server/client handshake を保持)
    bytechunk layer
    最小 Connector: listener, CONNECT negotiator, ConnectionStack builder
    Pipeline: RecordStep + HostScopeStep のみ
    成果物: raw-passthrough モードで「curl → yorishiro → target」が動作
           request-smuggling payload が wire 上で観測可能

N3: HTTP/1.x Layer + 通常の HTTPS MITM E2E
    http1 layer (既存の parser パッケージを再利用)
    HTTP-typed Pipeline Step: InterceptStep, TransformStep, SafetyStep,
                              http ルールエンジンに dispatch する ScopeStep
    internal/rules/http/ (HTTP 用 intercept/transform/safety)
    成果物: 通常の HTTPS MITM が L7 intercept/transform 込みで end-to-end 動作

N4: Connector 完成
    プロトコル検出 (peek + ALPN)
    SOCKS5 negotiator (ホストごとのモード選択が適用される)
    ConnectionStack は設定から宣言的に構築 (ホストごとのポリシー)
    成果物: Connector 機能完成、現行 proxy と機能同等

N5: Job + Macro 統合
    EnvelopeSource interface
    L7 resend: HTTPMessage source + http1 Channel upstream
    L4 resend: RawMessage source + DialUpstreamRaw + bytechunk upstream
    Job.Run 周りの Macro hook 呼び出し
    成果物: resend_http、resend_raw が両方動作; smuggling payload fuzz が動作

N6: HTTP/2 Layer  [DONE: N6 / N6.5 / N6.6]
    http2 layer (フレームコーデック、HPACK、stream ごとの channel)
    上流接続プール (基本: target ごと、LRU eviction)
    成果物: HTTPS + h2 通常通信が動作

N6.7: HTTP/2 Layer 分割 (aftermath)  [N7 の prerequisite]
    現 HTTP/2 Layer (in-layer aggregation) を分割:
      - internal/layer/http2/ — event-granular Channel (H2HeadersEvent /
        H2DataEvent / H2TrailersEvent); BodyBuffer 駆動フロー制御
      - internal/layer/httpaggregator/ — HTTPMessage を生成する wrapper
    BodyBuffer と集約アルゴリズムはそのまま流用; API のみ移動
    根拠: §9.1 再起草 resolution (2026-04-23) + §9.2 resolution
    成果物: plain HTTP/2 通信は end-to-end で変化なし; event-granular Channel が
           GRPCLayer (N7) から利用可能

N7: Application Layer
    grpclayer: event-granular な HTTP/2 Channel を消費し、
               GRPCStartMessage / GRPCDataMessage / GRPCEndMessage envelope を発火
    wslayer (HTTP/1 Upgrade から; HTTP/2 CONNECT+:protocol すなわち
             RFC 8441 は延期)
    ssehlayer (HTTP/1 レスポンスから)
    internal/rules/{ws,grpc}/ 配下の対応するルールエンジン
    成果物: WS/gRPC/SSE フローが記録可能かつ intercept 可能

N8: MCP + WebUI 再接続
    resend アクション分割: resend_http, resend_ws, resend_grpc, resend_raw
    Query tool: Protocol (Message 型) でフィルタ
    WebUI: プロトコル別フロー詳細ビュー
    成果物: 新アーキ上に MCP tool surface が完成

N9: レガシー削除 + ドキュメント
    internal/protocol/, internal/codec/, internal/proxy/ を削除
    CLAUDE.md, README.md, docs/ を更新
    残った移行項目の最終処理
    成果物: 単一アーキテクチャ、ドキュメント一貫性
```

**マイルストーン依存:** N1 → N2 → N3 → (N4 || N5) → N6 → N6.7 → N7 → N8 → N9。N4 と N5 は N3 着地後に並行で進められる。N6.7 は §9.1/§9.2 resolution (2026-04-23) の aftermath であり、N7 を block する。

---

## 8. 既存作業 (M36–M39) との関係

**保持されるもの:**
- `internal/codec/http1/parser/` (byte レベル HTTP/1.x パーサ) — 100%
- `internal/connector/dial.go` の TLS/uTLS/mTLS/upstream-proxy/ALPN-cache ロジック — 90%
- `internal/pipeline/pipeline.go` の Run ループと snapshot 機構 — 95%
- `http1/codec.go` の raw-first patching アルゴリズム (http1 Layer の Channel.Send に移動)
- `internal/cert/` の CA + Issuer — 変更なし
- `internal/flow/` の Stream/Flow ストア — ほぼ変更なし (Message シリアライズを追加)
- safety/intercept/transform ルールの *コンパイル* ロジック — 分割されるが内部は保持
- `internal/macro/` エンジン — send 関数シグネチャを除き変更なし

**置き換えられるもの:**
- `Codec` interface → `Layer` + `Channel` interface
- `Exchange` 構造体 → `Envelope` 構造体 + `Message` interface
- 統一 Pipeline Step → プロトコル別エンジンに dispatch する型付き Step 実装
- 単一 Codec を返す `MakeDialFunc` → `ConnectionStack` を返す stack 構築 helper

**削除されるもの:**
- 「HTTP/2 Codec が多重化を吸収する」設計 — HTTP/2 Layer が自然に N 本の Channel を yield
- 「単一の統一ルールエンジン」前提 — プロトコルが独自のエンジンを持つ
- すべての接続が 1 つの Pipeline session を生成するという暗黙の前提 — WebSocket Upgrade は stack を置き換え、HTTP/2 は N 個の session を生成

---

## 9. Open Questions

### 9.1 HTTP/2 フロー制御 × 長時間ブロックする Pipeline Step — RESOLVED

**解決:** 2026-04-15
**再起草:** 2026-04-23 (2026-04-15 の in-layer aggregation モデルを置換。動機は OQ#2 resolution を参照)
**改訂:** 2026-11-03 (USK-1399: stream-level credit は consumer の読み取りに従う。下記 2・3)

**問題:** HTTP/2 には stream ごとと接続ごとのフロー制御 (WINDOW_UPDATE フレーム) がある。Pipeline Step が数分ブロックする (例: AI エージェントのアクション待ちの `InterceptStep`) と、その stream の WINDOW が埋まり、下流側が stall する。同じ接続上の *多数の* 並行 stream が同時にブロックすると、接続レベル WINDOW が埋まり、HTTP/2 接続全体が stall して無関係な stream にも影響する。

**Resolution: event-granular な HTTP/2 Layer + advertise した stream window で上限が決まる per-stream queue。集約は上位 wrapper Layer。**

初版 resolution (2026-04-15) は HTTP/2 Layer の内部で集約を行い、`Channel.Next()` は stream ごとに完全な `HTTPMessage` を返す設計だった。OQ#2 (gRPC 粒度) の検討で、このモデルは streaming gRPC と両立しない (長時間 bidi stream は「完了」しないため集約対象が無い) ことが明らかになった。根本的な設計ミスは、Pipeline のレイテンシを transport 層に伝搬させていた点。以下の再起草はこの結合を decouple することで是正する。

**決定:**

1. **HTTP/2 Layer は常に event-granular**。Channel は 3 種類の event を yield する: `H2HeadersEvent` (HEADERS フレーム由来)、`H2DataEvent` (DATA フレーム、もしくは BodyBuffer drain chunk 由来)、`H2TrailersEvent` (END_STREAM 付き trailer HEADERS 由来)。
2. **connection-level credit は到着時に返す**。frame reader は DATA フレームごとに、到着した時点で connection-level WINDOW_UPDATE を返す (配送・無視 (closed stream、送信済み GOAWAY 後)・拒否のいずれでも)。接続レベル WINDOW は consumer / Pipeline のレイテンシから完全に decouple され、どれだけ長い hold でも他 stream の connection window を奪わない。
3. **stream-level credit は consumer の読み取りに従い、back-pressure は stream-scoped**。各 stream はメモリ上の event queue を持ち、接続に 1 本の frame reader がそれを埋める (frame reader はこの queue で block しない)。stream-level WINDOW_UPDATE は event が queue を *出た* 時点 — `Channel.Next`、または detach drain で detach reader が bytes を消費した (`io.Pipe` の write が返った) 時点 — で返し、batch する: 蓄積が advertise した `SETTINGS_INITIAL_WINDOW_SIZE` の半分 (既定 16 MiB なら 8 MiB、Firefox の 128 KiB なら 64 KiB、RFC 既定 65535 なら 32767) に達したら、その蓄積量ちょうどの WINDOW_UPDATE を 1 つ送る (ブラウザや `x/net/http2` と同じ)。padding (pad-length byte + padding) は consumer に届かないので到着時に credit し、次の batch に乗せる。END_STREAM 受信後は stream WINDOW_UPDATE を送らない。consumer が止まる (Intercept hold、遅い SSE client、読まない WS-over-h2 peer) と、止まるのは *その stream* だけ (advertise した window で止まる)。接続と他 stream は流れ続ける。
   - **上限。** stream あたりの queued DATA は advertise した stream window を超えない (peer は返されていない credit を超えて送れない)。超えた DATA は stream error: RST_STREAM(FLOW_CONTROL_ERROR) で stream の Channel が失敗し、接続は生き残る (RFC 9113 §6.9.1)。フロー制御は DATA を bytes で縛るがフレーム数では縛らず、header block はまったく縛らないので、stream が未読のまま積む分にはさらに 2 つの上限がある。(a) **event 数上限:** 小さな DATA・長さ 0 の DATA・header block を含む全 queued event を数え、stream あたり `max(1024, window/1024)` 個 (16 MiB なら 16384、128 KiB 以下なら 1024) まで。event ごとの overhead (envelope + raw のコピー) を縛るもので、queued event 1 個あたり平均 1 KiB 以上の window を前提にしている。(b) **header block budget:** queued header block の bytes — raw HPACK block + decode 済み field (field ごとに `SETTINGS_MAX_HEADER_LIST_SIZE` と同じく name + value + 32) — は advertise した stream window を超えない。peer が 1xx HEADERS をいくつでも送れる response stream で効く。header block の bytes を 1 つも持たない queue は block を必ず 1 つ受け入れるので、budget より大きい単一 block (1 MiB fragment / 1 MiB decoded-list の上限まで) も consumer に届く。どちらかを超えると RST_STREAM(ENHANCE_YOUR_CALM) で reset し、queued event の後に stream error を consumer に渡す。どちらの上限も未読で待っている event だけに効き、読み続ける consumer には効かない — ただし stream の consumer が hold 中なら *準拠した* peer でも到達しうる (例: Intercept で hold 中の request に server が SSE を 1 event 1 DATA frame で送ると、Firefox の 128 KiB window では未読 1024 event で reset される)。reset は上限であって peer への判定ではない。各上限の最初の reset は接続ごとに Warn、以降は Debug でログする。
   - **Layer 内 spill なし。** queue はメモリのみで、window が上限。`HTTPAggregatorLayer` は自身が組み立てる body 用に BodyBuffer spill (既定 10 MiB) を持ち続ける。
   - **最悪値 (理論値)** は stream あたり DATA window + header block budget (= window) + 受け入れた header block 1 つ (≤ 約 2 MiB)、つまり約 2 × window + 2 MiB に、event 数上限分の event overhead を加えたもの。接続あたりはそれ × 同時 stream 数: ServerRole (client 側) は request stream が header block を最大 2 つ (request + trailers) しか持たないので 16 MiB + 4 MiB × advertise した MAX_CONCURRENT_STREAMS 500 ≈ 9.8 GiB、ClientRole (upstream) 既定は (2 × 16 MiB + 2 MiB) × peer の MAX_CONCURRENT_STREAMS (100 / 128 / 256 → 3.3 / 4.3 / 8.5 GiB)、ClientRole Firefox は (2 × 128 KiB + 2 MiB) × 100 ≈ 225 MiB。到達には全 stream が window 満杯で未読のまま hold され、*かつ* peer が 1xx で header budget を埋める必要がある。接続単位の queued-bytes budget は保留 (RSS 問題が観測されたら再検討)。
   - **会計順序。** writer は WINDOW_UPDATE を書く *前に* ローカルの受信 window を増やす。peer が update を読んだ直後に送る bytes が古い window で測られることはない。
4. **集約は HTTP/2 Layer の性質ではなく wrapper Layer の責務**。plain HTTP/2 トラフィック向けに `HTTPAggregatorLayer` が H2 event を消費し、request/response ごとに 1 つの `HTTPMessage` を生成する (N6.5 のユーザ可視挙動を保持、HTTP/1.x と parity)。gRPC 向けには `GRPCLayer` が同じ event を消費し `GRPCStartMessage` / `GRPCDataMessage` / `GRPCEndMessage` を生成する (集約しない)。

**なぜこれでフロー制御が解決するか:**

- 接続レベルの ACK は application 層の処理速度から独立: frame reader が DATA フレームを socket から取り出した時点で返る。frame reader 自身は stream の consumer を待たないので、個別 stream のブロックは接続への back-pressure にならない。
- stream あたりのメモリは consumer の停止時間ではなく advertise した stream window (DATA に加え、同じ大きさの queued header block budget と event 数上限) で決まる。USK-1399 以前は両 window を到着時に credit し、上限は 32 slot の per-stream channel だけで、溢れると frame reader が block した — 1 本の未読 stream (読むのを止めた SSE client、hold 中の gRPC / WS-over-h2 message) が、tunnel 間で共有される pooled upstream 接続を含め、接続上の全 stream を止めていた。
- plain HTTP ユーザは HTTPAggregatorLayer 経由で「1 exchange あたり 1 HTTPMessage」の同じ ergonomics を維持する。streaming プロトコル (gRPC、将来の SSE) のユーザは event を到着順に見る。

**却下した代替案:**
- **In-layer aggregation (2026-04-15 resolution):** streaming gRPC をサポート不能。bidi stream で body inspection が passthrough モード化する。
- **Frame-per-envelope streaming without buffering (2026-04-15 以前の原案):** Pipeline hold が接続レベル WINDOW を詰まらせる。本再起草では buffer drain を Pipeline drain から decouple することで修正。
- **Pipeline-driven back-pressure:** 接続レベル stall 問題が同じ。
- **Async Intercept:** MCP tool surface が依存する「intercept は forwarding をブロックする」契約を壊す。

**移行メモ:** N6 / N6.5 / N6.6 で構築した HTTP/2 Layer は in-layer aggregation 実装。これを `HTTP2Layer` (event-granular) + `HTTPAggregatorLayer` (wrapper) に分割する作業は N6 系列 aftermath Issue として N6.7 で追跡。集約アルゴリズムと BodyBuffer integration はそのまま流用し、API 境界のみ移動する。

### 9.2 gRPC Message Envelope の粒度 — RESOLVED

**解決:** 2026-04-23

**問題:** gRPC RPC は event stream である: (request HEADERS) + (request DATA*) + (response HEADERS) + (response DATA*) + (trailers HEADERS)。unary ですら概念的には「start + 1 message + end」。これらをどう Pipeline に surface するか?

**Resolution: event-per-envelope + 専用 gRPC Message 型。**

論理的に異なる各 gRPC event はそれぞれ自身の Message 型を持つ Envelope となる。暫定案と異なり HTTPMessage は headers / trailers に **流用しない** — gRPC 固有のセマンティクス (grpc-status, grpc-timeout, grpc-encoding) は HTTPMessage の型契約 ("HTTPMessage の全フィールドは HTTP として有意でなければならない") に収まらない。新しい Message 型の対応は:

| wire event | Envelope.Message 型 | 発火条件 |
|------------|---------------------|----------|
| Request HEADERS | `GRPCStartMessage` | Direction=Send, Sequence=0 |
| 各 length-prefixed request message | `GRPCDataMessage` | Direction=Send, LPM ごとに 1 つ |
| Response HEADERS | `GRPCStartMessage` | Direction=Receive, Sequence=0 |
| 各 length-prefixed response message | `GRPCDataMessage` | Direction=Receive, LPM ごとに 1 つ |
| Trailer HEADERS (END_STREAM 付き) | `GRPCEndMessage` | Direction=Receive, 末尾 |

5 種類の event は同じ `Envelope.StreamID` (HTTP/2 stream ID) を共有し、`Sequence` が stream 内の順序を示す。「完全な RPC」単位で動作したい Pipeline Step は StreamID で envelope を束ねて集約する。

**粒度は length-prefixed gRPC message (LPM) であって HTTP/2 DATA フレームではない。** 1 つの gRPC message が複数の DATA フレームにまたがる場合も、1 つの DATA フレームが複数の gRPC message を含む場合もある。gRPC Layer は H2 Layer が surface する raw byte stream (`H2DataEvent`) から LPM 境界を reassembly する。`GRPCDataMessage` envelope の `Envelope.Raw` は 5-byte prefix + payload の wire bytes そのまま (圧縮が有効なら compressed)。

**圧縮の扱い:**
- `GRPCDataMessage.Compressed` は wire の flag (5-byte prefix の 1 byte 目) を保持。
- `GRPCDataMessage.Payload` は **常に decompressed** bytes (観察容易性のため)。
- `GRPCDataMessage.WireLength` は wire レベル長 (compressed bytes 長)。
- `Envelope.Raw` は wire そのまま (5-byte prefix + compressed payload)。
- Send 時: `Compressed=true` なら gRPC Layer が交渉済み `grpc-encoding` で `Payload` を再圧縮して書き込む。意図的に malformed な compressed bytes を送り込みたい場合は `Envelope.Raw` を直書きする low-level bypass を使う (raw TCP layer と同じパターン)。

**なぜこれで決着したか:**

- wire の実態と一致 (wire は event stream、型システムもそう)。
- gRPC streaming が first-class: bidi stream は event が到着順に発火し、Pipeline は任意の 1 message を stream 完了を待たずに intercept/transform できる。
- `HTTPMessage` の型契約違反を作らない: 各 Message 型の全フィールドがその event にとって有意。
- Pipeline フロー制御懸念は §9.1 再起草 resolution に委譲 (transport buffer が Pipeline から decouple)。
- MCP `resend_grpc` tool が自然にマップする: 「この stream の event 列を再生、任意で event ごとに edit」。

**却下した代替案:**
- **暫定案 (HTTPMessage を headers / trailers に流用):** Method/URL/Status/Body 空の HTTPMessage を生み、§3.1 design rule (全フィールドが型にとって有意であること) に違反。
- **Aggregated-per-message (メタデータを最初の message に bundle):** headers 観察が最初の LPM 完了まで遅延し、server-streaming で不整合 (headers は message 到着より遥かに早く観察可能なことが多い)。
- **Aggregated-per-RPC:** unary 専用、streaming で不可能。

**付随決定事項:**
- `GRPCDataMessage` 上の Service/Method は関連する `GRPCStartMessage` からの **read-only 非正規化**。service/method を変更したい場合は Start envelope を intercept する。
- grpc-web は本 resolution のスコープ外。独自 layer (`GRPCWebLayer`) が HTTP/1 または HTTP/2 aggregated `HTTPMessage` を wrap する (base64 または binary framing)。`envelope-implementation.md` の Friction 4-C を参照。
- HTTP/2 CONNECT + `:protocol` 拡張 CONNECT (RFC 8441) による WebSocket-over-H2 は N7 milestone の scope 外のまま据え置き。

### 9.3 Starlark Plugin API Shape

**問題:** 現在の `internal/plugin/` は `request.method`、`request.url` などを Starlark 値として公開する。typed Message に変わると、plugin は protocol-shape なオブジェクトを見なければならない。

**提案:** Plugin hook は Protocol フィルタ付きで登録される。例: `register_hook("http", "on_request", ...)`。ハンドラは HTTPMessage、WSMessage などに合った Starlark dict を受け取る。プロトコルが一致しない hook は一切発火しない。

**N8 着手前に決定必須。**

---

## 10. 検討した代替案

### 10.1 Exchange を維持して、すべてを Metadata map[string]any に入れる

**却下理由:** 型安全でない、すべての Step と plugin が map に対して string キーアクセスをする必要がある、IDE 補完が失われる、HTTP bias を型レベルで符号化する (フィールドが技術的には存在しなくても)。

### 10.2 固定フィールドのsum型 (`HTTP *HTTPMessage; WS *WSMessage; ...`)

```go
type Envelope struct {
    // identity + raw...
    HTTP *HTTPMessage
    WS   *WSMessage
    GRPC *GRPCMessage
    Raw  *RawMessage
}
```

**検討したが `Message` interface 方式を優先して却下** した理由:
- 新しいプロトコルを追加するたびに `Envelope` 構造体を触る必要がある
- Pipeline Step は結局 `if env.HTTP != nil {}` のチェーンを書くことになり、それは type-switch と等価だが Go では idiomatic でない
- interface メソッドとしての `CloneMessage()` は、各フィールドを個別にクローンするよりクリーン

interface アプローチのほうが Go idiomatic で拡張可能。トレードオフ (interface メソッド呼び出しオーバーヘッド) はこのワークロードでは無視できる。

### 10.3 プロトコルごとの Pipeline (共有 Pipeline 型なし)

```go
type HTTPPipeline struct { steps []HTTPStep }
type WSPipeline struct { steps []WSStep }
// ... プロトコルごとに 1 つ
```

**却下理由:**
- 共有 Step (Record、RateLimit、HostScope) をプロトコルごとにインスタンス化する必要がある
- Pipeline.Without() のロジックを重複実装する必要がある
- Snapshot 機構の重複
- 「汎用 pipeline + 型付き dispatch」アプローチは、30% の複雑さで 95% の型安全性を提供する

### 10.4 Pipeline を Hook システムで置き換える

Step チェーンの代わりに、well-defined なライフサイクル hook (`on_http_request`、`on_ws_frame`、`on_tcp_chunk`、…) を公開して subscriber に登録させる。

**却下理由:**
- 順序管理が分散する (すべての hook に priority が必要)
- variant-snapshot の配置が曖昧 (hook ごとに 1 回? 全体で 1 回?)
- macro 用の `Pipeline.Without()` が難しい
- Pipeline の線形性は MITM 処理の実際の流れと一致する (Scope → Safety → Intercept → Transform → Record)

Pipeline という concept は健全; 問題は `Exchange` であり `Pipeline` ではない。

### 10.5 Envelope を極限まで縮小 (identity + raw のみ)

```go
type Envelope struct {
    StreamID, FlowID string
    Sequence int
    Direction Direction
    Protocol Protocol
    Raw []byte
    // Message なし
}
```

そうすると各プロトコルは完全に独立した Channel 型を持ち、それぞれが独自の message オブジェクトを公開する。

**却下理由:**
- Pipeline Step interface が generic か protocol ごとに重複する必要がある
- 共有 Step (Record) は reporting 用にも Message フィールドを観察できない
- よくあるケース (1 つの Envelope 型が 1 つの Pipeline を通る) が、実際には必要ない極端論のために犠牲になる

現在の提案 (Envelope + Message interface) は、*有用な* 共有型の最小形である。

---

## 11. 承認記録と延期項目

この RFC は 2026-04-12 をもって **accepted** となった。実装は N1 から進める。

**承認時点で完了:**
- [x] 日本語翻訳が存在する (`envelope-ja.md`)
- [x] 実装戦略が文書化されている (`envelope-implementation.md`)
- [x] N1–N9 マイルストーンを Linear で作成済み
- [x] M36–M44 マイルストーンと未完了 issue をキャンセル済み

**実装フェーズに延期 (マイルストーン別のゲート):**
- [x] Open Question #1 (HTTP/2 フロー制御 vs Pipeline レイテンシ) — **解決済 2026-04-15; 再起草 2026-04-23: event-granular HTTP/2 Layer + HTTPAggregatorLayer wrapper (§9.1)**
- [x] Open Question #2 (gRPC envelope 粒度) — **解決済 2026-04-23: event-per-envelope + GRPCStart/Data/End 専用型 (§9.2)**
- [ ] Open Question #3 (Starlark plugin API shape) — **N8 着手前に解決**
- [ ] Envelope + Message Go interface がコンパイル・検証できている — **N1 の成果物**
- [ ] InterceptStep の疑似コードレベル実装で dispatch パターンが証明されている — **N3 の成果物**
- [ ] 移行の再利用 % が実ファイルサイズで検証されている — **各 N マイルストーンの振り返りで検証**
- [ ] パス不明なチェックにおけるパス限定ルール: 残る制限 — **2026-10-20 受容 (USK-1130)**、設計は §3.8「`path_prefix` にも同じ構造」。(D1) パス限定の **deny** は、同じホストへの TLS passthrough relay や raw 経路では決して発火しない: これらの経路はパスを生まず、deny を「パス不明ならマッチ」に広げると、オペレータがパスに限定したつもりのトラフィックまで拒否してしまう。弱められたわけではなく、以前からそこではマッチしていなかった。**再オープン条件:** オペレータがパス deny で passthrough / raw トラフィックもカバーされると期待した場合 (`docs/help/security.md` に記載: ホスト自体を deny する)。(D2) ~~gRPC / gRPC-Web は `HTTPScopeStep` がパスチェックしないため、path-pending な接続では拒否される~~ — **USK-1236 / USK-1376 で解消**: `HTTPScopeStep` が各 RPC の Start (authority、Host メタデータ、ワイヤ上のパス) を判定し、`HostScopeStep.requestPathChecked` が `grpc` / `grpc-web` を許可する。`tcp_forwards` の `grpc` アームは暫定ゲートになった。(D3) 経路が内側のバイトから初めて判明するトンネル (CONNECT / SOCKS5 の平文 bytechunk、未知の ALPN、`tcp_forwards` `auto` の raw フォールバック) は暫定的に許可され、どちらの方向にも 1 バイトも中継する前に raw relay の継ぎ目で拒否される (§3.8、レビュー S-1)。upstream への dial は既に済んでいるが、クライアントのバイトは届かず、upstream のバイトもクライアントに届かない。**再オープン条件:** パス限定 allow では raw でホストに接触すること自体を禁じるべき、という要件 — そのためには inner-dispatch 経路での dial 前拒否が必要。

---

## Appendix A: 命名の決定

- `Envelope` over `Message` — 外側の container は typed message を包む envelope。payload 型は `Message` と呼び内部 interface とする
- `Layer` over `Stage` — ネットワーク文献の用語と一致させる
- `Channel` over `Stream` or `Codec` — "Codec" は取り除きたい融合を引きずる; "Stream" は既存の `flow.Stream` 用語と衝突
- `ConnectionStack` over `LayerStack` — 接続ごとのライフタイムを強調
- `HTTPMessage` over `HTTPExchange` — "Exchange" は旧モデルの残滓

## Appendix B: 用語集

| 用語 | 意味 |
|------|---------|
| Envelope | identity、raw bytes、typed Message を持つ protocol-agnostic な外側の container |
| Message | プロトコル固有の構造化 payload (interface + 実装) |
| Layer | Channel を yield する接続レベルのコンポーネント |
| Channel | Pipeline の入出力単位; 1 つの Channel が 1 回の RunSession を駆動する |
| ConnectionStack | クライアント接続ごとの mutable な layer stack、Connector が所有 |
| Byte-stream layer | TCP、TLS — `net.Conn` を `net.Conn` に変換する |
| Message-stream layer | HTTP/1、HTTP/2、WS、gRPC、SSE — Channel を生成する |
| Envelope-only Step | `Envelope` フィールドのみを使う Pipeline Step (protocol-agnostic) |
| Message-typed Step | `env.Message` で type-switch する Pipeline Step |
| Variant snapshot | Pipeline.Run エントリ時に取る Envelope のクローン、変更検出に使用 |
