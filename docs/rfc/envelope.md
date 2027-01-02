# RFC-001: Envelope + Layered Connection Model

**Status:** Accepted
**Authors:** usk6666, Claude
**Created:** 2026-04-11
**Accepted:** 2026-04-12
**Supersedes:** `docs/architecture-rewrite.md` (M36–M44)
**Companion docs:**
- `docs/rfc/envelope-ja.md` — Japanese translation
- `docs/rfc/envelope-implementation.md` — Implementation strategy, file copy table, pseudo-code friction list, design rationale cross-references

## TL;DR

Replace the single HTTP-biased `Exchange` struct and the flat `Codec` abstraction with:

1. **`Envelope` + typed `Message` interface** — a minimal protocol-agnostic outer struct that carries identity, raw bytes, and a typed payload. Each protocol defines its own `Message` implementation (HTTPMessage, WSMessage, GRPCMessage, RawMessage, SSEMessage, TLSHandshakeMessage).
2. **`Layer` + `Channel` stack** — connections are an explicit stack of layers (TCP → TLS → HTTP/1 or HTTP/2 → WebSocket/gRPC/SSE). Each layer yields one or more `Channel`s. Pipeline runs on `Channel`s, not connections.
3. **Pipeline stays protocol-agnostic by type** — Steps are either `Envelope-only` (work on identity/raw/context) or `Message-typed` (type-switch on `env.Message`). Rule engines for Intercept/Transform/Safety split per protocol.

This eliminates the HTTP bias in the data model, unlocks HTTP request-smuggling diagnostics (raw-over-TLS), makes HTTP/2 multiplexing and gRPC/WebSocket wrapping structurally honest, and preserves ~70% of the existing M36–M39 implementation as-is.

---

## 1. Motivation

### 1.1 The HTTP Bias in `Exchange`

The current `exchange.Exchange` struct (defined in `internal/exchange/exchange.go`) contains these L7 fields:

```go
Method   string       // HTTP verb
URL      *url.URL     // HTTP target
Status   int          // HTTP status code
Headers  []KeyValue   // HTTP-style header KV
Trailers []KeyValue   // HTTP/gRPC trailers
Body     []byte       // unstructured byte blob
```

These fields are natural for HTTP but conceptually wrong for every other protocol:

| Field | WebSocket | gRPC message | TCP | SSE |
|-------|-----------|--------------|-----|-----|
| `Method` | no such concept | `/service/method` is a path, not a verb | none | none |
| `URL` | only at initial Upgrade | `service+method` is closer | none | URL + event name |
| `Status` | close codes, not 4xx/5xx | `grpc-status` (different from HTTP status) | none | none |
| `Headers` | no frame-level headers (only `Opcode`) | trailers belong to HTTP/2 layer, not the gRPC message | none | event fields |
| `Body` | typed (text vs binary) | length-prefixed single message | raw chunk | structured event |

Every non-HTTP protocol either leaves most fields empty or smuggles its data into `Metadata map[string]any`. This is a **type-system lie**: the `Exchange` struct claims to be protocol-agnostic while actually being "HTTP with optional fields".

### 1.2 The HTTP Bias in Pipeline Steps

The Step implementations in `internal/pipeline/` inherit the bias:

- `ScopeStep.Process` matches on `ex.URL` — non-HTTP protocols never match.
- `InterceptStep.MatchRequestRules(ex.Method, ex.URL, ex.Headers)` — HTTP signature.
- `TransformStep` delegates to `rules.Pipeline.TransformRequest(Method, URL, Headers, Body)` — HTTP signature.
- `SafetyStep` checks header+body — no-op for header-less protocols.

The result: **Pipeline "runs" on all protocols, but effectively does nothing for non-HTTP.** The L4-capable principle exists in the README but not in the code.

### 1.3 Layer Conflation in `Codec`

The current `Codec` interface assumes "1 connection = 1 Codec = 1 protocol". This breaks for:

- **HTTP request smuggling diagnosis** — The user needs to write arbitrary bytes over a TLS-terminated connection *without* an HTTP parser in between. There is currently no way to acquire a TLS-wrapped channel without the HTTP/1.x Codec being forced on top.
- **HTTP/2 multiplexing** — The current design says "multiplexing is absorbed inside the Codec". This requires one Codec instance to internally manage N concurrent streams while exposing a single `Next()/Send()` surface, which is a structural mismatch.
- **WebSocket Upgrade** — The current plan is "Codec internally switches parsers". The byte stream below is the same, but the abstraction hides the transition and makes buffered-reader hand-off implicit.
- **gRPC over HTTP/2** — gRPC is naturally "a wrapper over one HTTP/2 stream". Making it a sibling `Codec` to HTTP/2 is a category error.
- **TLS metadata observation** — SNI / ALPN / peer cert / fingerprint are TLS-layer concerns, currently buried in `Connector` and `DialOpts` with no first-class surface.

### 1.4 What an MITM Diagnostic Tool Actually Needs

Re-deriving from first principles, the truly shared essence of MITM observation is minimal:

1. **Identity** — stream/flow/sequence/direction, so messages can be located in time.
2. **Wire fidelity** — raw bytes preserved exactly as observed.
3. **Provenance** — which protocol layer produced this message.
4. **Recording hook** — a uniform way to persist everything.
5. **Mutation trace** — before/after snapshot for variant recording.

**That is all that is universally shared.** Everything else (Method, URL, Status, Headers, Opcode, grpc-status, CloseCode, SSE event fields) is protocol-specific and should live in a protocol-specific type.

---

## 2. Non-Goals

This RFC does **not** attempt to solve:

1. **HTTP/2 flow-control × Pipeline latency** — the question of what happens when an Intercept step blocks a Pipeline for minutes while HTTP/2 connection-level WINDOW fills up. Tracked as Open Question #1 (§9.1).
2. **gRPC message granularity** — whether headers/messages/trailers are separate Envelopes or one per RPC. Tracked as Open Question #2 (§9.2).
3. **Upstream HTTP/2 connection pooling** — coalesced-connection handling, idle timeout, max streams per connection. Deferred to a dedicated design doc once §9.1 lands.
4. **MCP tool API redesign** — the RFC notes that protocol-split `resend_*` tools become natural, but the tool surface redesign is a separate deliverable.

These are important but orthogonal to the data model and layer structure.

---

## 3. Core Concepts

### 3.1 Envelope

The outer container. Protocol-agnostic. Holds identity, raw bytes, provenance, cross-layer context, and a typed Message.

```go
package envelope

type Envelope struct {
    // --- Identity (shared across all protocols) ---
    StreamID  string     // connection/RPC-level grouping
    FlowID    string     // individual message unique id
    Sequence  int        // order within the stream (0-origin)
    Direction Direction  // Send (client→server) | Receive (server→client)

    // --- Provenance ---
    Protocol Protocol    // which layer produced this envelope

    // --- Wire fidelity (read-only view for Pipeline; authoritative bytes) ---
    Raw []byte

    // RFC §9.3 D4 "Raw wins" marker: Raw is caller-authored bytes the Layer
    // must write verbatim, ignoring Message. Set by the Pipeline on a plugin
    // msg["raw"] write; cleared by any later Step that changes the Message.
    // Layers consult Envelope.RawWins() (marker AND len(Raw) > 0). USK-1079.
    // Refused (never set) on h2 HTTPMessage / gRPC Start+End / gRPC-Web
    // Start, whose Raw cannot be written verbatim (§9.3 D4, USK-1237).
    RawAuthoritative bool

    // --- Protocol-specific structured view ---
    Message Message      // interface; typed by Protocol

    // --- Connection-scoped context accessible to any Step ---
    Context EnvelopeContext

    // --- Layer-internal state; Pipeline must not type-assert ---
    Opaque any
}

type EnvelopeContext struct {
    ConnID     string        // unique per client TCP connection
    ClientAddr net.Addr      // original client address
    TargetHost string        // CONNECT destination or SOCKS5 target
    ServerAddr net.Addr      // upstream leg only: the upstream socket's peer (USK-1116)
    UpstreamProxy string     // upstream leg only: proxy dialed through, "scheme://host:port", no userinfo
    TLS        *TLSSnapshot  // non-nil if a TLS layer is in the stack
    ReceivedAt time.Time     // wall-clock at Next() time
}

type TLSSnapshot struct {
    SNI               string
    ALPN              string
    PeerCertificate   *x509.Certificate
    ClientFingerprint string // JA3 or JA4 hash of the client's ClientHello
    Version           uint16
    CipherSuite       uint16
}
```

**`Raw` of synthetic sends (USK-1454).** `RecordStep` records a Send envelope before the Layer encodes it (§9.3), so an envelope an MCP tool builds from scratch carries no Layer-observed bytes. The MCP synthetic producers — `resend_ws`, `resend_http`, `fuzz_http`, `resend_grpc` and `fuzz_grpc` (which shares the gRPC dispatch) — therefore fill `Envelope.Raw` with the bytes the Layer will send **before** the Pipeline runs, so the send row's `raw_request` is what went on the wire. `fuzz_http` does it per variant, after the positions and `§var§` expansion. Shapes follow the live recording: HTTP/1.x is the full request (`http1.EncodeWireBytes`, which shares the request head with the channel's synthetic send); HTTP/2 (`h2` / `h2c`) is the unframed HPACK header block, then the body, then the unframed trailer block (`httpaggregator.EncodeUnframedSendRaw`, with the dial's pseudo-header fingerprint); gRPC Start / End are the unframed HPACK header / trailer blocks from one per-call encoder (`grpc.SendRawEncoder`), and an uncompressed gRPC Data is its length-prefixed message (a compressed Data keeps an empty `Raw`). The HPACK blocks come from a freshly allocated encoder with a 4096-byte table, so they are byte-exact only for the first header block(s) of a fresh connection whose peer keeps the default `SETTINGS_HEADER_TABLE_SIZE` and whose Layer starts at that size too (the default fingerprint; a Firefox-shaped Layer starts at 65536 and prefixes a table size update) — every resend dials its own connection; otherwise they decode to the same fields. Setting `Raw` does not change the wire: the HTTP/1.x Layer writes `Raw` only when `RawAuthoritative` (never set by these producers), the HTTP/2 aggregator never writes it, gRPC Start / End are rebuilt from their fields, and a gRPC Data's `Raw` equals what `sendData` would build. A send that is later dropped or blocked was still pre-encoded; an encoder error leaves `Raw` empty (Debug log) and never fails the send. Plugin and Transform edits follow the live convention (the modified variant's Raw is the WireEncoder output).

**Upstream peer (USK-1116).** `ServerAddr` and `UpstreamProxy` follow the per-Layer rule: they are stamped only on the upstream-facing Layer's template (`connector.WithUpstreamPeer` at every upstream Layer construction site, including h1 / h2 redial, which overwrite the values copied from the stale Layer), so they ride on Receive envelopes and stay empty on the client leg. `ServerAddr` is `upstreamConn.RemoteAddr()` — the socket the proxy actually talked to, which is the upstream proxy when one was used, never the dial-target hostname; on an h2 pool hit the pooled Layer's own socket is authoritative. `UpstreamProxy` is the proxy URL the dial resolved (per-listener override and rotation included), carried by a marker wrapper on the raw TCP conn from `dialTCP` and rendered as `scheme://host:port` with userinfo dropped so no credential reaches the flow store. RecordStep writes both onto `Stream.ConnInfo` as soon as the stream is handed to an upstream socket, independently of whether anything is ever received (USK-1302): each lazy upstream dial closure in `internal/proxybuild` calls `Pipeline.RecordUpstreamPeer` with the template of the upstream Layer it picked (the pooled or redialed h2 Layer the stream actually opened on; the h1 Layer from `EnsureFresh`, re-recorded by the stale-conn retry wrapper when a replay moves the exchange onto a redialed Layer), right before the first Send goes upstream. A raw (`bytechunk`) relay has no lazy dial, so it records the upstream Layer's peer when its session ends. Receive envelopes still project the same fields; a write happens only when the pair differs from the one last written for the stream, so a normal stream costs one update. A stream whose upstream dial failed — or that was blocked / dropped before being forwarded — never reaches an upstream Layer and keeps both fields empty. RecordStep also stamps `ConnInfo.ClientAddr` (from the listener's per-connection ctx) and `Stream.ListenerName` (construction-time `WithListenerName`, i.e. configuration) at stream creation.

**Design rule:** Any field on `Envelope` (not on `Message`) must be meaningful for *every* protocol, including raw TCP. If a field is HTTP-shaped, it belongs on `HTTPMessage`, not `Envelope`.

### 3.2 Message

A protocol-specific payload type. Implements a minimal interface so that `Envelope.Clone()` and generic Step code can work uniformly.

```go
type Message interface {
    // Protocol returns the protocol identifier. Must match Envelope.Protocol.
    Protocol() Protocol

    // CloneMessage returns a deep copy for variant snapshotting.
    CloneMessage() Message
}
```

#### 3.2.1 HTTPMessage

Represents one HTTP request or response. Used by HTTP/1.x and HTTP/2 layers alike.

```go
type HTTPMessage struct {
    // Request-side fields (valid when Envelope.Direction == Send)
    Method    string
    Scheme    string   // "http" | "https"
    Authority string   // Host header or :authority
    Path      string   // wire form: request-target / :path up to the first '?', percent-encoding untouched (USK-1139)
    RawQuery  string
    ConnectProtocol   string   // HTTP/2 :protocol (RFC 8441 extended CONNECT)
    PseudoHeaderOrder []string // HTTP/2 only: request pseudo-header names in wire order (USK-1438)

    // Response-side fields (valid when Envelope.Direction == Receive)
    Status       int
    StatusReason string  // "OK", "Not Found" (for HTTP/1.x wire fidelity)

    // Both directions
    Headers    []KeyValue  // order-preserved, case-preserved
    Trailers   []KeyValue
    Body       []byte
    BodyBuffer *bodybuf.BodyBuffer // disk-spilled body (Body == nil)
    BodyStream *BodyStream         // body forwarded while it is read (Body == nil, BodyBuffer == nil)
}
```

**Note:** HTTP/2 and HTTP/1.x share this type. The layer below is responsible for translating to/from wire-specific representation. `HTTPMessage` is the *natural* form for both.

**`PseudoHeaderOrder` (USK-1438)** is HTTP/2-only position data: the request pseudo-header names (`:method`, `:scheme`, `:authority`, `:path`, `:protocol`) in the order the client's HEADERS carried them, each once (first occurrence). It holds no values — those stay in the structured fields, so an edit of `Path` or `Method` keeps its position. The HTTP/2 Layer fills it on `H2HeadersEvent.PseudoOrder`, `httpaggregator` copies it onto the message and back, gRPC and gRPC-Web carry it in their Layer-internal `Opaque`, and the plugin message builder preserves it (it is not exposed to Starlark). It is nil for HTTP/1.x, responses and messages the proxy builds itself (resend, fuzz, synthetic responses). Only the upstream send under the `none` fingerprint (§3.4.3) and the modified-variant re-encode read it. Resend / fuzz from a recorded flow do not restore it.

**Wire-form path surfaces (USK-1139):** `Flow.URL` is stored with the wire path byte-exact (`internal/envelope/wirepath.go`). JSON output surfaces — JSONL export, HAR `request.url`, the MCP `query` tool — cannot carry bytes that are not valid UTF-8, so they show exactly those bytes `%XX`-escaped (`envelope.WireURLStringJSONSafe`); a JSONL import of such a row therefore stores the escaped text. Security gates (Input SafetyFilter `url` / gRPC `service` / `method` targets, the MCP-plane resend / fuzz safety check) match either the wire path or its single-pass percent-decoded form and fail closed. TargetScope `path_prefix` goes further (USK-1131, `internal/connector/scope_path.go`): the path and the prefix are each read 24 ways — percent-decoding all `%XX` or all but `%2F`, `\` kept or read as `/`, `;` parameters kept or stripped per segment, RFC 3986 §5.2.4 dot removal with `//` kept / collapsed before / collapsed after — and compared reading by reading. A deny fires when the literal check or any reading matches; an allow admits only when the literal check and every reading match. Only verdicts change; the wire bytes and the recording are untouched. Comparison stays case-sensitive and decoding runs once.

##### HTTP/1.x request-line whitespace (USK-1544)

RFC 9112 §3 lets a recipient parse the request line on whitespace-delimited word boundaries, treating any run of SP, HTAB, VT (`0x0B`), FF (`0x0C`) or bare CR as the separator and ignoring whitespace before it. Lenient servers do, so the HTTP/1.x parser (`internal/layer/http1/parser`, `splitRequestLine`) reads the line the same way rather than splitting on single SPs only: whitespace before the method is skipped, and the method, request-target and version are separated by runs of those bytes. Only those ASCII bytes count — a multi-byte UTF-8 sequence in the target (U+00A0, U+0085) never splits it. Everything after the second separator is the version as read. `Method`, `Path` / `RawQuery` and `Proto` are therefore the parts such a server acts on, and the Safety Input Filter, the target scope's `path_prefix` rules, intercept, transform and plugins judge that reading.

- *Anomaly.* A line that is not exactly `METHOD SP target SP version` records `RequestLineWhitespace` (`http_anomaly_request_line_whitespace`), with a detail naming what was seen (`leading whitespace`, `HTAB separator`, `VT separator`, `FF separator`, `bare CR separator`, `repeated separator`, `trailing whitespace`, `extra words after version`). Trailing whitespace and further words stay in the version as read. A clean single-SP line records nothing. CR / LF bytes before the line stay separate: they are counted by `StartLineOffset` and recorded as `LeadingEmptyLines` (USK-1541); whitespace after them belongs to the line.
- *Wire fidelity.* The line is neither rejected nor rewritten: `WireHead` / `Envelope.Raw` keep it as received and an unchanged request is forwarded byte-for-byte (zero-copy). When the head is rebuilt — an edit of the method or request-target, or a header edit that re-serializes the head — the request line is written as `METHOD SP target SP version` with single SPs: the CR / LF prefix is kept, the original whitespace is not. That rebuilt line is the modified variant; the original variant keeps the wire bytes.
- *Shared reader.* `parser.ParseRequestLine` (the capacity-rejection path) uses the same split. The tunnel routing rule (§3.4.2 "Tunnel request-line rule") follows it.

##### HTTP body streaming (USK-1409, USK-1414, USK-1401)

A body is either **buffered** (`Body` / `BodyBuffer`: read whole before the Envelope is emitted) or **streamed** (`BodyStream`: the Envelope is emitted after the header section and the body is read while the consumer forwards it). HTTP/1.x streams both directions — response bodies on the upstream-facing Layer (USK-1409), request bodies on the client-facing Layer (USK-1414, see "Request bodies" below) — and so does HTTP/2 (USK-1401, see "HTTP/2" below). gRPC never goes through the aggregator (its Layer streams by design); gRPC-Web stays buffered.

**Decision.** `layer.BodyModeFunc` (`internal/layer/bodymode.go`) maps the header-only `(Envelope, HTTPMessage)` to `Buffer`, `Stream` or `BufferUpTo(limit)`. `proxybuild.NewHTTPBodyModeFunc` builds it from the live engines and `connector.BuildConfig.ResponseBodyMode` / `RequestBodyMode` (the same predicate, which branches on the Envelope's `Direction`) thread it into `http1.WithResponseBodyMode` at every upstream-facing and `http1.WithRequestBodyMode` at every client-facing HTTP/1.x construction site; a nil predicate (MCP resend / fuzz, direct users) buffers. For HTTP/2 the same predicates reach `httpaggregator.WrapOptions.BodyMode` (requests on the client-facing `RoleServer` aggregator, responses on the upstream-facing `RoleClient` one; see "HTTP/2" below). The production predicate buffers when something needs the body whole — an Intercept rule matching the head (`InterceptEngine.MatchRequest` / `MatchResponse`), a `replace_body` Transform rule matching it (`TransformEngine.MatchesReplaceBody`), and for requests any Safety Input body-target rule (`SafetyEngine.HasBodyTarget`, §3.7) — returns `BufferUpTo(plugin_max_body_size)` when a plugin registered an `http` `on_request` / `on_response` hook, and otherwise streams. It consults the engines on every message, so a rule added mid-stream applies from the next message; Steps treat a `BodyStream` message as ineligible (InterceptStep never holds it; `replace_body` skips a nil body; the plugin view reports `ErrBodyTooLarge`, so the hook is skipped like an over-cap body). The HTTP/1.x Layer decides the SSE bypass first and never consults the predicate for 1xx / 101, 204, 304, a response to HEAD / CONNECT, a response with no framed body bytes (`parser.ResponseFraming`, the rule the parser reads the body with: 1xx / 204 / 304, a response to HEAD, a 2xx response to CONNECT — RFC 9112 §6.3 rule 2 — `Content-Length: 0` or an invalid `Content-Length`; a response with neither `Transfer-Encoding: chunked` nor `Content-Length` is close-delimited, rule 8, and is consulted whether or not it carries `Connection: close`, USK-1470), or gRPC-Web (request or response `Content-Type: application/grpc-web*`). For `BufferUpTo(L)` (L clamped to `max_body_size` − 1, the most the probe can buffer) a `Content-Length` above L streams at once; otherwise up to L+1 body bytes are read on the receive loop and the body is buffered when it ended within L, else streamed with the bytes already read replayed first. That probe is sized by the bytes it reads, not by L, and holds them as a buffered body is held — in memory up to `body_spill_threshold`, then in a spill file bounded by `max_body_size`. On HTTP/1.x the probe also stops once its raw capture (the wire bytes it must replay, chunk framing included) reaches 2 × `max_body_size`, and the body then streams with the probed prefix replayed, as one over L does (USK-1495): a heavily framed body — one-byte chunks, long chunk extensions — is forwarded and recorded verbatim and skips the plugin hook even when its decoded body would have fit L. The probe reads at most 32 KiB per `Read` and the parser bounds the chunk framing one `Read` adds (`parser.MaxChunkFramingPerRead`), so the capture, capped one such `Read` above that budget, is not cut on the way; only the parser's one documented exception to that bound, the terminal chunk's trailer section, can still cut it, and that body has ended, so it is buffered. Every zero-size chunk is the terminal one — `00` and `0000` included (RFC 9112 §7.1 `last-chunk = 1*("0")`, USK-1508) — so no run of zero-size chunks can grow the capture within one `Read`.

**`BodyStream`** (`internal/envelope/bodystream.go`) is a concrete one-shot type. `Read` yields semantic (de-chunked) bytes. `Observe(onSemantic, onRaw)` registers observers that see every semantic chunk `Read` returns and every wire chunk the producer reports, on the reading goroutine, in order; `OnComplete(func(BodyResult))` runs exactly once when the body ended (normally, by error, or by `Close`), immediately when registered later. `BodyResult` carries trailers, anomalies (e.g. `AnomalyTruncatedBody`, trailer anomalies), byte counts, `Truncated` and `Err`. `Close` is idempotent; closing an unread body reports `ErrBodyStreamClosed`. Nothing wraps the stream: the producer is reachable through `Source()`.

**HTTP/1.x producer.** The parser's body readers accept a synchronous raw tap (`parser.RawTapSetter`): from then on every wire byte of the body — chunk-size lines with extensions, data, CRLFs, the terminal chunk and trailers, or identity bytes — is passed to the tap as it is read. The receive loop emits the head (`Envelope.Raw` = header section only, like the SSE bypass) and then waits on the body's completion (or Layer close) before parsing the next response; the exchange stays at the head of the pending queue meanwhile, so `HealthCheck` never reads the conn mid-body. An abnormal end — upstream cut, framing error, body closed unread — marks the Layer dead; for a cut / framing error the exchange's terminal error is stored on the reading goroutine before `Read` returns, so the consumer's next `Next` reports it (Stream `error`).

**Forwarding.** The HTTP/1.x client Channel's `Send` owns the stream: it writes the head, installs the raw tap as its writer and reads the body, so the upstream's body wire bytes reach the client verbatim and incrementally — never re-chunked (§1 wire fidelity). An upstream cut ends the body, not the `Send`: the bytes received are written and the client connection is closed. A close-delimited body (RFC 9112 §6.3 rule 8) ends cleanly at the upstream close, buffered or streamed, and is recorded `complete`; the upstream Layer is then marked dead (`Retired`), and no length is added when it is relayed. The client connection ends after any final response whose *written* head makes it non-reusable — a `Connection: close` token, HTTP/1.0 without keep-alive, or a close-delimited body (the client sees its end only as the close; RFC 9112 §9.3, §9.6): the client-facing Layer half-closes and lingers (the 414 / 431 path) and parses no further request. The head as written decides (zero-copy, patched opaque, synthetic or streamed), so a plugin that removes `Connection: close` keeps the connection; a raw-authoritative response is not evaluated (USK-1470). No live path pairs the two protocols' streamed bodies: an HTTP/1.x `Send` refuses a body another protocol produced (error, stream closed), and `httpaggregator` re-frames a foreign body semantically — one DATA per `Read`, never collected into larger chunks, the `BodyResult` trailers after the last DATA, `Envelope.Raw` never written. The session closes any stream that never reached a `Send` (Drop / Respond / early error) before `OnComplete`, so its Flow is saved before the Stream's final state.

**HTTP/2 (USK-1401).** `internal/layer/httpaggregator` (`body_stream.go`) applies the predicate where it would otherwise start collecting a body — after 1xx, extended CONNECT (request and 2xx accept), SSE 2xx and `END_STREAM` HEADERS have taken their own early returns; a classic (non-extended) CONNECT request is always buffered. The predicate sees exactly the head Envelope emitted: the Layer's context template (`TargetHost`, `ConnID`) and, on a response, the paired request's `RequestMethod` / `RequestPath` / `RequestRawQuery` / `RequestAuthority`, so `bodylessResponse` sees HEAD / CONNECT. proxybuild threads the predicates at every h2 stream pair (CONNECT MITM, h2c, tcp_forwards) and keeps them on a stream opened on a redialed upstream Layer (`WrapOptions.WithLayer`); the gRPC-Web branches of the dispatcher clear them (the gRPC-Web Layer reassembles whole bodies; on the upstream side the branch follows the request protocol, whatever the response content-type).

- *Head and ownership.* A streamed message is emitted after its HEADERS (`Envelope.Raw` = the HEADERS block, `ReceivedAt` = header arrival) with a `BodyStream` whose source pulls the stream Channel's `Next` itself, one event per `Read`, on the consumer's goroutine; the read context derives from the `Next` that emitted the head and `Finish` cancels it, so a read in flight returns. Until the body ended the aggregator never reads the stream: its `Next` first settles the body — a body ended cleanly continues to the stream (`io.EOF` after `END_STREAM`); a body nobody started reading (the Pipeline answered or dropped the message) is closed as abandoned and `Next` returns `io.EOF` (without this a `Next` after a Respond to a streamed request would wait for a body nobody reads); a body that ended with an error returns that error. No goroutine is added: the session reads and calls `Next` on one goroutine per direction.
- *One DATA frame, one DATA event.* A consuming aggregator's `Send` writes the HEADERS (without `END_STREAM`) and forwards every event the source pulls as it is read: each received DATA frame as one DATA event with its `END_STREAM` flag — the writer splits only at the peer's `MAX_FRAME_SIZE` / flow-control window, it never coalesces (the buffered path's 64 KiB re-chunking does not apply) — and trailer HEADERS after the last DATA. Padding is hop-by-hop: it is not forwarded (its credit was returned on arrival, §9.1). Back-pressure is real: the source returns stream credit to the producing peer only as the consumer's writer gets the bytes onto the other wire.
- *Ends.* An upstream `RST_STREAM` mid-body (or a connection drop / GOAWAY refusal before `END_STREAM`) ends the body truncated (`AnomalyTruncatedBody`, `BodyResult.Err` = the stream error, peer wire code kept): the client received the DATA forwarded so far, no `END_STREAM` is sent, the consumer's `Send` returns nil ("the body ended, not the `Send`"), the producing aggregator's next `Next` returns the stored error and the session resets the client stream with the upstream's code verbatim (USK-1269 relay). A client reset mid-request-body ends the request the same way and the session's teardown resets the upstream stream with CANCEL. A client that resets mid-response is unchanged (`lateClientErrorWatcher`). The Stream is `error` in each case and the partial body is recorded. A *buffered* response cut the same way before `END_STREAM` — `RST_STREAM(NO_ERROR)` or a connection drop (both `io.EOF` from the stream Channel), or a reset with any other code — is emitted by the upstream-side aggregator with the body collected so far and `AnomalyTruncatedBody` (USK-1424; the detail and terminal error are the streamed path's, shared through `classifyBodyEnd`), and its next `Next` returns the terminal error. The client-facing aggregator's `Send` withholds it (writes nothing, returns nil: the proxy never synthesizes a response the upstream did not complete), so the client gets no HEADERS, only the session's reset — the upstream's code for a reset, CANCEL for `NO_ERROR` or a drop; the Receive Flow records the partial body and raw bytes, and the Stream is `error`. A read the proxy ended itself (context cancelled, aggregator closed) and the request side are not affected. A buffered response over `max_body_size` is emitted the same way with `BodyTooLarge` and withheld from the client the same way (USK-1486; see "Buffered body over `max_body_size`" below). *Known gap — gRPC-Web over HTTP/2* (always buffered): the client likewise gets no HEADERS, only a reset, and the Receive Start flow keeps the raw DATA; but the reset is CANCEL even for an upstream reset with another code, the gRPC-Web flows carry no truncation anomaly (a partial LPM shows only as `grpc_anomaly_malformed_lpm`), and the Stream is recorded `complete`, not `error`.
- *Oversized frames (USK-1426).* The Layer's receive cap is the `SETTINGS_MAX_FRAME_SIZE` it advertised (16384), never the peer's (RFC 9113 §4.2); its send cap follows every peer SETTINGS. A larger inbound frame is a connection error: `GOAWAY(FRAME_SIZE_ERROR)`, and every open stream ends with a `*layer.StreamError` (`ErrorProtocol`, the reason naming `FRAME_SIZE_ERROR` and the frame header), so a streamed body is recorded as `AnomalyTruncatedBody` with that reason and the stream with `failure_reason=protocol_error`.
- *Respond to a streamed upload.* When the Pipeline answers a request whose body was never read (a scope 403, a plugin RESPOND), the response is sent with `END_STREAM` and the request half is then reset with `RST_STREAM(NO_ERROR)` (RFC 9113 §8.1: stop sending, the response stays valid). This is scoped to exactly that case — a complete response and an abandoned request body; every other abnormal close keeps CANCEL.
- *Early final response (USK-1423).* An upstream that answers a streamed upload before its end (a 413 with `END_STREAM`) and then resets the request half with `RST_STREAM(NO_ERROR)` (RFC 9113 §8.1; Go's `net/http2` server does this when a handler returns without draining the body) no longer wants the body. The h2 Layer marks the stream (`PeerResetNoError`, stored before the parked writes are released with nil) and the upstream-side aggregator checks it after each forwarded DATA / trailers event: the streamed `Send` then returns an error matching `layer.ErrUpstreamStoppedReadingBody` and its deferred `Close` ends the client's body unread, so the session ends only the request direction as for HTTP/1.x. The response keeps flowing; once it was delivered, the client's request half is reset with `RST_STREAM(NO_ERROR)` by the rule above (wire order: the complete response, then the reset), and the Stream ends `complete`. The stop is seen on the client's next DATA after the reset — a client that sends nothing more is not interrupted until the session ends. The send Flow holds every byte read from the client, the chunk whose forward saw the reset included; no anomaly is recorded (as for HTTP/1.x). Scoped to a streamed request forwarded upstream: a buffered body keeps the nil completion, an early response without a reset keeps the forwarding going to the end, and nothing is sent upstream (the stream is already reset).
- *Recording.* `RecordStep` treats an h2 `BodyStream` like an HTTP/1.x one. The raw body is the DATA payloads plus the trailer HPACK block, reported through `EmitRaw` (there is no other HTTP/2 raw body form: frame headers are re-framed per hop); the h2-frame overlay rows still fire, one per DATA frame, from the source. Their payload bytes are bounded per (Stream, direction) by `max_record_body_size` (USK-1427): the DATA frame that crosses the budget is recorded with its leading bytes and `AnomalyRawBodyTruncated`'s metadata key, later frames in that direction get no overlay row, and the Stream is tagged `records_truncated` once — a cut of the recorded copy only (`Envelope.Raw` and the forwarded frames are untouched), applied after the row-count cap. When the frames fill the budget exactly, no row is cut or marked: later non-empty frames get no overlay row and the Stream's `records_truncated` tag is the only signal. A modified variant's `RawBytes` are therefore a hybrid — the re-encoded HEADERS frame(s) (`EncodeWireBytes` returns them without `END_STREAM`, with `ErrPartialWireBytes`) followed by the observed DATA payloads and trailer block, with no DATA frame headers synthesised in `RecordStep` (Principle 2: frames are the h2 Layer's concern).
- *Buffered raw bytes.* A buffered h2 message no longer grows `Envelope.Raw` with its DATA payloads: `Envelope.Raw` is the HEADERS block and `Envelope.RawBuffer` holds the DATA payloads and trailer block — in memory up to `body_spill_threshold`, then a spill file — keeping the leading `max_record_body_size` bytes (`AnomalyRawBodyTruncated` on a cut), released by the session backstop (the gRPC-Web Layer releases it, and the decoded body's `HTTPMessage.BodyBuffer`, for the messages it consumes).
- *Caps.* A buffered h2 body is bounded by `max_body_size`: on a response the DATA that exceeds it resets the upstream stream with `INTERNAL_ERROR` and the response is recorded with its leading `max_body_size` bytes (USK-1486); a request is refused with 413 and recorded (USK-1485; see "Buffered body over `max_body_size`" below). A streamed h2 body is bounded by neither `max_body_size` nor the probe; `BufferUpTo(L)` probes as on HTTP/1.x (a `content-length` above L streams at once; otherwise up to L+1 bytes are read into the aggregator's spillable body buffer while each DATA event's length is kept, and a body over L is streamed with the probed DATA replayed at those lengths). A REFUSED_STREAM retry or redial happens in `OpenStream`, before any HEADERS and before the one-shot body is read, so no h2 replay rule is needed.

**Request bodies (USK-1414).** The client-facing Layer consults the predicate only for a request whose head frames body bytes — the framing rule is `parser.RequestFraming`, the one the parser reads the body with: chunked, or a valid `Content-Length` above zero (requests have no EOF-delimited body; an invalid `Content-Length` frames an empty body) — and never for gRPC-Web. The forward-target resolver of the plain forward proxy runs before, so routing and refusing a request never wait for its body. A streamed request is emitted after its head (`Envelope.Raw` = header section, `ReceivedAt` = header arrival); the upstream-facing HTTP/1.x Channel's `Send` writes the head (`opaqueRequestHead`, so the forward proxy's origin-form rewrite applies), installs the raw tap and reads the body, writing the client's body wire bytes upstream verbatim. Rules for requests:

- *Next request.* The client Layer parses the next request only after the exchange is over **and** the streamed body ended cleanly. Any other end — closed unread (Pipeline Respond / Drop, a dial failure), the client closing mid-body, a framing error — ends the connection: the remaining bytes of an unfinished body are never parsed as a request (smuggling safety).
- *Respond / Drop.* The response (a policy 403 carries `Connection: close`) is written without reading the body; the connection then ends. After a written response the Layer half-closes and reads and discards the rest of the upload, bounded (500 ms / 1 MiB, the 414 / 431 linger), so closing does not reset the connection before the client read the response. It never drains a remainder of unknown size.
- *Ownership.* The session tracks the stream from `client.Next` and closes it before `OnComplete` when nothing read it. The upstream `Send` owns it once it starts reading the body and closes it on every exit; errgroup cancellation closes it too, which arms an immediate read deadline on the client conn so a read on an idle client returns.
- *Replay.* A stale-connection failure writing the head leaves the one-shot body untouched, so the h1 retry wrapper replays the same Envelope on a fresh upstream (method rules unchanged: `PUT` replays). Once a body byte was read a failure is stage `body` and never replayed.
- *Client cut.* A client that closes (FIN) or resets (RST, read as `ECONNRESET`) the connection mid-body ends the body, not the `Send`: the bytes received were forwarded, the upstream's write side is half-closed (FIN / `close_notify`) so it sees the same end of the request, and the response keeps flowing. The Stream is `complete` only if a complete final response reached the client, else `error`; the request Flow keeps the partial body with `AnomalyTruncatedBody`.
- *`Expect: 100-continue` (USK-1420).* A streamed request needs no special handling: the head is forwarded at once, the upstream's 100 reaches the client, and the client then sends the body. A buffered request would deadlock — the proxy waits for the body before it sends anything upstream, a strict client waits for a 100 before it sends the body — so the client-facing HTTP/1.x Layer writes its own `HTTP/1.1 100 Continue` when all of these hold: the request is client-facing (Send), its head frames body bytes, any `Expect` field line carries `100-continue` as a comma-list member (case-insensitive, OWS trimmed), it is not HTTP/1.0 (RFC 9110 §15.2: no 1xx to a 1.0 client), and the body mode reads the body before the Envelope is emitted (`Buffer`, or `BufferUpTo(L)` unless a declared `Content-Length` is above the probe limit and the body streams at once; never `Stream`). The 100 is written after the forward-target resolver, so an unroutable request is refused with no 100 first, and once per exchange. This knowingly deviates from RFC 9110 §10.1.1, which leaves the 100 to the origin: forwarding the head first would let the request reach the upstream before the Input Filter, Intercept and plugin header rewrites judged it whole (§3.7). The accepted cost is that the client sends its body even when the upstream would have refused on the head alone. The `Expect` header is still forwarded verbatim and an upstream 100 is relayed to the client unchanged, so the client may see two 100s; a `BufferUpTo` probe that overflows and then streams keeps the proxy's 100 already sent. Recording: `Envelope.Raw` / `RawBuffer` stay exactly the client's head and body, the proxy's 100 is not a Receive Flow (the upstream's 100 still is), and the request-side `HTTPMessage.Anomalies` carries `ProxyContinue` (Detail `HTTP/1.1 100 Continue`), recorded on the send Flow as `http_anomaly_proxy_continue` — also on a 413 refusal of a body over `max_body_size` that followed the proxy's 100. Deferred: the same stall on a buffered HTTP/2 request (`httpaggregator`), and answering 413 instead of 100 when the declared `Content-Length` is already over `max_body_size`.
- *Early final response (USK-1415).* The upstream `Send` registers the exchange before writing, so a response the upstream sends while the body is still being written is parsed concurrently and delivered. Streamed and buffered requests alike: when a body write fails because the upstream closed or reset the connection (`EPIPE` / `ECONNRESET` after the head was written), `wrapSendBodyStaleErr` composes `layer.ErrUpstreamStoppedReadingBody` with the body-stage `*StaleUpstreamError` (still never replayed, still counted by the h1 retry metrics), the upstream Layer is marked dead, and the session ends only the request direction — like a client EOF, no cascade close — so the response (an early 413) still reaches the client and the Stream ends `complete`; with no response the upstream read error ends it `error`. `net.ErrClosed` (the proxy's own teardown) and other write errors still fail the session. While a streamed body is still being forwarded, a final response that makes the upstream connection non-reusable — the upstream's HTTP/1.x response carrying `Connection: close`, or HTTP/1.0 without keep-alive (`parser.RawResponse.Close`, the request rule) — stops the forwarding once it was written to the client: the client Channel closes the body unread, marks the upstream Layer dead and arms an immediate write deadline on its conn so a blocked write returns, and the upstream `Send` returns nil; the client connection then ends through the half-close-and-linger path above. A known race: a body framed by `Content-Length` returns its last bytes without an error, and it ends (EOF) only on the next read; a `Connection: close` final response written to the client in the gap between those last bytes being flushed upstream and that EOF read finds the body not yet ended and stops it, so a client connection whose request was in fact fully read is ended instead of kept alive. The cost is one client reconnect; recording is unaffected. A reusable early response keeps the forwarding going to the end of the body (the upstream may still read it; early-response and CL.0 desync testing need the body sent whole). The send Flow holds what was read from the client (streamed) or the whole body (buffered); no anomaly marks a body the upstream stopped reading (follow-up). A response that is not the upstream's own HTTP/1.x response (synthetic, HTTP/2 upstream) never stops the forwarding, and a buffered request whose upstream answers with `Connection: close` but neither reads the rest nor closes still waits on the write.
- *Buffered body over `max_body_size` (USK-1422).* A request the predicate keeps buffered whose body exceeds `max_body_size` is refused, not forwarded: `drainBody` / `readBodyWithThreshold` fill the body buffer to exactly the cap and probe one more byte (a `BodyBuffer` write past its cap would tear the buffer down), and the Channel then writes `413 Content Too Large` with `Connection: close` through the same bounded write + half-close + linger as 414 / 431 (`rejectRequestHead`) and surfaces a `*RequestHeadError` with `Reason = request_body_too_large`, `Phase = body`, carrying the leading `max_body_size` body bytes, the raw capture (kept to its own cap) and the anomalies `BodyTooLarge` (`max_body_size=N`) and, when the raw capture was cut, `RawBodyTruncated`. The connection then ends; nothing after the head is parsed as a request. The error bypasses the Pipeline (like 414 / 431 and the head timeout): proxybuild's request-head recorder writes an `error` Stream (`failure_reason = request_body_too_large`, `closed_by = proxy`, `wrote_response`) with a send Flow (head + body capped at `max_record_body_size`, `BodyTruncated`, anomaly metadata) and a `proxy_generated` receive Flow, then releases the spill buffers; a closed Channel or Layer releases a queued error it never returned. So the 413 precedes scope, safety and plugin evaluation, and the Stream protocol is `http` even for a gRPC-Web request. A buffered *response* over the cap (USK-1486; HTTP/1.x and HTTP/2) is recorded, not dropped: the upstream-side HTTP/1.x Channel (`assembleResponseBody` / `responseEndErr`) and the `RoleClient` aggregator (`tripMaxBodyLocked`, which splits the tripping DATA payload) emit the response with its head, the leading `max_body_size` body bytes and `BodyTooLarge` (`max_body_size=N`); the raw bytes stay wire-observed — on HTTP/1.x everything the parser captured (it can include the probe byte and chunk framing; `RawBodyTruncated` when that capture was cut), on HTTP/2 every DATA payload received including the whole tripping one. The next `Next` returns the internal `*layer.StreamError` the exchange always ended with (HTTP/1.x: `receiveEnding`, like a body cut mid-body; HTTP/2: the upstream stream is still reset with `INTERNAL_ERROR`). The Pipeline runs on the partial like on a truncated one, `RecordStep` writes the Receive Flow (`http_anomaly_body_too_large`), and the Stream is `error` / `internal_error`. The client wire is unchanged: the client-facing `Send` withholds a buffered Receive message carrying `BodyTooLarge` (HTTP/1.x `withholdOverMaxResponse`: nothing written, the exchange stays unanswered and the connection closes; HTTP/2 `withholdIncomplete`: no HEADERS, the session's reset is CANCEL), since the proxy never synthesizes a response the upstream did not complete (USK-1444). MCP resend / fuzz, which always buffer, return the leading bytes with a warning. *Known gap — gRPC-Web* (always buffered): the gRPC-Web Layer drops an inner response carrying `BodyTooLarge` instead of splitting it (so its client wire is unchanged too) and returns the inner terminal error, so the Stream is `error` but no gRPC-Web Receive flow records the partial. An Intercept rule holding the partial response is not special-cased. *HTTP/2 buffered requests (USK-1485).* The `RoleServer` aggregator's `tripMaxBodyLocked` finalizes the request like the response side (head as received, the leading `max_body_size` body bytes with the tripping DATA payload split, every DATA payload received in the raw capture, `BodyTooLarge`, the HEADERS sequence) but never emits it: after the mutex is released, `collect` answers through the aggregator's own `Send` with `413` (`content-type: text/plain; charset=utf-8`, `server: yorishiro-proxy`, body `request body too large\r\n`, `END_STREAM`; no `content-length`), bounded by a 5 s write timeout, marks the request body abandoned so the session's plain `Close` resets the request half with `RST_STREAM(NO_ERROR)` (RFC 9113 §8.1, the "Respond to a streamed upload" rule), and `Next` returns `*RequestBodyTooLargeError` (it matches an internal `*layer.StreamError`; `FailureReason()` = `request_body_too_large`, which `session.ClassifyError` prefers). Upstream is never dialled. The partial request bypasses the Pipeline (as on HTTP/1.x): `WithRefusedRequestRecordCallback` — installed by `session.AggregatorRefusedRequestRecordOption` on the client-side wrap of the CONNECT / MITM and `tcp_forwards` h2 paths, gRPC-Web included — runs the request and the 413 (`Synthetic`, sequence + 1, same FlowID) through the record-only Pipeline under the session Stream, then the aggregator releases their spill buffers. proxybuild's `OnComplete` adds `closed_by = proxy`, `phase = body`, `wrote_response`. If the 413 cannot be written in time the stream is reset with `INTERNAL_ERROR` as before, `wrote_response = false`, and no 413 is recorded. h2-frame overlay rows are unchanged; native gRPC is not covered. Deferred: an early 413 on a declared `Content-Length` above the cap (HTTP/1.x and HTTP/2), `body_truncated` on the HTTP/2 refused send Flow, `tags.error` on the `tcp_forwards` h2 Stream, and the TLS snapshot / server address on the head-recorder Stream.
- *Out of scope here.* A server that switches protocols (101) or starts an SSE response before the request body ended is not supported. HTTP/2 early responses are covered by the HTTP/2 paragraph above (USK-1423).

**Recording.** `RecordStep` performs the Stream-level updates when the head passes, registers observers that capture the semantic and raw body capped at `max_record_body_size`, and saves the Flow row(s) once the body ended (`Timestamp` = header arrival). The save runs inline in the completion callback, so the client can receive the body's last byte before the response Flow row exists (for a `Content-Length` body it always does; a chunked body's terminal chunk is flushed after the save); a reader that waits for a response must wait for its Receive row (or the Stream's final state), not for the Stream row. Each of the two capture copies (semantic, raw) is held in memory up to `body_spill_threshold` and moved to a temp file under `body_spill_dir` once a write would take it past that (USK-1494; the same knobs and `yorishiro-body-` prefix a buffered body uses, swept at startup after a crash), so a streamed message costs the recorder about twice the threshold of memory while it is forwarded, however large `max_record_body_size` is. The disk writes are synchronous on the forwarding goroutine. A copy whose temp file cannot be created or written stops capturing without affecting the forwarding: the record keeps the bytes held so far, `BodyTruncated` (semantic) or the `http_anomaly_raw_body_truncated` note `… (body spill write failed)` (raw) marks the cut, and one WARN is logged per copy. `Flow.Body` and `Flow.RawBytes` stay `[]byte`: the completion callback reads a spilled copy back (up to `max_record_body_size` each, the semantic copy once for both variants) before the save and removes the temp files after it, however the body ended; for a chunked HTTP/1.x body this read-back happens before the terminal chunk is flushed, so the client waits for it. The save-time peak is not bounded by the threshold. A modified variant's `RawBytes` are the encoder's head (`EncodeWireBytes` returns the head with `ErrPartialWireBytes` for a `BodyStream` message) followed by the observed raw body; `Envelope.Raw` is never mutated. Forwarding is never bounded by the record cap or by `max_body_size`, which bounds buffered bodies only. This holds for requests too: a streamed request's send Flow is saved when its body ended — until then the Stream is `active` with no send message, and a `query` `url_pattern` filter, which matches the recorded request, does not find it yet.

#### 3.2.2 WSMessage

Represents one WebSocket frame. Frame-level, not message-level — control frames (Ping/Pong/Close) are surfaced as their own Envelopes.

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

    // Close frame only
    CloseCode   uint16
    CloseReason string

    // Per-message-deflate (RFC 7692)
    Compressed bool

    // Layer-detected anomalies (USK-1321): WSDecompressedTooLarge.
    Anomalies []Anomaly
}
```

**Over-cap compressed messages (USK-1321).** The Layer decompresses a permessage-deflate message for the L7 view and keeps at most the decompression cap (`web_socket.max_frame_size`, default 16 MiB `config.MaxWebSocketFrameSize`; USK-1322) of it as `Payload`. A message that decompresses past the cap carries `Anomalies: [WSDecompressedTooLarge]` (recorded as Flow Metadata `ws_anomaly_decompressed_too_large` with `BodyTruncated=true`; `RawBytes` is the complete wire frame) and a Layer-private `Envelope.Opaque` snapshot of the received frame. Under context takeover the rest of the message is still inflated — output discarded except the trailing 32 KiB — so the LZ77 window stays in step with the peer (memory bounded at cap + 32 KiB). On Send the relaying Layer writes the received frame verbatim when the message is unchanged (fields + payload hash, Mask excluded) and, under context takeover, its send window equals the receiving leg's window before the message; it then adopts the receiving leg's window after the message. Otherwise — the message was modified by Transform / intercept / plugin, the snapshot was dropped by `Envelope.Clone` (intercept `modify_and_forward`), or the windows diverged because an earlier message was modified — Send fails with `StreamError{ErrorAborted}` and writes nothing: the record may be cut, the wire never. A plugin `msg["raw"]` (raw wins) is still honoured. Input Safety fails closed on such a Send-direction message when the WS engine has any payload / body rule, since the rule cannot see the bytes past the cap. Messages at or under the cap keep the re-compress path. Fragmented over-cap messages get the receive-side handling (anomaly on the FIN envelope, window kept) and are relayed by the fragmented-message rule below.

**Fragmented compressed messages (USK-1272).** A compressed message split over several frames (RSV1 on the first frame only, RFC 7692 §6.1) is recorded as one envelope per frame: a non-final fragment's `Payload` is its compressed bytes, the FIN envelope's `Payload` is the whole inflated message. On Send a non-final fragment is written with its `Payload` as the frame payload — no second compression, RSV1 only when its opcode is not Continuation, a fresh mask and the `max_frame_size` check as on the Message path. The FIN cannot be re-compressed (the peer has consumed the earlier fragments), so the receiving Layer attaches the same received-frame snapshot as for an over-cap message to the FIN of every fragmented compressed message, truncated or not, with its window before the message, and Send applies the over-cap rule to it: written verbatim when unchanged and, under context takeover, the send window equals the receiving leg's window before the message; refused with `StreamError{ErrorAborted}` otherwise (modified, snapshot dropped by `Envelope.Clone`, windows diverged). Under context takeover every compressed fragment written in a direction — by the Message path or by a plugin's `msg["raw"]` — feeds one send-side accumulator that is inflated at the FIN, so the send window holds what the peer's inflater decoded; a new data message resets an unfinished accumulator, control frames between fragments do not. An edited non-final fragment is forwarded as edited; if the accumulated fragments then fail to inflate, a Warn is logged and later compressed frames may desync. **Deferred:** Safety / intercept rules seeing reassembled plaintext rather than the compressed bytes of non-final fragments (re-open trigger: a request for reassembled-message WS rules), and an `EncodeWireBytes` modified-variant for an edited fragment.

#### 3.2.3 gRPC Messages

A gRPC RPC is surfaced as a **stream of three event types** on a single Channel. Each event type is its own Message implementation. Metadata and trailers have their own types; HTTPMessage is **not** reused for gRPC. See §9.2 for the resolution and rationale.

```go
// GRPCStartMessage carries the gRPC metadata (HEADERS frame) for both
// request-side and response-side openings. One per direction per RPC.
type GRPCStartMessage struct {
    // Derived from :path on the request side; mirrored on the response side.
    Service string
    Method  string

    // USK-920: the request-side pseudo-headers (:authority, :scheme,
    // :path) are projected as derived L7 fields so RecordStep can build
    // Flow.URL the same way it does for HTTPMessage. Empty on the
    // response side (response HEADERS only carry :status). The pseudo-
    // header wire bytes remain in Envelope.Raw — these fields are an
    // overlay, not a replacement.
    //
    // USK-1053 added RawQuery (the query component, without the leading
    // "?" — the same split H2HeadersEvent and HTTPMessage use) and made
    // Path authoritative on Send only when parseGRPCPath could not
    // represent it; on any parseable :path the derived Service/Method
    // view still wins, which is what keeps the intercept / plugin
    // service+method override working.
    //
    // USK-1069 / USK-1110 applied the same overlay and precedence rule to
    // gRPC-Web, whose Layer runs over HTTP/1.x or HTTP/2: the per-transport
    // path source is the inner HTTPMessage's Path / RawQuery (the HTTP/1.x
    // request-target or the HTTP/2 :path, already split by the inner
    // Layer), projected by applyRequestOverlay. The query is forwarded on
    // RawQuery and rejoined by the inner HTTP Layer.
    Authority string
    Scheme    string
    Path      string
    RawQuery  string

    // USK-1252: request-side method overlay populated by the gRPC-Web
    // Layer — the client's HTTP/1.x request-line method / HTTP/2 :method,
    // verbatim (no case folding), so the opposite-side Send relays it
    // instead of forcing POST and RecordStep records Flow.Method. Empty on
    // the response side and on native gRPC (not populated yet); an empty
    // value is sent as POST. Carried across plugin rebuilds but not
    // exposed as a dict key.
    HTTPMethod string

    // USK-1219 / USK-1251: response-side overlay — the upstream's HTTP
    // status line / :status (and, on gRPC-Web over HTTP/1.x, the reason
    // phrase), populated by both the gRPC-Web and the native gRPC Layer,
    // so the opposite-side Send relays it (instead of 200) and RecordStep
    // records Flow.StatusCode. An Envoy / load-balancer 503 in front of a
    // gRPC service therefore reaches the client as 503. Zero on the
    // request side; a Start with zero (synthetic producers, unparseable
    // status) is sent as 200. HTTPStatusReason is always empty on native
    // gRPC (HTTP/2 has no reason phrase). Carried across plugin rebuilds
    // but not exposed as dict keys.
    HTTPStatus       int
    HTTPStatusReason string

    // gRPC metadata — custom and reserved, order and casing as observed.
    // Pseudo-headers (:method, :path, :status, ...) are NOT included here;
    // :authority / :scheme / :path are projected onto the overlay fields
    // above, as are the gRPC-Web request method and the response status
    // (native gRPC does not project :method yet). Their wire bytes stay in
    // Envelope.Raw.
    Metadata []KeyValue

    // Parsed gRPC-specific control headers (D7). These four are stripped
    // from Metadata, so the structured fields are the single editable
    // source. Both the gRPC-Web Layer (USK-1219) and the native gRPC Layer
    // (USK-1251) additionally record each observed entry's name, raw value
    // and position on their Opaque, and the opposite-side Send restores
    // them: verbatim while the field is unchanged (duplicates and
    // unparseable values such as "grpc-timeout: soon" survive), value
    // rewritten in place when it was edited, dropped when cleared,
    // synthesized lowercase at the front only when never observed. Nothing
    // the wire did not carry is added on that path — no default
    // content-type, and on native gRPC no "te: trailers" on a request
    // whose client sent none. Intercept modify_and_forward edits an
    // Envelope.Clone, which drops Opaque, so InterceptStep puts the held
    // Start's Opaque back on the modified Start (USK-1461). An Envelope
    // without that Opaque (a synthetic producer such as resend_grpc /
    // fuzz_grpc / RESPOND_GRPC) falls back to the synthesized layout (content-type defaulted to
    // application/grpc first, "te: trailers" on native gRPC requests).
    //
    // A control header observed more than once resolves the same way on
    // both Layers (USK-1463): content-type to its FIRST occurrence (the
    // value the dispatchers routed on), grpc-encoding / grpc-accept-encoding
    // / grpc-timeout to their LAST (what grpc-go's server acts on), and the
    // Start carries one GRPCDuplicateControlHeader anomaly listing every
    // observed value (recorded as "grpc_anomaly_duplicate_control_header";
    // the Detail is capped at 4 KiB and then ends in " ...(truncated)").
    // Encoding is the wire value on both Layers (not whitespace-trimmed).
    Timeout        time.Duration // grpc-timeout parsed (0 = unset)
    ContentType    string        // application/grpc[+proto|+json|...]
    Encoding       string        // grpc-encoding (identity, gzip, deflate, ...)
    AcceptEncoding []string      // grpc-accept-encoding

    // Wire-verbatim values of grpc-timeout / grpc-accept-encoding (USK-1452).
    // Read-only L7 overlay, filled by both Layers from the occurrence they
    // parse (the last one on both, USK-1463), so it always agrees with
    // Timeout / AcceptEncoding — and keeps a value Timeout cannot hold
    // ("soon"). Not a plugin dict key; a plugin that edits Timeout /
    // AcceptEncoding clears the matching field. RecordStep records them on
    // the request and response Start flow as Flow.Metadata
    // "grpc_timeout" / "grpc_accept_encoding" (not Flow.Headers), falling
    // back to a rendering of the parsed field in the form that protocol's
    // Layer sends (gRPC-Web: whole milliseconds; native: largest exact unit;
    // either coarsened (rounded up) to stay within the spec's 8 digits;
    // accept-encoding joined with ",") when the overlay is empty; the key is
    // omitted when neither is set. The *Present flags tell a header sent
    // with an empty value (recorded as "") from an absent one. Intercept
    // modify_and_forward keeps the overlay along with the restored header
    // layout (USK-1461); it clears it only for a held Start that carried
    // no layout, whose headers go out synthesized from the parsed fields,
    // so the recording renders those.
    RawTimeout               string
    RawAcceptEncoding        string
    RawTimeoutPresent        bool
    RawAcceptEncodingPresent bool
}

// GRPCDataMessage carries one length-prefixed gRPC message (LPM), reassembled
// from the underlying H2 DATA event stream (LPM boundaries are independent of
// DATA frame boundaries).
type GRPCDataMessage struct {
    // Denormalized from the associated GRPCStartMessage. Read-only.
    Service string
    Method  string

    // Wire-level fields (from the 5-byte LPM prefix).
    Compressed bool   // first byte of the 5-byte prefix
    WireLength uint32 // uint32 length field of the 5-byte prefix

    // Always decompressed bytes, regardless of Compressed flag, for inspection
    // convenience. On Send, the Layer re-compresses per Compressed + the
    // negotiated grpc-encoding. To inject malformed compressed bytes, write
    // Envelope.Raw directly.
    Payload []byte

    // EndStream mirrors the H2 DATA frame's END_STREAM flag. gRPC clients
    // do not emit trailer headers, so the request side has no analog of
    // GRPCEndMessage; the wire-level terminator is END_STREAM=1 on the
    // last DATA frame. Layers attach the bit to the trailing LPM produced
    // from each frame (or to the previously-queued LPM when the
    // terminating frame carries empty payload). Termination mid-LPM, or
    // with no LPM ever emitted on the direction, is a protocol violation
    // surfaced via *layer.StreamError, not via this field.
    EndStream bool

    // USK-1254: LPM framing anomalies (GRPCLPMTooLarge / GRPCLPMTruncated).
    // Set only on the grpc-lpm-frame overlay envelope that records an LPM
    // the Layer could not complete (Payload nil); never on a semantic
    // envelope, never forwarded, excluded from variant comparison.
    Anomalies []Anomaly
}

// GRPCEndMessage carries the trailer HEADERS frame (with END_STREAM) that
// terminates a gRPC RPC. Always Direction=Receive.
type GRPCEndMessage struct {
    // grpc-status parsed (codes.OK, codes.Canceled, ...)
    Status uint32
    // grpc-message parsed (percent-decoded)
    Message string
    // grpc-status-details-bin parsed bytes (raw protobuf Status message;
    // decoding schema-dependent; left as bytes).
    StatusDetails []byte

    // Remaining trailer metadata (after removing grpc-status, grpc-message,
    // grpc-status-details-bin).
    Trailers []KeyValue
}
```

**Native gRPC responses that end on their HEADERS frame (USK-1251).** A Receive HEADERS frame carrying END_STREAM is both the Start and the End of the response side, so the native gRPC Layer emits a Start and a synthetic End (`Raw=nil`) for it. For a trailers-only response (grpc-status in the headers) the End is parsed from the frame, and its `Trailers` list the frame's other entries (content-type included — in this form the HEADERS frame *is* the trailer block). With no grpc-status at all (e.g. a load balancer's bare `HEADERS(:status 503, server: lb, END_STREAM)`) the End is a `Status=0` placeholder stamped `GRPCMissingStatus` (recorded as `grpc_anomaly_missing_status`, with no `grpc_status`: there is no RPC status on the wire to record — USK-1459). The opposite-side Send writes either back as the ONE `HEADERS ... END_STREAM` frame the wire carried — the Start's header list, nothing fabricated. An End edit is detected against the End as emitted (a snapshot on the Layer's Opaque, read from the Start's Envelope so an intercept `Clone()` of the End does not lose it): a status / message / details edit is written into the grpc-status / grpc-message / grpc-status-details-bin entries in place (cleared → dropped, never observed → appended), and a Start-side edit is relayed as edited. An End `Trailers` edit cannot be written in place, so that response falls back to HEADERS (no END_STREAM) + a TRAILERS frame rebuilt from the End. A placeholder End whose status was not edited never gets a fabricated grpc-status: in that fallback its TRAILERS frame carries only the edited trailers. When the Start was `Clone()`d (its HEADERS went out without END_STREAM), an untouched placeholder End ends the stream with an empty DATA frame (or a TRAILERS frame of just its edited trailers) rather than a fabricated grpc-status trailer. When no response HEADERS went out at all (a Step dropped the Receive Start), the End's Send fails with a StreamError and the session resets the client stream rather than answer with a proxy-built `:status 200` + `grpc-status: 0`. A dropped End leaves the deferred HEADERS unsent; teardown discards it, and the client sees RST_STREAM.

**Native gRPC trailer blocks (USK-1447).** An End the native gRPC Layer absorbs from a trailer block (HEADERS → DATA → trailers) carries the observed block — its regular fields in wire order, with a snapshot of the End parsed from it — on the End's Opaque. The opposite-side Send relays an untouched End as that block verbatim: names, values, order and duplicates unchanged, including values the Layer could not parse (a non-numeric or zero-padded `grpc-status`, an undecodable `grpc-status-details-bin`, a non-canonical `grpc-message` escape), and with no `grpc-status` fabricated when none was observed. A status / message / details edit is detected against the snapshot and written into the matching entries in place, exactly as on the trailers-only path above (every duplicate rewritten, cleared → dropped, never observed → appended lowercase); an edit that lands on the parsed value (`set_status 0` on an observed `abc`) is not an edit. An End `Trailers` edit — no Step produces one today — rebuilds the block from the End, without a fabricated `grpc-status` when none was observed and the status was not edited. The same applies to request trailers: the HTTP/2 assembler gives them the initial HEADERS' direction, so they are a Send-direction End and reach the upstream as observed. An End without the Opaque (a `Clone()`, `RESPOND_GRPC`, a SafetyFilter terminator) is rebuilt from its fields, and a Receive End whose response HEADERS never went out keeps the Trailers-Only rendering. `grpc-status-details-bin` is decoded into `StatusDetails` from standard or URL-alphabet base64, padded or not; a value the Layer writes itself is unpadded standard base64, the form grpc-go writes. `Raw` is the observed HPACK block. A Receive trailer block without `grpc-status` gets an End stamped `GRPCMissingStatus` (request trailers do not: `grpc-status` is response-only), and an End whose parsed `grpc-status` occurrence (the last) is not a decimal uint32 — empty, a word such as `thirteen`, a sign, an overflow; surrounding whitespace and leading zeros are fine — is stamped `GRPCInvalidStatus` with the value quoted (and capped) in its Detail, on either direction and on the trailers-only path too (USK-1459). `Status` stays 0 for both, meaning "no valid status", not OK: RecordStep records the anomaly (`grpc_anomaly_missing_status` / `grpc_anomaly_invalid_status`) and no `grpc_status`, unless the status was edited. The relay above is unaffected. Because the missing-status End is the same `GRPCMissingStatus` shape as the placeholder, a Receive End without the Opaque (a `Clone()`) from a status-less trailer block follows the placeholder rule — no `grpc-status` is fabricated, its Send ends the stream with an empty DATA frame or a TRAILERS frame of just its trailers, and it fails with a StreamError when a Step dropped the Receive Start. *Deferred:* an invalid-status End without the Opaque (or with a dropped Start) is rebuilt with `grpc-status: 0`; a request-trailer End still records `grpc_status` "0"; duplicate `grpc-status` entries with different values are not flagged.

**gRPC-Web trailer frames (USK-1460).** The gRPC-Web Layer applies the same rules to an embedded trailer frame. The End parsed from it lists the non-status entries in `Trailers` in wire order with duplicates and observed casing, and the End's Opaque carries the frame's entries plus a snapshot of the End. An untouched End is relayed from its `Raw`. An End whose `Raw` an edit cleared (Transform `set_status` / `set_status_message`) is written from the observed entries, with the edited field's entries rewritten in place (every duplicate; cleared → dropped, never observed → appended lowercase) and everything else as observed, including a non-numeric `grpc-status` or a padded `grpc-status-details-bin`. Edits are detected against the snapshot, so `set_status 0` on an observed `abc` relays `abc`. The modified variant `EncodeWireBytes` records is the same frame. An End without the Opaque (a `Clone()`, `RESPOND_GRPC`, a SafetyFilter terminator) is rebuilt from its fields. Lines the Layer writes are `name: value\r\n`, so an edited frame does not keep an observed bare `\n` line ending or a missing space after the colon on its other lines. `grpc-status-details-bin` is decoded into `StatusDetails` (standard or URL-alphabet base64, padded or not; undecodable → nil, value still relayed), on the trailer frame and the trailers-only headers alike; a value the Layer writes itself is unpadded standard base64. A `grpc-status` (last occurrence) that is not a decimal uint32 is stamped `GRPCInvalidStatus` with `Status` 0 on both paths. `grpc-message` stays raw text: the gRPC-Web Layer neither percent-decodes nor percent-encodes it. *Deferred:* a trailer frame without `grpc-status` is not stamped `GRPCMissingStatus`; `grpc-message` is not percent-decoded; an invalid-status End without the Opaque is rebuilt with `grpc-status: 0`.

**gRPC-Web `-text` bodies (USK-1450).** The gRPC-Web Layer keeps the observed base64 body of an `application/grpc-web-text*` message on the message's Opaque. The opposite-side Send writes that body byte for byte (unpadded, CR/LF-wrapped, non-zero pad bits and all; Content-Length unchanged on HTTP/1.x) whenever the frames it would send decode to exactly the observed frames. A Transform, intercept or plugin edit that changes any frame's bytes, or a dropped or added frame, re-encodes the whole body once as standard padded base64 with no line breaks. Untouched parts of the original text are not kept, because base64 quanta straddle frame boundaries. An edit that lands on the same bytes is not an edit. Recording is unchanged: each Data/End row's Raw is that frame on its own in standard base64 (derived), and the observed text is the `grpcweb-base64` overlay row. Envelopes without the Opaque (resend/fuzz, synthesized responses) are always encoded in the standard form. A body made of separately padded pieces concatenated (a peer that encodes each message on its own, so `=` appears mid-body) is decoded piece by piece (USK-1451): `=` ends a piece, each piece decodes with the standard alphabet (CR/LF skipped), an unpadded final piece of 2 or 3 trailing characters is allowed, and the pieces are joined into one binary stream that need not split at frame boundaries. Its messages and trailers are recorded and seen by the Pipeline like any other body, and the unedited body is forwarded verbatim. A body that does not decode either way (another byte, `=` inside a quantum, a piece of padding alone, a 1-character tail) keeps the malformed-body passthrough (USK-1203). *Deferred:* a plugin that writes its own non-canonical base64 into a Data/End envelope's Raw (unpadded, line-wrapped, non-zero pad bits) does not reach the wire in that shape. The Send side decodes that Raw into binary frames first, so the frames are either the observed ones (the observed body is written) or an edit (the standard form is written). Keeping a caller-written base64 shape would need a separate per-envelope text channel. Re-open trigger: a concrete need to send a hand-crafted non-canonical gRPC-Web `-text` body (for example a decoder-differential test against a gRPC-Web server) that the observed-body passthrough cannot reproduce.

**Envelope.Raw for gRPC envelopes** contains the wire bytes specific to that event:
- `GRPCStartMessage`: the encoded HPACK block of the HEADERS frame (not the HTTP/2 frame wrapper).
- `GRPCDataMessage`: the 5-byte LPM prefix + compressed payload, exactly as observed on the wire.
- `GRPCEndMessage`: the encoded HPACK block of the trailer HEADERS frame.

HTTP/2 frame-level bytes (frame headers, SETTINGS, WINDOW_UPDATE, etc.) are owned by the HTTP/2 Layer and are not exposed on gRPC envelopes. To observe them, attach to the HTTP/2 Layer's event stream directly (see §3.3.2).

**Wire-level recording overlays.** In addition to the semantic gRPC envelopes above, the data path records two wire-level views per RPC (controlled by `internal/session/grpc_lpm_record.go` and `internal/session/grpc_h2_data_frame_record.go`):

- `wire_level=grpc-lpm-frame` — one envelope per fully reassembled LPM (5-byte prefix + payload, BEFORE decompression). Captures LPM length-prefix smuggling, compressed-flag anomalies, and multi-LPM-in-one-DATA-frame packing. The flag byte is kept verbatim in `Raw` on every LPM row (semantic and `grpc-lpm-frame`) and on forwarding — a non-RFC value such as `0x02` is not normalized to `0x01`; `GRPCDataMessage.Compressed` is only the convenience view (`flag != 0`).
  - **Partial-LPM anomaly rows (USK-1254).** An LPM the Layer cannot complete still gets one `grpc-lpm-frame` row, written just before the stream terminates with the same `*layer.StreamError` / RST_STREAM it always did (recording only; nothing is forwarded). Its `Raw` is the observed bytes, verbatim; its Message is a `GRPCDataMessage` with `Payload=nil`, `WireLength` = the declared length, and one anomaly: `GRPCLPMTooLarge` when the declared length exceeds the message-size cap (`Raw` = the 5 prefix bytes, even if split across DATA frames, + at most the declared length of the same DATA frame's remaining bytes; Detail `declared=N cap=M captured=K`), or `GRPCLPMTruncated` when END_STREAM arrives mid-LPM (`Raw` = the 1-4 prefix bytes seen, Detail `prefix_bytes=N`, or the prefix + payload received, Detail `declared=N observed=M`). RecordStep projects them to `grpc_anomaly_lpm_too_large` / `grpc_anomaly_lpm_truncated` and omits `grpc_compressed` / `grpc_wire_length` when the prefix itself was truncated. LPMs completed earlier in the same DATA event are recorded as ordinary rows before the anomaly row. Out of scope: a length prefix that is wrong but still parses into valid LPM boundaries (the bytes shift into the next LPM) is indistinguishable from a legitimate stream; invalid compressed-flag values (preserved verbatim in `Raw`, but not yet flagged as a typed anomaly) and gzip-decode failures on a complete LPM are not flagged.
- `wire_level=h2-frame` — one envelope per H2 DATA event consumed by the gRPC Layer, BEFORE LPM reassembly. Captures per-DATA-frame boundaries that LPM reassembly hides (tiny-DATA-frame covert channels, zero-payload DATA frames between LPMs, `SETTINGS_MAX_FRAME_SIZE` boundary anomalies). Native gRPC is the third producer of this wire_level value alongside `httpaggregator` (USK-897) and the WS/SSE-over-h2 detach paths (USK-889).

The two overlays produce independent per-direction sequence counters; the schemaV14 UNIQUE constraint on `(stream_id, sequence, direction, variant, wire_level)` keeps the three views (semantic + LPM + h2-frame) from colliding under the same StreamID.

**MCP default exposure (USK-921).** The MCP `query` tool (`messages` / `flow` / `flows` resources) hard-defaults `filter.wire_level` to `semantic` at the control-plane boundary so the L7 view never returns overlay rows by default — they would otherwise inflate `message_count` and `message_preview` by 2-4x on gRPC / WS / SSE / gRPC-Web flows. AI agents opt in to overlay rows via `filter.wire_level={h2-frame | h1-chunk | grpc-lpm-frame | grpcweb-base64 | all}`. The wire-level data persists losslessly in the flow store regardless of the MCP cosmetic default (L4-capable promise: §3.2 wire-level recording always holds; the default filter is a cosmetic projection at the MCP transport boundary, never a wire-data modification).

#### 3.2.4 RawMessage

For TCP, raw-mode TLS passthrough, and any byte-chunk channel.

```go
type RawMessage struct {
    Bytes []byte  // exactly the bytes received in one Read() call (or Write())
}
```

#### 3.2.5 SSEMessage

Server-Sent Events (RFC 8895).

```go
type SSEMessage struct {
    Event string
    Data  string
    ID    string
    Retry time.Duration
}
```

#### 3.2.6 TLSHandshakeMessage

Emitted exactly once per TLS connection, immediately after handshake completes. Allows Pipeline Steps to observe TLS metadata as first-class events (for fingerprint-based scope rules, for example).

```go
type TLSHandshakeMessage struct {
    Side              TLSSide  // Client | Server
    SNI               string
    ALPN              string
    NegotiatedVersion uint16
    NegotiatedCipher  uint16
    PeerCertificate   *x509.Certificate
    ClientHelloRaw    []byte   // for JA3/JA4 computation
    Fingerprint       string
}
```

### 3.3 Layer and Channel

A **Layer** is a connection-level component that consumes a lower layer and produces one or more **Channel**s upward. A **Channel** is the Pipeline's input/output surface — one Channel drives one `session.RunSession` invocation.

```go
package layer

// Layer consumes a lower layer and yields Channels upward.
// Byte-stream layers (TCP, TLS) implement a simpler interface; see §3.3.1.
type Layer interface {
    // Channels yields Channels as they become available. For single-channel
    // layers (HTTP/1.x, WS, gRPC wrapper), exactly one Channel is yielded
    // then the receive-side is closed. For multi-channel layers (HTTP/2),
    // one Channel is yielded per stream.
    Channels() <-chan Channel

    // Close tears down the layer. Does NOT close lower layers unless the
    // layer owns them. Ownership is established at construction time.
    Close() error
}

// Channel is the unit the Pipeline operates on.
type Channel interface {
    // StreamID returns the stable identifier for this channel's lifetime.
    StreamID() string

    // Next reads the next Envelope from the channel. Returns io.EOF on
    // normal termination, other errors on abnormal termination.
    Next(ctx context.Context) (*envelope.Envelope, error)

    // Send writes an Envelope back out through the channel.
    Send(ctx context.Context, env *envelope.Envelope) error

    // Close closes just this channel. Underlying layer lifecycle is separate.
    Close() error
}
```

#### 3.3.1 Byte-Stream Layers (TCP, TLS)

TCP and TLS do not participate in the Pipeline directly. They transform a `net.Conn` into another `net.Conn`:

```go
package tcp  // package-level — no Layer type needed
// TCP is a no-op: callers pass a net.Conn directly to whichever layer consumes it.

package tlslayer
// Server performs a server-side TLS handshake on plain.
// Returns a net.Conn that is also a *tls.Conn (or uTLS).
func Server(ctx context.Context, plain net.Conn, cfg *tls.Config) (net.Conn, *TLSSnapshot, error)

// Client performs a client-side TLS handshake toward an upstream.
func Client(ctx context.Context, plain net.Conn, opts ClientOpts) (net.Conn, *TLSSnapshot, error)
```

To *observe* or *expose* a byte-stream layer to the Pipeline, wrap it in a `ByteChunkLayer`:

```go
package bytechunk

// New wraps conn in a single-channel Layer that yields RawMessage envelopes
// for each Read(). Used for raw TCP passthrough and for TLS-terminate-only
// diagnostic mode (HTTP request smuggling).
func New(conn net.Conn, streamID string) layer.Layer
```

This is essentially today's `internal/codec/tcp/` repackaged as a Layer.

#### 3.3.2 Message-Stream Layers

HTTP/1.x, HTTP/2, WebSocket, gRPC, SSE all implement `Layer`. Each one takes whatever its input is:

```go
package http1layer
// New wraps a net.Conn in an HTTP/1.x layer. Yields exactly one Channel
// that produces HTTPMessage envelopes for each request-response pair in
// keep-alive order.
func New(conn net.Conn, role Role) layer.Layer

// DetachStream tears down the HTTP/1 layer after an Upgrade response and
// returns the buffered reader, writer, and underlying closer so that the
// next layer (WebSocket) can be constructed on top of the same wire.
// The caller takes ownership of these resources; the Layer becomes unusable.
func (l *Layer) DetachStream() (io.Reader, io.Writer, io.Closer, error)
```

**HTTP/1.x keep-alive rule (USK-1229).** HTTP/1.1 answers requests in order (RFC 9112 §9.3), so the client-facing HTTP/1.x Layer never parses another request on a connection after an exchange whose request was delivered but which did not write a complete final response (status ≥ 200, `101`, or a raw-authoritative response) — the upstream closed before or in the middle of its response, or the Pipeline dropped the request. The connection is closed instead, mirroring the upstream's FIN; no response is synthesized. On the upstream-facing side, a close after a request was written and before the response head completed is an aborted `StreamError`, and a body cut short by the upstream closing or resetting the connection (Content-Length shortfall, chunked body without its terminal chunk; a reset is read as `ECONNRESET`, USK-1412 — a read deadline or a proxy-closed conn is not a cut) is delivered exactly as received with the `TruncatedBody` anomaly, followed by an aborted `StreamError`. A streamed request body that did not end cleanly — closed unread, cut by the client, a framing error — likewise ends the connection after its exchange, whatever was answered (USK-1414, §3.2.1 "Request bodies"): its remaining bytes are never parsed as a request.

```go
package http2layer
// New wraps a net.Conn in an HTTP/2 layer. Yields one Channel per HTTP/2
// stream. The returned Layer manages HPACK state, connection-level flow
// control, SETTINGS negotiation, and stream lifecycle.
//
// Each per-stream Channel is EVENT-GRANULAR: Next() yields H2HeadersEvent,
// H2DataEvent (for each DATA frame, or each BodyBuffer drain chunk), and
// H2TrailersEvent. Pipeline consumers that want an aggregated HTTPMessage
// must wrap with HTTPAggregatorLayer (see below); gRPC consumers wrap with
// GRPCLayer. See §9.1 revised resolution for the rationale.
//
// Flow control: connection-level credit is counted as each DATA frame
// arrives and written at the ClientRole fingerprint's browser cadence
// (every arrival on ServerRole), so connection WINDOW is decoupled from
// Pipeline latency. Each
// stream queues its events in memory without ever blocking the frame
// reader; stream-level WINDOW_UPDATE is sent as the consumer takes events
// (batched at half the advertised stream window), so a stalled consumer
// stalls only its own stream and the queue is bounded by the advertised
// window. DATA past the window → RST_STREAM(FLOW_CONTROL_ERROR); an unread
// queue reaching max(1024, window/1024) events (all events, small DATA
// frames included) or window bytes of header blocks →
// RST_STREAM(ENHANCE_YOUR_CALM). See §9.1 (USK-1399).
func New(conn net.Conn, role Role) layer.Layer
```

```go
package httpaggregator
// Wrap consumes an HTTP/2 (or HTTP/1.x event-granular) stream Channel and
// produces one HTTPMessage envelope per request/response. Used for plain
// HTTP/2 traffic that the user wants to treat as request-response pairs
// (intercept/transform on full message) rather than as an event stream.
//
// Aggregation reuses the N6.5 BodyBuffer: small bodies land in HTTPMessage.Body,
// large bodies land in HTTPMessage.BodyBuffer with the same materialize semantics.
//
// For gRPC streams (content-type: application/grpc), the caller must use
// GRPCLayer.Wrap instead; HTTPAggregatorLayer cannot represent streaming.
func Wrap(stream layer.Channel, role Role) layer.Channel
```

```go
package wslayer
// New wraps an already-upgraded bidirectional byte stream in a WebSocket
// layer. The reader may be a bufio.Reader holding pre-upgrade buffered
// bytes from HTTP/1 layer detachment.
//
// The same constructor serves both transport modes:
//   - HTTP/1.1 Upgrade (RFC 6455): (reader, writer, closer) is the triple
//     returned by http1.Layer.DetachStream(). Wire framing is full WS.
//   - HTTP/2 extended CONNECT (RFC 8441) — "h2 mode": (reader, writer,
//     closer) is the per-stream byte triple returned by
//     http2.Layer.DetachStream(streamID). The Layer MUST be constructed
//     in h2 mode (selected via Option / Role pair documented at
//     implementation time) so that the framing rules below are honoured.
//
// h2-mode semantics (normative):
//   - **Masking.** Per RFC 8441 §5.3, client→server WS frames over an
//     HTTP/2 stream MUST NOT have the MASK bit set, regardless of Role.
//     The Layer MUST emit unmasked frames in both directions in h2 mode
//     and MUST surface a *layer.StreamError on receive if a peer sets
//     MASK=1 (RFC 8441 §5.3 violation).
//   - **Termination.** Stream end is signaled by HTTP/2 END_STREAM, NOT
//     by a WS Close frame. The Layer in h2 mode MUST NOT generate a WS
//     Close frame on stream termination, and MUST tolerate (record but
//     not double-close) an inbound WS Close frame from the peer.
//   - **No `Connection`/`Upgrade` headers.** Those HTTP/1.1 hop-by-hop
//     headers are absent from extended CONNECT; the Layer relies solely
//     on the per-stream byte stream surfaced by http2.Layer.DetachStream.
func New(reader io.Reader, writer io.Writer, closer io.Closer, role Role) layer.Layer
```

For the HTTP/2 extended CONNECT path, http2.Layer exposes a per-stream variant of `DetachStream` that yields a `(reader, writer, closer)` triple bound to a single stream — distinct from http1's connection-level variant:

```go
// DetachStream tears down http2.Layer's framing for one stream and returns
// a per-stream byte reader / writer / closer triple, leaving the rest of
// the HTTP/2 connection (sibling streams, HPACK state, connection-level
// flow control) untouched. The returned reader emits the stream's DATA
// payload bytes in arrival order (END_STREAM surfaces as io.EOF on the
// reader); the returned writer accepts opaque bytes and frames them as
// DATA on the same stream id. closer terminates the per-stream framing
// without closing the connection.
//
// Used in conjunction with ws.New (h2 mode) to swap a single stream into
// WebSocket framing under RFC 8441 extended CONNECT, with all sibling
// streams continuing as standard HTTP/2.
//
// Bytes that arrived on the stream between the trigger envelope (the
// 2xx response to the extended CONNECT) and the DetachStream call are
// surfaced on the returned reader in arrival order — the per-stream
// BodyBuffer (§9.1 revised resolution) is the source of truth, so DATA
// frames the server sent immediately after the 2xx are not lost. Callers
// MUST drain the reader before generating new outbound DATA on the
// per-stream writer to preserve causal order on the wire.
//
// Distinct from http1.Layer.DetachStream(): the http2 variant takes a
// stream id argument and returns io.ReadCloser / io.WriteCloser, because
// the underlying HTTP/2 connection survives detachment and the per-stream
// framing layer needs its own Close hook.
func (l *Layer) DetachStream(streamID string) (io.ReadCloser, io.WriteCloser, func() error, error)
```

```go
package grpclayer
// Wrap takes an event-granular HTTP/2 stream Channel and surfaces its events
// as gRPC envelopes. The mapping is:
//   H2HeadersEvent  → GRPCStartMessage envelope
//   H2DataEvent*    → GRPCDataMessage envelope (one per LPM; LPM reassembly
//                     happens inside the wrapper, independent of DATA frame
//                     boundaries)
//   H2TrailersEvent → GRPCEndMessage envelope
//
// Requires the caller to have peeked the first H2HeadersEvent for content-type
// detection before calling Wrap. The peeked event is consumed by Wrap and
// re-emitted as the first envelope on the wrapped Channel.
func Wrap(stream layer.Channel, firstHeaders *envelope.Envelope, role Role) layer.Channel
```

#### 3.3.3 MITM ALPN Transparency (Sniff-First)

A subtle wire-faithfulness requirement applies to the TLS MITM path: when the proxy
terminates the client's TLS in order to inspect L7 traffic, the ALPN extension on
both wires must reflect the upstream's authoritative pick — not a guess the proxy
made up speculatively. RFC 7301 servers like `demo1.nextcloud.com` (USK-995) violate
§3.2 by returning `http/1.1` even for a solo `h2` ALPN offer; the proxy must propagate
that wrong pick transparently rather than impose its own opinion, otherwise it injects
a protocol mismatch the wire never had.

The sniff-first MITM flow (USK-997, `internal/connector/connect_handler.go runTLSMITM` →
`stack_builder.go buildSniffFirstStack`):

1. CONNECT/SOCKS5 200 → peek the inner ClientHello via `peekClientHelloSNIAndALPN`
   (non-consuming, bounded by `clientHelloPeekTimeout`/`clientHelloPeekSize`).
2. Forward the client's ALPN list to upstream **verbatim** (`dialUpstreamWithALPN`
   receives `peeked.ALPN` directly — no sort, no dedup, no case fold; MITM
   Principle #1).
3. Observe upstream's negotiated pick on the resulting `TLSSnapshot.ALPN`.
4. Advertise that pick as a single-element ALPN list to the MITM client
   (`mitmAdvertiseFromUpstreamPick` returns `[upstreamPick]`, or `nil` when
   upstream did not negotiate ALPN so the proxy omits the extension entirely).
5. The client necessarily picks the same single value → end-to-end single-ALPN
   holds by construction; the legacy speculate-then-redial dance is reachable
   only on peek failure (timeout, non-TLS, ECH, ClientHello > 4 KiB).

The pre-sniff widening helpers (`clientALPNOffersForUpstream`,
`canonicalRedialALPNOffer`, `clientALPNMatchesUpstream`, `defaultALPNOffer`)
remain as fallback-only safety nets when the peek did not return an ALPN
list. Their USK-793 / USK-884 history is orthogonal to the sniff-first
flow, which never widens past upstream's authoritative pick.

### 3.4 ConnectionStack

A per-connection runtime object representing the layer stack. Held by the Connector while the connection is alive; owned by Session for the duration of `RunSession`.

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

// Push adds a new top layer and makes it the current topmost.
func (s *ConnectionStack) PushClient(l layer.Layer)
func (s *ConnectionStack) PushUpstream(l layer.Layer)

// Replace atomically swaps the topmost layer (used for Upgrade transitions).
func (s *ConnectionStack) ReplaceClientTop(l layer.Layer) (old layer.Layer)
func (s *ConnectionStack) ReplaceUpstreamTop(l layer.Layer) (old layer.Layer)
```

The stack is mutable — WebSocket Upgrade is expressed as `ReplaceClientTop(wsLayer)`. Session observes the current topmost channel at the start of each iteration; when a replacement happens, the existing goroutines must be signaled to tear down and restart on the new channel (see §4.3).

#### 3.4.1 Per-Stream Sub-Stack Overlay (HTTP/2 Extended CONNECT)

`ReplaceClientTop` / `ReplaceUpstreamTop` swap the *connection-level* topmost layer. That is the right primitive for HTTP/1.1 → WebSocket Upgrade (where the whole connection becomes WS) but it is **structurally wrong** for the HTTP/2 extended CONNECT case (RFC 8441), because an HTTP/2 connection multiplexes many concurrent streams. Replacing the connection-level topmost layer would tear down framing for *every* sibling stream when only the extended-CONNECT stream needs WebSocket semantics.

To localize the swap to a single stream without disturbing siblings, `ConnectionStack` carries a per-stream **sub-stack overlay** keyed by stream id. The overlay is empty by default; the connection-level chain is unchanged when no entry is registered. When an extended CONNECT swap occurs (USK-765), the orchestrator constructs a `ws.Layer` pair in h2 mode (see §3.3.2) over the per-stream byte triple returned by `http2.Layer.DetachStream(streamID)` and registers it on the overlay for that stream id only.

`DetachStream` MUST be called on the `http2.Layer` that owns the stream — the Layer reported by the stream's Channel (`H2Layer()`, paired with `H2StreamID()`) — never on the stack's pooled upstream Layer: after an upstream GOAWAY the redial chain (USK-991) places later streams of the same CONNECT on different connections whose stream ids restart at 1, so the pooled Layer would detach an unrelated stream (USK-1164).

```go
package connector

type ConnectionStack struct {
    ConnID string
    Client struct {
        Layers  []layer.Layer
        Topmost layer.Layer
    }
    Upstream struct {
        Layers  []layer.Layer
        Topmost layer.Layer
    }

    // streamSubStacks holds per-stream Layer overlays installed by
    // protocol upgrades that affect a single h2 stream (e.g. RFC 8441
    // extended CONNECT → WebSocket-over-h2). Empty by default; the
    // connection-level Topmost is the source of truth when no entry
    // is registered for a stream id.
    //
    // Map key is envelope.StreamID (the same string returned by
    // layer.Channel.StreamID()). Values are stream-scoped Layer pairs
    // that own the per-stream byte triple obtained via
    // http2.Layer.DetachStream(streamID).
    streamSubStacks map[string]*sideSubStack
}

type sideSubStack struct {
    Client   layer.Layer // ws.Layer in h2 mode (RoleServer)
    Upstream layer.Layer // ws.Layer in h2 mode (RoleClient)
}

// RegisterStreamSubStack installs a per-stream Layer pair on `streamID`.
// The connection-level Layers are unchanged. Sibling streams are
// unaffected and continue to be processed by the connection-level h2
// Layer.
//
// Single-writer invariant: registration MUST happen exactly once per
// stream id, on the same goroutine that observed the trigger envelope
// (the extended CONNECT response), under the existing ConnectionStack
// mutex. Re-registration on the same id is a programming error and
// returns an error without mutating state.
func (s *ConnectionStack) RegisterStreamSubStack(streamID string, client, upstream layer.Layer) error

// ClientTopmostForStream returns the per-stream client Layer if a
// sub-stack is registered for streamID; otherwise it falls back to
// ClientTopmost(). Pipeline / Session per-stream channel iteration
// MUST consult this method (or the symmetric upstream variant) rather
// than ClientTopmost() directly.
func (s *ConnectionStack) ClientTopmostForStream(streamID string) layer.Layer

// UpstreamTopmostForStream is the upstream-side counterpart of
// ClientTopmostForStream.
func (s *ConnectionStack) UpstreamTopmostForStream(streamID string) layer.Layer
```

**Normative invariants:**

- **Multiplex isolation (MUST).** Registering a sub-stack on stream N MUST NOT affect any other stream on the same h2 connection. Sibling streams continue to be processed by the connection-level HTTP/2 Layer with no observable change.
- **Per-stream lookup is the source of truth (MUST).** Pipeline Steps and Session loops that operate on a specific stream MUST resolve the topmost via `*ForStream(streamID)`. The plain `ClientTopmost()` / `UpstreamTopmost()` accessors remain valid only for the connection-level fallback (e.g. building the initial channel iterator) — they MUST NOT be used to fetch the framing layer for a stream that may have been swapped. Whether the per-stream lookup is achieved via `*ForStream` calls on `ConnectionStack` or by carrying a sub-stack reference inside the per-stream `layer.Channel` is an implementation detail of the connector / session glue — pick one and keep it consistent within a single milestone.
- **Sub-stack lifetime tracks the stream (MUST).** When the underlying h2 stream reaches `complete` / `error` / `reset`, the sub-stack entry is removed and its Layer pair Closed. The connection-level Layers remain alive for sibling streams.
- **Goroutine safety (MUST).** All `streamSubStacks` mutations and reads happen under the existing `ConnectionStack` mutex. The map itself is never exposed; callers interact only via the `RegisterStreamSubStack` / `*ForStream` API surface.
- **Recognized `:protocol` values.** Only `:protocol = "websocket"` triggers a sub-stack swap in this milestone. Other `:protocol` values are a forward-compat extension point and MUST currently produce no swap: the stream falls back to the connection-level h2 Layer with the unrecognized value recorded as a stream-level anomaly. The policy for additional `:protocol` registrations is deferred to a follow-up.

**Why this design (option #2 over #1 / #3):**

- **#1 — per-stream `ConnectionStack` (full refactor)** would push every connection-level concern (HPACK state, connection-level flow control, write serialization) into per-stream copies. Rejected: structurally invalid for h2.
- **#3 — `bytechunk` fallback** would record the extended-CONNECT stream as raw bytes only, abandoning structured WS observation for any h2-mode wss endpoint. Rejected: violates the §1.4 L7-first principle whenever the stream is in fact a recognizable WS conversation.
- **#2 — sub-stack overlay (this design)** localizes the swap to the single affected stream, leaves connection-level h2 Layer intact for siblings, and keeps WS framing observable in L7. The cost is one extra map and the `*ForStream` indirection; both are O(1) on the hot path.

**Out of scope for this section (deferred):**

- Default-Chrome `wss://` end-to-end ergonomics depend on USK-763 (deferred); the overlay design is independent of that work.
- HTTP/3 / QUIC extended CONNECT is a separate milestone; the overlay is described against the HTTP/2 framing surface only. The proxy's overall HTTP/3 out-of-scope policy (no UDP listener; ALPN advertises only `h2` / `http/1.1`) is recorded as a first-class deferred item in §11 (USK-1016).
- gRPC / SSE behavior under extended CONNECT is unchanged: those layers do not participate in extended-CONNECT-driven swaps.

#### 3.4.2 TCP Forward L7 Dispatch

In addition to the CONNECT / SOCKS5 / transparent paths, `yorishiro-proxy` accepts pre-configured **TCP forward** listeners (`tcp_forwards` in `proxy_start`). Each entry maps a local port to an upstream `host:port` and selects the connection-stack assembly explicitly rather than via peek-based detection. A forward binds on its parent listener's **bound host** (USK-1125): a `0.0.0.0` parent yields `0.0.0.0:<port>` forwards, a `[::1]` parent yields `[::1]:<port>`; there is no per-forward bind override. `proxybuild.Manager` rejects a bind that overlaps another running listener or forward (equal non-zero port, and equal hosts or either host unspecified) with `ErrBindConflict` before calling `net.Listen`.

Implementation: `internal/proxybuild/tcp_forward.go`. Configuration: `internal/config.ForwardConfig` with three independent axes —

- **`Protocol`** — one of `auto` (peek), `raw`, `http`, `http2`, `grpc`, `websocket`, `sse`. Selects which Layer stack the forward dispatches into; `auto` peeks the first bytes and falls back to `raw` when no L7 signature is detected. Inner L7 dispatch (WebSocket Upgrade, SSE response sniff, gRPC content-type) is derived from the chosen protocol Layer and reuses the same Pipeline.
- **`TLS`** — when `true`, the proxy terminates client TLS on the forward listener (the per-entry `tls.Config` honors SNI and dispatches by negotiated ALPN), then applies L7 parsing on the cleartext stream. Recorded Stream `Scheme="https"`.
- **`UpstreamTLS`** — when `true`, the proxy dials the upstream over TLS (global TLS fingerprint, SNI derived from `Target`, configured verification / mTLS material). Wire-level ALPN propagation follows the rule in `dialForwardUpstream`: explicit `Protocol="http2"` → offer `[h2]`; `Protocol="http"` → `[http/1.1]`; `Protocol="auto"` → propagate the client-negotiated ALPN if any, else `[http/1.1]`.

`TLS` and `UpstreamTLS` are independent (4 combinations) and are never inferred from `Target`'s scheme or port. The TLS × UpstreamTLS matrix:

| TLS   | UpstreamTLS | Client wire | Upstream wire | Use case                                      |
|-------|-------------|-------------|---------------|-----------------------------------------------|
| false | false       | plaintext   | plaintext     | Raw L4/L7 forwarding (default)                |
| true  | false       | TLS         | plaintext     | TLS termination only                          |
| false | true        | plaintext   | TLS           | Plaintext client → TLS-only upstream          |
| true  | true        | TLS         | TLS           | Full MITM: terminate then re-encrypt upstream |

**Upstream HTTP/2 GOAWAY (USK-1165).** An `http2` / `grpc` forward connection (and `TLS=true` + negotiated `h2`) starts with one upstream connection, but it is not bound to it: when that connection goes stale (peer GOAWAY or shutdown), the next stream is opened on a freshly dialed upstream connection, exactly like the CONNECT path (USK-991). The same machinery applies — the redial chain shared by concurrent streams, one retry of an `OpenStream` refused before HEADERS (USK-993), and the pre-warm worker woken by GOAWAY on the current head, including the first connection (USK-992 / USK-994). The pre-warm does not replace a connection it opened itself that went away without carrying a stream (USK-1179), so an upstream that sends GOAWAY on every connection costs an idle client connection at most two upstream connections instead of one redial per RTT; reactive redials stay per-request. The redial re-runs the forward upstream dial (`dialForwardUpstream`: `UpstreamTLS`, the ALPN offer above, the `UpstreamInsecureSkipVerify` tri-state, upstream-proxy rotation, and the `(tls, on_handshake)` hook for the new handshake), not the CONNECT `RedialUpstreamH2`. Streams already open on a GOAWAY'd connection drain up to its `last_stream_id` (RFC 9113 §6.8); redialed connections are closed when the forward connection ends. Redials count in the same `h2_upstream` status counters as CONNECT. A stream whose `OpenStream` succeeded just before the GOAWAY but whose first HEADERS is sent after it is refused locally before any stream id is allocated (USK-1175; RFC 9113 §6.8 forbids opening it) and reaches the client as `RST_STREAM(REFUSED_STREAM)` with the flow recorded `failure_reason=refused`, so a retrying client lands on the redialed connection; the proxy does not re-send it itself.

**Upstream RST_STREAM code relay (USK-1269).** On every path (CONNECT and forward) where both legs are HTTP/2 — plain h2, gRPC, and gRPC-Web over h2 — the RST_STREAM error code the upstream resets a stream with reaches the client verbatim, any non-zero value including codes outside the five `layer.ErrorCode` categories and unknown extension codes (RFC 9113 §7), as a direct connection would show; it is no longer rewritten to `CANCEL`. The HTTP/2 Layer records the peer's code losslessly on `layer.StreamError.PeerWireCode` (set only by a received RST_STREAM, never by proxy-synthesized terminations), and the session closes the client stream with `CloseWithCode`, which also carries the REFUSED_STREAM propagation above: a peer code wins, else an upstream refusal yields `REFUSED_STREAM`, else `CANCEL`. Only `REFUSED_STREAM` is downgraded to `CANCEL` once response HEADERS (a 1xx included) reached the client (RFC 9113 §8.7). Proxy-local failures (e.g. a truncated gRPC LPM) still reset the client with `CANCEL`, and the recorded `failure_reason` keeps the lossy classification (`ENHANCE_YOUR_CALM` records as `aborted`). A failed upstream h2 redial (CONNECT, transparent and `tcp_forwards`; the redial after GOAWAY / shutdown fails to connect) is proxy-local too (USK-1404): `OpenStream` on the stale connection it leaves behind refuses, but that refusal is not presented as an upstream one — the dial closure returns the dial error, so the client stream is reset with `CANCEL` (not the retryable `REFUSED_STREAM`, which made clients loop on the dead target until their own timeout) and the Stream is recorded `State="error"` with an empty `failure_reason`, the dial error in `tags.error` and no `server_addr`. A request whose redial failed is not re-dialed by the refused-stream retry. This mirrors the HTTP/1.x sibling, where a failed redial closes the client connection. The client→upstream direction is unchanged.

**Server-speaks-first raw relays (USK-1216).** A `[bytechunk → bytechunk]` stack — the `raw` arm, the `auto` arm's raw fallback, and on the CONNECT / SOCKS5 side the raw-passthrough hosts, an unknown inner ALPN after TLS MITM and plaintext inner bytechunk — has its upstream connected before the session starts, so the session runs pre-dialed (`session.RunPreDialedStackSession`): both directions are read from the start, and a protocol whose server speaks first (SMTP / FTP / MySQL / IMAP / POP3 banners) reaches the client without the client sending anything. Lazy dialling on the first client envelope is an HTTP routing need, not a raw one. On these relays a clean EOF in one direction is passed on as a half-close (`bytechunk.Channel.CloseWrite`: FIN on TCP, `close_notify` on TLS), never a full close, so the peer reads EOF as on a direct TCP connection and the other direction keeps flowing. The first raw envelope in **either** direction creates the Stream row and makes the capture-scope decision (a raw envelope has no method / path, so the decision is direction-symmetric); a server-first stream therefore records the banner as its Receive sequence-0 Flow. Non-raw protocols keep "the first Send creates the Stream". Caveat: with `Protocol="auto"` the 5 s first-bytes peek runs before the raw fallback, so a server-first protocol's banner reaches a silent client only after that peek times out — use `Protocol="raw"` for such targets. CONNECT / SOCKS5 tunnels to a server-first target work with no config (USK-1533). **Plaintext:** the client gets 300 ms to speak; if it does, its bytes are classified as before and the upstream is dialed once, after that first byte. If it stays silent, the proxy dials the upstream early and waits for the first byte from **either** side within `request_timeout_ms` (no limit when that is `0`): the upstream first → `bytechunk`; the client first → the usual classification, reusing the early connection — except TLS, which closes it and lets the MITM path dial again, so a client silent for 300 ms before its ClientHello costs two upstream connections. A client that closes inside the 300 ms closes the tunnel without a dial; both sides silent until the deadline close the tunnel and record nothing. An early dial that fails closes the tunnel and records the failure under protocol `raw`. **TLS with no ALPN:** when the client's TLS MITM negotiated no ALPN, the decrypted streams are raced the same way after both handshakes, with no 300 ms phase and the client request-head bound as the deadline: the upstream first, or the client first with anything but an HTTP/1.x request line → `bytechunk`; a request line, or both sides silent until the deadline → `http1` (the route before USK-1533). Here a request line is decided by the tunnel request-line rule below; a TLS record, the h2c preface and other bytes are relayed raw and so are not seen by the HTTP Safety Input Filter or HTTP rules. A timeout alone never makes a relay raw. The race and the HTTP/1.x Layer's request-head wait do not share a deadline: a client that stays silent is held for `request_timeout_ms` by the race and then for the HTTP/1.x Layer's usual first-request wait (the larger of `client_idle_timeout_ms` and `request_timeout_ms`; no limit when `client_idle_timeout_ms` is `0`, as on every HTTP/1.x client leg) before it is closed. Neither race writes a byte. A raw relay yields no path, so a path-scoped allow still refuses one reached this way (§3.8): no byte is relayed in either direction and the refusal is recorded as `blocked_by: target_scope`. This applies to CONNECT / SOCKS5 only: the transparent listener and TCP forwards keep their own rules, and `tls_passthrough` / `raw_passthrough_hosts` are unaffected.

**Tunnel request-line rule (USK-1535, USK-1544).** Every place that picks HTTP/1.x from a tunnel's first client bytes uses one rule (`internal/connector/tunnel_request_line.go`): the plaintext CONNECT / SOCKS5 inner classification (both the 300 ms path and the silent-client race), the no-ALPN TLS race above, and the `tcp_forwards` `auto` peek, including the decrypted stream of a `tls: true` entry. Before it, the TLS record byte and the h2c preface are checked as before. The rule mirrors the HTTP/1.x parser, which skips empty lines before the request line, accepts any RFC 9110 method token, and splits the request line on RFC 9112 §3 whitespace (§3.2 "HTTP/1.x request-line whitespace"). Below, a *separator* is a run of SP, HTAB, VT (`0x0B`), FF (`0x0C`) or a bare CR (one not followed by LF):

1. A leading run of CR / LF bytes, in any mix, is skipped, then a run of SP / HTAB / VT / FF / bare CR before the method (it belongs to the request line, as in the parser; a CR / LF after it is not skipped again, so a whitespace-only first line is not a request line).
2. One of `GET`, `POST`, `PUT`, `DELETE`, `HEAD`, `OPTIONS`, `PATCH`, `TRACE` followed by a separator is HTTP/1.x.
3. Any other token followed by a separator is HTTP/1.x only when the first line contains `HTTP/` right after a separator (`PROPFIND`, `MKCOL`, a relayed `CONNECT`). An SSH identification line, a memcached / Redis inline command or an IRC line is not, and stays raw, whichever separator it uses.
4. When the first line is still unfinished after a short wait (300 ms), the request target after the separator decides: one starting with `/`, `*` or `http` (any case) is HTTP/1.x; anything else is raw. Bytes that are still a strict prefix of a method in 2 (`G`, `POS`, behind CR / LF or not) are HTTP/1.x. A CR that is the last byte held waits for the next byte (it is a separator unless an LF follows).
5. When the peek window (4000 bytes) fills before a decision, the stream is HTTP/1.x (fail closed) and the HTTP/1.x parser's limits apply: only CR / LF bytes, only token characters, or a token, a separator and an unfinished line. The accepted cost is that a non-HTTP line protocol whose first line exceeds the window (a long Redis inline command) goes to HTTP/1.x.

So an inner `CONNECT host:port HTTP/1.1` now reaches the HTTP/1.x Layer, which answers it like any CONNECT it relays (a 2xx makes a raw tunnel, §4.3.1), where it was relayed raw before. The transparent listener's routing, the direct listener's `DetectKind` (which still admits only its fixed method list) and h2c / TLS detection are unchanged.

**Listener h2c (USK-1536).** A connection to the proxy listener that opens with the HTTP/2 client preface — cleartext HTTP/2 with prior knowledge, `curl --http2-prior-knowledge http://…` with the proxy as its address — is relayed upstream over h2c and recorded like the other HTTP/2 paths (`internal/connector/h2c_forward_handler.go`, wired as `FullListenerConfig.OnHTTP2`). Such a connection names no proxy-level target, so `NewH2CForwardHandler` learns it from the first stream: it builds the client ServerRole Layer first (its SETTINGS go out at once, advertising `ENABLE_CONNECT_PROTOCOL=1`), waits for the first peer HEADERS without consuming it (`(*http2.Layer).FirstPeerHeaders`, bounded by the same `request_timeout_ms` tiers as the plain-HTTP forward's request peek), and takes `:authority`, else the first `host` field, with port 80 by default. That target is stamped as `TargetHost` on every envelope of the connection, queued ones included (`(*http2.Layer).SetTargetHost`), and dialled as h2c prior knowledge (never `Upgrade: h2c`); the stack then goes through the same per-stream dispatch and GOAWAY redial chain as the h2 ALPN route. Every later stream goes to that upstream whatever its `:authority`, which is relayed verbatim — a connection is pinned to one upstream, the way a browser reuses a connection. A stream whose `:scheme` is not `http` (checked after the pipeline, so a plugin's rewrite counts) is not relayed: the client stream gets `RST_STREAM(REFUSED_STREAM)`, nothing goes upstream, and the Stream is recorded `State="error"` with `FailureReason="h2c_scheme_not_relayable"` after its Send flow; the target pin itself ignores `:scheme`. A first stream with no usable target (no `:authority` and no `host`, an invalid host:port, userinfo, a classic `CONNECT`) gets `RST_STREAM(PROTOCOL_ERROR)` and the connection a GOAWAY, with nothing recorded; so does a connection whose first HEADERS never arrives (timeout, EOF, reset). Before the dial the pinned target passes the plain-HTTP forward handler's entry gate, in the same order (USK-1537, `h2cAdmit`): `forwardScopeCheck` (scheme `http`), then `LiveConns` registration under `Via="h2c-forward"` (whose admission re-check can still refuse; the registered context is the one the dial and the session use, so `Reconcile` cuts the connection and HostScope's `RevokePending` sees it), then `RateLimiter.Check` keyed on the target's host — one token per connection, never per stream. A refusal answers the first stream `:status 403` (body `yorishiro-proxy: target blocked by scope`) or `:status 429` (`yorishiro-proxy: target blocked by rate limit`), `content-type: text/plain; charset=utf-8`, then GOAWAY; nothing is dialed, and `OnGateRefusal` records the same gate Stream as the forward's — `State="error"`, `BlockedBy` = `FailureReason` = `target_scope` / `rate_limit`, protocol and scheme `http`, no Flow rows — with `via` `h2c-forward` (`gateRefusalProtocolScheme`). A failed upstream dial answers the first stream `:status 502` and records the USK-1482 dial-failure Stream with `via` `h2c-forward`; a first stream whose target is the accepting listener itself is refused before the dial the same way (USK-1540, below). Every stream, the first included, still runs HostScope against the pinned target and HTTPScopeStep against its own `:authority` / `host` as name legs (案 B, USK-1167): a later stream naming a denied host is answered 403 and recorded blocked on its own Stream, as a later keep-alive request on the forward is, while a connection admitted by an IP allow does not need its later names allowed. Not covered here: recording a first stream that could not be pinned, and `Upgrade: h2c`. `FullListener.MaxConnections` caps concurrent connections at accept for h2c as for every other kind. `connector.NewH2CHandler` stays as a Layer-test harness only.

**Transparent h2c (USK-1539).** On a `transparent_mode` listener a redirected connection that opens with the HTTP/2 preface (`TransparentRouteH2C`) used to be relayed as a metadata-only passthrough; it is now relayed L7 to its original destination by `(*TransparentHandler).handleH2C` (`internal/connector/transparent_h2c.go`) and recorded like the listener h2c path (`protocol` / scheme `http`, `tags.original_dst`, `tags.route: "h2c"`). The client ServerRole Layer is built first with `TargetHost` = the original destination, so the target is never learnt from `:authority`, and every stream — and every GOAWAY redial (`SameUpstreamTarget`) — goes to `SO_ORIGINAL_DST`; `:authority` is relayed verbatim. Scope follows the transparent HTTP/1 route (案 B): the original destination is checked first (`dstCheck`); when no IP allow admits it, the first stream is read without consuming it (`waitH2CFirstHeaders`, bounded by `headBound`) and its `:authority` and every `host` field must each be allowed and bound to the original destination by DNS (`bindNames`), with neither present refused; when an IP allow admits it and the scope has rules, those names are deny-only. A refusal answers the first stream `:status 403` (the listener's body) then GOAWAY and records the usual transparent `OnBlocked` Stream with route `h2c`; the rate limit (one token per connection, keyed on the original destination IP as on every transparent route) answers `:status 429` the same way. The `LiveConns` admission closure repeats the same check, and the dial is the transparent `h.dial` (upstream proxy `CONNECT ip:port`, `transparent_dial_failed` on failure, no response written). The stack then runs `OnH2CStack` — `buildOnHTTP2StackWith(..., h2StackOptions{refuseNonHTTPScheme: true})`, the listener h2c path's per-stream dispatch — under a `TransparentScope{Dst, Binder}`, so HTTPScopeStep checks each later stream's names as on the HTTP/1 route and a non-`http` `:scheme` stream is refused with `REFUSED_STREAM` (`h2c_scheme_not_relayable`).

**Target scope gate (USK-1161).** A forward's target is fixed, so it is checked against `TargetScope` before the target is contacted: at listener start (`startTCPForwardListener`; a denied target fails `proxy_start` via `ErrTCPForwardTargetBlocked`, advisory) and at every accept (`admitTCPForwardConn`, authoritative — the scope changes at runtime), in the per-connection goroutine before client TLS termination, before `dialForwardUpstream` and before arm dispatch, so one site covers every `Protocol` × `TLS` × `UpstreamTLS` combination. A denied plaintext `http` / `websocket` / `sse` client gets a canned `403`; every other arm is closed with no byte; no flow is recorded. An admitted connection is registered in `LiveConns` (`Via="tcp-forward"`) with the same predicate (`tcpForwardScopeCheck`), and every handler's `connCtx` derives from the registered context, so `Reconcile` closes it — including the h2 redial / pre-warm machinery, which runs under that context. The check's scheme is the **upstream (dial) leg's** (`UpstreamTLS ? "https" : "http"`), not the client leg's: the Policy Layer protects egress, and a client-leg scheme would let a `TLS=true` forward carry plaintext egress past an `http`-only deny. `HostScopeStep` keeps checking each envelope with the client leg's scheme (§3.5.1), so on mixed-axis entries a deny fires if either leg matches. Host is the literal `Target` host (no DNS resolution).

**Rate-limit gate (USK-1380).** `tcp_forwards` connections are subject to the Policy / Agent `RateLimiter` like the CONNECT, plain-HTTP forward, SOCKS5 and transparent gates; before this an agent could start a forward with `proxy_start` and bypass the operator's ceiling. `admitTCPForwardConn` calls `RateLimiter.Check` once per accepted connection (`tcpForwardRateLimited`), after the scope verdict (a scope refusal spends no token) and before `LiveConns` registration, client TLS termination and `dialForwardUpstream`; the capacity check in the accept loop runs earlier still and spends nothing. The limiter comes from `Deps.RateLimiter` via `Stack.RateLimiter` (nil = unlimited; a limiter with no limits returns nil without spending). The bucket key is the literal `Target` host, folded inside the limiter (`hostcanon.Fold`), so the per-host bucket is the one the CONNECT gate spends for that host; no DNS. Over the limit, a plaintext `http` / `websocket` / `sse` client gets `connector.RateLimitRefusalResponse()` — the single source of the CONNECT / forward / transparent 429 bytes — with the scope gate's `CloseWrite` + bounded drain (`rejectTCPForwardConn` now takes the response bytes); every other arm and every `TLS=true` entry is closed with no byte (FIN, as for a scope refusal; no 429 inside an un-terminated handshake or after an h2 preface). Each refusal logs Info `tcp forward target blocked by rate limit` (`limit_type`, `effective_rps`) and is recorded through `blockedConnRecorder` — the recording seam shared with the transparent listener's `Observer.OnBlocked` — as one `State="error"`, `BlockedBy` / `FailureReason` `"rate_limit"` Stream: `Protocol` from the declared arm (`grpc`; `http` for `http` / `http2` / `websocket` / `sse`; `raw` for `raw` / `auto`), `Scheme` from the client leg, `ConnInfo.ClientAddr`, the parent listener's name, tags `via=tcp-forward`, `target`, `forward_port`, `forward_protocol`, `reason` and `RateLimitDenial.Tags()`; no Flow rows; `capture_scope` applies. Each refusal is one synchronous `SaveStream` on that connection's goroutine (5 s timeout) — no more than an admitted connection would write, so a refusal flood does not amplify DB load beyond the connections that cause it; the per-forward `max_connections` slot is held during the write. Scope refusals of a forward were log-only at the time; USK-1403 records them through the same seam (below).

**Rate-limit refusal recording on the CONNECT / forward / SOCKS5 gates (USK-1381).** These gates used to only log a rate-limit refusal, so `query` `filter.blocked_by: "rate_limit"` found transparent and `tcp_forwards` refusals but not theirs. Each handler config (`CONNECTHandlerConfig`, `HTTP1ForwardHandlerConfig`, `SOCKS5HandlerConfig`) now carries `OnGateRefusal connector.OnGateRefusalFunc`, fired once after the unchanged refusal bytes (429 / `REP 0x02`) are written, with a `connector.GateRefusal{Via, Target, Host, ClientAddr, BlockedBy, Tags}`; tags are `via` (`connect` / `http1-forward` / `socks5`), `target` (the gate's dial target as checked), `reason` and `RateLimitDenial.Tags()`. `connectPolicyReject` stays pure and also returns the denial; the SOCKS5 negotiator (a process singleton) returns a `*SOCKS5RateLimitError` that still `errors.Is` `ErrSOCKS5BlockedByRateLimit`, and the per-listener handler records it, so the Stream carries that listener's name. proxybuild adapts the hook to the same `blockedConnRecorder` (`gateRefusalCallback`; nil without a flow store): `Protocol` `http` for CONNECT and forward, `raw` for SOCKS5; `Scheme` `http` for the forward, empty for CONNECT and SOCKS5 (no inner transport was established); no Flow rows; `capture_scope` applies. The write is synchronous on the refused connection's goroutine (5 s timeout), bounded by the listener's `max_connections` because the refusal holds its slot until the write ends — the same accepted cost as the transparent and `tcp_forwards` refusals. Re-open trigger for a sampling cap (an `Allow()`-style limiter with a dropped-count log): operators report `rate_limit` or `target_scope` refusal rows dominating the store, or the proxy is exposed to untrusted clients. Scope refusals on these gates were left log-only here and are recorded since USK-1403 (below). The listener h2c gate (USK-1537) records its refusals through the same `OnGateRefusal` hook with `via` `h2c-forward` (protocol and scheme `http`, as the forward).

**Scope refusal recording on the CONNECT / forward / SOCKS5 / `tcp_forwards` gates (USK-1403).** The four connection gates now record every scope refusal the way they record a rate-limit refusal, so `query` `filter.blocked_by: "target_scope"` finds them next to the transparent listener's. All four are aligned at once, including the refusals decided by `LiveConns.Register`'s admission re-check (a policy change landing between the gate's check and the registration). CONNECT (403 `connectScopeDenyDetail`, at the gate or in the race) and the plain-HTTP forward (403 `target blocked by scope`, at the gate or after `trackAdmitted`) fire `OnGateRefusal` with `GateRefusal.BlockedBy = "target_scope"` (`GateRefusalBlockedByTargetScope`, via `reportScopeRefusal` beside `reportRateLimitRefusal`); `connectPolicyReject` stays pure and additionally returns the scope reason. SOCKS5 covers three sites: the negotiator's refusal (`REP 0x02`, including a target `SplitTargetHostPort` rejects) returns a `*SOCKS5ScopeError{Reason}` that still `errors.Is` `ErrSOCKS5BlockedByScope`, and the per-listener handler records it; the handler's opaque-route re-check and the admission race both refuse after `REP 0x00` was sent, by closing (the client sees `REP 0x00` then FIN, as before), and are recorded too. `tcp_forwards` records from `admitTCPForwardConn` (`recordTCPForwardScopeRefusal`) after `rejectTCPForwardConn` (canned 403 for the plaintext `http` / `websocket` / `sse` arms, FIN otherwise), at the gate and on a `Register` error; the conn ID is now minted before the scope check so the Stream carries it. `trackAdmitted` returns `Register`'s error — a `*ScopeAdmissionError{Reason}` wrapping `ErrTargetScopeRevoked` with the same message as before — and `AdmissionRaceReason` turns it into the recorded reason `policy changed during admission: <scope reason>`. Stream shape: `State="error"`, `BlockedBy` / `FailureReason` `"target_scope"`, `Protocol` / `Scheme` exactly as for the same gate's rate-limit refusal, no `ServerAddr` (no upstream socket), no Flow rows, `capture_scope` applies; tags `via`, `target` (the dial target verbatim as the gate checked it — MITM Principle 1; host folding stays comparison-only), `reason`, plus `forward_port` / `forward_protocol` for `tcp_forwards`; no `rate_limit_*` tags. Recording runs strictly after the refusal bytes are written, so client-visible bytes are unchanged; the existing Info log lines stay. The cost model and the re-open trigger above apply unchanged (one synchronous `SaveStream` per refused connection, bounded by `max_connections`). Out of scope: the CONNECT / forward 400 for an invalid target (not a scope refusal), the `proxy_start`-time `tcp_forwards` scope error, and mid-life `Reconcile` revocations. The listener h2c gate (USK-1537) records its refusals through the same `OnGateRefusal` hook with `via` `h2c-forward` (protocol and scheme `http`, as the forward).

**Plain upstream dial-failure recording (USK-1482).** A plain (non-TLS) upstream dial that failed on the plain-HTTP forward (Step 4 `DialUpstreamRaw`, and the upstream-proxy rotation fail-closed just before it), on the listener h2c first dial (USK-1536), on the plaintext inner protocol of a CONNECT / SOCKS5 tunnel (`dispatchPlainInner`, all of HTTP/1.x, h2c and bytechunk) or on a `tcp_forwards` entry with `upstream_tls: false` (`tcp_forward.go` and `tcp_forward_h2.go`) used to leave only a Debug log line, so an egress audit could not see the attempt. Each now records one self-contained Stream through the same `blockedConnRecorder`: `State="error"`, `FailureReason = connector.UpstreamDialFailureReason` (`"upstream_dial_failed"`), no `BlockedBy` (a failed dial is not a policy refusal), no `ServerAddr`, no Flow rows, `capture_scope` applies (scope host = the target's host). Tags: `via` (`http1-forward` / `h2c-forward` / `connect` / `socks5` / `tcp-forward`), `target` (the dial target verbatim) and `error` (the dial error verbatim — DNS failure and refusal are not sub-classified); `tcp_forwards` adds `forward_port` / `forward_protocol`. `Protocol` / `Scheme`: `http` / `http` for the forward and for HTTP/1.x or h2c inside a tunnel, `raw` / empty for bytechunk (including h2c falling back to bytechunk when no h2 handler is wired), and `tcpForwardRefusalProtocol` / `tcpForwardClientScheme` for `tcp_forwards`. The connector side is a sibling of the gate-refusal hook — `connector.UpstreamDialFailure{Via, Target, Host, ClientAddr, Protocol, Scheme, Err}` handed to `OnUpstreamDialFailure` on `HTTP1ForwardHandlerConfig`, `CONNECTHandlerConfig`, `SOCKS5HandlerConfig` (threaded to `innerDispatchConfig` with its `Via`), adapted by `upstreamDialFailureCallback`; `tcp_forwards` calls the parent Stack's recorder directly, as its scope gate does. Recording runs strictly after the client-visible outcome (the unchanged 502, or the closed connection), and recording leaves the log levels as they were (an upstream-proxy hop failure additionally gets the throttled Warn below, USK-1483). Not double-recorded by construction: the transparent listener dials on its own path (`transparent_dial_failed`), the TLS MITM path dials inside `BuildConnectionStack` (`upstream_tls_error`), `tcp_forwards` with `upstream_tls: true` keeps its TLS recorder, and a keep-alive retarget dial failure is already recorded on the request's Stream. The `BuildPlainHTTPStack` failure branch after a successful dial is unreachable in production (it needs a nil `BuildConfig` or conn) and is left as is. Deferred: the `tcp_forwards` upstream-TLS error recorder ignores `capture_scope`; the retarget dial-failure Stream carries no `failure_reason` (except the own-listener refusal, USK-1540); `ConnInfo.UpstreamProxy` is not stamped on dial-failure Streams.

**Own-listener refusal (USK-1540).** The plain-HTTP forward and the listener h2c path dial the upstream the request names (absolute-form URI, `Host`, `:authority`). When that is the listener that accepted the connection, dialing it would make the proxy forward to itself until `MaxConnections` is exhausted. `FullListener` puts the bound address (`ln.Addr()`, not the configured string) on every connection's context (`connector.ContextWithListenerAddr`); `NewHTTP1ForwardHandler` and `NewH2CForwardHandler` opt that context into the guard, so the first dial, a keep-alive retarget and the h1 / h2 redials made under it are checked. The check runs in `net.Dialer.ControlContext` on the resolved ip:port, before connect(2), at the three dial sockets `dialTCP`, `dialViaHTTPProxy` and the SOCKS5 forward dialer (`dialTCPGuarded`, `internal/connector/own_listener.go`), after scope, `LiveConns` and the rate limit. Matching (`isOwnListenerAddr`): the ports must be equal; a destination `0.0.0.0` / `::` counts as its family's loopback; a specific bind matches only its own address (IPv4-mapped forms and zones ignored); a `0.0.0.0` bind (IPv4-only) matches IPv4 loopback and the host's interface addresses; a `::` bind (dual-stack) matches loopback and interface addresses of either family, read at check time. A name that resolves to several addresses connects if another one is not the listener; when the dial fails overall after a refusal, the error is `connector.ErrDialOwnListener` whatever error the dialer reported first. Through an upstream proxy only the socket to the proxy is checked, so only an upstream proxy that is the listener itself is refused. The client gets the plain-forward `502 Bad Gateway` (or h2c `:status 502`) with body `yorishiro-proxy: target is this proxy's own listener`, the listener keeps accepting, and other ports on the same host still relay. A first-request refusal records the USK-1482 dial-failure Stream with `FailureReason = connector.OwnListenerFailureReason` (`"upstream_is_own_listener"`), still with no `BlockedBy`; a keep-alive retarget refusal records it on the request's Stream (`session.ClassifyError` reads `FailureReason()` through `ForwardRefusal`). CONNECT, SOCKS5, `tcp_forwards`, transparent mode and resend / fuzz name their target out of band and are not guarded; a request inside such a tunnel that comes back to the listener arrives as a new forward connection and is refused there. Not covered: loops across different listeners or proxy hops.

**Upstream proxy hop failure WARN (USK-1483).** A failure on the hop to the upstream proxy used to be logged only at Debug on most entry points, so an operator had to restart at debug level to see why egress through the proxy failed. `dialViaHTTPProxy` / `dialViaSOCKS5Proxy` (`internal/connector/upstream_proxy.go`) now return every hop failure as `*connector.UpstreamProxyError{Proxy, Target, StatusCode, Err}`: the proxy TCP dial (unreachable / timeout), setting or clearing the CONNECT deadline, the CONNECT write / read, an incomplete response, any non-200 CONNECT status (407, 502, 504, …; `StatusCode` is that status, 0 for every other failure) and any SOCKS5 failure (handshake or reply code such as host unreachable — x/net reports the reply code only as text, so it stays in the cause). Local pre-dial validation (CR/LF target, nil URL, unsupported scheme) is not wrapped. `Proxy` is `proxyEndpoint` (`scheme://host:port`, never userinfo); `Error()` is the pre-USK-1483 message byte-for-byte and `Unwrap()` exposes the cause, so MCP resend / fuzz error text and the USK-1482 Stream `error` tag are unchanged. Each dial site keeps its Debug line and calls `connector.LogUpstreamProxyFailure`, which uses `errors.As` and is a no-op for any other error — an origin dial failure without an upstream proxy, and an origin TLS failure behind a working proxy, stay as they were. The Warn `upstream proxy hop failed` carries `listener` (`ListenerNameFromContext`), `via` (`http1-forward` / `h2c-forward` / `connect` / `socks5` / `tcp-forward` / `transparent` — for the last two the connection logger already carries it), `target`, `upstream_proxy`, `error`, `status` (only when non-zero) and `suppressed`. It is throttled per listener + target to one per 10 s (`upstreamProxyWarnWindow`, the capacity-rejection Warn's window); failures in between have only their Debug line and are counted in the next Warn's `suppressed`. The limiter is created lazily on the shared `BuildConfig` (zero-value safe; nil `BuildConfig` warns every time), holds no goroutine, and is bounded at 1024 per-target keys (`upstreamProxyWarnMaxKeys`) plus one budget per configured listener. Because the target comes from the client, each listener gets at most 16 per-target Warns per window (`upstreamProxyWarnMaxTargetsPerListener`); past that cap, or when the key map is full and no key has expired (expired keys are swept inline first), the failure folds into the listener's overflow bucket. That bucket warns at most once per window with `overflow=true`: its `target` is just the target whose failure triggered the Warn, and its `suppressed` counts folded failures to any target on that listener, not a per-target count. A client rotating distinct targets therefore produces at most 17 Warns per listener per 10 s. A dial canceled by its context does not warn; a timeout towards the proxy does. Sites: the plain-HTTP forward and its keep-alive retarget, the listener h2c first dial (USK-1536), `dispatchPlainInner` (CONNECT / SOCKS5 inner HTTP/1.x, h2c, bytechunk), `tcp_forwards` (`tcp_forward.go`, `tcp_forward_h2.go`, both upstream-TLS settings), the transparent listener's HTTP / opaque and TLS-route dials, and the CONNECT / SOCKS5 TLS MITM and TLS passthrough paths, where a hop failure replaces the unthrottled `stack build failed` / `TLS passthrough ended` Warn with this one (those lines drop to Debug for hop failures only). MCP resend / fuzz dials log nothing new. Unchanged: rotation fail-closed Warns, mid-connection redial Warns and pre-warm Debug lines. Deferred: throttling the existing redial Warns (re-open if an operator reports redial Warn floods); a typed SOCKS5 reply code.

**Acceptance record — TargetScope host comparison form (USK-1250, absorbing USK-1132, 2026-10-20).** Every scope gate (CONNECT, SOCKS5, plain-HTTP forward, `tcp_forwards`, `HostScopeStep` / `HTTPScopeStep`, the MCP resend / fuzz / macro / hook helpers, `security test_target`) hands `CheckTarget` the host as the client spelled it, and the dialer reads several spellings as one destination. `connector.canonicalScopeHost` now folds, on both rule and target side and for comparison only: one trailing dot (`db.internal.` = `db.internal`, `a.internal.` matches `*.internal`, two or more dots are not folded), the IPv6 zone (dropped), IPv4-mapped IPv6 (unmapped, in both directions: a `::ffff:10.0.0.5` rule equals `10.0.0.5`), and legacy inet_aton IPv4 spellings (`2130706433`, `0x7f.0.0.1`, `0177.0.0.1`, `127.1`), which a libc resolver (`GODEBUG=netdns=cgo`) or an upstream proxy reads as the address while Go's pure resolver rejects only the all-digit ones and looks the hex ones (`0x7f.0.0.1`) up in DNS with the `resolv.conf` search list. The legacy parser mirrors glibc `inet_aton`, not WHATWG, on a hex part with no digits: a bare `0x` (`1.2.3.0x`, `0x.0.0.1`) is not an address, so it is not folded (and fails closed under the numeric rule below). A host whose last label is a number (WHATWG "ends in a number") but that is not a parseable IPv4 address fails closed in `CheckTarget` whenever any rule exists; open mode is unaffected. Dial targets, CONNECT replies, Host headers, recorded flows and stored rules stay verbatim (MITM Principle 1). The allow side widens to the same aliases. Each alias dials the host the allow names only under a libc resolver or an upstream proxy: Go's pure resolver (the Linux default) does not parse legacy IPv4 spellings as addresses but looks them up in DNS with the `resolv.conf` search list, so an allow for `10.0.0.5` also admits `10.5` or `0x0a.0.0.5`, which may resolve to a different host. The deny side is unaffected (a deny blocks every alias whichever way it resolves). The allow-side widening for legacy IPv4 spellings is withdrawn by USK-1273 (next records): as a dial host they now fail closed whenever any rule exists; the trailing-dot / `ndots` part of the caveat stays with the resolver follow-up (D2/D3). Not folded, with reasons: `::a.b.c.d` (IPv4-compatible) is routed as IPv6; NAT64 (`64:ff9b::/96`) is a different address at the proxy; percent-encoding is rejected by the absolute-form URL parser. Deferred: the per-host `RateLimiter` and `PassthroughList` still keyed on the literal host (an alias evaded a per-host limit, or was MITM'd instead of passed through) — closed by USK-1263 (record below); Kubernetes `ndots` search-list expansion of a dotless name, and resolution performed by an upstream proxy, are outside what a literal-host predicate can see (the numeric fail-closed rule narrows the latter).

**Acceptance record — empty and unspecified dial hosts fail closed (USK-1312, 2026-10-20).** Go's `net.Dial` reads an empty host (`:80`) and an unspecified address (`0.0.0.0:80`, `[::]:80`) as the local system, yet no hostname-bearing deny matched them: `matchTargetRule` skips an empty host, and `canonicalScopeHost` folds the unspecified spellings to `0.0.0.0` / `::`, which a `127.0.0.1` / `localhost` / `::1` deny never names. A deny meant to protect services on the proxy host (admin ports, the MCP endpoint) was therefore reachable through every dial leg. Decision (b): whenever any rule exists on either layer, `CheckTarget` / `CheckHost` (and so `CheckOpaqueTarget`, `CheckURL`) refuse a dial host that is empty or whose canonical form is an unspecified address — `0.0.0.0`, `::`, `[::]`, `::ffff:0.0.0.0`, `0:0::0`, `::%zone`, and the legacy `0` / `0.0` / `0x0` / `00` — before deny and allow evaluation, with the reason "empty or unspecified host … use an explicit address such as 127.0.0.1" (`connector.unspecifiedOrEmptyHost`, step 0 next to the numeric rule above, shared through `dialHostFailClosedLocked`). Open mode is unchanged; nothing is rewritten (comparison-only, MITM Principle 1). Option (a), folding the unspecified address into loopback for the deny side, was rejected: `[::]` also reaches an IPv4 `127.0.0.1`-only listener, so (a) would need a fixed loopback set, and `0.0.0.0` reaches wildcard-bound services that an operator may deny only by LAN IP — no rule-side folding can say what the dial reaches. (b) mirrors the numeric fail-closed rule and browser behaviour (Chrome's Private Network Access blocks `0.0.0.0`). Scope of the guard: **dial legs only**. A name leg with a known dial target (a Host / `:authority` value, `nameDenyLocked`) is not dialled, so an empty or `0.0.0.0` Host on an allowed dial target stays a legitimate Host-injection value; a deny rule that explicitly names `0.0.0.0` / `::` still matches names as before. `resend_http` / `fuzz_http` now scope-check the dial address even without `override_host`, because `net/url` reads an unbracketed `::` authority as host `:` while the dial goes to `[::]:80`. Cost: with any rule configured (even deny-only, e.g. `deny evil.example`), `http://0.0.0.0:3000/`, `CONNECT [::]:443` and a `tcp_forwards` target of `0.0.0.0:P` / `:P` are refused — use `127.0.0.1` / `[::1]`. Known gaps, documentation only: an allow rule naming `0.0.0.0` / `::` is now dead (no config-load warning); a LAN-IP-only deny still does not protect a wildcard-bound service reached through the loopback address.

**Acceptance record — non-canonical IPv4 dial hosts fail closed (USK-1273, 2026-10-25).** The USK-1250 fold assumed every legacy inet_aton spelling reaches the same destination, which holds only for a libc resolver or an upstream proxy. Probe (Go 1.26.1, pure-Go resolver, a wildcard DNS record answering `127.0.0.2`): under `allows:[127.0.0.1]`, `0x7f.0.0.1` and `0X7F.0.0.1` were admitted, sent to DNS and landed on `127.0.0.2` — an allow-list escape. The all-digit spellings (`2130706433`, `127.1`, `0177.0.0.1`, `127.0.0.01`) failed with "no such host" without a DNS query (Go's `isDomainName` wants a non-digit), but a libc resolver or an upstream proxy (`CONNECT 2130706433:443` is forwarded verbatim after the scope check) reads them as `127.0.0.1`, so whether the dial reaches the allowed host depends on a resolver the scope cannot see. Decision: whenever any rule exists on either layer, `CheckTarget` / `CheckHost` (and so `CheckOpaqueTarget`, `CheckURL`, every gate in the USK-1250 record and the `tcp_forwards` start and per-connection checks) refuse a dial host with no `:` that `canonicalScopeHost` reads as an IPv4 address in any spelling other than canonical dotted-quad decimal — integer, hex / `0X`, octal or leading-zero parts, short forms (`127.1`, `10.0.5`), any of those or a dotted-quad with a trailing dot (`127.0.0.1.`), and a bracketed IPv4 (`[127.0.0.1]`) — with the reason "non-canonical IPv4 spelling … use the dotted-decimal address such as 127.0.0.1" (`connector.legacyIPv4Spelling`, step 0 after the unspecified and numeric rules in `dialHostFailClosedLocked`, so `0` / `0x0` keep the unspecified reason). IPv6 literals, IPv4-mapped ones included (`::ffff:127.0.0.1`), are dialed as IP literals and are not affected. Open mode is unchanged; nothing is rewritten (comparison-only, MITM Principle 1). Scope of the guard: **dial legs only**, as for USK-1312 — `nameDenyLocked` does not call it, so `Host: 0x7f.0.0.1` on a connection dialing an IP-allowed `127.0.0.1` stays a legitimate Host-injection value, and a deny for `127.0.0.1` still blocks it through the fold, which is kept for name legs, for `numericHostUnparsable` and for rule-side comparison. Cost: with any rule configured (even deny-only, e.g. `deny evil.example`), `http://2130706433/`, `CONNECT 127.1:443` and a `tcp_forwards` target `0x7f.0.0.1:P` are refused — use the dotted-quad address. With this the "No configuration becomes more permissive than it was written to be" note at the end of §3.5.2's acceptance list holds again for IPv4 allows. Not changed: hex rule hostnames (`0x7f.0.0.1` in a rule) still load as names and fold to an IPv4 on the rule side.

**Acceptance record — per-host rate limit and TLS passthrough host comparison (USK-1263, 2026-10-26).** `RateLimiter.Check` / `Wait` keyed per-host buckets on `strings.ToLower(host)` and `PassthroughList.Contains` compared the lowercased literal, so `CONNECT localhost.:P`, `[::ffff:127.0.0.1]:P`, `[0:0::1]:P` or `[::1%25lo]:P` drew a fresh bucket for an already-limited host, and `CONNECT pinned.example.:443` was MITM'd although `pinned.example` is a passthrough pattern. Probe (pure-Go resolver, real loopback dial): `localhost.` reaches localhost; `::ffff:127.0.0.1`, `0:0::ffff:7f00:1` and `::ffff:127.0.0.1%lo` reach `127.0.0.1`; `0:0::1`, `::1%lo` reach `::1`; `localhost..`, `127.0.0.1.`, `127.1`, `2130706433`, `0177.0.0.1` fail with "no such host"; `0x7f.0.0.1` is sent to DNS. Decisions: (1) **Rate limit** — one private key helper (`RateLimiter.hostLimiterLocked`) shared by `Check` and `Wait` keys buckets on the full `canonicalScopeHost` form, legacy inet_aton IPv4 included. The limiter is deny-like: putting more spellings on one key can only make a limit stricter, so the fold that is unsafe for an allow is exact here. All callers move together — CONNECT, SOCKS5, plain-HTTP forward and the nine MCP resend / fuzz / schema-discover paths through `waitRateLimit`; transparent routes already key on the unmapped original-dst IP. The fold also shrinks the set of distinct keys an attacker can mint against the `maxHostLimiters` eviction bound. (2) **Passthrough — changed, narrowly.** `Contains` compares `passthroughMatchHost(pattern)` (for a wildcard, the part after `*.`) with `passthroughMatchHost(host)`: `canonicalScopeHost` — lowercase, one trailing dot on a name, one `[...]` pair, IPv6 RFC 5952 text, IPv4-mapped IPv6 to dotted quad, zone dropped — except that a spelling `legacyIPv4Spelling` reports (integer / hex / octal / short IPv4, `127.0.0.1.`, `[127.0.0.1]`) is compared as written, on either side. Reason: a passthrough match means *less* inspection (allow-like), so only spellings proven to dial the same host are folded; Go's pure resolver sends a hex legacy spelling to DNS (search list applied), so folding it onto a pattern could relay an uninspected tunnel to whatever DNS returns — the same reasoning as USK-1273. Transparent TLS matches on the SNI but dials the original destination regardless. The match form is computed once in `Add` and stored next to the pattern; `List` / `Remove` / query output keep the pattern as added (lowercased, trimmed), and `Remove` needs that exact pattern. Nothing on the wire, in logs, in denial tags or in the dial target is rewritten (MITM Principle 1). Not changed: a name and the address it resolves to (`localhost` vs `127.0.0.1`) are still separate rate-limit buckets and separate passthrough patterns — joining them needs DNS at the gate, which a literal-host predicate does not do; IDNA (U-label vs A-label) is not folded; the limiter counts connections on the live gates, not requests inside a kept-alive connection.

**Acceptance record — `raw_passthrough_hosts` host comparison (USK-1385, 2026-10-26).** `ProxyConfig.IsRawPassthrough` compared the lowercased literal `host:port`, so `CONNECT localhost.:P`, `[::ffff:127.0.0.1]:P`, `localhost:0P`, a SOCKS5 domain `localhost.` or a transparent SNI `a.example.` missed an entry naming the same destination and took the normal L7 MITM path instead of the bytechunk relay. Raw bytes were recorded either way, but a host designated raw (e.g. for request-smuggling reproduction) was handled differently depending on spelling. Decision: entry and target are both compared as `JoinHostPort(hostcanon.FoldDialEquivalent(host), port)` — the same allow-like form as the TLS passthrough list in the previous record, because the raw route skips Safety Input / Intercept / Transform — with the port read as an integer when it is ASCII digits in 1..65535 (leading zeros allowed, as `SplitTargetHostPort` accepts and a real loopback dial confirms `:0P` reaches `P`). Legacy inet_aton IPv4 spellings (`127.1`, `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`, `127.0.0.1.`) are compared as written, on either side; `localhost..` and `::a.b.c.d` stay distinct. An authority `net.SplitHostPort` cannot parse keeps the old literal case-insensitive compare; an empty one never matches. The single production seam `UpstreamTarget.isRawPassthrough` (CONNECT / SOCKS5 `classifyTunnelRoute`, `BuildConnectionStack`, the transparent no-ALPN stack) is unchanged and now sees the folded match; nothing is rewritten — dial target, TLS name, MITM certificate, upstream SNI, `EnvelopeContext.TargetHost`, recorded raw bytes and the stored entries stay verbatim (MITM Principle 1). Side effect, intended: a respelled raw-passthrough target is now admitted by the strict opaque scope gate (`CheckOpaqueTarget`) instead of the provisional one, like its canonical spelling. Known approximations, accepted (they apply equally to the TLS passthrough list): the trailing-dot strip folds a short name `db.` onto `db`, although Go's resolver may try the resolv.conf search list for `db` (`db.<search>`) and resolve `db.` only at the root; and the IPv6 zone is dropped, so `[fe80::1%eth0]:P` and `[fe80::1%eth1]:P` match the same entry. Either only widens which connections skip inspection; the scope gate still evaluates the host as written, so neither is a scope bypass. The canonicalizers moved from private helpers in `internal/connector` (`canonicalScopeHost`, `passthroughMatchHost`, `legacyIPv4Spelling`, …) into the stdlib-only leaf package `internal/hostcanon` (`Fold` deny-like, `FoldDialEquivalent` allow-like, `LegacyIPv4Spelling`, `NumericUnparsable`, `UnspecifiedOrEmpty`, `ParseLegacyIPv4`, and the strict port reader `ParseStrictPort`, formerly `connector.parseStrictPort`, now shared with `config.IsRawPassthrough`), so `internal/config` and `internal/connector/transport` can import them without a cycle; the earlier records name the old identifiers. The unused `config.RawPassthroughSet` (literal-compare semantics, no production caller) was deleted.

**Acceptance record — per-host TLS (`host_tls`) host comparison (USK-1384, 2026-10-26).** Two seams looked per-host TLS entries up by the lowercased literal host — `transport.HostTLSRegistry` (`Set` / `Remove` / `Lookup`; consulted by `resolvePerHostTLS` on every live upstream TLS dial and by `StandardTransport` / `UTLSTransport.TLSConnect` for the MCP resend / fuzz / schema-reflection connections) and `connector.HostTLSResolver` (built from `ProxyConfig.HostTLS`) — so a respelled TLS host silently fell back to the global settings. Probe (real loopback upstream, CA-signed leaf with SAN `localhost` / `127.0.0.1`, `BuildConnectionStack` and the MCP transports): with a `ca_bundle` entry for `localhost` / `127.0.0.1`, `localhost.`, `[::ffff:127.0.0.1]` and `[0:0::ffff:7f00:1]` failed with "unknown authority"; with a `tls_verify: true` entry under a global `-insecure`, the respelled host skipped verification (fail-open); with a `client_cert` entry, the upstream saw no client certificate. Decision: both seams compare in `hostcanon.FoldDialEquivalent` form through one shared pair of helpers — `hostcanon.DialEquivalentPatternKey` on the registration side (lowercase; a leading `*.` kept and the domain after it folded) and `hostcanon.DialEquivalentLookupKeys` on the lookup side (exact key, then the unchanged one-level wildcard `"*" + name[first dot:]`), so the two grammars cannot drift. Why the allow-like form and not `Fold`: an entry is mixed-direction. `client_cert` and `tls_verify: false` mean *less* protection toward the named host, so folding a legacy inet_aton spelling (`0x7f.0.0.1`, which Go's pure resolver sends to DNS) onto them could hand the client certificate to, or skip verification of, whatever DNS returns; `ca_bundle` and `tls_verify: true` are stricter, so under-folding is fail-open. The dial-equivalent form folds exactly the spellings verified to reach the same destination (case, one trailing dot, one `[...]` pair, IPv6 RFC 5952 text, IPv4-mapped IPv6, zone) and avoids both. `127.1`, `2130706433`, `0177.0.0.1`, `127.0.0.1.`, `[127.0.0.1]` (bare), `localhost..` and `::127.0.0.1` stay distinct; `*.example.com` still matches only one label (`a.b.example.com` and `example.com` miss). `Hosts()` keeps the pattern as passed to `Set`; `Remove` accepts any equivalent spelling. Two `host_tls` keys with the same folded key (`localhost` and `localhost.`, `API.x` and `a.x`) used to apply one of two TLS settings by map order; `ProxyConfig.Validate` now rejects them, naming both keys in sorted order (behaviour change). Nothing else is rewritten: dial target, TLS `ServerName` / SNI, MITM certificate, CONNECT reply, `UpstreamTarget`, `EnvelopeContext.TargetHost` and recorded bytes stay as the client wrote them (MITM Principle 1); Go's x509 verifies `localhost.` and `::ffff:127.0.0.1` server names once the right `RootCAs` apply. The h2 pool key already includes the resolved insecure / client-cert / CA-hash, so no change there. Known approximations, accepted: the trailing-dot and zone-drop approximations of the previous record apply here too; and with an upstream proxy that reads legacy IPv4 spellings as addresses, `CONNECT 0x7f.0.0.1:P` reaches `127.0.0.1` but gets the global TLS settings rather than the `127.0.0.1` entry (consistent with the passthrough lists; TargetScope refuses such dial hosts whenever rules exist). Out of scope: `tcp_forwards` `upstream_tls` has no per-host lookup; the one-level wildcard step also runs on IP literals (`*.0.0.1` matches `10.0.0.1`, pre-existing); a name and the address it resolves to are separate entries; IDNA is not folded.

All forwarded streams reuse the same `Pipeline` and `RecordStep`, so Flow / Stream recording (`flow.Stream.Scheme` reflects the client-side wire; per-Flow `Envelope.Raw` preserves wire bytes), plugin hooks, intercept / transform rules, and Safety Input Filter apply identically to forward traffic.

**gRPC-Web auto-classify (USK-934).** The `http` arm (and `auto` arm when it dispatches to HTTP/1.1) inspects the first request's `Content-Type` header per-exchange. When it matches `application/grpc-web[-text][+proto|…]`, the per-exchange client Channel is wrapped with `grpcweb.Wrap` (downstream) and the upstream Channel is wrapped via `connector.WrapH1UpstreamForDispatch` (upstream symmetry) — Stream `Protocol` is then re-tagged to `grpc-web` by `record_step.maybeRetagProtocol`. This mirrors the H2 sibling pattern (`connector.DispatchH2Stream`) so HTTP/1.1 keep-alive that mixes grpc-web POST and JSON POST on the same connection routes correctly per-exchange. See `internal/connector/h1_dispatch.go`.

#### 3.4.3 Upstream HTTP/2 Fingerprint Parity (USK-1007)

Anti-bot frontends (Cloudflare, Akamai) fingerprint a client's **HTTP/2 behaviour** — SETTINGS values + wire order, the connection-level WINDOW_UPDATE increment, and the request pseudo-header order — in addition to the TLS ClientHello. For the proxy's MITM identity to be coherent, its own *upstream* (ClientRole) H2 send-shape must match the browser it claims to be.

The shape is driven by the existing `tls_fingerprint` value (no separate `h2_fingerprint` config): `http2.WithH2Fingerprint(...)` is threaded through all four upstream ClientRole dial seams (`stack_builder.go` pool dial, `connect_inner_dispatch.go` h2c, `stack_builder_target_override.go` forward, `h2_redial.go` GOAWAY redial). The forward seam is `connector.NewForwardUpstreamH2Layer`, which both the forward connection's first upstream Layer and its GOAWAY redials (USK-1165) are built with, so a redialed forward connection keeps the first one's shape. `firefox` and `chrome` / `edge` (`H2FingerprintChrome`, USK-1565) diverge from the historical default:

**Per-listener value (USK-1124).** `tls_fingerprint` resolves in three tiers: the listener's own value (`proxy_start` `tls_fingerprint`, or `configure` with `name`; `BuildConfig.SetTLSFingerprintForListener`), then the global value (`SetTLSFingerprint` / the boot `TLSFingerprint`), then `none`. All listeners share one `BuildConfig`, so the tier is chosen per connection from the listener name on ctx (`ContextWithListenerName`): `EffectiveTLSFingerprintForCtx` returns the identity and `EffectiveUTLSProfileForCtx` the dial value. Each dial unit — `BuildConnectionStack`, `BuildPlainH2CStack`, `RedialUpstreamH1`, `RedialUpstreamH2` — resolves the value once at entry and stamps it on ctx (`withTLSFingerprintStamp`, an unexported key), so the ALPN cache key, the h2 pool key (`poolKeyForH2`), the uTLS dial and the H2 send-shape of one unit cannot disagree when `configure` lands mid-dial; a nested unit keeps its outer unit's stamp. The no-ctx accessors `EffectiveTLSFingerprint` / `EffectiveUTLSProfile` are the global tier only; they stay in use where the global value applies by design: resend and fuzz (the MCP resend transport), TCP forwards (`NewForwardUpstreamH2Layer`) and the reporting of the global value. Because a listener's value enters the pool key and the ALPN cache key through the same `UTLSProfileFor` resolution, the cache-key invariant on `EffectiveUTLSProfile` holds unchanged and two listeners with different values never share an upstream connection. `proxy_start` never changes the global value; the config-file value is installed at boot only, not copied into each listener.

- **SETTINGS** (`internal/layer/http2/fingerprint.go`): Firefox (`firefoxSettingsFrame`) `HEADER_TABLE_SIZE=65536`, `ENABLE_PUSH=0`, `INITIAL_WINDOW_SIZE=131072`, `MAX_FRAME_SIZE=16384`, in that wire order, `MAX_CONCURRENT_STREAMS` dropped; Chromium (`chromeSettingsFrame`) `HEADER_TABLE_SIZE=65536`, `ENABLE_PUSH=0`, `INITIAL_WINDOW_SIZE=6291456`, `MAX_HEADER_LIST_SIZE=262144`, in that wire order, `MAX_CONCURRENT_STREAMS` and `MAX_FRAME_SIZE` not sent. The historical default is `1:4096;2:0;3:500;4:16777216;5:16384`. The advertised `MAX_HEADER_LIST_SIZE` does not change the receive-side limit. Our `HEADER_TABLE_SIZE` sizes only the HPACK decoder; the encoder starts at the peer's initial 4096 (RFC 9113 §6.5.2), so the first header block carries no table size update.
- **Connection WINDOW_UPDATE**: stream-0 increment `12517377` (12 MiB window) for Firefox, `15663105` (15 MiB) for Chromium, vs the default 16 MiB.
- **Connection WINDOW_UPDATE cadence** (`connCreditPolicyFor`, USK-1417): Firefox once 4 MiB is unacknowledged (Firefox 120 `Http2Session.h` `kMinimumToAck`); chrome / edge and the historical default (none included) follow Chromium's rule, once more than half the connection window is unacknowledged (7864320 for Chromium's 15 MiB window, 8388608 for 16 MiB) or 5 s passed since the last one (Chromium `net/spdy/spdy_session.cc`); ServerRole every arrival. Each carries the exact accumulated total.
- **Request pseudo-header order** (`appendRequestPseudoHeaders`): Firefox `:method :path :authority :scheme`, Chromium `:method :authority :scheme :path` (`:protocol` last for extended CONNECT), vs the historical default `:method :scheme :authority :path`.

**`none` — the default (USK-1438).** `tls_fingerprint` unset resolves to `none` (`config.DefaultTLSFingerprint`): the upstream TLS is standard `crypto/tls`, and `resolveH2Fingerprint` maps `""` / `none` (case-insensitive, trimmed) on a ClientRole Layer to `H2FingerprintNone`. It keeps the historical default SETTINGS, window increment and Chromium-rule WINDOW_UPDATE cadence, and differs only in the request pseudo-header order: the order the client sent (`HTTPMessage.PseudoHeaderOrder`, §3.2.1), so the proxy neither normalises nor adds a fingerprint of its own (MITM Principle #1). Values always come from the structured fields; `:authority` is omitted when empty and `:protocol` is sent only for extended CONNECT, at its observed position; a pseudo-header that is sent but missing from the order follows in the fallback order. With no order at all (an HTTP/1.x client, resend, fuzz, synthetic producers) the fallback `:method :scheme :authority :path` is used. An explicit browser profile ignores the client's order and claims its own.

Every ServerRole Layer keeps the pre-USK-1007 behaviour byte-for-byte; every other ClientRole profile (safari / random) does too, except that its connection WINDOW_UPDATEs follow the Chromium cadence above. safari / random are not browser-accurate H2 shapes — they keep the historical default, pseudo-header order included. Firefox is pinned against a Firefox 120 capture (coherent with the uTLS `Firefox_120` ClientHello, USK-1014); Akamai H2 fingerprint `1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s`. Chromium is pinned to Chrome 133 (uTLS v1.8.2 `HelloChrome_Auto`; unchanged on Chromium main as of 2027-01-02) from the Chromium source (`net/http/http_network_session.cc` / `.h`, `net/spdy/spdy_http_utils.cc`), not a capture; Akamai H2 fingerprint `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`; `TestChromeAutoProfilePinnedTo133` breaks when uTLS moves `HelloChrome_Auto`. `edge` uses the Chromium H2 shape with the older uTLS `HelloEdge_85` ClientHello. `env.Raw` (the wire-observed snapshot) is never modified — this is an upstream send-shape only.

> **Known limitations.**
> - **PRIORITY frames / stream-dependency tree — unimplemented: USK-1018.** Firefox's HTTP/2 PRIORITY tree (and Chromium's HEADERS priority) is not reproduced (RFC 9113 deprecated the scheme; high engine cost given lazy stream-id allocation). Acceptance is verifiable on SETTINGS + WINDOW_UPDATE + pseudo-order without it.
> - **safari / random** get coherent TLS but the historical default H2 (only `firefox` and `chrome` / `edge` have an H2 profile today; safari needs a real capture; an independent `h2_fingerprint` axis is deferred to M48).
> - The offline recorded **modified-variant** re-encode (`httpaggregator.EncodeWireBytes`, used by `RecordStep` for the diagnostic `env.Raw` of a rule/plugin-mutated request) uses the `none` pseudo-header order (the client's order, else the fallback) regardless of fingerprint, so it matches the wire under the default `none` but not under an explicit browser profile. Before USK-1438 it used the historical default order, which matched the wire of safari / random; those profiles now record the client's order while the wire still carries `:method :scheme :authority :path`, and chrome / edge (`:method :authority :scheme :path` on the wire) do not match either. The **live wire** is always correct (it is re-decomposed from the structured `HTTPMessage` through the fingerprint-aware native send path, not from the recorded bytes); wiring the per-connection fingerprint into the shared per-stack `WireEncoderRegistry` requires envelope-carried or per-connection registry plumbing, deferred.
> - **Firefox fingerprint ceiling = FF120 (uTLS v1.8.2) — USK-1014.** Both the upstream H2 send-shape above (`internal/layer/http2/fingerprint.go` `firefox*` constants) and the TLS ClientHello (`tls_fingerprint=firefox` → uTLS `HelloFirefox_Auto`) are pinned to **Firefox 120** (2023-11). This is a hard ceiling, **not bumpable by a dependency update**: uTLS v1.8.2 is the latest release and it ships *no* Firefox parrot newer than 120 (`HelloFirefox_Auto = HelloFirefox_120`; newest available parrot is `HelloFirefox_120`). The residual coherence tell is version skew: the proxy presents a **Firefox 120 JA3/JA4 + H2 fingerprint**, whereas an anti-detect browser like camoufox advertises a **Firefox ~150 UA / JS surface**. This is a minor tell — the FF120 JA3 is still a *genuine* Firefox JA3 (far closer to the claimed identity than Go's native `crypto/tls` ClientHello, which is trivially bot-flagged) — and the two send-shapes stay coherent with each other. The coherence is a **hand-maintained pin at two sites** that must move together: this §3.4.3 (H2 constants) and `internal/layer/http2/fingerprint.go`; the TLS side follows `HelloFirefox_Auto` automatically. The `TestFirefoxAutoProfilePinnedTo120` drift test (`internal/tlsfingerprint/firefox_version_drift_test.go`) breaks the build if a future uTLS bump re-aliases `HelloFirefox_Auto` to a newer parrot, signalling that this pin can advance. **Re-open trigger (MITM Principle #6):** a reproducible block against a real Cloudflare target that resolves when the ClientHello is hand-built for a FF150-class spec (uTLS `HelloCustom` + `ApplyPreset`). Until such a concrete failure exists, accepting the real FF120 fingerprint is the documented decision. HTTP/3 / QUIC coherence is a separate out-of-scope item — see §11 (USK-1016).

### 3.5 Pipeline Step Categorization

Pipeline interface is unchanged:

```go
package pipeline

type Step interface {
    Process(ctx context.Context, env *envelope.Envelope) Result
}

type Pipeline struct { steps []Step }
func (p *Pipeline) Run(ctx, *Envelope) (*Envelope, Action, *Envelope)  // unchanged
```

**Step → RecordStep annotations (USK-1109).** A Step that lets an envelope continue but wants an observation kept on the recorded Stream sets `Result.Annotations` (`map[string]string`). `Pipeline.Run` merges the annotations of every continuing Step into a per-Run bag in `ctx` (later Steps win on a key collision; annotations survive later Steps that replace the envelope), and `RecordStep` appends the merged set to the Stream via `flow.StreamUpdate.AppendTags` once the Stream row exists — so an annotation on the stream's first Send lands too. Annotations are metadata, never wire data: setting them does not modify `env`, `env.Raw` or `env.Message`, and they do not trigger variant recording. A Drop / Respond Step's own annotations are merged last (USK-1393; today only the plugin dispatcher sets any on a Drop / Respond — the `plugin*` tags of §9.3), and together with those of the Steps that continued before it are returned as `RunOutcome.Annotations` by `Pipeline.RunDetailed`, and the session passes them to the block recorder (`OnPipelineDrop`) via `pipeline.WithBlockAnnotations(ctx, …)`, which puts them on the audit Stream's tags — so an earlier `log_only` observation survives a later intercept drop or scope re-check. `RecordStep` writes each (Stream, key, value) once per process: repeats on a streaming protocol (one match per WS / gRPC frame) cost no further store write. Producers: `SafetyStep` in `log_only` mode (§3.7) on Continue, and the plugin dispatcher on a plugin DROP / RESPOND (§9.3).

What changes is that Steps are now *explicitly categorized* into two kinds:

#### 3.5.1 Envelope-Only Steps (protocol-agnostic)

These Steps only access fields on `Envelope` and `Envelope.Context`. They never type-assert on `env.Message`. They work identically for every protocol.

Examples:
- **RecordStep** — persists the envelope (Raw + Message serialized as opaque blob + identity).
- **RateLimitStep** — counts envelopes per `Context.ConnID` or `Context.TargetHost`.
- **HostScopeStep** — validates `Context.TargetHost` against a scope policy. Separate from path-based scoping, which is HTTP-specific.

**Acceptance record — `HostScopeStep` scheme derivation (USK-1081, 2026-09-15).** "Protocol-agnostic" constrains *what the Step may read*, not *how little it may pass on*. Until USK-1081, `HostScopeStep` handed `TargetScope.CheckTarget` a blank scheme, on the reasoning that a connection-level check "only validates hostname and port". `matchTargetRule` is AND logic, so every rule carrying a `Schemes` condition silently stopped matching there: allow rules blocked everything, and deny rules blocked nothing. Which allow-list check did the blocking depends on the layer the rule was written to — `CheckTarget` step 3 ("not in policy allow list") or step 4 ("not in agent allow list"). The example allow rule published in `docs/help/security.md` is `Schemes`-bearing and sits under the `set_target_scope` action, which replaces **Agent Layer** rules, so an operator who copied it hit step 4 and got a 403 on every request.

The scheme is now derived from `Context.TLS` — non-nil ⇒ `https`, nil ⇒ `http`. `TargetRule.Schemes` means **transport confidentiality**, plaintext versus TLS, spelled with the `http` / `https` tokens; it is not the L7 application protocol. That is already the meaning the connection-level handler gates encode with their literals (`connectPolicyReject` scopes a CONNECT tunnel as `"https"` even when the tunnel carries SMTP; the plain-HTTP forward handler scopes as `"http"`). Deriving it from `Context.TLS` answers the same question without inspecting `Message`, so the §3.5.1 contract holds.

`Context.TLS` is per-Layer and not per-stack (§3.1), so the two legs of a connection with independent TLS axes — a `tcp_forwards` entry with `tls` and no `upstream_tls`, say — carry different snapshots and would derive different schemes. `HostScopeStep` therefore evaluates **Send-direction envelopes only**, matching its sibling `HTTPScopeStep`: a connection-level gate must reach one verdict per connection, and both legs are stamped with the same `Context.TargetHost`, so the Receive-leg check was already redundant on hostname and port and only ever added the axis that diverges.

Observable effect on existing operator configs. Allow-gated configurations are unaffected: an allow rule carrying only real scheme tokens matched nothing at this Step before, so anything that reached upstream still does, and the change only widens the allow set toward exactly what the operator authored. **Deny rules do newly take effect**, and that is a live behaviour change operators should be told about before upgrading: a `{hostname: X, schemes: ["https"]}` deny matched nothing here on the old code, and now blocks an HTTPS MITM connection to `X` at the host gate. That is the authored intent, but traffic that flows today can stop flowing.

One counterexample to the "matched nothing" claim is worth naming, because it moves the other way. `matchTargetRule` compares with `containsStringFold`, i.e. `strings.EqualFold`, and `EqualFold("", "")` is true — so a rule whose `Schemes` list contains the **empty string** *did* match the old blank scheme, and now matches neither `http` nor `https`. For a deny rule that is a fail-open change: it blocked everything at this Step before and blocks nothing now. It was reachable only because the Policy layer was unvalidated at the time; USK-1084 closed that — `config.TargetScopePolicyConfig.Validate` rejects `""` (and every other out-of-vocabulary token) on both boot sources, so startup refuses such a rule instead of loading it (§3.8).

Two adjacent sites were considered and deliberately **not** changed — `matchTargetRule`'s blank-scheme semantics and SOCKS5's own handshake-time check. Both are recorded with their re-open trigger in §11.

**Acceptance record — raw (bytechunk) envelopes carry `EnvelopeContext` (USK-1083, 2026-10-19).** USK-1081 made the scheme derivation correct, but raw envelopes never reached it: `bytechunk.Channel.Next` stamped only `ReceivedAt`, so `HostScopeStep` short-circuited on an empty `Context.TargetHost` for every raw flow. Every raw construction site now passes `bytechunk.WithEnvelopeContext` with `ConnID`, `TargetHost` and the snapshot of that Layer's own leg (§3.1) — the `bytechunk` ALPN route and `raw_passthrough_hosts` inside CONNECT / SOCKS5 MITM (`clientSnap` / `upstreamSnap`), the CONNECT / SOCKS5 plaintext inner fallback (`BuildBytechunkStack`, `TLS` nil on both legs), and `tcp_forwards` raw / `auto`-to-raw (the client leg carries the terminated-TLS snapshot when `tls: true`, the upstream leg the dial's snapshot when `upstream_tls: true`). The Step stays Send-only; Receive envelopes carry the context too because RecordStep (`conn_info` TLS, JA3 / JA4), the capture-scope per-stream decision (taken on the first envelope, which is a Receive banner for a server-speaks-first protocol) and plugin `ctx.tls` / scoped state read it. The MCP `resend_raw` / `fuzz_raw` Receive Layers are unchanged: those pipelines have no `HostScopeStep` and check scope before the dial.

Resulting schemes, per the derivation above: a plaintext raw stream inside a CONNECT tunnel is checked as `http` although the CONNECT gate admitted the tunnel as `https` — the same verdict plaintext HTTP/1.x inside a CONNECT tunnel already gets, and the reading §3.8 prescribes. A SOCKS5 tunnel, admitted with a blank scheme, is checked with the tunneled leg's real scheme.

A raw Send envelope Dropped by a target-scope verdict (including a live connection's `RevokePending`) closes the connection: `session.clientToUpstream` writes the audit Stream via `OnPipelineDrop`, aborts both bytechunk Channels and returns `errRawBlockedByTargetScope`, which `RunSession` maps back to a clean end. A byte stream has no message boundary at which a chunk can be refused, so dropping chunks and relaying the rest would corrupt it; WebSocket and gRPC keep their per-message Drop. Plugin `ctx.transaction_state` / `ctx.stream_state` (raw keys both on the client StreamID) are released once, from the client Layer's `Close` — not at the Channel's EOF, because after the client's FIN the session still runs Receive envelopes under the client StreamID through PluginStep.

**Deny and allow rules newly take effect on raw paths**, and that is a live behaviour change: a `tcp_forwards` raw entry to a Policy-denied target, or a raw tunnel matched by a `schemes`-bearing deny, used to relay and now closes. Capture-scope `hostname` rules now apply to raw streams (they matched nothing before), and raw Streams now record `conn_id` (so the query `conn_id` filter finds them) and the upstream leg's `conn_info` TLS fields. The accept-time gate for `tcp_forwards` and its live-connection registration are USK-1161.

#### 3.5.2 Message-Typed Steps (protocol-aware)

These Steps type-switch on `env.Message` and dispatch to protocol-specific engines.

```go
type InterceptStep struct {
    http  *httprules.InterceptEngine
    ws    *wsrules.InterceptEngine
    grpc  *grpcrules.InterceptEngine
    raw   *rawrules.InterceptEngine  // byte-pattern matching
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
        return Result{} // unknown Message: pass through
    }
}
```

Each branch has its own rule engine with its own match DSL, its own intercept UI surface, and its own edit operations. This is **not duplication** — it is an acknowledgement that "intercept an HTTP request" and "intercept a WebSocket frame" are genuinely different operations.

Shared concerns (blocking-queue coordination, timeout handling, rule compilation utilities) are factored into helper packages that the per-protocol engines call.

**Acceptance record — `HTTPScopeStep` scheme derivation (USK-1086, 2026-10-19).** `HTTPScopeStep` handed `TargetScope.CheckTarget` the request's *declared* scheme, `HTTPMessage.Scheme`, verbatim — and fed the same value to `defaultPortForScheme` when the authority carried no port. The declared scheme is client-controlled. HTTP/2 records `:scheme` verbatim and the assembler flags its absence only for extended CONNECT, so a normal request that omits it reaches the Step with a blank; a client may also declare `:scheme: http` over a TLS MITM leg; and an intercept `modify_and_forward` can set `scheme` to any value, which the release re-check (USK-1159) re-runs through this same Step. Because `matchTargetRule` is AND logic, each of those silently stopped a `Schemes`-bearing deny from matching (a bypass; the upstream re-encode repairs the blank `:scheme` to `https`, so the bypass costs the client nothing) or an allow from matching (a false block), and a blank or out-of-vocabulary value (`""`, `HTTPS`, `ftp`) resolved the default port to 0, degrading `Ports`-bearing rules the same way.

The Step now derives the scheme from `Context.TLS` with the same helper as `HostScopeStep` (`transportScopeScheme`), **always** — not only when the declared scheme is blank. `TargetRule.Schemes` means transport confidentiality (§3.8), and the transport is what the client's connection actually is, not what its request says it is; consulting the declared value at all would leave the mismatched-declaration and `modify_and_forward` routes open. The Step is Send-only, and Send envelopes come from the client-facing Layer, so the derivation reads the client leg exactly as `HostScopeStep` does. On every live HTTP/1.x constructor the Layer's scheme already equals the client leg's TLS state, so HTTP/1.x verdicts are unchanged. `HTTPMessage.Scheme` is not rewritten: it is still recorded and forwarded as the wire declared it (MITM Principle 1); only the policy predicate reads the transport.

### 3.6 Rule Engine Split

Today's `internal/safety/`, `internal/proxy/intercept/`, `internal/proxy/rules/` (transform) are structured around HTTP. They are split per protocol:

```
internal/rules/
  http/       HTTP-specific match DSL, edit operations, UI surface
  ws/         WebSocket frame match + edit
  grpc/       gRPC service/method/message match + edit
  raw/        Byte-pattern match (regex, binary pattern, offset-based)
  common/     Shared: rule compilation utilities, blocking queue primitives
```

Each `internal/rules/<proto>/` exposes `InterceptEngine`, `TransformEngine`, `SafetyEngine` — protocol-typed. The Pipeline Step (e.g., `InterceptStep`) owns one engine per protocol and dispatches.

### 3.7 Safety Architecture: Input vs Output

SafetyFilter has **two filters with completely different purposes, layers, and protected targets**. Conflating them is the most common design mis-step, so the distinction is captured here as the authoritative source.

#### Input Filter (Send direction, live wire)

- **Purpose**: prevent AI agents from sending destructive vulnerability-assessment payloads (SQL injection, OS command injection, upstream data destruction) to the upstream server.
- **Layer**: live data path — `internal/pipeline/safety_step.go` dispatches to per-protocol `internal/rules/{http,ws,grpc}/safety.go` engines. Send-only by design (`safety_step.go` early-returns `Result{}` on `env.Direction != envelope.Send`).
- **Behaviour**: blocks at wire time. HTTPMessage violations emit `Action=Respond` with a synthetic 403. Native gRPC Start/Data violations emit `Action=Respond` with a synthetic Receive `GRPCEndMessage` (grpc-status 7 PERMISSION_DENIED, `grpc-message: blocked by safety_filter`, `server: yorishiro-proxy`, `x-yorishiro-matched-rules`), which `internal/layer/grpc` renders as a Trailers-Only response (or as trailers once response HEADERS were relayed); the session then ends the RPC and closes any dialed upstream stream (USK-1202). Intercept `drop` of a held Send-direction native-gRPC Start/Data uses the same terminator with `BlockedBy=intercept_drop`. gRPC-Web Start/Data violations (and intercept drops) emit the same `GRPCEndMessage`; `internal/layer/grpcweb` renders an End sent before any response Start as HTTP 200 whose body is one trailer frame, in the request's content-type (base64 for `-text`), and the session ends the RPC before the Layer's Send End sentinel is forwarded, so the upstream Channel — which buffers the request until that sentinel — writes nothing and its buffer is discarded by the cascade-close (USK-1220). A Data block may already have dialed the upstream (lazy dial on the forwarded Start); no request byte is written on it. WS frames still emit `Action=Drop`. `BlockedBy=safety_filter` is stamped on the recorded flow.
- **`log_only` mode (USK-1109)**: `safety_filter.input.action` is section-level (`block` default, or `log_only`). Under `log_only` a match never blocks, on either path: the live `SafetyStep` (`WithLogOnly`, wired from `PerProtocolSafetyEngines.LogOnly` → `proxybuild.Deps.SafetyInputLogOnly`) logs at Info `safety: match observed (log_only, not blocked)` (`filter=safety_filter`, `rule_id`, `rule_name`, `target`, `match` as an `hmac:… len=N` digest — HMAC-SHA256 under a random per-process key, so low-entropy matches cannot be brute-forced from the log; stable within one process for correlation, not across restarts; never the raw fragment), forwards the envelope untouched, and returns `Result.Annotations{"safety_log_only:<rule_id>": <target>}` with one entry per matching rule (the live wire evaluates every rule via the per-protocol `CheckInputAll`, so an early noisy rule does not hide later ones; block mode stays first-match), which `RecordStep` appends to the Stream's tags (visible as `tags` in `query` `flows` / `flow`). The MCP plane (`safety.Engine.CheckInput`, used by resend / fuzz / macro) logs the same message and lets the request through; a blocking rule later in the list still blocks. The intercept modify_and_forward recheck inherits the mode because it reuses the same `*SafetyStep`. Block-mode logs carry the same redacted digest.
- **Protected target**: the **upstream server**.
- **Modify-and-forward recheck (USK-702)**: the Send-side modify_and_forward path in `InterceptStep.holdAndDispatch` re-runs the same `SafetyStep.Process` against the operator-supplied modified envelope, closing the bypass where an AI agent first issues a benign request and then rewrites the body to a destructive payload at hold time.
- **Release scope recheck (USK-1159)**: before that safety recheck, every release — manual, timeout auto-release, and modify_and_forward — re-runs `HostScopeStep` and `HTTPScopeStep` against the envelope about to be forwarded (the modified one for modify_and_forward), so a scope narrowed during the hold or a rewritten target is denied with the same 403 / Drop and `BlockedBy=target_scope` as at the head of the Pipeline. When a policy change revokes the live connection under a hold, `connector.LiveConns` defers the connection cut until the hold resolved and its Result was dispatched (USK-1192): the hold pins the connection — and on resolution hands the pin to the session relay loop that ran the pass (`connector.HoldPinHandoff`, USK-1196), which unpins it only after the Result was dispatched, so a sibling h2 stream's Settle or a second Reconcile cannot cut the connection under the in-flight Result — `HostScopeStep` blocks every new Send envelope on it meanwhile, and the session settles the cut after delivering the re-check's 403, so the held request is answered and recorded instead of vanishing with the connection.

#### Output Filter (MCP control plane, on AI return)

- **Purpose**: prevent AI agents from receiving sensitive information as **input**. Two driving concerns:
  1. **LLM training-data leakage** — sensitive bytes that flow into an AI agent's context window may be retained by upstream LLM operators.
  2. **Enterprise LLM Input Security Policy compliance** — many organizations regulate which categories of data their AI tooling is permitted to ingest.
- **Layer**: MCP control plane — `internal/safety.Engine` exposes `FilterOutput` / `FilterOutputHeaders`, invoked by `internal/mcp/safety_helper.go` at the moment a query / resend / fuzz / replay tool serializes its response to the AI client.
- **Behaviour**: masks (redacts) matched bytes in the response payload. `log_only` is also supported (`block` is rejected by config validation for the output section). The original wire-recorded bytes in flow.Store are never mutated — Output Filter operates on a copy at the MCP transport boundary.
- **Protected target**: the **AI agent**.

#### Key consequence: wire ≠ MCP plane

- The DB / browser / next-hop client receives the **raw wire bytes** as observed, including sensitive content. Output Filter does not touch the wire.
- Output Filter masks **only when the AI agent fetches the recorded flow via an MCP tool**.
- This separation is a deliberate role split, not an implementation accident:

| Question | Input Filter | Output Filter |
|----------|--------------|---------------|
| Where does it fire? | Live wire (Send only) | MCP transport boundary (on AI return) |
| What does it produce? | block / drop on the wire | mask / redact in the MCP response |
| Whom does it protect? | upstream server | AI agent |
| Default presets | `destructive-sql`, `destructive-os-command` | PII presets (credit-card, my-number, email, phone) |

#### Anti-patterns (do not propose)

The following ideas have come up repeatedly and are deliberately rejected:

- **"Apply Output Safety on the wire" / "block upstream-originated Receive payloads at SafetyStep"** — violates the wire-fidelity intent: recording is faithful, and the wire copy delivered to the next hop must reflect what was observed. Sensitive content reaching the DB or a browser is not in scope; SafetyFilter's protected target is the AI agent reading recorded flows, not arbitrary downstream consumers.
- **"Receive-direction SafetyStep" / "direction-aware Input filter"** — Receive-direction modify_and_forward (HTTP response, WS server frame, SSE event) only affects browser-side rendering or AI consumption; it cannot harm the upstream server. Browser-side XSS / prompt injection / token swap is out of SafetyFilter's threat model; if such protections are ever needed, they belong in a separate layer (for example, an MCP-side confirmation prompt), not in SafetyStep. The `Direction != Send` early return in `safety_step.go` is an intentional scope boundary.
- **"Unify `internal/safety` and `internal/rules/*/safety.go` into one engine"** — they sit at different layers (MCP plane vs live wire) and serve different threat models. Preset *definitions* can be shared (`internal/rules/common/preset.go`), but the engines and their invocation surfaces must remain separate. `internal/safety/doc.go` explicitly forbids importing `internal/safety` from data-path packages for this reason.

#### Body streaming does not exempt traffic from the Input Filter (USK-1409)

Streamed bodies (§3.2.1 "HTTP body streaming") are forwarded before they were read whole, so a body-target Input rule could not inspect them. The decision: the body-mode predicate keeps a request body **buffered** whenever the HTTP Safety Input engine holds any rule targeting the body (`SafetyEngine.HasBodyTarget`), regardless of whether the rule would match — streaming must never become a way around the Input Filter. URL / header / query-only rules leave streaming possible because they are evaluated on the head. Request bodies are streamed since USK-1414, so the rule is in effect. A body-target rule added at runtime (MCP `security`) between the head parse and `SafetyStep` would find a request already streaming; the engine then fails closed — a body-target rule evaluated on a `BodyStream` message is a violation (`Target: body`), the request is blocked with 403 and the stream is never read.

#### Acceptance record

- USK-702 (Done, 2026-05-04) — Input Filter modify_and_forward recheck wired into `InterceptStep.holdAndDispatch`. Send-only by design.
- USK-894 (Canceled, 2026-05-15) — Investigation concluded that Receive-direction modify_and_forward does not need a SafetyEngine recheck because it cannot harm the upstream server; browser-side effects are out of scope for SafetyFilter. This subsection codifies the rationale so the question does not need to be re-litigated.

### 3.8 TargetScope `schemes`: a transport-confidentiality predicate

`TargetRule.Schemes` (`internal/connector/scope.go`) is the one scope condition whose meaning is not inferable from its name, and getting it wrong is silent in both directions. This subsection is the authoritative definition.

#### What it means

`schemes` selects on **transport confidentiality — plaintext vs TLS — spelled with the `http` / `https` tokens**. It is *not* an L7 application-protocol axis.

The vocabulary is closed on **both** layers, enforced by one shared per-rule core, `config.ValidateTargetRule` (`internal/config/target_scope_policy.go`), which rejects anything but `http` / `https` (case-insensitively; `""` too — omit `schemes` to match both) with `scheme %q is not allowed (use http or https)`. The **Agent layer** reaches it through `validateTargetRules` in the `security` MCP tool. The **Policy layer** reaches it through `config.TargetScopePolicyConfig.Validate`, called from `ProxyConfig.Validate` (config-file `target_scope_policy` section, checked even when `-target-policy-file` shadows it) and from `config.LoadPolicyFile` (`-target-policy-file`); either failure is returned from `mcpserver.LoadConfigs`, so **startup refuses** an out-of-vocabulary rule rather than loading one that silently matches nothing. The operator's runtime reload (`SIGHUP`, USK-1115) re-reads the same source through the same loaders (`mcpserver.LoadPolicySource`), so it rejects such a rule too and keeps the running policy. Uppercase tokens are accepted and lowercased into `connector.TargetRule` by `mcpserver.ConvertTargetRules` (mirroring the Agent layer's `toTargetRules`); the config struct keeps the operator's spelling. A rule's `schemes` can therefore be relied on to hold only `http` / `https` regardless of which layer it came from.

Two existing data-path callers fix this reading:

- `internal/connector/http1_forward_handler.go` passes `http` explicitly (`CheckTarget("http", …)`) "so scope rules can disambiguate http vs https traffic for the same host". It is the plaintext forward-proxy leg; `internal/layer/http1/` contains no forward handler.
- `internal/connector/connect_handler.go` scopes a `CONNECT` tunnel as `"https"` — even though the tunnel may carry SMTP. The predicate is about the leg's confidentiality, not its payload. This is where the `https` half of the pair comes from.

Every caller therefore maps its own transport onto the same two tokens: WebSocket maps `ws → http` and `wss → https` (`resendWSUpgradeURL`); raw TCP and gRPC map their `use_tls` / `:scheme` decision the same way. Inventing per-protocol tokens (`ws`, `tcp`, `raw`, `tls`) is **rejected** — see Anti-patterns.

#### Why a blank scheme is never safe

`matchTargetRule` is AND logic: `if len(rule.Schemes) > 0 && !containsStringFold(rule.Schemes, scheme) { return false }`. A blank scheme matches no `schemes`-bearing rule, and `CheckTarget` evaluates deny → allow, so the same blank breaks both lists in opposite ways:

| Rule | Effect of a blank scheme | Security outcome |
|------|--------------------------|------------------|
| deny `{hostname: "169.254.169.254", schemes: ["http"]}` | rule stops matching; evaluation falls through to the allow check, which is empty | **BYPASS** — cloud metadata reachable |
| allow `{hostname: "internal.example", schemes: ["http"]}` | rule stops matching | **FALSE BLOCK** — `not in policy allow list` on a legitimate target |

There is no fail-safe blank semantic: deny wants "unknown matches everything" and allow wants "unknown matches nothing", so any *single* rule for the blank case is fail-open in exactly one direction. An asymmetric per-list semantic is conceivable but is a behaviour change to a live policy engine with deliberate blank callers, and is deferred (§11).

Consequently the fix for a blank scheme belongs at the **call sites**, not in `matchTargetRule` and not as a `"" → "http"` default inside the shared `checkTargetScopeAddr` seam: defaulting there would silently mis-scope a caller whose transport is genuinely unknown.

#### The one accepted blank caller

`internal/connector/socks5.go` passes `""`. SOCKS5 must send `REP=0x02` **before** any tunnel byte, so at check time the tunneled transport has not been observed and there is nothing to sniff. `schemes`-bearing rules do not match SOCKS5 targets; scope them by `hostname` / `ports`, or scope the tunneled protocol instead. This is documented at the call site and is the reason the blank case must stay expressible.

#### Anti-patterns (do not propose)

- **"Extend the vocabulary with `ws` / `wss` / `tcp` / `raw` / `tls`"** — it costs the config struct, `validateTargetRules`, `ruleCoversRule`'s policy-boundary subset logic, the `security` tool schema, `docs/help/security.md` and the WebUI, and it creates a *new* silent-non-match class: every existing `schemes: ["http"]` deny would stop covering raw traffic the moment `raw` became a distinct token.
- **"Make `matchTargetRule` fail-safe for a blank scheme"** — provably impossible with one semantic (above).
- **"Default `""` to `"http"` in `checkTargetScopeAddr`"** — mis-scopes the genuinely-unknown SOCKS5 caller as plaintext, trading a visible gap for an invisible wrong answer.

This is **not** in tension with MITM Principle 2 ("each protocol has its own canonical form; do not unify across protocols"). Principle 2 governs *wire-data representation* — HTTP/1.x header casing vs RFC 9113 lowercase, and so on. `schemes` is a control-plane **policy predicate** that borrows URL scheme names for a transport property. Inventing per-protocol policy tokens would be the violation, not the fix.

#### The same structure for `path_prefix` (USK-1130)

Every connection-level check — the CONNECT, SOCKS5, plain-HTTP-forward and `tcp_forwards` gates, their live-connection predicates (USK-1160) and `HostScopeStep` — runs before any request path is known. `CheckTarget(…, path "")` is AND logic over `PathPrefix` exactly as over `Schemes`, so an unknown path breaks the two lists in opposite ways: a path-scoped **allow** never matches (false block — every connection to the host was refused "not in policy allow list" before `HTTPScopeStep` saw a path), and a path-scoped **deny** never matches (the connection is admitted and the deny is enforced per request). As with the blank scheme, no single "unknown path" semantic is right for both lists, and treating a path-scoped allow as a match would let a TLS passthrough relay or raw tunnel reach the host with no path check at all — wider than the operator wrote.

The fix is therefore again at the call sites, and `CheckTarget` is unchanged:

- `TargetScope.CheckHost(scheme, host, port)` evaluates deny rules exactly as `CheckTarget(…, "")` does and each allow layer ignoring `PathPrefix`; a layer whose only matches are path-scoped passes *conditionally* (`pathPending`). A non-path match in a layer beats a conditional one.
- **Provisional gates** — routes on which the Pipeline sees every request: CONNECT / SOCKS5 to a target that is neither in the TLS passthrough list nor in `raw_passthrough_hosts`, the plain-HTTP forward, and `tcp_forwards` `http` / `http2` / `websocket` / `sse` / `grpc` / `auto` — admit on `CheckHost` (the route classification is computed once per connection, so admission, the live-connection predicate and the passthrough decision agree).
- **Strict gates** — routes that can never yield a path: the TLS passthrough relay, `raw_passthrough_hosts`, and `tcp_forwards` `raw` — use `CheckOpaqueTarget` (= `CheckTarget(…, "")`, with reason `ReasonPathRequired` when only a path-scoped allow matched). SOCKS5 refuses them with `REP=0x02` via `SOCKS5Negotiator.OpaqueRoute`.
- `HostScopeStep` recomputes `CheckHost` per envelope, statelessly (so the USK-1159 release re-check and USK-1192 revoke path need nothing new): on `pathPending` an `http` envelope continues to `HTTPScopeStep`, a `ws` envelope continues (its frames ride a path-checked upgrade), a `grpc` / `grpc-web` envelope continues (its RPC's Send `GRPCStartMessage` is judged by `HTTPScopeStep`, USK-1236), and `raw` is blocked, failing closed.
- **Raw relay refusal (review S-1).** `HostScopeStep` sees only Send envelopes, so a server-first upstream on a provisionally admitted route that resolved to raw bytes would reach a silent client before any check fired. Every raw relay therefore converges on one seam (`proxybuild.runRawRelaySession`) that, before relaying a byte, re-runs the admitting gate's check strictly with the gate's own scheme (`LiveConn.AdmitOpaque` → `CheckOpaqueTarget`) and asks the Pipeline's `HostScopeStep` about the first client chunk (`Pipeline.AdmitsRawRelay`). A refusal is recorded as a payload-free `blocked_by: target_scope` audit Stream and the connection is closed. The same call (`LiveConnHandle.ResolveOpaque`) marks the live connection resolved before it runs the strict check, so every later re-evaluation (`Reconcile` / `Settle`) uses `AdmitOpaque` too: narrowing a host-only allow to a path-scoped one closes a raw relay that is already running, exactly as it refuses an identical new one (USK-1283). Connections whose route stays HTTP keep the provisional predicate and are judged per request.
- `HTTPScopeStep` checks the request path against both the client-written authority and `Context.TargetHost` (the host the upstream leg is bound to). Without the second check a provisional CONNECT to X plus `Host: Z` (Z allowed host-only) reached X on any path, and a path deny on X was bypassed by naming another host. Strictly stricter for denies; no verdict change for rules without `path_prefix`.
- gRPC / gRPC-Web never reach the Pipeline as an `HTTPMessage` (the h1 / h2 dispatchers wrap them first), so `HTTPScopeStep` judges a Send `GRPCStartMessage` through the same protocol-neutral request view (USK-1376, USK-1236): `Authority` (`:authority`, or the first `Host` of an HTTP/1.x gRPC-Web request), every `host` value in `Metadata`, `Context.AbsoluteFormAuthority`, and the path the Layers write (`envelope.GRPCStartWirePath`, shared with both Layers' `pathForStart`). Legs, Option B and the transparent DNS binding are unchanged; `TransformStep` re-judges a Start a rule modified. A native gRPC or gRPC-Web block answers `grpc-status 7` (`grpcPolicyDropResult`, the Safety / intercept shape; gRPC-Web renders it as HTTP 200 + a trailer frame, USK-1220). The session ends the call when the terminator is delivered, so a Start blocked here is never followed by its Data / End and the upstream is not dialed for it; the client connection stays usable (HTTP/1.x keep-alive, other HTTP/2 streams).

The MCP control-plane address checks (`resend_raw`, `fuzz_raw`, `resend_grpc`, gRPC schema discovery, `resend_ws`) keep the strict `CheckTarget(…, "")`; URL-carrying tools already pass the path (`CheckURL`). Residual limitations are recorded in §11.

#### Name legs: Host header values and the IP-literal allow exemption (USK-1167)

An HTTP request reaches a host by its dial target and is routed on that host by the names it carries. `HTTPMessage.Authority` is set once at parse time from the first `Host` (HTTP/1) or from `:authority` (HTTP/2), but the HTTP/1 serializer writes the Host line from `Headers` and never from `Authority`, and HTTP/2 forwards a regular `host` header next to `:authority`. Checking the authority alone therefore let a Host-only rewrite — intercept `modify_and_forward` headers, a Transform `set_header Host`, `resend_http` / `fuzz_http` header lists or positions — or a second `Host` on the wire reach a denied vhost on an allowed address.

Every `Host` value (`envelope.HostHeaderValues`: every header whose name equals `host` case-insensitively, wire order, duplicates kept, SP/HTAB trimmed for comparison only, returned whole, `Headers` never modified) is now a *name leg* next to the authority:

- `TargetScope.CheckNameLeg(scheme, name, port, path, dialTarget)` applies deny rules (both layers) to the name as `CheckTarget` does, except that a port-scoped deny matches on the name's own port **or** the dial target's port (USK-1306): the bytes reach the dial port, so `Host: portd.example:8080` sent to `10.0.0.5:80` is refused by `{portd.example, ports:[80]}`. With no dial target only the name's port counts. Per allow layer, the name is exempt from the allow list when the dial target was admitted by an allow rule of that layer whose `hostname` is an IP literal (any spelling `hostcanon.Fold` reads as an address; there is no CIDR form); otherwise the name must match an allow rule of that layer. An empty layer passes. With no dial target it is the full `CheckTarget`.
- `TargetScope.CheckHostHeader` splits a Host value as `uri-host [":" port]` (port-less or empty port → scheme default) and fails closed, when rules exist, on a port that is not decimal 1–65535 or a value that is neither `host:port`, `[v6]:port`, `[v6]` nor a bare IPv6 address, or whose bracket holds anything but an IPv6 literal (the `SplitTargetHostPort` stance, USK-1249 / USK-1264). The authority leg (`TargetScope.CheckAuthority`) keeps its existing lenient port parse for the whole value (a non-numeric or out-of-range port takes the scheme default) but refuses, when rules exist, the same uninterpretable forms — a multi-colon non-IPv6 value or a non-IPv6 bracket — so the HTTP/2 `:authority` leg (no `host` header) is not left open where the Host leg is closed.
- Other readings, deny only (USK-1304): `CheckHostHeader` and `CheckAuthority` also deny-check every comma-separated part of the value (split on `,`, SP/HTAB trimmed, empty parts skipped, each split strictly; an uninterpretable part fails closed) — HAProxy's `hdr(host)`, for one, routes on the last part — and, for an unbracketed IPv6 value, the last-colon reading (`2001:db8::1:8080` → `2001:db8::1` port 8080). Allow is judged on the whole value only, so a non-denied comma value still passes on an IP-allowed connection and reaches the wire unchanged. Whole value and parts are evaluated under one read lock.
- Live path: `HTTPScopeStep` checks authority (as a name leg against `Context.TargetHost`, `CheckAuthority`), `TargetHost` (full check) and every Host value; all must pass. The intercept release re-check runs `HTTPScopeStep`, and `TransformStep.WithScopeRecheck` re-runs the same `recheckScope` on a Send `HTTPMessage` a Transform rule modified.
- Absolute-form authority (USK-1274): an HTTP/1.x absolute-form request-target is forwarded verbatim (inside a CONNECT / SOCKS5 tunnel, and on the plain forward proxy with `forward_as_received: true`; since USK-1117 the plain forward proxy otherwise sends origin-form, so there the upstream routes on `Host` — the judgement below stays on the as-received authority either way), and RFC 9112 §3.2.2 has a server route on its authority and ignore `Host`. `parseRequestURI` keeps `HTTPMessage.Authority` = `Host` when one is present, so `GET http://denied.example/` + `Host: allowed` (inside a CONNECT / SOCKS5 MITM tunnel, or on the second and later requests of a plain forward keep-alive connection, which were then bound to the first request's upstream — since USK-1410 each is routed to the host it names) was judged by `Host` alone. The client-facing HTTP/1.x Layer now stamps the wire authority (the part of `absoluteFormPrefix` after `://`, verbatim, userinfo included) on the request envelope's `Context.AbsoluteFormAuthority` — read-only context, not an `HTTPMessage` field, because it is never serialized and must not look like a writable knob. `HTTPScopeStep` judges it with `TargetScope.CheckAbsoluteFormAuthority`: `net/url` strips userinfo and the remaining `host[:port]` goes through `CheckHostHeader` (transport scheme, strict port, Option B). An authority `net/url` refuses, or one with more than one `@`, fails closed when rules exist; an empty authority (`http:///x`) names no host and passes. Any URI scheme is checked, not only `http`/`https`. Wire bytes, `Envelope.Raw` and the recorded request are unchanged; the intercept / Transform re-check sees it because `Context` survives the clone. HTTP/2 `:path` carrying an absolute URI is out of scope.
- MCP: `checkResendHTTPScope` (resend_http and the fuzz_http plan) and `checkFuzzHTTPVariantScope` (per variant, after positions and `§var§`) check every Host value against the dial address (`addr` / `plan.dialAddr`), and the authority as a name leg against it too (`checkAuthorityNameLeg`; additive, so an h2 resend — which carries no Host — with `override_host` still gets the dial-port and comma-part denies on `:authority`). Their canonical URL leg is unchanged (full check). `checkResendWSScope` (resend_ws, and fuzz_ws for the base plan and every variant) checks the upgrade request's Host — always `upgradeURL.Host` — as a Host name leg against `plan.dialAddr` the same way. They also judge the authority of an absolute-form `path` (USK-1274): the HTTP/1 encoder writes `path[?raw_query]` verbatim as the request-target, so `path: "http://denied.example/"` to an allowed authority with an allowed Host reached a server routing on that authority. `checkAbsoluteFormPathLeg` extracts it with the Layer's own splitter (`http1.SyntheticAbsoluteFormAuthority` = `absoluteFormAuthority` over the target `sendRequestSynthetic` builds) and runs `CheckAbsoluteFormAuthority` with the same scheme, path and dial address as the Host legs; the path is never rewritten, so a non-denied absolute-form path is still sent verbatim. The fuzz_http plan check skips this leg when a `path` position or a `§var§` in the path rewrites it (the per-variant check judges it). The macro HTTP step needs no such leg: it sends through `net/http`, which writes origin-form (`URL.RequestURI()`) whenever no proxy is configured.
- Forward targets (USK-1264): `connector.JoinDefaultPort` derives the plain-HTTP forward target (origin-form Host and absolute-form authority) and the `resend_http` / `fuzz_http` / `resend_ws` / `resend_grpc` dial address. A host with colons is accepted only when it is an IPv6 literal; `db.internal:5432:x` is a 400 (forward) or a tool error (MCP) before any dial — it used to become `[db.internal:5432:x]:80`, which the scope read as host `db.internal:5432:x` while an upstream proxy received the `CONNECT`. `SplitTargetHostPort` (forward, CONNECT, SOCKS5, tcp_forward, `override_host`) refuses a bracket whose content is not an IPv6 literal (`[db.internal:5432]:80`, `[db.internal]:80`).
- Deferred (USK-1274 review): `Context.AbsoluteFormAuthority` is captured at parse time, so a request-target rewrite *after* parse is re-checked against the stale (or empty) authority. Three routes reach it: a Transform rule or intercept `modify_and_forward` that sets an origin-form request's `path` to an absolute URI (written verbatim by `requestLine`); a `path` edit spliced behind an absolute-form prefix that moves the authority (`http://ok.example` + `@denied.example/`); and a plugin `msg["raw"]` that rewrites the request line. All three are authored by the operator, the agent driving the MCP tools, or an operator-loaded plugin — none is attacker-reachable from the wire, and each can already send arbitrary bytes by design (§9.3 D4). **Re-open trigger:** a deployment where intercept edits, Transform rules or plugins come from a party other than the one who authored the scope policy (an untrusted rule / plugin source), at which point `recheckScope` should derive the authority from the request-target the Layer will emit rather than from the parse-time context.
- CONNECT target (USK-1504): an HTTP/1.x `CONNECT` relayed to an upstream proxy (transparent plain HTTP, the inner leg of a CONNECT + TLS MITM, `tcp_forwards` `http`) opens, on the proxy's 2xx, an opaque tunnel to the request-target (§4.3.1), which no other leg names — `Host` may be absent or name something else. The client-facing HTTP/1.x Layer stamps the request-target verbatim on the request envelope's `Context.ConnectAuthority` when the method is `CONNECT` in any case (read-only context, like `AbsoluteFormAuthority`). `HTTPScopeStep` judges it as a dial leg of its own, strictly: `connector.SplitTargetHostPort` (no default port; a port-less or out-of-range target fails closed) and `TargetScope.CheckOpaqueTarget("https", …)`, so neither an IP-literal allow that admitted the upstream proxy nor a path-scoped allow admits the tunnel target (Option B does not apply — the tunnel carries no request the name legs could later see). On a transparent connection whose original destination was admitted only by DNS-binding a request name (§3.8 transparent binding), a CONNECT is refused outright: the binding vouches for the proxy, not for where it connects, so the upstream proxy must be allow-listed by its own rule. The target is not added to the DNS binding. A refusal is the usual 403 `blocked_by: target_scope` and the CONNECT never reaches the upstream proxy. **Deferred (USK-1274 class):** `Context.ConnectAuthority` is captured at parse time, and an authority-form CONNECT's request-target is written from `msg.Path` verbatim (`requestLine`), so a rewrite after parse is re-checked (`recheckScope`) against the stale target. Three routes reach it: an intercept `modify_and_forward` (or a Transform rule) that sets `path: "denied.example:443"` on a held `CONNECT allowed.example:443`; a plugin `msg["raw"]` that rewrites the request line; and a GET whose method an intercept edit, Transform rule or plugin rewrites to `CONNECT` — `ConnectAuthority` is empty, so this leg is skipped. The last one does not open a tunnel: UpgradeStep latches the swap only for a request carrying `ConnectAuthority`, so its 2xx stays an HTTP/1.x response. All are authored by the operator, the agent driving the MCP tools, or an operator-loaded plugin, none is reachable from the wire, and the re-open trigger is the USK-1274 one above (an untrusted rule / plugin source), at which point the target should be derived from the request-target the Layer will emit.

Why the exemption is keyed on an IP-literal allow: an operator who allows an address has authorized that machine, not a set of names, and testing other virtual hosts on it (or injecting a Host it does not expect) is a core assessment technique; an operator who allows a domain has authorized a name, and a different name on shared infrastructure may be a different tenant. Denies are never relaxed, so a vhost the operator must not reach is denied by name. This also relaxes the pre-existing authority leg: `allows:[10.0.0.5]` + CONNECT `10.0.0.5:443` + `Host: intranet.local` was refused "not in policy allow list" and is now forwarded. `CheckTarget` itself is unchanged for every other caller.

#### Acceptance record

- USK-1061 (Done, 2026-09-15) — five MCP control-plane scope call sites (`checkResendHTTPScope`, `checkResendGRPCScope`, `checkResendWSScope`, `checkResendRawScope`, `buildFuzzRawPlan`'s inline copy, reaching 8 MCP tools) passed `""` on the non-TLS path, no-opping every `schemes`-bearing rule. Each now passes the scheme its canonical leg already matched on (`canonicalURL.Scheme` / `plan.scheme` / `upgradeURL.Scheme`) or, for L4, the `use_tls → {http, https}` mapping. `plan.scheme` rather than `plan.useTLS` for gRPC, preserving USK-1056's "never derive scheme from useTLS". `fuzz_raw`'s duplicate now shares `checkRawDialScope`. Same change folded in the USK-1051 precedent for `resend_http` / `resend_ws`: the scheme allowlist was hoisted into the unconditional validator so the `flow_id` path is covered — previously `resend_ws {flow_id, scheme: "https"}` set `useTLS=false` (plaintext dial) while handing the scope check `"https"`, so an allow rule scoped to TLS approved a cleartext credential replay (CWE-319).
- USK-1061 review round 1 — two follow-ups inside the same change. (1) `resend_http` was the one fixed call site whose resolved scheme could still be `""`: a normal HTTP/2 request that omits `:scheme` is recorded verbatim — `internal/layer/http2`'s assembler flags a missing `:scheme` only for extended CONNECT (RFC 8441 §4) — and the blank survives into `Flow.URL`, so `buildResendHTTPEnvelopeWithMeta` now defaults it from the recorded `Stream.Scheme` (allowlisted, mirroring USK-920's gRPC fallback) and otherwise to `http`. (2) `checkResendGRPCScope` clamps `plan.scheme` into `{http, https}` **for the scope check only**, because `extractResendGRPCStartFields` reads the client-declared `:scheme` with no allowlist; an out-of-vocabulary value made both legs match nothing, which on the `applyResendGRPCDialGroundTruth` upgrade path replaced a deny that used to fire with one that never can. Neither change touches a recorded wire value (MITM Principle 1): the default belongs to the resend *plan*, the clamp to the policy predicate.
- USK-1081 — the same blank-scheme defect in the live data path (`internal/pipeline/host_scope_step.go`); tracked separately because the fix lives in a different layer.
- USK-1083 — raw (bytechunk) envelopes carried no `TargetHost`, so `HostScopeStep` never evaluated raw TCP at all; they now carry the per-leg context and a deny closes the connection (§3.5.1 acceptance record).
- USK-1086 (Done, 2026-10-19) — `internal/pipeline/http_scope_step.go` passed `msg.Scheme` verbatim, so the same recorded-but-schemeless HTTP/2 request reached the live scope check with a blank. Same layer as USK-1081, same defect class, separate Issue. `HTTPScopeStep` now always derives the scheme from `Context.TLS`, sharing `HostScopeStep`'s helper; acceptance record in §3.5.2.
- USK-1084 — the Policy layer validated nothing: `config.LoadPolicyFile` checked JSON validity only and `mcpserver.ConvertTargetRules` copied `Schemes` verbatim, so a `{"hostname": "chat.internal", "schemes": ["wss"]}` deny loaded and matched nothing. `config.TargetScopePolicyConfig.Validate` now runs from `ProxyConfig.Validate` and `LoadPolicyFile` and refuses startup on an out-of-vocabulary scheme (including `""`), a hostname that can never equal a data-path host (`*`, `host:port`, a URL, `*example.com`, mid-label wildcards), a port outside 1–65535, or a negative `rate_limits` / `budget` value; the policy file is also decoded strictly (unknown fields, e.g. a HAR document written over it, are refused). The per-rule core `config.ValidateTargetRule` is shared with the Agent layer, which therefore also accepts bare IPv6 literals and underscore labels (both match today).
- USK-1085 — the sibling validate/use discrepancy one field over: `net.SplitHostPort` accepts a service name in the port position, which `net.LookupPort` resolves at dial time (`http` → 80) while `targetDefaultPort` returns 0 for it, so a `ports`-bearing rule stops matching while the socket lands on the real port. `validateRawTargetAddr` / `validateOverrideHost` now require a decimal port in 1–65535.
- USK-1249 — the same discrepancy on the live plain-HTTP forward gate: `forwardScopeCheck` read the peeked target's port with `strconv.Atoi` and checked the error case as port 0, so origin-form `Host: db.internal:postgresql` missed a `{db.internal, ports:[5432]}` deny and was dialed on 5432 (or sent verbatim in the upstream proxy's `CONNECT`). Absolute-form was affected too: `url.Parse` accepts a 10-digit port, and Go's `net.parsePort` wraps it modulo 2^32 (`p + 4294967296` → `p`) while `Atoi` returns the unwrapped value. `peekForwardTarget` now validates the final target from both forms with `connector.SplitTargetHostPort` (ASCII digits only, 1–65535; the USK-1161 tcp_forward rule, which now delegates to it) and answers 400 otherwise; `forwardScopeCheck`, `connectScopeCheck` and `socks5ScopeCheck` fail closed on such a port when rules are present.
- USK-1262 (2026-10-25) — the same discrepancy on the MCP control plane. `net.Dial` wraps a decimal port modulo 2^32, skips a leading space or `+`, and resolves service names, while `CheckURL` read `u.Port()` with `strconv.Atoi` (a 10-digit value no `ports` rule names; error → 0, which matches nothing) and, for a URL built as a struct from the authority (`envelope.URLFromWirePath`), judged the whole `"127.0.0.1: 8080"` as the hostname on the default port because `u.Port()` is `""` for a non-digit port. Probe (loopback, deny `{127.0.0.1, ports:[p]}`): `resend_http` with an explicit `Host` header or `http_version: h2c`, `fuzz_http`, `resend_ws` / `fuzz_ws` / `resend_grpc` / `fuzz_grpc` `target_addr`, `grpc_schema discover`, and the macro / hook send funcs reached `p`; `resend_grpc` by `flow_id` without `target_addr` reached a recorded `:authority` of `127.0.0.1:+p` even under a hostname-only deny `127.0.0.1` (the address leg is skipped when the dial address equals the URL host). The default `resend_http` / `resend_ws` paths were blocked only **accidentally**, by the strict Host-header leg. Fix: (1) every MCP dial address — `resolveDialAuthority` (shared by the six resend / fuzz tools, with or without `target_addr`) and `grpc_schema discover`'s `target_addr` — must have a port that passes `SplitTargetHostPort`'s rule; otherwise a validation error before the scope check, **in open mode too** (user decision: input validation, not scope; `override_host` and the raw tools' `target_addr` already had it, USK-1085). (2) With rules, `CheckURL` reads the port from `u.Host` with that rule and fails closed on a present-but-invalid port or a host with colons that is neither `host:port` nor an IPv6 literal (bare unbracketed IPv6 keeps its old reading); the address leg (`checkTargetScopeAddrPathHelper`) and the name legs' dial port (`splitDialTarget`) likewise; `defaultPort`'s "Atoi error → 0" is gone (`schemeDefaultPort` takes no port string); `CheckTarget` / `CheckHost` refuse a port outside 0–65535. `CheckAuthority`'s lenient whole-value port is unchanged (§3.8 decision): the dial port it is compared with is now always strict. Only the dial address is validated; the wire authority / `Host` value and recorded flows are not rewritten. Not affected: `resend_raw` / `fuzz_raw` and `override_host` (already strict), pluginv2 and `internal/job` (no URL-driven dial). `security test_target` now reports the verdict the send path enforces for such URLs.

- USK-1167 — Host header values were never scope-checked (live, intercept release, Transform, `resend_http`, `fuzz_http`); they are now name legs with the IP-literal allow exemption described above, which also applies to the existing authority leg — a deliberate widening for names carried to an IP-allowed address (user decision; denies are unaffected). Transform gained a scope re-check on a modified request. Plugin rewrites and gRPC start paths are tracked separately.
- USK-1264 / USK-1304 / USK-1306 — three gaps in the name-leg seam, fixed together. (1) USK-1264: the forward target's default-port join wrapped a non-IPv6 multi-colon host in brackets and `SplitTargetHostPort` accepted any bracket content, so `Host: db.internal:5432:x`, `GET http://db.internal:5432:80/` and `Host: [db.internal:5432]:80` missed a `db.internal` deny and reached an upstream proxy as a `CONNECT`; the same join in the three MCP dial resolvers. All now fail closed (see "Forward targets" above). **Decision (unbracketed IPv6)**: `Host: ::1` and `Host: 2001:db8::1:8080` are still accepted at both seams and read as the whole IPv6 literal on the default port, so IP-literal Host-injection tests stay possible and the dial and the scope agree on the same address; the last-colon ambiguity is closed on the deny side only. (2) USK-1304: a comma-bearing Host / authority was judged as one name; its parts are now deny-checked (user decision: deny only, allow on the whole value, never rewritten). (3) USK-1306: name-leg denies now match on the dial port as well as the written port. Deferred: a plain-forward *dial target* derived from a comma Host (`ok.example, denied.example:80`) still reaches an upstream proxy as a malformed `CONNECT` line, although the request itself is refused by the Host leg.
- USK-1274 — the authority of an HTTP/1.x absolute-form request-target was not scope-checked when a `Host` header was present, although the target is forwarded verbatim and a server routes on it (RFC 9112 §3.2.2). It is now a name leg (`Context.AbsoluteFormAuthority`, `TargetScope.CheckAbsoluteFormAuthority`) with the same Option B semantic; uninterpretable authorities fail closed. Strictly stricter for denies; under an IP-literal allow a non-denied absolute-form authority is still forwarded verbatim (on the plain forward proxy: converted to origin-form unless `forward_as_received`, USK-1117 — the check still judges the as-received authority).
- USK-1504 — a CONNECT relayed through an HTTP/1 relay path to an upstream proxy was never switched to a tunnel, and its request-target was never scope-checked. The switch (§4.3.1) and the `Context.ConnectAuthority` leg landed together, the leg first, so the tunnel never opens to an unchecked target.
- USK-1312 — an empty host or an unspecified address (`0.0.0.0`, `::` and their spellings) dials the proxy host but matched no loopback deny; with any rule configured such a dial host now fails closed on every dial leg, name legs unchanged (§3.4.2 acceptance record). The one exception to the "only stricter" note below: a deny-only config now also refuses `0.0.0.0` / `::` / empty dial hosts that no rule names.
- USK-1273 — USK-1250's legacy IPv4 fold let an allow for `127.0.0.1` admit `0x7f.0.0.1`, which Go's pure resolver looks up in DNS (search list applied), so the dial could land on a host the allow list never named. With any rule configured, an IPv4 dial host in any spelling other than canonical dotted-quad decimal now fails closed on every dial leg; name legs unchanged (§3.4.2 acceptance record). Like USK-1312, a deny-only config also refuses such dial hosts that no rule names.

**Observable change for existing operator configs**: deny rules become strictly stricter; allow rules become more permissive, but only to exactly what the operator authored. No configuration becomes more permissive than it was written to be.

---

## 4. Canonical Scenarios

This section shows how the four canonical scenarios work end-to-end under this RFC. These are the scenarios that motivated the design; they must all be expressible naturally.

### 4.1 HTTPS MITM, plain HTTP/1.1

```
Client TCP conn
  → tlslayer.Server(cfg) yields *tls.Conn
    → http1layer.New(tlsConn, ServerRole)
      → single Channel producing HTTPMessage envelopes

Upstream:
  DialUpstream(target) returns *tls.Conn
    → http1layer.New(upstreamTLS, ClientRole)
      → single Channel consuming HTTPMessage envelopes

Session.RunSession(clientChan, dialFunc, pipeline)
  iterates HTTPMessage envelopes through Pipeline
```

Unchanged from current model except for type names. This is the baseline.

### 4.2 HTTP Request Smuggling Diagnosis

```
Client TCP conn
  → tlslayer.Server(cfg) yields *tls.Conn
    → bytechunk.New(tlsConn)
      → single Channel producing RawMessage envelopes

Upstream:
  DialUpstreamRaw(target) returns *tls.Conn (no Codec attached)
    → bytechunk.New(upstreamTLS)
      → single Channel consuming RawMessage envelopes

Pipeline:
  - RecordStep records Raw bytes + RawMessage
  - HostScopeStep validates Context.TargetHost
  - No Intercept/Transform/Safety — those operate on HTTP, not raw bytes
```

**Configuration mechanism:** the per-host passthrough mode is set in config. The Connector inspects the CONNECT target against the passthrough list *before* building the client stack. Hosts in the passthrough list get a `bytechunk` top layer; all others get `http1` or `http2` based on negotiated ALPN.

Intentionally malformed bytes (dual Content-Length / Transfer-Encoding, obfuscated chunk sizes) flow through uninterpreted. The upstream's parser sees the exact client bytes. Front-end vs back-end parser divergence is observable.

### 4.3 WebSocket Upgrade

```
Initial stack:
  Client:   [TCP → TLS → HTTP/1.x]
  Upstream: [TCP → TLS → HTTP/1.x]

HTTPMessage (request) arrives with Upgrade: websocket header.
Pipeline forwards it; HTTPMessage (response) arrives with Status: 101.

Session detects the successful upgrade and:
  1. Calls http1Client.DetachStream() → (bufReader, writer, closer)
  2. Calls http1Upstream.DetachStream() → (bufReader, writer, closer)
  3. Constructs wslayer.New(...) on each side using the detached streams
  4. Stack.ReplaceClientTop(wsClient)
     Stack.ReplaceUpstreamTop(wsUpstream)
  5. Cancels the current RunSession, waits for both goroutines to exit
  6. Starts a new RunSession on the new topmost channels
```

The bufio.Reader held by the HTTP/1.x layer is passed to the WebSocket layer as-is, so any bytes the HTTP/1.x layer read past the `\r\n\r\n` of the 101 response are available to the WS frame parser.

Step 5 (cancel-and-restart) is the ugly part. An alternative is to make `RunSession` loop-observable — but cancel-and-restart is simpler and correct. Revisit if perf matters.

The new RunSession in step 6 reads **both** directions immediately (USK-1171). Its upstream Channel was already built during the swap, so it is handed to RunSession pre-established instead of being dialled lazily on the first client envelope. Lazy dialling is an HTTP routing need, not a WebSocket one. Without this, a server-speaks-first protocol (greeting, push) would stall until the client sent a frame. When the client direction ends without the client having sent a Close frame, the session tears the upstream down. A ws Channel's `Next` ignores ctx cancellation, so this teardown is the only way to stop the upstream read from parking the session while the upstream is idle. A client-initiated closing handshake is left alone so the server's Close reply still reaches the client (RFC 6455 §7.1.1). RFC 8441 WebSocket over HTTP/2 (`runWSOverH2Relay`) was already eager.

#### 4.3.1 HTTP/1.x CONNECT to an upstream proxy (USK-1504)

On a path where yorishiro relays HTTP/1.x itself — transparent plain HTTP, the inner HTTP/1 leg of a CONNECT + TLS MITM (the client talks to an HTTPS proxy through yorishiro), `tcp_forwards` with `protocol: "http"` — a client may send its own `CONNECT` to a further proxy. A 2xx answer turns that connection into a byte tunnel (RFC 9110 §9.3.6); the bytes after it are not HTTP. The swap is the WebSocket one with `bytechunk` Layers:

```
UpgradeStep: Send HTTPMessage{Method: "CONNECT"} (exact case, HTTP/1.x, no :protocol)
             → remember it (clone of the request envelope)
             Receive 2xx on the same exchange → pending = UpgradeConnectTunnel
             (checked before SSE: a text/event-stream 2xx to CONNECT still tunnels)
runUpgradeConnect:
  1. DetachStream both HTTP/1.x Layers (replay readers keep bytes already read)
  2. bytechunk.New on each leg, StreamID = the CONNECT's, WithInitialSequence(2)
  3. ReplaceClientTop / ReplaceUpstreamTop
  4. session.RunRawRelaySession: raw-relay admission gate (RefuseRawRelay), then
     RunPreDialedStackSession — both directions read at once
```

- Only a `CONNECT` whose request-target the client-facing Layer parsed (`Context.ConnectAuthority` set, so `HTTPScopeStep` checked it) triggers it; a method rewritten to `CONNECT` after parse does not (§3.8 "CONNECT target"). The CONNECT branch is checked before the WebSocket one, so a `CONNECT` that also carries `Upgrade: websocket` still tunnels.
- Only `CONNECT` in exact case triggers it: that is the method `parser.ResponseFraming` gives a bodiless 2xx, so the tunnel bytes are still unread when the swap runs. A lowercase `connect` gets a body-framed 2xx and stays HTTP/1. HTTP/2 `CONNECT` (no `:protocol`) is out of scope; RFC 8441 extended CONNECT stays §4.5.
- A non-2xx (407, 502, …) latches nothing and the connection stays HTTP/1, so a `Proxy-Authorization` retry on the same connection works (the notice is per exchange).
- A server-first protocol's first bytes reach a silent client, whether they shared the 2xx's TCP write or followed it, because the relay reads both directions immediately.
- Recording: the tunnel chunks are raw flows on the CONNECT's Stream, Sequence 2 onward in each direction (0 and 1 are the CONNECT and its 2xx). `RecordStep.maybeRetagProtocol` retags the Stream from `http` to `raw` on the first chunk. Raw plugin hooks (`("raw", "on_chunk")`) fire on the chunks. TLS inside the tunnel is not decrypted.
- Scope: the request-target is a scope leg of its own, checked before the CONNECT is forwarded (§3.8 "CONNECT target"). After the swap the raw-relay admission gate re-runs the connection gate strictly and `HostScopeStep`'s raw verdict, exactly as for any raw relay; `RefuseRawRelay` / `RunRawRelaySession` moved from `proxybuild` into `session` so both call sites share it.

### 4.4 HTTP/2 Multiplexing + gRPC Detection

```
Initial stack:
  Client:   [TCP → TLS(ALPN=h2) → HTTP/2]  (event-granular)
  Upstream: [TCP → TLS(ALPN=h2) → HTTP/2]  (event-granular, pooled)

HTTP/2 layer's Channels() yields one event-granular Channel per new stream:
  for clientStreamChan := range clientH2.Channels():
    go handleStream(clientStreamChan)

handleStream(clientStreamChan):
  // Peek the first event on the raw H2 Channel (H2HeadersEvent).
  firstHeaders := clientStreamChan.Next(ctx)

  upstreamStreamChan := upstreamH2.OpenStream(ctx)

  if isGRPC(firstHeaders):
    // Wrap each side with GRPCLayer: GRPCStart + GRPCData* + GRPCEnd
    clientGRPC   := grpclayer.Wrap(clientStreamChan, firstHeaders, ServerRole)
    upstreamGRPC := grpclayer.Wrap(upstreamStreamChan, firstHeaders, ClientRole)
    Session.RunSession(clientGRPC, staticDial(upstreamGRPC), pipeline)
  else:
    // Plain HTTP/2: wrap with HTTPAggregatorLayer for one HTTPMessage per
    // request/response (same user-visible ergonomics as HTTP/1.x).
    clientHTTP   := httpaggregator.Wrap(clientStreamChan, ServerRole, firstHeaders)
    upstreamHTTP := httpaggregator.Wrap(upstreamStreamChan, ClientRole, nil)
    Session.RunSession(clientHTTP, staticDial(upstreamHTTP), pipeline)
```

HTTP/2 layer internally handles:
- HPACK encoder/decoder state (per connection)
- SETTINGS and WINDOW_UPDATE frames
- Per-stream and per-connection flow control
- Write serialization across streams (single write goroutine + queue)

Upstream `http2.Layer.OpenStream()` is the API for Session/Job to request a new outbound stream on an existing upstream connection. Connection pool key is `(target_host, tls_config_hash)`; pool management is out of scope for this RFC (§2).

### 4.5 HTTP/2 Extended CONNECT → WebSocket (RFC 8441)

```
Initial stack (per-connection, unchanged from §4.4):
  Client:   [TCP → TLS(ALPN=h2) → HTTP/2]  (event-granular)
  Upstream: [TCP → TLS(ALPN=h2) → HTTP/2]  (event-granular, pooled)

handleStream(clientStreamChan):
  firstHeaders := clientStreamChan.Next(ctx)

  // Recognize extended CONNECT: :method=CONNECT + :protocol=websocket
  // (HTTPMessage.Method=="CONNECT", HTTPMessage.ConnectProtocol=="websocket").
  // The h2 Layer surfaces :protocol via HTTPMessage.ConnectProtocol — the
  // ENABLE_CONNECT_PROTOCOL settings + parse path landed in USK-764.
  if isExtendedConnectWS(firstHeaders):
    upstreamStreamChan := upstreamH2.OpenStream(ctx)

    // Wait for the 200 response on the same stream that signals
    // server-side acceptance of the extended CONNECT.
    if !awaitExtendedConnectAccept(upstreamStreamChan):
      // Server rejected; stream falls back to standard h2 handling
      // (the response body, if any, flows through HTTPAggregatorLayer).
      // No swap occurs — return to the standard §4.4 path.
      return

    // Per-stream byte detachment: framing for THIS stream only is
    // peeled off the connection-level h2 Layer. DetachStream surfaces
    // any DATA bytes that arrived between the 2xx and this call on the
    // returned reader (BodyBuffer drain) — see §3.3.2 DetachStream doc.
    cR, cW, cClose, _ := clientH2.DetachStream(streamID)
    uR, uW, uClose, _ := upstreamH2.DetachStream(streamID)

    // Construct ws.Layer pair in h2 mode (no MASK; END_STREAM-driven
    // termination — see §3.3.2 ws-layer h2-mode contract).
    clientWS   := wslayer.New(cR, cW, cClose, RoleServer /* h2 mode */)
    upstreamWS := wslayer.New(uR, uW, uClose, RoleClient /* h2 mode */)

    // Register on the per-stream sub-stack overlay (§3.4.1). The
    // connection-level Layers stay live and continue serving sibling
    // streams — only THIS stream id swaps to WS framing.
    stack.RegisterStreamSubStack(streamID, clientWS, upstreamWS)

    // Pipeline / Session iterate the swapped stream via
    // ClientTopmostForStream(streamID) / UpstreamTopmostForStream(streamID).
    // Single-channel layers (wslayer) yield exactly one Channel on
    // Channels() then close, so reading once is sufficient.
    Session.RunSession(<-clientWS.Channels(), staticDial(<-upstreamWS.Channels()), pipeline)
  else:
    // (existing §4.4 fork: gRPC or plain HTTP/2)
```

The crucial difference from §4.3 (HTTP/1.1 → WS) is that the underlying connection is **not** consumed by the swap. `clientH2` and `upstreamH2` keep running for every other stream on the same h2 connection; only stream id N is detached and rewrapped.

The `:protocol=websocket` recognition relies on HTTPMessage.ConnectProtocol carrying the parsed `:protocol` pseudo-header value (USK-764 / PR #754). Other `:protocol` values currently produce no swap — see §3.4.1 *Recognized `:protocol` values*.

---

## 5. Variant Snapshot (unchanged)

Pipeline.Run takes `env.Clone()` at entry and stores it in context. RecordStep reads the snapshot and compares Envelope fields *and* Message fields (via `CloneMessage`) to detect modifications. Snapshots work uniformly because every Message implementation provides `CloneMessage`.

```go
// internal/pipeline/snapshot.go (updated)
func withSnapshot(ctx context.Context, env *envelope.Envelope) context.Context {
    snap := &envelope.Envelope{
        StreamID: env.StreamID, FlowID: env.FlowID, Sequence: env.Sequence,
        Direction: env.Direction, Protocol: env.Protocol,
        Raw:     cloneBytes(env.Raw),
        Message: env.Message.CloneMessage(),
        Context: env.Context,
        // Opaque not cloned — Layer responsibility
    }
    return context.WithValue(ctx, snapshotKey, snap)
}
```

---

## 6. Migration from Current Code

Mapping current files/packages to RFC-001 structure:

| Current | RFC-001 Target | Reuse % |
|---------|----------------|---------|
| `internal/exchange/exchange.go` (Exchange struct) | `internal/envelope/envelope.go` (Envelope struct, reduced fields) + `internal/envelope/message.go` (Message interface + HTTPMessage/WSMessage/...) | 60% |
| `internal/pipeline/pipeline.go` (Pipeline.Run, snapshot) | `internal/pipeline/pipeline.go` (unchanged) | 95% |
| `internal/pipeline/scope_step.go`, `intercept_step.go`, `transform_step.go`, `safety_step.go` | Rewritten to type-switch on `env.Message` and dispatch to per-protocol engines | 40% |
| `internal/pipeline/record_step.go`, `ratelimit_step.go` | Promoted to Envelope-Only Steps; minor adjustments | 80% |
| `internal/codec/http1/parser/` | Moved to `internal/layer/http1/parser/`, byte-level parser logic unchanged | 100% |
| `internal/codec/http1/codec.go` | Rewritten as `internal/layer/http1/layer.go` (Layer interface) + `channel.go` (Channel interface). The raw-first patching and `opaqueHTTP1` diff logic moves into the new Channel's `Send` path. | 50% |
| `internal/codec/tcp/tcp.go` | Rewritten as `internal/layer/bytechunk/layer.go` | 90% |
| `internal/codec/codec.go` (Codec interface) | **Deleted.** Replaced by `internal/layer/layer.go` (Layer + Channel interfaces). | 0% |
| `internal/layer/http2/` (HTTP/2 Layer built in N6/N6.5/N6.6 with in-layer aggregation) | **Split** into `internal/layer/http2/` (event-granular Channel: H2HeadersEvent/H2DataEvent/H2TrailersEvent, BodyBuffer-driven flow control) + `internal/layer/httpaggregator/` (wrapper that produces HTTPMessage for plain HTTP/2). Aggregation algorithm + BodyBuffer integration preserved verbatim — only API boundary moves. Tracked as N6.7 aftermath. | 85% |
| `internal/rules/grpc/` (new) | gRPC-typed engines: InterceptEngine/TransformEngine/SafetyEngine operating on GRPCStartMessage / GRPCDataMessage / GRPCEndMessage. LPM reassembly handled at Layer; engines see logical events. | 0% (new) |
| `internal/connector/dial.go` (DialUpstream) | Mostly unchanged; add `DialUpstreamRaw` for raw mode and expose stack-construction helpers. TLS/uTLS/mTLS handshake code preserved. | 90% |
| `internal/connector/listener.go`, `detect.go`, `tunnel.go`, `socks5.go` (via USK-561) | Mostly unchanged structurally; updated to build `ConnectionStack` instead of picking a single Codec | 70% |
| `internal/session/session.go` | Renamed Codec → Channel; add support for `Stack.ReplaceClientTop`-driven session restart | 70% |
| `internal/job/job.go` | `ExchangeSource` renamed `EnvelopeSource`. Sources for L7 resend build `HTTPMessage` envelopes; sources for L4 resend build `RawMessage` envelopes and call `DialUpstreamRaw`. | 60% |
| `internal/safety/`, `internal/proxy/intercept/`, `internal/proxy/rules/` | Split into `internal/rules/http/`, `internal/rules/ws/`, `internal/rules/grpc/`, `internal/rules/raw/`. Existing rule compilation code mostly reused. | 55% |
| `internal/flow/` (Store) | Message interface serialization added; otherwise unchanged | 85% |
| `internal/mcp/` (resend_tool.go, etc.) | `resend` action split into `resend_http`, `resend_ws`, `resend_grpc`, `resend_raw`. Each takes a protocol-typed schema. | 30% |
| `internal/plugin/` (Starlark hooks) | Hook signatures updated for `HTTPMessage`/`WSMessage`/etc. Existing hook infrastructure preserved. | 60% |

**Weighted reuse estimate: ~70%.** The deletions (Codec interface, HTTP-biased Step signatures, unified rule engines) are precisely the sources of the design friction discussed in this RFC.

---

## 7. Proposed Milestones

Replaces M36–M44. All current M36–M44 Linear issues should be moved to **Cancelled** and re-created under the new milestones.

```
N1: Foundation Types
    Envelope, Message interface, HTTPMessage, RawMessage
    Layer and Channel interfaces
    ConnectionStack type
    Pipeline.Run snapshot updated for Message.CloneMessage
    Deliverable: interfaces compile; no runtime yet

N2: TCP + TLS + ByteChunk + raw smuggling E2E
    tlslayer package (server/client handshake with uTLS/mTLS preserved)
    bytechunk layer
    Minimal Connector: listener, CONNECT negotiator, ConnectionStack builder
    Pipeline: RecordStep + HostScopeStep only
    Deliverable: "curl → yorishiro → target" with raw-passthrough mode works,
                 request-smuggling payload observable on the wire

N3: HTTP/1.x Layer + normal HTTPS MITM E2E
    http1 layer (reuses existing parser package)
    HTTP-typed Pipeline Steps: InterceptStep, TransformStep, SafetyStep,
                               ScopeStep dispatching to http rules engine
    internal/rules/http/ (intercept/transform/safety for HTTP)
    Deliverable: normal HTTPS MITM with L7 intercept/transform works end-to-end

N4: Connector Completion
    Protocol detection (peek + ALPN)
    SOCKS5 negotiator (per-host mode selection applies)
    ConnectionStack built declaratively from config (per-host policy)
    Deliverable: full connector surface, feature parity with current proxy

N5: Job + Macro Integration
    EnvelopeSource interface
    L7 resend: HTTPMessage source + http1 Channel upstream
    L4 resend: RawMessage source + DialUpstreamRaw + bytechunk upstream
    Macro hook invocation around Job.Run
    Deliverable: resend_http, resend_raw both work; smuggling payload fuzz works

N6: HTTP/2 Layer  [DONE as of N6 / N6.5 / N6.6]
    http2 layer (frame codec, HPACK, per-stream channels)
    Upstream connection pool (basic: per-target, LRU eviction)
    Deliverable: HTTPS + h2 normal traffic works

N6.7: HTTP/2 Layer Split (aftermath)  [BLOCKS N7]
    Split current HTTP/2 Layer (in-layer aggregation) into:
      - internal/layer/http2/ — event-granular Channel (H2HeadersEvent /
        H2DataEvent / H2TrailersEvent); BodyBuffer-driven flow control
      - internal/layer/httpaggregator/ — wrapper producing HTTPMessage
    BodyBuffer and aggregation algorithm preserved verbatim; only API moves.
    Rationale: §9.1 revised resolution (2026-04-23) + §9.2 resolution.
    Deliverable: plain HTTP/2 traffic unchanged end-to-end; event-granular
                 Channel available for GRPCLayer (N7).

N7: Application Layers
    grpclayer: consumes event-granular HTTP/2 Channel, emits
               GRPCStartMessage / GRPCDataMessage / GRPCEndMessage envelopes
    wslayer (from HTTP/1 Upgrade; HTTP/2 CONNECT+:protocol for RFC 8441
             deferred from N7 — design landed in §3.4.1 / §4.5,
             implementation in USK-765)
    ssehlayer (from HTTP/1 response; HTTP/2 sub-stack overlay via USK-886)
    Corresponding rule engines in internal/rules/{ws,grpc,sse}/
    SSE per-event TransformEngine + InterceptEngine landed in USK-892;
    the original N7 scope-out (D-U3: SSE half-duplex pass-through) is
    closed. Engines mutate SSEMessage fields directly; the session-side
    sseMessageMutated field-diff (relaySSEEvent) is the authoritative
    re-encode signal — engines do NOT clear env.Raw.
    Deliverable: WS/gRPC/SSE flows recordable and intercept-able

N8: MCP + WebUI Reconnection
    resend action split: resend_http, resend_ws, resend_grpc, resend_raw
    Query tool: filters by Protocol (Message type)
    WebUI: per-protocol flow detail views
    Deliverable: full MCP tool surface on new architecture

N9: Legacy Removal + Documentation
    Delete internal/protocol/, internal/codec/, internal/proxy/
    Update CLAUDE.md, README.md, docs/
    Final migration of any stragglers
    Deliverable: single architecture, docs consistent
```

**Milestone dependency:** N1 → N2 → N3 → (N4 || N5) → N6 → N6.7 → N7 → N8 → N9. N4 and N5 can proceed in parallel after N3 lands. N6.7 is an aftermath of the §9.1/§9.2 resolution (2026-04-23) and blocks N7.

---

## 8. Relationship to Existing Work (M36–M39)

**What is preserved:**
- `internal/codec/http1/parser/` (byte-level HTTP/1.x parser) — 100%
- `internal/connector/dial.go` TLS/uTLS/mTLS/upstream-proxy/ALPN-cache logic — 90%
- `internal/pipeline/pipeline.go` Run loop and snapshot mechanism — 95%
- The raw-first patching algorithm in `http1/codec.go` (moves into http1 Layer's Channel.Send)
- `internal/cert/` CA + Issuer — unchanged
- `internal/flow/` Stream/Flow store — mostly unchanged (Message serialization added)
- All safety/intercept/transform rule *compilation* logic — split but internals preserved
- `internal/macro/` engine — unchanged except for send-function signature

**What is replaced:**
- `Codec` interface → `Layer` + `Channel` interfaces
- `Exchange` struct → `Envelope` struct + `Message` interface
- Unified Pipeline Steps → typed Step implementations that dispatch to per-protocol engines
- `MakeDialFunc` returning a single Codec → stack-building helpers returning a `ConnectionStack`

**What is deleted:**
- The "multiplexing is absorbed by HTTP/2 Codec" design — HTTP/2 Layer naturally yields N Channels
- The "single unified rule engine" assumption — protocols have their own engines
- The implicit assumption that every connection produces one Pipeline session — WebSocket Upgrade replaces the stack, HTTP/2 produces N sessions

---

## 9. Open Questions

### 9.1 HTTP/2 Flow Control × Long-Blocking Pipeline Steps — RESOLVED

**Resolved:** 2026-04-15
**Revised:** 2026-04-23 (supersedes the 2026-04-15 in-layer aggregation model; see OQ#2 resolution for motivation)
**Revised:** 2026-11-03 (USK-1399: stream-level credit follows consumer reads; points 2 and 3 below)
**Revised:** 2027-01-01 (USK-1417: connection-level credit is still counted on arrival but written at the ClientRole fingerprint's browser cadence; point 2 below)

**Problem:** HTTP/2 has per-stream and per-connection flow control (WINDOW_UPDATE frames). If a Pipeline Step blocks for minutes (e.g., `InterceptStep` waiting for AI agent action), the stream's WINDOW fills and the downstream side stalls. If *many* concurrent streams on the same connection all block simultaneously, connection-level WINDOW fills and the entire HTTP/2 connection stalls, impacting unrelated streams.

**Resolution: Event-granular HTTP/2 Layer with per-stream queues bounded by the advertised stream window; aggregation is an upper-layer wrapper.**

The initial resolution (2026-04-15) folded aggregation inside the HTTP/2 Layer so `Channel.Next()` returned one complete `HTTPMessage` per stream. Work on OQ#2 (gRPC granularity) revealed this model cannot coexist with streaming gRPC — long-lived bidi streams never "complete", so there is nothing to aggregate. The underlying design mistake was letting Pipeline latency propagate into the transport layer. The revision below fixes that by decoupling the two concerns.

**Decision:**

1. **HTTP/2 Layer is always event-granular.** Its Channels yield three event types on each stream: `H2HeadersEvent` (from HEADERS frame), `H2DataEvent` (from DATA frame *or* from a BodyBuffer chunk — see below), and `H2TrailersEvent` (from trailer HEADERS frame with END_STREAM).
2. **Connection-level credit follows arrival.** The frame reader counts connection-level credit for every DATA frame as it arrives — delivered, ignored (closed stream, after a sent GOAWAY) or rejected alike, padding included. Connection-level WINDOW is therefore decoupled from consumer and Pipeline latency entirely — no hold, however long, can take connection window from other streams. The credit is handed to the writer coalesced (one WINDOW_UPDATE for everything returned since the last) and never waits for writer-queue space; a writer that makes no progress for `readerEnqueueTimeout` (30 s) while the reader needs to send a frame it cannot coalesce (PING / SETTINGS ACK, RST_STREAM, GOAWAY) ends the connection, failing its open streams (USK-1418). *When* the counted credit is written follows the browser the ClientRole fingerprint claims (USK-1417, `connCreditPolicyFor`): Firefox once at least 4 MiB is unacknowledged (Firefox 120 `kMinimumToAck`), chrome / edge and the historical default once more than half the connection window (7.5 MiB of Chromium's 15 MiB, 8 MiB of the historical 16 MiB) is unacknowledged or when DATA arrives 5 s or more after the last connection WINDOW_UPDATE (Chromium `SpdySession::IncreaseRecvWindowSize`; the clock is read only when credit arrives, no timer). Each WINDOW_UPDATE carries exactly the accumulated total. Every ServerRole Layer still writes it for every arrival. A batch is at most half the connection window, so the peer always keeps at least half a window to send into; credit still withheld when the connection ends is dropped.
3. **Stream-level credit follows consumer reads; back-pressure is stream-scoped.** Each stream owns an in-memory queue of events, filled by the connection's single frame reader, which never blocks on it. Stream-level WINDOW_UPDATE is returned when an event *leaves* that queue — `Channel.Next`, or the detach drain once the detached reader has consumed the bytes (`io.Pipe` write returned) — batched: one WINDOW_UPDATE carrying exactly the accumulated bytes once they reach half the advertised `SETTINGS_INITIAL_WINDOW_SIZE` (8 MiB for the default 16 MiB window, 3 MiB for Chromium's 6 MiB, 64 KiB for Firefox's 128 KiB, 32767 for the RFC default 65535), as browsers and `x/net/http2` do. Padding (pad-length byte + padding) never reaches the consumer, so its credit is returned at arrival and rides the next batch. No stream WINDOW_UPDATE is sent once END_STREAM has been received. A stalled consumer — an Intercept hold, a slow SSE client, a WS-over-h2 peer that stops reading — therefore stalls *that stream* at its advertised window; the connection and its other streams keep flowing.
   - **Bound.** Queued DATA per stream never exceeds the advertised stream window, because the peer cannot send past credit that has not been returned; DATA beyond it is a stream error: RST_STREAM(FLOW_CONTROL_ERROR), the stream's Channel fails, the connection survives (RFC 9113 §6.9.1). Flow control bounds DATA by bytes but not by frame count, and does not bound header blocks at all, so two more bounds apply to what a stream queues unread. (a) **Event cap:** every queued event counts — small and zero-length DATA frames as well as header blocks — up to `max(1024, window/1024)` per stream (16384 for 16 MiB, 6144 for 6 MiB, 1024 for 128 KiB or less), which bounds the per-event overhead (envelope + raw copy) and assumes an average of at least 1 KiB of window per queued event. (b) **Header-block budget:** the queued header blocks' bytes — raw HPACK block plus decoded fields, each field counted as name + value + 32 as in `SETTINGS_MAX_HEADER_LIST_SIZE` — may not exceed the advertised stream window; this matters for a response stream, where the peer may send any number of 1xx HEADERS. A queue holding no header-block bytes always admits one block, so a single block larger than the budget (up to the 1 MiB fragment / 1 MiB decoded-list limits) still reaches a consumer. Either breach resets the stream with RST_STREAM(ENHANCE_YOUR_CALM) and delivers the queued events, then the stream error, to the consumer. Both bounds apply only to events waiting unread, never to a consumer that keeps reading — but a *compliant* peer can reach them while the stream's consumer is held (e.g. a server sending an SSE stream as one small event per DATA frame to a request held by Intercept, which with Firefox's 128 KiB window is reset after 1024 unread events); the reset is the bound, not a verdict on the peer. The first reset for each bound on a connection is logged at Warn, later ones at Debug.
   - **No spill in the Layer.** The queue is memory-only; the window is the bound. `HTTPAggregatorLayer` keeps its own BodyBuffer spill (default 10 MiB) for the bodies it assembles.
   - **Worst case (theoretical)** per stream is the DATA window + the header-block budget (= window) + one admitted header block (≤ ~2 MiB), i.e. about 2 × window + 2 MiB, plus the per-event overhead of up to the event cap; per connection, that times the concurrent streams. ServerRole (client-facing): a request stream carries at most two header blocks (request + trailers), so 16 MiB + 4 MiB × 500 advertised MAX_CONCURRENT_STREAMS ≈ 9.8 GiB; ClientRole (upstream) default: (2 × 16 MiB + 2 MiB) × the peer's MAX_CONCURRENT_STREAMS (100 / 128 / 256 → 3.3 / 4.3 / 8.5 GiB); ClientRole chrome / edge: (2 × 6 MiB + 2 MiB) × 100 ≈ 1.4 GiB; ClientRole Firefox: (2 × 128 KiB + 2 MiB) × 100 ≈ 225 MiB. Reaching it needs every stream held unread at a full window *and* a peer filling the header budget with 1xx responses. A per-connection queued-bytes budget is deferred; re-open on an observed RSS problem.
   - **Accounting order.** The writer raises the local receive window *before* writing the WINDOW_UPDATE that announces it, so bytes the peer sends the moment it reads the update are never measured against a stale window.
4. **Aggregation is a wrapper Layer, not a property of HTTP/2 Layer.** For plain HTTP/2 traffic the `HTTPAggregatorLayer` consumes H2 events and produces one `HTTPMessage` per request/response (preserving the N6.5 user-visible behavior for HTTP/1.x parity). For gRPC, `GRPCLayer` consumes the same events and produces `GRPCStartMessage` / `GRPCDataMessage` / `GRPCEndMessage` without ever aggregating.

**Why this resolves the flow control concern:**

- Connection-level ACKing is independent of application-layer processing speed: it fires when the frame reader pulls the DATA frame off the socket. The frame reader itself never waits on a stream's consumer, so blocking an individual stream cannot backpressure the connection.
- Per-stream memory is bounded by the advertised stream window (DATA, plus an equal budget for queued header blocks and the event-count cap), not by how long a consumer stalls. Since USK-1401 a streamed plain-HTTP body is read only as fast as the other leg takes it, so a client that stops reading a streamed response can now fill the upstream stream's queue with small DATA events and reach the event cap — RST_STREAM(ENHANCE_YOUR_CALM) toward the upstream — where a buffered body was drained regardless. Before USK-1399 both windows were credited on arrival and the only bound was a 32-slot per-stream channel whose overflow blocked the frame reader — one unread stream (an SSE client that stopped reading, a held gRPC or WS-over-h2 message) stalled every stream on the connection, including pooled upstream connections shared across tunnels.
- Plain HTTP users see the same "one HTTPMessage per exchange" ergonomics as before, via HTTPAggregatorLayer. Streaming-protocol users (gRPC, future SSE) see events as they arrive.

**Rejected alternatives:**
- **In-layer aggregation (the 2026-04-15 resolution):** Cannot support streaming gRPC; forces passthrough-mode body skipping for any bidi stream.
- **Frame-per-envelope streaming without buffering (original pre-2026-04-15 proposal):** Pipeline holds cause connection-level WINDOW stall. Fixed here by decoupling buffer drain from Pipeline drain.
- **Pipeline-driven back-pressure:** Same connection-level stall problem.
- **Async Intercept:** Breaks the "intercept blocks forwarding" contract that the MCP tool surface depends on.

**Migration note:** The HTTP/2 Layer built in N6 / N6.5 / N6.6 implements in-layer aggregation. Splitting it into `HTTP2Layer` (event-granular) + `HTTPAggregatorLayer` (wrapper) is tracked as an N6-series aftermath Issue (see N6.7). The aggregation algorithm and BodyBuffer integration survive verbatim — only the API boundary moves.

### 9.2 gRPC Message Envelope Granularity — RESOLVED

**Resolved:** 2026-04-23

**Problem:** A gRPC RPC is a stream of events: (request HEADERS) + (request DATA*) + (response HEADERS) + (response DATA*) + (trailers HEADERS). Even unary is conceptually "start + 1 message + end". How should these be surfaced to the Pipeline?

**Resolution: Event-per-envelope with dedicated gRPC Message types.**

Each logically distinct gRPC event becomes its own Envelope with its own Message type. Unlike the original tentative proposal, HTTPMessage is **not** reused for headers/trailers — gRPC has its own semantics (grpc-status, grpc-timeout, grpc-encoding) that do not survive the HTTPMessage type-system contract ("any field on HTTPMessage must be meaningful as HTTP"). The new message types are:

| Wire event | Envelope.Message type | When it fires |
|------------|----------------------|---------------|
| Request HEADERS | `GRPCStartMessage` | Direction=Send, Sequence=0 |
| Each length-prefixed request message | `GRPCDataMessage` | Direction=Send, one per LPM |
| Response HEADERS | `GRPCStartMessage` | Direction=Receive, Sequence=0 |
| Each length-prefixed response message | `GRPCDataMessage` | Direction=Receive, one per LPM |
| Trailer HEADERS (with END_STREAM) | `GRPCEndMessage` | Direction=Receive, last |

All five events share a single `Envelope.StreamID` (the HTTP/2 stream ID); `Sequence` orders them within the stream. Pipeline Steps operating on the "full RPC" aggregate across envelopes keyed by StreamID.

**Granularity is the length-prefixed gRPC message (LPM), not the HTTP/2 DATA frame.** A single gRPC message may span multiple DATA frames; a DATA frame may contain multiple gRPC messages. The gRPC Layer reassembles LPM boundaries from the raw byte stream surfaced by the H2 Layer (`H2DataEvent`). `Envelope.Raw` on a `GRPCDataMessage` envelope is exactly the 5-byte prefix + payload wire bytes (compressed form, if compression is in use).

**Compression handling:**
- `GRPCDataMessage.Compressed` reflects the wire-level flag (first byte of 5-byte prefix).
- `GRPCDataMessage.Payload` is **always decompressed** bytes for inspection convenience.
- `GRPCDataMessage.WireLength` is the wire-level length (compressed bytes length).
- `Envelope.Raw` carries the exact wire bytes (5-byte prefix + compressed payload).
- On Send: if `Compressed=true`, the gRPC Layer re-compresses `Payload` using the negotiated `grpc-encoding` before writing. If a user wants to inject deliberately malformed compressed bytes, they write `Envelope.Raw` directly via a low-level bypass (same pattern as raw TCP layer).

**Why this resolves the question:**

- Matches wire reality (wire is an event stream, type system reflects it).
- gRPC streaming is first-class: bidi streams produce events as they arrive, Pipeline can intercept/transform any single message without waiting for stream completion.
- No `HTTPMessage`-shaped lies: every field on every Message type is meaningful for that protocol at that event.
- Pipeline flow-control concerns delegated to the revised §9.1 resolution (transport-layer buffers are decoupled from Pipeline).
- MCP `resend_grpc` tool maps naturally to "replay this stream of events, with optional per-event edits".

**Rejected alternatives:**
- **Frame-per-envelope reusing HTTPMessage for headers/trailers (original tentative proposal):** Creates "HTTPMessage with only Trailers populated" instances, violating the §3.1 design rule that every field must be meaningful for its type. gRPC semantics (status code, timeout, encoding negotiation) have no natural home on HTTPMessage.
- **Aggregated-per-message with metadata bundled into first message:** Delays headers observation until the first LPM is fully received, which interacts badly with server-streaming (headers may be observable long before first message arrives).
- **Aggregated-per-RPC:** Works only for unary; cannot represent streaming.

**Sub-decisions recorded here:**
- Metadata on `GRPCDataMessage` (Service, Method) is **read-only denormalization** from the associated `GRPCStartMessage`. To change service/method, intercept the Start envelope.
- grpc-web is out of scope for this resolution; it has its own layer (`GRPCWebLayer`) that wraps either HTTP/1 or HTTP/2 aggregated `HTTPMessage` (base64 or binary framing). See Friction 4-C in `envelope-implementation.md`.
- HTTP/2 CONNECT + `:protocol` extended CONNECT (RFC 8441) for WebSocket-over-H2 was deferred from N7's milestone scope; the design now lives in §3.4.1 (Per-Stream Sub-Stack Overlay) and §4.5, with implementation tracked under USK-765.
- **Request-side termination (USK-663, 2026-04-27):** `GRPCDataMessage` carries an `EndStream bool` mirroring the H2 DATA frame's END_STREAM flag. gRPC clients emit no trailer headers, so the only request-side terminator on the wire is the END_STREAM bit on the last DATA frame. When a DATA frame's payload completes one or more LPMs and carries END_STREAM=1, the trailing LPM owns the bit. When a terminating frame carries empty payload (the canonical gRPC-Go `Stream.CloseSend` shape `DATA(payload=msg)` then `DATA(payload=, END_STREAM=1)`), the wrapper synthesizes a pure end-marker envelope — `GRPCDataMessage{Payload: nil, WireLength: 0, Compressed: false, EndStream: true}` — so the wire-frame boundary is observable in Pipeline and on Send the wrapper emits an empty H2 DATA payload with END_STREAM=1. Mid-LPM termination (reassembler holds partial bytes when END_STREAM arrives) cannot be faithfully forwarded and surfaces as `*layer.StreamError{ErrorProtocol}`. EndStream is a wire-affecting field for variant-recording purposes (Pipeline Steps that toggle it produce variant rows).

### 9.3 Starlark Plugin API Shape — RESOLVED

**Resolved:** 2026-04-29

**Problem:** Legacy `internal/plugin/` exposed `request.method`, `request.url`, etc. as Starlark values with HTTP-only field names and 8 hook names that conflated direction and Pipeline timing (`on_receive_from_client` / `on_before_send_to_server`, etc.). With typed Messages from RFC §3.2, plugins must see a protocol-shaped object, and the hook surface must be uniform across protocols. In addition, plugins need to fire at two distinct Pipeline-relative timings — before user-visible Intercept editing (annotation, fingerprinting) and after all mutations have settled (signing, last-mile mutation). The legacy 4-name pattern conflated these axes; RFC-001 separates them.

**Resolution: Three-axis Hook identity `(protocol, event, phase)` with mutable Starlark dict messages.**

A Hook is uniquely identified by three axes registered together:

```python
register_hook(protocol, event, fn, phase="pre_pipeline")
```

- **`protocol`** — string namespace matching either an RFC §3.2 Message type or one of four pseudo-protocols for connection-lifecycle and transport hooks: `"http"`, `"ws"`, `"grpc"`, `"grpc-web"`, `"sse"`, `"raw"`, `"connection"`, `"tls"`, `"socks5"`.
- **`event`** — string name of the wire event within that protocol. The valid `(protocol, event)` pairs are enumerated in the table below; load-time validation rejects unknown pairs.
- **`phase`** — `"pre_pipeline"` (default) or `"post_pipeline"`. Determines firing point relative to the Pipeline Step chain. Lifecycle and observation-only hooks (those marked "no phase" below) ignore this argument.

**Hook surface (the complete enumeration):**

| `(protocol, event)` | Phase support | Action surface |
|---|---|---|
| `("http", "on_request")` | pre / post | DROP, RESPOND, CONTINUE+mutate |
| `("http", "on_response")` | pre / post | CONTINUE+mutate, RESPOND-replace |
| `("ws", "on_upgrade")` | pre / post | DROP, RESPOND, CONTINUE+mutate |
| `("ws", "on_message")` | pre / post | CONTINUE+mutate |
| `("ws", "on_close")` | no phase | observe only |
| `("grpc", "on_start")` | pre / post | DROP, RESPOND-with-status, CONTINUE+mutate |
| `("grpc", "on_data")` | pre / post | CONTINUE+mutate |
| `("grpc", "on_end")` | no phase | observe only |
| `("grpc-web", "on_start")` | pre / post | DROP, RESPOND-with-status, CONTINUE+mutate |
| `("grpc-web", "on_data")` | pre / post | CONTINUE+mutate |
| `("grpc-web", "on_end")` | no phase | observe only |
| `("sse", "on_event")` | pre / post | CONTINUE+mutate |
| `("raw", "on_chunk")` | pre / post | CONTINUE+mutate |
| `("tls", "on_handshake")` | no phase | observe only |
| `("connection", "on_connect")` | no phase | DROP, CONTINUE |
| `("connection", "on_disconnect")` | no phase | observe only |
| `("socks5", "on_connect")` | no phase | DROP, CONTINUE |

Any other `(protocol, event)` combination is a load-time error.

**Decision:**

1. **Two-phase Pipeline integration (decoupled from Intercept timing).** The Pipeline contains two plugin Steps: `PluginStepPre` and `PluginStepPost`. The execution order is `Scope → RateLimit → Safety → PluginStepPre → Intercept → Transform → Macro → PluginStepPost → Record → (Layer encode)`. `pre_pipeline` plugins fire after Safety (so Safety blocks before plugin sees) and before Intercept (so plugin annotations are visible to user/AI in the intercept UI). `post_pipeline` plugins fire after all mutations are settled, before Record and wire encode. Resend, Macro fan-out (fuzz), and synthesized Send paths bypass `PluginStepPre` and traverse only `Transform → Macro → PluginStepPost → Record → Layer encode`; consequently, `post_pipeline` plugins receive every wire-bound variant exactly once, while `pre_pipeline` plugins fire only on fresh wire receive.

2. **Mutable dict with WireEncoder regeneration.** Plugins receive `msg` as a snake_case Starlark dict (e.g., `msg["method"]`, `msg["headers"]`). Field key names are derived mechanically from the corresponding Go Message struct field names (PascalCase → snake_case) so future field additions require no manual mapping table. On hook return, the Layer reads back fields and applies them to `Envelope.Message`; if any Message field changed, `Envelope.Raw` is regenerated via the per-protocol WireEncoder (USK-661 grpc-web pattern, USK-N3 http1 pattern). Audit trail is provided by the existing Variant Snapshot mechanism (§5) — plugin mutations that diverge from the snapshot produce a variant row identical in shape to TransformStep mutations.

   *HTTP/1.x start line (USK-1148).* The HTTP/1.x Layer snapshots the request line (`method`, `path`, `raw_query`) and status line (`status`, `status_reason`) it emitted the Message with. On send, a field that still equals its snapshot is written from the wire bytes verbatim — an unchanged request-target is the original `RequestURI` byte-for-byte (a bare trailing `?`, absolute-form, `*`), even when only the method changed. A changed `path` / `raw_query` is written as `path[?raw_query]`, behind the original `scheme://authority` prefix when the target was absolute-form. A changed `status` / `status_reason` is written as `<status> <status_reason>` (a status-only change keeps the Message's reason; an empty reason emits none). The Layer and its WireEncoder share one function for this, so the recorded modified variant's Raw equals the bytes sent. `authority` and `scheme` are **not** written to the HTTP/1.x wire — the `Host` header carries the authority, so a plugin changes it through `msg["headers"]`; HTTP/2 writes `:authority` / `:scheme` from the Message, a deliberate per-protocol difference (§1.4). A changed line is written with single SPs, so whitespace the parser accepted as a separator (§3.2.1 "HTTP/1.x request-line whitespace") is not reproduced; an unchanged line keeps it. Plugin-written line values are **not validated**: CR / LF / SP / HTAB reach the wire verbatim. A plugin can already write arbitrary bytes through `msg["raw"]` (item 4), so structured-field validation is no privilege boundary, and crafting request splitting from a plugin is a supported diagnostic capability.

   *Plain-HTTP forward proxy egress form (USK-1117).* The one exception to "an unchanged request-target is written verbatim": on the explicit plain-HTTP forward proxy (`NewHTTP1ForwardHandler` → `BuildPlainHTTPStack(..., WithForwardProxyOriginForm())`) the request is sent upstream as a client talking to the origin directly would send it. An absolute-form target becomes origin-form — the wire bytes after `scheme://authority` (userinfo included), not re-encoded; an empty path is `/`, a bare query gets `/` in front, and `OPTIONS` with neither is `*` (RFC 9112 §3.2.1 / §3.2.4). A changed `path` / `raw_query` is written as `path[?raw_query]` and never spliced behind the prefix, so an absolute URI written into `path` is honoured. A request with no `Host` header (legal in HTTP/1.0) keeps its absolute-form target as received — there the target is the only carrier of the authority, and no `Host` is synthesised — so the target is handled as on any other Layer (a changed `path` is spliced behind the prefix); its `Proxy-*` headers are still dropped. `Host` presence is the parser's name match (any casing; `Host :` with whitespace before the colon is not `Host`). Every `Proxy-Connection` / `Proxy-Authorization` header (any casing, with its obs-fold continuations) is dropped on every branch, including one an intercept / Transform / plugin edit kept or added; a name with whitespace before the colon does not match. Everything else — `Host` as sent, the other headers' order, casing and OWS, line terminators, the body — is byte-identical: when the wire header section is re-emitted, a byte-level line filter that mirrors the parser's line walk removes the lines; only the existing re-serialization branch drops them from the patched headers. A request that needs no conversion keeps the zero-copy path. The decision is a client-side Layer option carried on the request's Opaque, so it survives an upstream redial and the modified variant's Raw (WireEncoder, same function) equals the bytes sent; the conversion alone records no variant, and `Envelope.Raw`, the original variant, the L7 headers and every Pipeline Step see the request as received (MITM Principle 1 applies to the recording). A raw-authoritative send (`msg["raw"]`, item 4) and fuzz are untouched. `resend_http` with `flow_id` (USK-1430) re-parses the recorded HTTP/1.x request (`Flow.RawBytes`) with the Layer's parser (`http1.BuildReplaySendEnvelope`) and sends it through this same egress renderer — origin-form, `Proxy-*` dropped, every other header line byte-for-byte, the same on every resend — whatever Layer recorded it and regardless of `forward_as_received`, so a recording from a tunnel or a verbatim relay is also resent in forward-egress form; the recording is not modified. It applies when no `headers` override is given and the recorded version is sent (`HTTP/1.0` stays `HTTP/1.0`); other resends are synthetic. Plaintext inside a CONNECT / SOCKS5 tunnel, transparent mode, `tcp_forwards` and TLS MITM never set the option: there the form is the client's own choice. `forward_as_received: true` (config file / per-listener `proxy_start`) restores the verbatim relay. Out of scope: other hop-by-hop headers (`Keep-Alive`, `Connection` tokens), RFC 9112 §3.2.2 `Host` replacement (`Host` is kept as sent), and `https://` absolute-form on the plain forward handler.

   *Plain-HTTP forward proxy per-request target (USK-1410).* On the explicit plain-HTTP forward proxy every request reaches the upstream it names, not the first request's. The routing rule is one function, `connector.resolveForwardTarget` (absolute-form `http://` authority, else the first `Host` by the parser's name match, default port 80, `SplitTargetHostPort`-valid): the handler applies it to the peeked first request (its header lines parsed by `parser.ParseHeaderSection`, the parser's own loop, so peek and parse agree), and the client-facing http1 Layer (`http1.WithForwardTargetResolver`, set only by `BuildPlainHTTPStack(..., WithForwardRouting(router))` from the forward handler, independent of the egress form so `forward_as_received` routes too) applies it to every request it parses and stamps the result as the request's `Context.TargetHost` before the Pipeline — so HostScopeStep, HTTPScopeStep's Option B, Intercept / Transform host patterns and the recording all see the request's own target, as received (an intercept edit of `Host` alone does not reroute; HTTPScopeStep re-checks the edited value as a name leg). A request that resolves to nothing (origin-form without `Host`, an unusable port) is answered with the forward gate's 400, the connection is closed and the head is recorded (`forward_target_invalid`); `TargetHost` is never left empty. The switch happens in the session's lazy upstream dial, after the Pipeline, so a dropped, held or answered request never dials its target: when `TargetHost` differs from the chain's current target (exact `host:port`, host case-insensitive — not `hostcanon` folding, the comparison only decides reuse), `h1Chain.Acquire` calls `ForwardRouter.Retarget`, which re-runs the first-request gate for the new target — scope (403), the live-connection entry re-keyed atomically (`LiveConnHandle.Retarget`, Register's race semantics, so `Reconcile` judges the new target), the rate limit (one token per switch), and `dialPlainUpstream` (upstream proxy, per-target rotation, fail-closed) — and builds the new upstream Layer from the shared upstream-h1 factory with the previous Layer's template, `TargetHost` = the new target and the new socket's peer, so `conn_info.server_addr` names it. The previous upstream Layer is closed; later stale redials and replay retries dial the new target. A refused or failed switch is answered with exactly the bytes the first-request gate writes for the same outcome (403 / 429 / 502, `Connection: close`) and the client connection is closed, as the gate closes a refused connection; a scope / rate-limit refusal is recorded on the request's Stream as `State=error`, `blocked_by` and the gate's audit tags (through the session's Pipeline-drop recorder), a 502 as `State=error` from the dial error. A same-target stale-redial failure keeps its behavior (closed without a response). Every swap of the chain's Layer — retarget and stale / write-EPIPE redial alike — also installs the fresh Layer as the stack's upstream topmost (lock order chain, then stack), so a WebSocket / SSE upgrade detaches the live Layer. Requests on a connection stay serial (the client Layer parses the next request only after the previous exchange ended), so pipelined requests to different hosts are answered in order. The router's presence on the stack is the opt-in: plaintext in a CONNECT / SOCKS5 tunnel, transparent mode (pinned to `SO_ORIGINAL_DST`) and `tcp_forwards` never reroute. **Deferred:** a per-destination upstream pool (returning to a host redials it; re-open trigger: measured latency or connection churn from host alternation on one client connection), RFC 9112 §3.2.2 `Host` replacement, and a retarget metrics counter (a Debug log line carries `trigger=retarget`).

3. **Headers as ordered list of pairs with case-insensitive read accessor.** `msg["headers"]` is a list of `(name, value)` 2-tuples preserving wire case, order, and duplicates. Mutation operations are `append`, `replace_at(index, pair)`, `delete_first(name)`, etc. — operations that preserve order. A read-only convenience method `headers.get_first(name)` does case-insensitive lookup but does **not** alter the list. The Layer never re-canonicalizes; any plugin attempt to invoke a re-sort or dedup operation raises a Starlark error explicitly (`fail("ordered list operations only")`) rather than silently re-ordering. This satisfies the §1.4 wire-fidelity invariant under plugin mutation.

4. **Both Message and Raw editable; Raw wins if both touched.** A plugin may write `msg["raw"] = b"..."` to inject byte-level content directly. If the plugin modified `msg["raw"]` (compared to its snapshot), the Layer takes the wire-faithful path and writes the bytes verbatim, ignoring any Message-field mutations. This preserves smuggling-test capability (the original motivation for §1.4) under the plugin API. If only Message fields changed, the Layer regenerates Raw via WireEncoder. If neither changed, the original Raw passes through zero-copy.

   *Carrier and precedence (USK-1079).* The decision travels on the envelope as `Envelope.RawAuthoritative` (§3.1), not in Pipeline-scoped state: the Layer writes the wire after `Pipeline.Run` returns, so only a per-envelope field reaches it. Layers honour it through `Envelope.RawWins()` (marker set **and** `Raw` non-empty); a plugin's raw bytes are the complete wire message, so a disk-spilled `RawBuffer` is dropped when the marker is set. Precedence is **pipeline order, last writer wins**: a later Step that changes the Message hands the wire back to the Message path — a later plugin hook with a Message-only mutation, a Transform rule that fires (the marker is cleared), or an intercept modify (it replaces the envelope with `Raw=nil`, so `RawWins()` is false). A plugin whose bytes must survive Transform and intercept therefore registers `phase="post_pipeline"`. RecordStep skips the WireEncoder when `RawWins()` holds, so the recorded modified variant equals the bytes written. On HTTP/1.x a raw-authoritative request is never replayed on a stale-connection retry (the Message does not describe the bytes, and a replay could duplicate a smuggled request), and the upstream connection is retired after that exchange's final response — responses to any extra requests the bytes carried are not attributed to the next exchange. Paths with an h1 redial chain (CONNECT MITM over TLS, transparent TLS MITM, plaintext CONNECT inner, and the plain-HTTP forward proxy) open a fresh upstream connection for the next exchange over the same transport as the original — TLS for `https` stacks, plain TCP for `http` stacks; a transparent connection whose ClientHello had no ALPN extension is redialed with the same no-ALPN standard-TLS ClientHello as its first dial, every other TLS stack with an `[http/1.1]` offer under the configured uTLS profile; if that redial fails, the client connection is closed, since HTTP/1.x cannot skip a response. The HTTP/2 GOAWAY redial (`RedialUpstreamH2`: reactive, refused-stream retry and pre-warm) follows the same transport rule (USK-1383): cleartext h2c inside a plaintext CONNECT / SOCKS5 tunnel is redialed as cleartext h2c on plain TCP with no TLS handshake, every other stack over TLS offering only `h2`. TCP forward (`tcp_forwards`) owns a single upstream connection and no redial chain, so it closes the client connection after the raw-authoritative exchange's response; the client reconnects for further requests. Response framing (HEAD / CONNECT body rules, RFC 9112 §6.3) follows the Message's `method`, not the method in the raw bytes: a plugin whose bytes change the method must set `msg["method"]` to match. Per-Layer support: HTTP/1.x (request and response), raw TCP (`bytechunk`), and WebSocket honour the marker, as does the session-side SSE event writer (USK-1239; covers h1 chunked, h1 identity, and h2 DATA, plus the synthetic `event: error` notification — the plugin bytes are the bare event, transport framing is still added per path, and nothing is appended or validated); gRPC Data and gRPC-Web Data/End already write a non-empty `Raw` verbatim. SSE intercept modify keeps `Raw` (USK-892 wire-fidelity invariant), so it clears the marker explicitly when the operator sets at least one field; a release that sets no field keeps the plugin's raw-wins marker.

   *HTTP/2 family: header blocks are read-only (USK-1237).* On an h2 `HTTPMessage`, a gRPC Start / End, and a gRPC-Web Start, `msg["raw"]` is a **read-only diagnostic view**: the h2 `HTTPMessage` Raw is the HEADERS block — the concatenated HPACK header-block fragment(s), without frame headers and HPACK-encoded against the *source* connection's dynamic table (since USK-1401 a buffered message's DATA payloads and trailer block are kept in `Envelope.RawBuffer`, §3.2.1, which is not exposed to plugins; a streamed message's hook is skipped like an over-cap body); gRPC Start / End Raw is the HPACK fragment; a gRPC-Web Start's Raw is a header snapshot the Layer never writes (the HTTP head is rebuilt from the Message on both HTTP/1.x and HTTP/2 transports). None of these can be written verbatim — doing so on a pooled upstream connection would desync HPACK state, stream ids and flow control for every multiplexed stream. A plugin write to them is therefore **refused** in the Pipeline (`pluginDispatcher.applyMutation`, before RecordStep) with a Warn naming the plugin, hook and phase: a raw-only write is treated as **unchanged** (no modified variant; the original is what the wire carried), and a write of both `msg["raw"]` and Message fields is treated as **Message-only** (the Message edit is applied and the modified variant's Raw is the WireEncoder output — for h2 that is semantically equal to the live wire after frame + HPACK decoding, not byte-equal, the existing h2 convention). Either way record == wire. The decision is per route, not per `envelope.Protocol`: each owning Layer package exports a `RawWinsSupported(env)` predicate next to its `EncodeWireBytes` (`httpaggregator`, `grpc`, `grpcweb`), registered on the route-scoped `WireEncoderRegistry` via `RegisterRawWinsPolicy` — the h2 route (and resend / fuzz over `h2` / `h2c`) registers the `httpaggregator` predicate for `ProtocolHTTP`, the h1 route does not; both routes and the resend / fuzz gRPC registries register the gRPC / gRPC-Web predicates. `HTTPMessage.HTTPVersion` is informational and is not consulted. The gRPC-Web malformed-body passthrough Start (USK-1203), whose Raw is the forwarded body, stays honoured. DATA-payload envelopes keep honouring `msg["raw"]` — gRPC Data (the LPM-framed DATA payload; the Layer still owns DATA framing, stream ids and flow control), gRPC-Web Data / End, WebSocket over h2 (RFC 8441), SSE over h2. As a backstop, `httpaggregator.Send` and the gRPC Send log a Warn if a raw-authoritative header-block envelope still reaches them (a registry without the policy) and send the Message. The plugin API does not raise on such a write: `pluginv2` cannot tell an h1 from an h2 `HTTPMessage`, and an error would abort the whole hook. Frame-level h2 injection is deferred (§11).

   *WebSocket (USK-1238).* The unit `msg["raw"]` replaces is one wire frame; the plugin's bytes are written as-is (mask bit and key, RSV bits, length encoding — also in RFC 8441 h2 mode) and may be malformed, partial, or several frames. A WS Transform rule that fires clears the marker as on HTTP/1.x. There is no request/response attribution, so nothing is retired. With permessage-deflate context takeover the Layer parses the written bytes and decompresses the compressed messages they carry through its send-side state, so its LZ77 window advances exactly as the peer's inflater does and later re-encoded compressed frames still decode; if those bytes do not parse or decompress, a Warn is logged and later compressed frames may desync on the peer. The fragments of one compressed message may be written partly as raw wins and partly on the Message path (USK-1272): both feed the same send-side accumulator (§3.2.2), and fragments a plugin altered decode at the peer as the plugin wrote them. `msg["anomalies"]` is read-only and carried across a Message rebuild, so a plugin that edits an over-cap (`WSDecompressedTooLarge`) message cannot turn the Layer's refusal of a modified truncated message (§3.2.2) into a truncated forward; `msg["raw"]` on such a message is honoured as usual.

5. **Action surface depends on event semantics, not direction.** DROP/RESPOND are valid only at transaction-start events (`http.on_request`, `http.on_response`, `ws.on_upgrade`, `grpc.on_start`, `grpc-web.on_start`, `connection.on_connect`, `socks5.on_connect`). Mid-stream events (`on_data`, `on_message`, `on_event`, `on_chunk`) accept only CONTINUE + mutation; "drop a frame" is not wire-realizable for stateful streams without breaking the stream, so plugins that want to terminate must use the protocol's native termination action (e.g., `ctx.rst_stream(code)` for gRPC/HTTP/2, `ctx.close(code, reason)` for WebSocket). Lifecycle observation events accept no actions other than CONTINUE.

6. **Per-stream / per-transaction state via `ctx.stream_state` and `ctx.transaction_state`.** The Layer provides two scoped dict-like objects on the `ctx` argument. `ctx.transaction_state` is bound to a single HTTP request/response pair (or one WS upgrade). `ctx.stream_state` is bound to an HTTP/2 StreamID (used by gRPC, WebSocket-over-H2, future server push); the Layer auto-releases it when the stream ends. Plugins do not manage their own dicts keyed by ID — that pattern leaks if the plugin forgets to clean up.

7. **Strict load-time validation; runtime mismatch silently skips with Debug log.** `register_hook("htttp", "on_request", ...)` (typo) raises a Starlark module-load error against the enumeration above. At runtime, when an envelope of a different `Envelope.Message` type than registered reaches the plugin Step, the plugin is skipped and a single Debug log line is emitted. An MCP introspection tool (`plugin_introspect`) returns the registered `(protocol, event, phase)` tuples per plugin so AI agents can self-verify their hook setup.

   *Fail-open outcomes are counted (USK-1395).* A hook outcome the engine refuses or cannot evaluate falls back to CONTINUE so a misbehaving plugin never breaks the wire — a DROP / RESPOND the event does not accept, a RESPOND whose shape does not match the hook's protocol or that targets a 1xx response, a Starlark runtime error, a hook cancelled by its ctx deadline (`hook_timeout`; a cancelled ctx is teardown and is not counted), a non-action return value, a msg read-back failure, and the size caps (`ErrBodyTooLarge` skips the hook, `ErrChunkTooLarge` discards its output). A Warn log alone is invisible to an MCP-only agent, so `pluginv2` counts each such outcome on the owning loaded-plugin instance (not its name, which can collide) inside `Engine.Dispatch` and `Engine.FireLifecycle` — live, resend and fuzz share the one Engine — and `plugin_introspect` reports `fail_open_count`, `fail_open_by_kind` and `last_fail_open` per plugin. Counters live for the process lifetime (the engine is never reloaded). The reason text is passed through the Output Filter (§3.7) and truncated at the MCP boundary, because a `hook_error` reason is plugin-controlled and can carry values read from traffic; when `pluginv2` had already cut the stored reason at 1 KiB, a fixed trailing margin is dropped from the masked text first, so a value split by that cut does not surface as an unmasked fragment. Counts are read per `fail_open_by_kind`: `body_too_large` / `unsupported_message` rise on ordinary traffic even for observe-only plugins.

8. **No backwards compatibility.** The legacy 8-hook surface (`on_receive_from_client`, etc.) is removed entirely. User scripts must be rewritten against the new shape; a one-page migration table (legacy hook → `(protocol, event, phase)`) ships with N9 release notes. Per RFC-001 implementation discipline rule #5 ("no shims"), no compat alias is introduced.

**Why this resolves the question:**

- Wire fidelity: header mutation preserves case/order/duplicates by construction; Raw byte injection remains available for smuggling diagnostics.
- L7/L4 duality at the plugin API: Both Message-level and Raw-level editing are first-class. Smuggling-class plugins write `msg["raw"]`; ergonomic transform plugins write fields.
- Protocol-uniform: every Hook identity is `(protocol, event[, phase])`. Adding a future protocol (e.g., HTTP/3, MQTT) requires only enumerating its `(protocol, event)` pairs and the Pipeline-Step plumbing — no plugin-API changes.
- AI-agent friendly: `plugin_introspect` tool exposes the registration table; snake_case dict serializes naturally to JSON for MCP transport.
- Two-phase covers both observation and last-mile mutation use cases (annotation/fingerprinting at `pre_pipeline`; HMAC/signing/Content-Length recomputation at `post_pipeline`); resend/fuzz fire only `post_pipeline` because pre is "fresh wire receive".

**Rejected alternatives:**

- **Single-phase plugin Step (one `PluginStep` between Safety and Intercept, the legacy position):** Cannot express "sign after final mutations are settled". Forces signing plugins to live in TransformStep, but TransformStep is declarative-rule-driven and cannot host arbitrary Starlark.
- **Direction-prefixed hook names (`on_request_received` / `on_request_sending`, mirroring legacy):** Conflates phase with hook identity. Adding a future "between Intercept and Transform" phase would require new hook names.
- **Read-only dict + explicit `ctx.modify(field, value)` API:** Verbose for the common case; creates two ways to do the same thing (because Raw-byte injection still needs `msg["raw"] = ...` shape).
- **Method-call API on Message (`msg.method()`, `msg.set_method(...)`):** Starlark has no struct/class system; the dict shape is idiomatic.
- **Compatibility shim for legacy 8 hooks:** Violates RFC-001 implementation discipline rule #5; reintroduces HTTP bias via the back door.
- **Per-protocol hook registration functions (`register_http_hook(...)`, `register_ws_hook(...)`):** Equivalent to the chosen design but multiplies the loadable name surface and breaks the `(protocol, event, phase)` introspection symmetry.

**Sub-decisions recorded here:**

- **Snake-case key derivation is mechanical.** A `convertMessageToDict` helper performs PascalCase → snake_case conversion on Message field names. No manual alias table; future fields appear under their derived name automatically.
- **`phase` default is `pre_pipeline` and is documented as such.** Plugin authors writing observation/annotation plugins (the majority case) need not pass `phase=` at all. Signing/finalization plugins must explicitly opt in via `phase="post_pipeline"`.
- **`PluginStepPost` runs once per Macro variant.** A fuzz run that generates 1000 variants invokes `post_pipeline` plugins 1000 times, each receiving the variant-specific final state. Plugin authors must keep `post_pipeline` work O(1) per envelope.
- **Resend is `PluginStepPost`-only.** The Resend MCP tools (`resend_http`, `resend_ws`, `resend_grpc`, `resend_raw`) construct an Envelope from stored Flow data and inject directly into the Pipeline at `Transform`'s entry. `pre_pipeline` plugins do not fire because the data is not fresh-wire receive. This is the correct semantics for signing plugins (re-sign on each resend) and for forensic plugins (already saw the original wire receive). Because Record runs before the Layer encodes, the synthetic producers (`resend_ws`, `resend_http`, `fuzz_http`, `resend_grpc`, `fuzz_grpc`) fill `Envelope.Raw` with the bytes they will send before injecting the envelope, so a hook's `msg["raw"]` and the recorded send row show the wire bytes (§3.1 "`Raw` of synthetic sends", USK-1454).
- **`("http", "on_response")` accepts RESPOND-replace** but not RESPOND-with-status (a response already has its status; replacement supersedes the upstream response). DROP is excluded because dropping a response yields a hung client; plugins that want to terminate a response should mutate it to a synthetic 502 instead.
- **RESPOND-replace is a substitution, not a short-circuit** (USK-1392). On a Receive-direction HTTP response (`http.on_response`, or `ws.on_upgrade` on the upstream's 101) the plugin dispatcher replaces the upstream response in place and the Pipeline continues: the substitute keeps the exchange identity (StreamID / FlowID / Sequence / Direction / Context), takes the plugin's `HTTPMessage`, drops the Layer's Opaque (the client Layer writes it from the Message, never by patching the upstream head) and carries the route encoder's bytes as Raw; the upstream body buffer is released. The client receives the plugin's response instead of the upstream's on HTTP/1.x and HTTP/2 alike, and the exchange ends normally (HTTP/1.x keep-alive is kept, HTTP/2 is per stream). RecordStep records the upstream response as the `original` variant and the plugin's response as the `modified` variant (§3.1 L4/L7 principle: the wire-observed bytes are never replaced). A Send-direction RESPOND keeps short-circuiting the chain (the request is answered without dialing).
- **The first RESPOND wins; later Steps still see the replacement.** The remaining hooks of the same phase are skipped, but Intercept, Transform, `post_pipeline` hooks and Record process the substitute (D4: last writer wins). A plugin whose replacement must survive Transform rules registers with `phase="post_pipeline"`.
- **RESPOND on an informational response is refused** (USK-1392). An `http.on_response` hook also fires on 1xx responses (e.g. `100 Continue`, `103 Early Hints`); the upstream's final response follows on the same exchange, so replacing the 1xx would hand the client two final responses. `Engine.Dispatch` refuses RESPOND on a Receive 1xx other than 101 with `ErrDisallowedAction` (Warn + CONTINUE: the 1xx is relayed unchanged); the hook fires again on the final response, where RESPOND is honoured. A 101 is its exchange's final response and stays replaceable.
- **`("ws", "on_upgrade")` on the upstream's 101** (USK-1392). The hook fires for both the upgrade request and the 101. RESPOND on the 101 replaces it (substitution above): the client gets the plugin's response, UpgradeStep sees no 101 and no protocol swap happens. DROP on the 101 ends the exchange with no response: the client connection is closed over HTTP/1.x (keep-alive rule below), the stream is reset over HTTP/2.
- **A RESPOND must match the hook's protocol family** (USK-1388). `grpc.on_start` / `grpc-web.on_start` accept only `action.RESPOND_GRPC(...)`; `http.on_request` / `http.on_response` / `ws.on_upgrade` accept only `action.RESPOND(...)`. Each shape is rendered by its own Layer and the proxy does not convert between them (§9.3 Principle 2 discipline), so a mismatched RESPOND (HTTP `action.RESPOND` on a gRPC / gRPC-Web hook, `action.RESPOND_GRPC` on an HTTP-family hook) is refused by `Engine.Dispatch` as `ErrDisallowedAction`: the dispatcher logs a Warn and treats the hook as CONTINUE (its dict edits discarded, the next hook runs, the request is forwarded and recorded normally).
- **`("http", "on_request")` DROP over HTTP/1.x ends the client connection** (USK-1229). The dropped request gets no response, and HTTP/1.1 cannot answer a later request on that connection without the client pairing it with the dropped one, so the client-facing Layer closes the connection (§3.3.2 keep-alive rule). Over HTTP/2 the DROP affects only the stream. The same applies to every other Pipeline Drop of an HTTP/1.x request that writes no response.
- **`("grpc", "on_start")` / `("grpc-web", "on_start")` DROP ends the RPC with no gRPC status** (USK-1387). The upstream is not dialed and the RPC's remaining Data / End never run through the Pipeline. The client sees the transport's own termination: RST_STREAM(CANCEL) on HTTP/2 (native gRPC and gRPC-Web over h2; the connection survives), connection close on HTTP/1.x gRPC-Web (the keep-alive rule above). A plugin that wants to answer with a status uses `RESPOND_GRPC` instead. The session keys this on the envelope (a Dropped Send `GRPCStartMessage`), not on the plugin, so every other Pipeline Drop of a gRPC / gRPC-Web Start without a synthesized response (e.g. budget exhaustion) ends the RPC the same way.
- **The response-side `on_start` ends the RPC too** (USK-1392). `grpc.on_start` / `grpc-web.on_start` also fire on the upstream's response headers (a Receive `GRPCStartMessage`, which carries no `service` / `method` — that is how a hook tells the two apart, e.g. `if not msg["service"]`). `RESPOND_GRPC` there delivers the plugin's status instead of the upstream's response — Trailers-Only on native gRPC, HTTP 200 + one trailer frame on gRPC-Web — and the upstream stream is torn down (RST_STREAM(CANCEL) on HTTP/2); DROP ends the RPC with no status exactly like a Send-side Start DROP. Both report a clean session end. The session keys the DROP on the envelope (a Dropped `GRPCStartMessage` in either direction), so an intercept drop of a held response Start ends the RPC the same way; a Drop of a response Data still skips just that message.
- **A Receive-direction policy Respond is delivered and ends the exchange** (USK-1392). Dropping a held HTTP response in intercept answers the client with the policy 403 (`blocked_by: intercept_drop`, reported to `OnPipelineDrop` like a Send-side block) instead of the upstream's response; the session then stops relaying that exchange, so the final response behind a held-and-dropped 1xx cannot reach the client as a second response. A Receive-direction Respond without a response is logged at Warn and handled as a Drop — the session never silently forwards the envelope it was told to replace.
- **Plugin DROP / RESPOND outcomes are recorded** (USK-1393). A plugin outcome is a decision about a message the proxy observed, so — unlike a policy block, which stays a metadata-only audit Stream — the message and the plugin's answer are recorded as Flow rows. The dispatcher's DROP / RESPOND `Result` sets `Record: true`; `Pipeline.RunDetailed` then runs the `RecordStep`(s) that follow the terminating Step on the stopped envelope (under the Run's snapshot, so a modification made earlier in the chain is still an `original` / `modified` variant pair) and, for RESPOND, on the synthesized response (no snapshot: it is a new message). No other Step runs after the terminator. The synthesized response gets its own FlowID and `Context.Synthetic = true`, which `RecordStep` projects as `metadata.synthetic = "true"` — derived data, never mistaken for wire bytes. Both outcomes carry the Stream tags `plugin` (plugin name), `plugin_hook` (`<protocol>.<event>`) and `plugin_phase` (`pre_pipeline` / `post_pipeline`) via the terminating `Result.Annotations`. A DROP is additionally `BlockedBy = "plugin"`; the session's `OnPipelineDrop` recorder finds the Stream `RecordStep` just created and stamps `state = "error"`, `blocked_by = "plugin"` and the derived protocol (so an HTTP/2 gRPC / gRPC-Web RPC whose Stream an `h2-frame` overlay opened as `http` is re-tagged). A RESPOND (either direction, any protocol) is an answer, not a block: no `blocked_by`, the Stream completes normally. On a response-side `on_start` the upstream's response Start is recorded, then either the synthesized End (RESPOND_GRPC) or the block attribution (DROP). The `http.on_response` RESPOND-replace substitution above is unchanged (variant pair, no tags). Resend / fuzz use the same Pipeline and so record the same way; they no longer re-run the plugin's response through the Pipeline. Their receive side ignores the Pipeline's action (the tool returns what the upstream sent), so a response-side DROP there records the response with the `plugin*` tags but no `blocked_by`, and the Stream completes normally. `connection.on_connect` / `socks5.on_connect` DROP happen before any Pipeline exists and are not covered.
- **`tls.on_handshake` is observation-only.** The TLS handshake is opaque to higher layers in MITM operation; the proxy already terminates client TLS and re-handshakes upstream. Plugins observe ClientHello, ServerHello, and JA3/JA4 fingerprints but cannot modify them — modification would require re-implementing the TLS state machine in Starlark.
- **`socks5.on_connect` is the SOCKS5 tunnel-established event** (post-handshake, pre-data). The handshake itself (SOCKS5 method negotiation, auth) is not exposed because the per-method bytes have no useful Starlark abstraction; if needed in the future, a separate `socks5.on_handshake` event can be added under the same `(protocol, event)` enumeration without API change.
- **`connection.on_connect` accepts DROP** for IP-allowlist plugins. DROP closes the accepted TCP connection before any further Layer is built. This is the only place a plugin can reject a connection without protocol participation.
- **Plugin-introduced state lifetime.** `ctx.transaction_state` is GC'd when the parent Pipeline session ends (one HTTP request/response pair, or one WS upgrade transaction). `ctx.stream_state` is GC'd when the H2 stream reaches `complete`/`error`/`reset`. Lifetime is enforced by the Layer; plugins cannot extend it.

---

## 10. Alternatives Considered

### 10.1 Keep Exchange, Put Everything in Metadata map[string]any

**Rejected because:** type-unsafe, requires every Step and plugin to string-key into a map, loses IDE completion, and encodes the HTTP bias at the type level even if the fields are technically absent.

### 10.2 Sum Type with Fixed Fields (`HTTP *HTTPMessage; WS *WSMessage; ...`)

```go
type Envelope struct {
    // identity + raw...
    HTTP *HTTPMessage
    WS   *WSMessage
    GRPC *GRPCMessage
    Raw  *RawMessage
}
```

**Considered but rejected** in favor of the `Message` interface because:
- Adding a new protocol requires touching `Envelope` struct
- Pipeline Steps still do `if env.HTTP != nil {}` chains which are equivalent to type-switches but less idiomatic in Go
- `CloneMessage()` as an interface method is cleaner than cloning each field

The interface approach is more Go-idiomatic and extensible. The tradeoff (interface method call overhead) is negligible for this workload.

### 10.3 Per-Protocol Pipelines (No Shared Pipeline Type)

```go
type HTTPPipeline struct { steps []HTTPStep }
type WSPipeline struct { steps []WSStep }
// ... one per protocol
```

**Rejected because:**
- Shared Steps (Record, RateLimit, HostScope) have to be instantiated per protocol
- Pipeline.Without() logic has to be duplicated
- Snapshot mechanism duplicated
- The generic-pipeline-with-typed-dispatch approach gives 95% of the type safety at 30% of the complexity

### 10.4 Pipeline Replaced by Hook System

Instead of a Step chain, expose well-defined lifecycle hooks (`on_http_request`, `on_ws_frame`, `on_tcp_chunk`, ...) and let subscribers register.

**Rejected because:**
- Order management becomes distributed (every hook needs priority)
- Variant-snapshot placement is ambiguous (once per hook? once total?)
- `Pipeline.Without()` for macro becomes awkward
- The linearity of Pipeline matches how MITM processing actually works (Scope → Safety → Intercept → Transform → Record)

The Pipeline concept is sound; the problem is `Exchange`, not `Pipeline`.

### 10.5 Radically Shrink Envelope (Identity + Raw Only)

```go
type Envelope struct {
    StreamID, FlowID string
    Sequence int
    Direction Direction
    Protocol Protocol
    Raw []byte
    // no Message at all
}
```

Then each protocol has a completely separate Channel type that exposes its own message object.

**Rejected because:**
- The Pipeline Step interface would need to be generic or duplicated per protocol
- Shared Steps (Record) can't observe Message fields even for reporting
- The common case (one Envelope type flowing through one Pipeline) is traded away for an extreme that isn't actually needed

The current proposal (Envelope + Message interface) is the smallest *useful* shared type.

---

## 11. Acceptance Record and Deferred Items

This RFC is **accepted** as of 2026-04-12. Implementation proceeds on N1.

**Completed at acceptance time:**
- [x] Japanese translation exists (`envelope-ja.md`)
- [x] Implementation strategy documented (`envelope-implementation.md`)
- [x] N1–N9 milestones created in Linear
- [x] M36–M44 milestones and incomplete issues moved to Cancelled

**Deferred to implementation phase (per-milestone gating):**
- [x] Open Question #1 (HTTP/2 flow control vs Pipeline latency) — **resolved 2026-04-15; revised 2026-04-23: event-granular HTTP/2 Layer + HTTPAggregatorLayer wrapper (§9.1)**
- [x] Open Question #2 (gRPC envelope granularity) — **resolved 2026-04-23: event-per-envelope with dedicated GRPCStart/Data/End types (§9.2)**
- [x] Open Question #3 (Starlark plugin API shape) — **resolved 2026-04-29: three-axis Hook identity `(protocol, event, phase)` with two-phase Pipeline integration and mutable Starlark dict messages (§9.3)**
- [x] Envelope + Message Go interfaces compiled and validated — **completed in N1**
- [x] Pseudocode-level InterceptStep implementation proving dispatch pattern — **completed in N3**
- [x] Migration reuse % validated against actual file sizes — **closed at N9; weighted reuse % held within the ~70% estimate from §6 (e.g. http1 parser preserved verbatim, Pipeline.Run snapshot mechanism reused, TLS handshake / cert / macro / flow store packages reused)**

**Milestone completion record:**
- [x] N1 (Foundation Types) — DONE
- [x] N2 (TCP + TLS + ByteChunk + raw smuggling E2E) — DONE
- [x] N3 (HTTP/1.x Layer + normal HTTPS MITM E2E) — DONE
- [x] N4 (Connector Completion) — DONE
- [x] N5 (Job + Macro Integration) — DONE
- [x] N6 / N6.5 / N6.6 / N6.7 (HTTP/2 Layer + event-granular split + httpaggregator) — DONE
- [x] N7 (gRPC, gRPC-Web, WS, SSE Layers + per-protocol rule engines) — DONE
- [x] N8 (Plugin v2 — Starlark; MCP + WebUI Reconnection) — DONE
- [x] N9 (Legacy Removal + Documentation) — DONE (closed 2026-05-05)

**Post-N9 deferred design decisions:**
- [ ] `WireLevelTap` interface unification — **deferred 2026-05-15 (USK-900)**. The five frame-level record callback sibling Options (`http2.WithFrameRecordCallback`, `http1.WithChunkRecordCallback`, `grpc.WithLPMFrameRecordCallback`, `httpaggregator.WithH2FrameRecordCallback`, `grpc.WithH2DataFrameRecordCallback`) already share their session-side closure builder (`session/h2_frame_record.go` `wireLevelRecordCallback()`), so the main boilerplate cost is already absorbed. Layer-side Option contracts remain per-Layer ad-hoc by design: `http1.WithChunkRecordCallback` is constrained to `func([]byte)` by the parser-level `ChunkRecordSetter` hook (parser owns chunk-boundary detection, not the Layer), so a naive `WireLevelTap` seam would degenerate into "four uniform + one adaptor". Re-evaluate when a 6th sibling appears (e.g. a WebSocket per-frame record producer) or when the http1 parser hook is revisited for an unrelated reason — at that point the seam will be either fully uniform or clearly fragmented, and the decision becomes unambiguous.
- [ ] HTTP/3 / QUIC — **out of scope, deferred 2026-07-16 (USK-1016)**. The proxy is h3/QUIC-incapable: there is no UDP listener and the TLS layer advertises only `h2` / `http/1.1` in ALPN. This is a **weak** bot signal for the anti-detect use case (M47/M48): a Firefox routed through an explicit HTTP proxy does **not** use HTTP/3 anyway, because h3 runs over QUIC/UDP and cannot traverse a `CONNECT` proxy — the same reason a real Firefox behind a corporate proxy falls back to h2. So a proxied Firefox presenting no h3 is *expected*, coherent behaviour, not an anomaly. Actual h3/QUIC MITM (a UDP listener, QUIC transport termination, and `h3` ALPN) is a separate, much larger milestone and is explicitly out of scope here. **Alt-Svc note:** an upstream may still send an `Alt-Svc: h3=...` response header advertising its own h3 endpoint; a strict detector could flag that the advertised h3 service is never exercised by the proxied client. Stripping that header is **already achievable today** with a user-authored response `TransformRemoveHeader` rule (`HeaderName: "Alt-Svc"`, `Direction: response`) — no new code required. A dedicated opt-in `suppress_alt_svc` config knob is **deferred to M48**. **Re-open trigger:** a reproducible camoufox/Cloudflare detection that flips green when the upstream `Alt-Svc` header is stripped from the client-bound response (justifies the dedicated knob), or a decision to build real h3/QUIC MITM (justifies the UDP listener + `h3` ALPN work). Cross-referenced from §3.4.3.
- [x] gRPC-Web `:path` overlay — **done 2026-10-20 (USK-1069 / USK-1110, landed with USK-1219)**. `applyRequestOverlay` projects the inner `HTTPMessage`'s `Path` / `RawQuery` (the per-transport path source: the HTTP/1.x request-target or the HTTP/2 `:path`, both already split by the inner Layer), and the Send side uses `grpcweb.pathForStart`, the same precedence rule as the gRPC Layer, with `parseServiceMethod` made strict to match `parseGRPCPath`. The query reaches the upstream, `Flow.URL`, and the gRPC Input SafetyFilter's `url` / `query` targets. Original deferral: `internal/layer/grpcweb/channel.go` builds its `GRPCStartMessage` without populating `Path` / `RawQuery`, so the USK-1053 Send-side rule (the observed `:path` wins when `parseGRPCPath` cannot represent it) has nothing to act on there and a malformed gRPC-Web `:path` is still normalized to `/Service/Method`. The gRPC-Web Layer sits over both HTTP/1.x and HTTP/2, so the fix needs a per-transport path source rather than a copy of the h2-only projection, and it collides with the in-flight USK-1057 work on the same file. **Re-open trigger:** USK-1057 merges (removing the collision), at which point USK-1069 applies the same overlay + precedence rule to `grpcweb`.
- [ ] Blank-scheme handling: asymmetric fail-safe `matchTargetRule`, and the SOCKS5 handshake-time check — **deferred 2026-09-15 (USK-1061, USK-1081)**. `TargetRule.Schemes` matching is symmetric today: a blank scheme matches no `schemes`-bearing rule, in the deny list and the allow list alike (§3.8). No *single* semantic can be fail-safe in both — deny wants "unknown matches everything", allow wants "unknown matches nothing" — so the only correct-in-both-directions design is a per-list asymmetric rule: treat a blank scheme as matching every deny rule's `schemes` condition and no allow rule's. That is a behaviour change to a live policy engine, and its blast radius is not the call sites USK-1061 and USK-1081 fixed (the MCP resend/fuzz helpers, `HostScopeStep`, and — since USK-1086 — `HTTPScopeStep` now pass a resolved scheme) but the remaining deliberate blank callers — `internal/connector/socks5.go` and `TargetScope.CheckURL(nil)` — where it would start blocking traffic that a `schemes`-bearing deny rule was never written to cover. SOCKS5 keeps its blank scheme because `REP=0x02` must precede any tunnel byte and the tunneled transport has not been observed at that moment; USK-1081 narrowed the post-handshake residue to the TLS passthrough relay (no `ConnectionStack` is ever built) and the bytechunk route; USK-1083 closed the bytechunk route (its envelopes now carry `TargetHost` and per-leg TLS, §3.5.1), leaving the passthrough relay as the one residue, recorded at the call site. **Re-open trigger:** a third genuinely-unknown-transport caller appears (making the blank case structural rather than the SOCKS5 special case it is today), or a SOCKS5-side inner-byte peek lands that makes the blank scheme avoidable there, at which point the asymmetric rule protects only `CheckURL(nil)` and the trade-off becomes cheap. The current symmetric semantic is pinned by `TestCheckTarget_BlankScheme_DoesNotMatchSchemeRule` (`internal/connector/scope_test.go`) so it cannot be changed silently. Cross-referenced from §3.5.1 and §3.8.
- [ ] Path-scoped rules at path-unknown checks: residual limitations — **accepted 2026-10-20 (USK-1130)**, design in §3.8 "The same structure for `path_prefix`". (D1) A path-scoped **deny** never fires on a TLS passthrough relay or raw route to the same host: those routes never yield a path, and widening the deny to "unknown path matches" would refuse traffic the operator scoped to a path. It is not weakened — it never matched there before either. **Re-open trigger:** an operator expects a path deny to cover passthrough / raw traffic (documented in `docs/help/security.md`: deny the host itself). (D2) ~~gRPC / gRPC-Web are refused on a path-pending connection because `HTTPScopeStep` does not path-check them~~ — **resolved by USK-1236 / USK-1376**: `HTTPScopeStep` judges each RPC's Start (authority, Host metadata, wire path) and `HostScopeStep.requestPathChecked` admits `grpc` / `grpc-web`; the `tcp_forwards` `grpc` arm is a provisional gate. (D3) A tunnel whose route is only discovered from its inner bytes (CONNECT / SOCKS5 plaintext bytechunk, unknown ALPN, `tcp_forwards` `auto` raw fallback) is admitted provisionally and refused at the raw relay seam before any byte is relayed in either direction (§3.8, review S-1); the upstream has already been dialled, though it receives no client byte and none of its bytes reach the client. **Re-open trigger:** a requirement that a path-scoped allow must never even contact the host over raw — that needs a pre-dial refusal in the inner-dispatch path.
- [ ] Two residual `:path` losses at the HTTP/2 Layer — **accepted 2026-09-15 (USK-1053)**, shared verbatim with `HTTPMessage` and therefore not gRPC-specific. (1) `:path: ""` is re-emitted as `/`, because `appendRequestPseudoHeaders` (`internal/layer/http2/channel.go`) substitutes `/` for an empty path. (2) A bare trailing `?` (`/x?`) is destroyed: `splitPath` (`internal/layer/http2/assembler.go`) yields `RawQuery=""`, and the rejoin only re-adds `?` when `RawQuery` is non-empty. Both are losses in the shared `Path`/`RawQuery` split, so fixing them means changing the H2 event representation for *all* HTTP traffic, not just gRPC; the wire-observed bytes remain intact in `Envelope.Raw` either way. **Re-open trigger:** a diagnostic scenario where re-emitting an empty or bare-`?` `:path` verbatim changes upstream behaviour (e.g. a WAF bypass reproduction that only fires on the exact byte form) — that would justify replacing the split pair with a single verbatim `:path` field plus derived accessors across the HTTP/2 Layer and `HTTPMessage` together.
- [ ] intercept / plugin `service` / `method` override on a flow whose observed `:path` is unparseable — **accepted as spec 2026-09-15 (USK-1075)**. `applyGRPCStartModify` (`internal/mcp/intercept_typed.go`) and the plugin `GRPCStartMessage` dict (`internal/pluginv2/convert.go`) both write `Service` / `Method` while carrying the USK-920 `Path` overlay verbatim, so on a flow whose `:path` `parseGRPCPath` cannot represent, the override is **deliberately inert**: `pathForStart` keeps the wire overlay, which is the only faithful representation of that path (MITM principle #1 — do not normalize what the wire did not normalize). This is a consequence of the USK-1053 precedence rule, not a regression — before USK-1053 the override "worked" only by silently re-normalizing the malformed path — and it is pinned by `TestPathForStart/unparseable_path_wins_even_against_a_populated_derived_view` (`internal/layer/grpc/channel_test.go`). The gap is bounded by what `service` / `method` cannot express: a `:path` without a leading `/` (`noslash`, `a/b/c`, or the empty path), a single-slash path other than `/` itself (`/admin`), and `//` — `buildGRPCPath` still renders `/a/b/c`, `//pkg/Do` and `/x/` through those fields. **Rejected alternative:** clearing `Path` whenever `service` / `method` are set explicitly would silently re-normalize a malformed path the agent never mentioned — re-introducing the exact surprise USK-1053 removed — and would overload `service` / `method` with hidden path semantics. **Re-open trigger:** an analyst needs to *emit* one of the unrepresentable shapes above from intercept or a plugin; at that point adding `path` / `raw_query` to `grpcStartMessageModify` is the correct shape, because it makes the wire field directly addressable rather than inferred.
- [ ] HTTP/2 upstream pre-warm cap — **accepted 2026-10-17 (USK-1179); early close deferred (USK-1191)**. The pre-warm worker no longer replaces a head it dialed itself that never carried a locally initiated stream (`http2.Layer.InitiatedStreams`, a client-side signal — not the attacker-controlled GOAWAY `last_stream_id`); the wake is counted as `h2_upstream.prewarm_suppressed` and the reactive path redials when a request needs the upstream. chain[0], reactive-minted heads, and pre-warmed heads that served a stream are pre-warmed past as before, so an idle CONNECT / `tcp_forward` connection against an upstream that GOAWAYs every connection holds at most two upstream connections, and each client request adds at most four (normally three: the reactive dial, a refused-stream retry, and one pre-warm off a head that carried the stream; a fourth arises only in a narrow race where a reactive head's GOAWAY lands between its publish and `OpenStream`, so the stream is refused and the worker still pre-warms off that unused head because reactive heads are exempt from suppression). Backoff was rejected (still unbounded, adds a timer). Replaced connections are still held until the client connection ends. **Re-open trigger (USK-1191):** a workload where held, GOAWAY-drained upstream connections exhaust fds or upstream connection limits within one long-lived client connection — closing a drained step once its streams finish is the follow-up.
- [ ] HTTP/2 frame-level `msg["raw"]` injection — **deferred 2026-10-20 (USK-1237)**. A plugin `msg["raw"]` on an h2 `HTTPMessage`, a gRPC Start / End or a gRPC-Web Start is refused with a Warn (§9.3 D4 "HTTP/2 family"), because the observed Raw is unframed HPACK against the source connection's table and upstream h2 connections are pooled across clients (`internal/connector/h2_pool.go`); there is no frame-level raw write path in `internal/layer/http2`. Injecting malformed per-stream h2 frames would need the Layer to own frame headers, re-run HPACK against the destination table, and isolate the connection from other clients. **Re-open trigger:** a concrete diagnostic scenario that needs malformed per-stream h2 frames through the MITM and cannot be done otherwise (e.g. with `resend_raw` over a fresh connection), together with a non-pooled upstream mode.
- [ ] HTTP/1.x CONNECT tunnel residue — **accepted 2026-12-27 (USK-1504)**, design in §4.3.1. (1) A live tunnel's request-target is judged once, before the CONNECT is forwarded; a later policy change re-evaluates the connection gate (the upstream proxy), not the tunnel target. (2) HTTP/2 plain `CONNECT` tunnels are not switched. (3) A plugin or intercept that answers a CONNECT itself with a synthesized 2xx does not latch the swap (UpgradeStep only sees the upstream's answer). (4) A Receive-side rewrite of the upstream's answer between 2xx and non-2xx leaves the two legs disagreeing on the connection state. (5) A CONNECT request-target rewritten after the scope step is not re-checked — an intercept `modify_and_forward` or Transform `path` edit on a held CONNECT, or a plugin `msg["raw"]` (§3.8 "CONNECT target"; the USK-1274 class: operator-authored, not wire-reachable). A method rewritten to `CONNECT` after parse carries no parsed target and does not latch the tunnel. **Re-open trigger:** a concrete use (h2 proxy chaining, plugin-synthesized CONNECT answers) or an untrusted rule / plugin source.
- [x] Server-speaks-first services through CONNECT / SOCKS5 — **accepted 2026-12-30 (USK-1533)**, design in §3.4.2 "Server-speaks-first raw relays". A silent plaintext client makes the proxy dial the upstream after 300 ms and route by whichever side speaks first; a no-ALPN TLS MITM races the decrypted streams. Both silent keeps the earlier route, so a timeout alone never yields a raw relay. Not changed here: the upstream ALPN offer of the legacy no-ALPN path, the transparent listener's ALPN cases, STARTTLS, the `tls_passthrough` peek delay, and the `tcp_forwards` `auto` peek.
- [x] One request-line rule inside tunnels — **accepted 2026-12-31 (USK-1535)**, design in §3.4.2 "Tunnel request-line rule". Plaintext CONNECT / SOCKS5, the no-ALPN TLS race and the `tcp_forwards` `auto` peek route a client's first bytes to HTTP/1.x by the same rule, which follows the HTTP/1.x parser: leading empty lines are skipped, unlisted method tokens count when the line carries `HTTP/` after a space or tab, and an unfinished line is judged by its request target. Line protocols such as SSH, memcached, Redis and IRC stay raw. Deliberate changes: a full peek window fails closed to HTTP/1.x instead of raw, and an inner `CONNECT` request line goes to HTTP/1.x. Not changed: the transparent listener, the direct listener's detector, and h2c / TLS detection.
- [x] HTTP/1.x request-line whitespace — **accepted 2027-01-02 (USK-1544)**, design in §3.2 "HTTP/1.x request-line whitespace" and §3.4.2 "Tunnel request-line rule". The HTTP/1.x parser reads a request line split on any RFC 9112 §3 whitespace run (SP, HTAB, VT, FF, bare CR) and skips whitespace before the method, the way lenient servers read it, and records `RequestLineWhitespace`; the tunnel routing rule follows the same reading. An unchanged line is forwarded byte-for-byte; a rebuilt line uses single SPs. Rejected: refusing such lines (it would stop reproducing what a lenient upstream executes) and recording them only (Safety / scope would judge a different request than the upstream runs). Not changed: the transparent listener's routing and the direct listener's detector.
- [x] Listener h2c with prior knowledge — **accepted 2026-12-31 (USK-1536)**, design in §3.4.2 "Listener h2c". A connection that opens with the HTTP/2 preface is pinned to the first stream's `:authority` (else `host`) and relayed over h2c; later streams keep their `:authority` and go to the same upstream; a non-`http` `:scheme` stream is refused with REFUSED_STREAM and recorded `h2c_scheme_not_relayable`. The connection-level scope / `LiveConns` / rate-limit gate before the dial and its gate-shaped refusal record (`via` `h2c-forward`) followed in USK-1537. Deferred: recording an unpinnable first stream, `Upgrade: h2c`. Transparent-mode h2c followed in USK-1539 (§3.4.2 "Transparent h2c").

### 11.1 Macro hook `__response_*` key matrix per protocol

The `pre_macro` / `post_macro` hooks on the typed fuzz tools (`fuzz_http` / `fuzz_ws` / `fuzz_grpc` / `fuzz_raw`) inject a per-protocol set of reserved keys into the per-iteration KV Store so `post_macro` templates can reference the response. Each protocol's surface differs because the wire reality differs — raw has no L7 status, WS has framed message events instead of headers, gRPC has trailers in addition to headers, and HTTP has the canonical status / headers / body triplet. This is consistent with the MITM principle "do not invent hypothetical surface" (CLAUDE.md §MITM Implementation Principles #6).

| Protocol | `__response_status` | `__response_body` | `__response_headers__<lower(name)>__` | `__response_chunks` | `__response_truncated` |
| -------- | ------------------- | ----------------- | -------------------------------------- | ------------------- | ----------------------- |
| http     | YES (3-digit status, base-10 decimal string) | YES (64 KiB cap) | YES (≤ 256 entries × 8 KiB) | n/a | n/a |
| ws       | TBD pending USK-984 acceptance | TBD pending USK-984 | n/a (WS has no headers post-handshake) | TBD pending USK-984 | TBD pending USK-984 |
| grpc     | TBD pending USK-985 acceptance | TBD pending USK-985 | TBD pending USK-985 (trailers as well) | TBD pending USK-985 | TBD pending USK-985 |
| raw      | **NO** (raw has no L7 status) | YES (64 KiB cap) | n/a (raw has no headers) | YES (receive-loop envelope count, decimal string) | YES (`"true"` / `"false"` — set when the receive loop hit the 16 MiB cap) |

Implementation references:
- HTTP: `internal/mcp/hooks.go:injectResponseVars` (status + body + headers).
- Raw: `internal/mcp/hooks.go:injectRawResponseVars` (body + chunks + truncated). USK-986.
- The shared `MacroConfig` validator (`internal/mcp/fuzz_macro_common.go:ValidateMacroConfig`) stays protocol-neutral; protocol-specific rejects (e.g. `fuzz_raw` rejecting `run_interval="on_status"`) live in the per-protocol input validator (`internal/mcp/fuzz_raw_helpers.go:validateFuzzRawMacroConfig`).

`run_interval` cross-protocol compatibility:
- `on_status`: HTTP yes, raw NO (rejected at validation — no status concept).
- `on_match`: regex against `__response_body` — applicable to every protocol that surfaces body bytes.
- `every_n`, `once`, `on_error`: protocol-neutral (per-iteration cadence is a loop knob, not a wire knob).

---

## Appendix A: Naming Decisions

- `Envelope` over `Message` — the outer container is an envelope wrapping a typed message. The payload type is called `Message` and is the inner interface.
- `Layer` over `Stage` — matches the networking literature.
- `Channel` over `Stream` or `Codec` — "Codec" carried the conflation we're trying to remove; "Stream" collides with existing `flow.Stream` terminology.
- `ConnectionStack` over `LayerStack` — emphasizes the per-connection lifetime.
- `HTTPMessage` over `HTTPExchange` — "Exchange" is vestigial from the old model.

## Appendix B: Glossary

| Term | Meaning |
|------|---------|
| Envelope | Protocol-agnostic outer container with identity, raw bytes, typed Message |
| Message | Protocol-specific structured payload (interface + implementations) |
| Layer | Connection-level component that yields Channels |
| Channel | Pipeline input/output unit; one Channel drives one RunSession |
| ConnectionStack | Mutable layer stack per client connection, owned by the Connector |
| Byte-stream layer | TCP, TLS — transforms `net.Conn` to `net.Conn` |
| Message-stream layer | HTTP/1, HTTP/2, WS, gRPC, SSE — produces Channels |
| Envelope-only Step | Pipeline Step that uses only `Envelope` fields (protocol-agnostic) |
| Message-typed Step | Pipeline Step that type-switches on `env.Message` |
| Variant snapshot | Clone of Envelope taken at Pipeline.Run entry, used to detect modifications |
