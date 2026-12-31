# Writing plugins

This guide covers how to write a `pluginv2` Starlark plugin: how to register hooks, the hook function signature, the mutation API for `msg`, and the sandbox modules available to your script.

## Starlark basics

Starlark is a subset of Python designed for configuration and extension. Key differences from Python:

- No `import` statement — use the predeclared modules (`action`, `config`, `crypto`, `state`, `store`).
- No classes; only functions and primitive types (string, bytes, int, float, bool, list, tuple, dict, `None`).
- `print()` writes an Info-level entry to the proxy log (see [print() for logging](#print-for-logging)).
- No file I/O, network access, or system calls.
- Module-level values are frozen after script load. Use `state` for mutable state across hook calls.

## Anatomy of a plugin

A plugin is a `.star` file. Its top-level body runs once at proxy boot to register hooks; the registered functions then fire on each matching wire event.

```python
def stamp_auth(msg, ctx):
    msg["headers"].append("X-Auth", config["api_key"])
    return None  # CONTINUE

register_hook("http", "on_request", stamp_auth, phase="post_pipeline")
```

The `register_hook` builtin and the predeclared modules are bound to the script's global scope.

## `register_hook(protocol, event, fn, phase="pre_pipeline")`

Subscribe `fn` to fire on `(protocol, event)` at the given phase.

| Argument   | Type     | Description                                                              |
|------------|----------|--------------------------------------------------------------------------|
| `protocol` | string   | One of `http`, `ws`, `grpc`, `grpc-web`, `sse`, `raw`, `tls`, `connection`, `socks5`. |
| `event`    | string   | Protocol-specific event name (see [Hook reference](plugin-hooks.md)).  |
| `fn`       | callable | Starlark function with signature `fn(msg, ctx)`.                          |
| `phase`    | string   | `"pre_pipeline"` (default) or `"post_pipeline"`. Omit for lifecycle events. |

Returns `None`. Errors are raised at script load time:

- Unknown protocol or event → load fails with `not in RFC §9.3 hook surface`.
- Invalid `phase` value → load fails with `must be "pre_pipeline" or "post_pipeline"`.
- Passing `phase=` to a lifecycle event (`ws.on_close`, `grpc.on_end`, `grpc-web.on_end`, `tls.on_handshake`, `connection.*`, `socks5.on_connect`) → load fails with `this event is lifecycle/observation-only; do not pass phase=`.
- `fn` not callable → load fails.

If a plugin's top-level body raises after some `register_hook` calls have already been made, none of the staged hooks are committed — the partial registration is discarded and the plugin is treated as failed-to-load. What happens next depends on the plugin's `on_error` setting (see [Errors and debugging](#errors-and-debugging)).

## Hook function signature

Every hook receives two positional arguments:

```python
def my_hook(msg, ctx):
    # ... inspect / mutate msg ...
    return None

register_hook("http", "on_request", my_hook)
```

| Argument | Type   | Description                                                          |
|----------|--------|----------------------------------------------------------------------|
| `msg`    | dict-like | The protocol-specific message. Snake-case keys, plus a writable `raw` key. See [Data map reference](plugin-data.md). |
| `ctx`    | object | Per-call metadata (`client_addr`, `tls`, `transaction_state`, `stream_state`). |

### Return values

The dispatcher interprets the return value as follows:

| Return                     | Effect                                                       |
|----------------------------|--------------------------------------------------------------|
| `None`                     | CONTINUE with whatever in-place mutations were applied to `msg`. |
| `action.CONTINUE`          | Same as `None`.                                              |
| `action.DROP`              | Drop the envelope or connection (only valid where the surface allows DROP). |
| `action.RESPOND(...)`      | Synthesize an HTTP response and short-circuit the upstream call. |
| `action.RESPOND_GRPC(...)` | Synthesize a gRPC end and short-circuit the upstream call.   |
| Anything else              | Logged as a warning; treated as CONTINUE and counted as `invalid_return`. |

In-place mutations to `msg` are committed when the hook returns `None` / `action.CONTINUE` (per RFC §9.3 D2 — "no silent drop"). Even if a hook raises, mutations applied before the error are kept and the hook is treated as CONTINUE.

A return of `action.DROP` or `action.RESPOND(...)` from an event whose surface forbids it is logged and demoted to CONTINUE. See [Hook reference](plugin-hooks.md) for the per-event action permissions.

Every outcome the engine refuses or cannot evaluate and therefore treats as CONTINUE — a raised error, a timeout, an invalid return value, a refused mutation or action, a message the hook could not be handed — is counted per plugin and shown by the `plugin_introspect` MCP tool. See [plugin_introspect](plugin_introspect.md) for the list of kinds.

## Mutating `msg`

The `msg` argument behaves like a dict over snake-case fields plus a magic `"raw"` key.

### Scalar fields

Reassign with item assignment:

<!-- plugin-example: hook-body http on_request -->
```python
msg["method"] = "POST"
msg["path"] = "/v2" + msg["path"]
```

Unknown keys (typos like `msg["headerz"]`) and read-only fields (`anomalies`, denormalized `service`/`method` on `grpc.on_data`) raise an error at the assignment, which ends the hook as a runtime error (`hook_error`) — never silently dropped. A known field assigned a value of the wrong type (for example `msg["status"] = "200"`) is detected after the hook returns: the engine then discards **all** of that call's edits, forwards the message unchanged, and counts `invalid_mutation`.

Reading an unknown key with `msg["x"]` raises an error, as for a dict.

### Headers and trailers

Header- and trailer-typed fields (HTTP `headers`/`trailers`, gRPC `metadata`) are exposed as a `headers` value: an order-preserved, case-preserved sequence of `(name, value)` 2-tuples. Iteration and indexing yield 2-tuples; mutation goes through four methods:

| Method                              | Behavior                                                                |
|-------------------------------------|-------------------------------------------------------------------------|
| `headers.append(name, value)`       | Append a new entry. Wire case is preserved verbatim.                     |
| `headers.replace_at(i, name, value)`| Replace the entry at index `i`. Out-of-range raises.                     |
| `headers.delete_first(name)`        | Remove the first ASCII-case-insensitive match. Returns `True`/`False`.  |
| `headers.get_first(name)`           | Read the first ASCII-case-insensitive match. Returns the value or `None`. |

Plus `name in headers` for ASCII-case-insensitive membership.

<!-- plugin-example: hook-body http on_request -->
```python
msg["headers"].append("X-Auth", config["api_key"])
msg["headers"].delete_first("Cookie")
auth = msg["headers"].get_first("authorization")
```

`sort`, `dedup`, `extend`, `clear`, `remove`, `pop`, `insert` are deliberately not exposed — silently normalizing header order or duplicates would violate the wire-fidelity contract. A header field cannot be replaced wholesale either: assigning a list of tuples (`msg["headers"] = [...]`) raises `expected headers, got list`. Edit entries in place with `replace_at`, `delete_first`, and `append`.

### `msg["raw"]`: byte injection

`msg["raw"]` reads as the original wire-observed bytes (`bytes`). Assigning to it injects raw wire bytes for the outgoing envelope:

<!-- plugin-example: hook-body http on_request -->
```python
msg["raw"] = b"GET / HTTP/1.1\r\nHost: x\r\n\r\nGET /admin HTTP/1.1\r\nHost: y\r\n\r\n"
```

This is the lever for HTTP request smuggling, malformed-frame injection, and other tests where the structured `msg` view cannot represent what you want on the wire. Per RFC §9.3 D4, when both `msg["raw"]` and message fields are mutated, **raw wins** — the raw bytes ship verbatim and the structured mutations are recorded only in the variant snapshot. The raw write is capped at 16 MiB; on `raw.on_chunk` the written chunk is capped at 1 MiB (a larger one is refused as `chunk_too_large` and the original chunk is forwarded).

Raw writes ship verbatim on HTTP/1.x messages, WebSocket frames, gRPC data messages, gRPC-Web data messages, SSE events, and raw TCP chunks. They cannot be written verbatim on HTTP/2 HTTP messages or on gRPC / gRPC-Web start messages: there the raw write is ignored with a log warning (the first time per hook, then at Debug level), the structured edits of the same call still apply, and you edit `msg["headers"]` / `msg["body"]` / `msg["metadata"]` instead.

`msg["raw"]` only accepts `bytes`; assigning a string or any other type raises.

## The `ctx` argument

`ctx` exposes per-invocation metadata and the two scoped state dicts.

| Attribute               | Type                  | Description                                                                  |
|-------------------------|-----------------------|------------------------------------------------------------------------------|
| `ctx.client_addr`       | string or `None`      | Client IP (no port). `None` for events with no client connection.            |
| `ctx.tls`               | dict (frozen) or `None` | TLS snapshot: `sni`, `alpn`, `version_name`, `cipher_name`, `peer_cert_subject`, `client_fingerprint`, `ja3`, `ja4`. `ja3` / `ja4` are the client ClientHello fingerprints (MITM only; `client_fingerprint` mirrors `ja4`). `None` when no TLS layer is in the stack. |
| `ctx.transaction_state` | scoped dict           | Per-message (HTTP) or per-channel (streaming) KV.                            |
| `ctx.stream_state`      | scoped dict           | Per-stream KV (`(ConnID, StreamID)`).                                        |

On the `connection.*`, `socks5.on_connect`, and `tls.on_handshake` lifecycle events `ctx.client_addr` and `ctx.tls` are `None` (read the values from `msg`), and the two scoped dicts are inert: `get` returns `None` and `set` is ignored.

### Scoped state API

Both `ctx.transaction_state` and `ctx.stream_state` expose:

| Method     | Description                                                       |
|------------|-------------------------------------------------------------------|
| `.get(key)`    | Returns the value or `None`.                                  |
| `.set(key, v)` | Sets the key. Only primitive values: string, bytes, int, float, bool. |
| `.delete(key)` | Removes the key. No-op if absent.                             |
| `.keys()`      | Returns a list of current keys.                               |
| `.clear()`     | Empties this scope.                                           |

Limits per scope: 10,000 keys, 1 MiB per string/bytes value.

The scopes are keyed by the wire identity, not by plugin: every plugin that hooks the same message or stream sees the same scope, so prefix your keys with the plugin name if several plugins use them.

The two scopes have different lifetimes and are managed by the producing Layer:

- **transaction_state** — for HTTP, scoped to one message: the request and its response are different messages, so they do **not** share it; a `pre_pipeline` and a `post_pipeline` hook on the same message do. For streaming protocols (WS, SSE, gRPC, raw), the dict spans the channel's lifetime so an `on_start` hook can stash a value an `on_data` hook reads many frames later.
- **stream_state** — keyed on `(ConnID, StreamID)` regardless of protocol. An HTTP request and its response belong to the same stream, so use `stream_state` to pass a value from an `on_request` hook to an `on_response` hook (see [plugin-examples](plugin-examples.md)).

The Layer releases each scope at terminal-state transitions (channel close, RST_STREAM, peer GOAWAY, etc.). After release, captured references read as empty and writes are silently dropped — a stale capture cannot resurrect a freed scope.

## Sandbox modules

These modules are predeclared in every script.

### `action`

Action sentinels and response builders.

| Member                                 | Description                                                       |
|----------------------------------------|-------------------------------------------------------------------|
| `action.CONTINUE`                      | Sentinel return value for "continue with mutations applied".      |
| `action.DROP`                          | Sentinel return value for "drop this envelope" (where surface allows). |
| `action.RESPOND(status, headers, body)` | Builds an HTTP synthesized response. See below.                   |
| `action.RESPOND_GRPC(status, message, trailers)` | Builds a gRPC synthesized end. See below.                         |

#### `action.RESPOND(status_code, headers=[], body=b"")`

Returns a respond value. When the dispatcher sees this, it short-circuits the upstream call and synthesizes the response envelope.

- `status_code`: int in `[100, 999]`.
- `headers`: sequence of `(name, value)` 2-tuples. May be omitted.
- `body`: `bytes` or `string`. May be omitted (empty body).

Valid for `http.on_request`, `http.on_response`, and `ws.on_upgrade`. On a request, the synthesized response is recorded as its own receive flow marked `synthetic`; on a response (`http.on_response`, or `ws.on_upgrade` on the `101`), it replaces the upstream response and both the original and the modified variant are recorded. A `RESPOND` on an informational response (`1xx` other than `101`) is refused as `respond_on_informational` — respond on the final response instead, where the same hook fires again. Other events refuse it; the refusal is logged and the hook is treated as CONTINUE.

<!-- plugin-example: hook-body http on_request -->
```python
return action.RESPOND(401, [("WWW-Authenticate", "Bearer")], b"unauthorized")
```

#### `action.RESPOND_GRPC(status, message="", trailers=[])`

Returns a respond value carrying a gRPC end status. Use for `grpc.on_start` / `grpc-web.on_start`; returning `action.RESPOND(...)` there, or `action.RESPOND_GRPC(...)` on an HTTP event, is refused as `respond_shape_mismatch`.

- `status`: uint32 grpc-status code (e.g. `7` PERMISSION_DENIED, `16` UNAUTHENTICATED).
- `message`: optional `grpc-message` text.
- `trailers`: optional sequence of `(name, value)` 2-tuples.

<!-- plugin-example: hook-body grpc on_start -->
```python
return action.RESPOND_GRPC(7, "denied", [("x-deny-reason", "policy")])
```

A `DROP` and a short-circuiting `RESPOND` are both attributed to the plugin: the stream's tags carry the plugin name, the hook (`protocol.event`) and the phase. Only a `DROP` is recorded as blocked (`blocked_by: plugin`); a `RESPOND` is an answer, not a block, and has no `blocked_by`.

### `config`

Frozen dict containing the plugin's `vars` (see [Configuration](plugins.md#configuration)). Read-only. String values arrive as Starlark strings; pass `bytes(config["key"])` where a `crypto` function wants bytes.

<!-- plugin-example: hook-body http on_request -->
```python
api_key = config["api_key"]
```

### `state`

Per-plugin volatile in-memory KV. Lives for the proxy process; lost on restart. Isolated per plugin.

| Member            | Description                                                |
|-------------------|------------------------------------------------------------|
| `state.get(key)`  | Returns the value or `None`.                               |
| `state.set(key, v)` | Sets the key. Primitives only: string, bytes, int, float, bool. |
| `state.delete(key)` | Removes the key.                                         |
| `state.keys()`    | Returns a list of current keys.                            |
| `state.clear()`   | Removes all keys.                                          |

Limits: 10,000 keys, 1 MiB per string/bytes value.

### `store`

Per-plugin persistent KV, stored in the proxy's SQLite database alongside the flows. Same API as `state` but values survive process restarts. Only string and bytes values are accepted. Limits: 10,000 keys per plugin, 1 MiB per value. Entries are keyed by the plugin's `name`, so keep `name` stable to keep its data.

### `crypto`

Wraps Go's standard library hash, HMAC, AES, and encoding helpers. Hash and HMAC functions accept `bytes` (the HMAC key included) and return `bytes`; passing a string raises.

| Family   | Functions                                                                |
|----------|--------------------------------------------------------------------------|
| Hash     | `crypto.md5(data)`, `crypto.sha1(data)`, `crypto.sha256(data)`, `crypto.sha512(data)` |
| HMAC     | `crypto.hmac_md5(key, data)`, `crypto.hmac_sha1(key, data)`, `crypto.hmac_sha256(key, data)`, `crypto.hmac_sha512(key, data)` |
| AES-CBC  | `crypto.aes_encrypt_cbc(key, iv, plaintext)`, `crypto.aes_decrypt_cbc(key, iv, ciphertext)` — PKCS#7 padding, 16-byte `iv` |
| AES-GCM  | `crypto.aes_encrypt_gcm(key, nonce, plaintext, aad)`, `crypto.aes_decrypt_gcm(key, nonce, ciphertext, aad)` — 12-byte `nonce` |
| Encoding | `crypto.hex_encode`, `crypto.base64_encode`, `crypto.base64url_encode` take `bytes` and return a string; `crypto.hex_decode`, `crypto.base64_decode`, `crypto.base64url_decode` take a string and return `bytes`. `base64url` is unpadded. |

AES keys are 16, 24, or 32 bytes (AES-128/192/256).

## Resend and fuzz semantics

Per RFC §9.3 Decision item 1: when a request is replayed via the `resend_*` MCP tools or generated via `fuzz_*`, **only `phase="post_pipeline"` hooks fire** — on the request that is sent and on the response that comes back. `pre_pipeline` hooks run only on traffic received from the wire.

The practical implication: a signing or auth-stamping plugin that needs to run on every request — normal traffic, resend, fuzz — should register a single `phase="post_pipeline"` hook. No special-case routing is required.

```python
def sign(msg, ctx):
    body = msg["body"]
    sig = crypto.hex_encode(crypto.hmac_sha256(bytes(config["secret"]), body))
    msg["headers"].append("X-Signature", sig)

register_hook("http", "on_request", sign, phase="post_pipeline")
```

## Errors and debugging

### `on_error`: load failures only

`on_error` decides what happens when a plugin **fails to load** at boot (a syntax error, a raising top-level body, an invalid `register_hook` call, an unreadable file):

| Value              | Behavior when the plugin fails to load                        |
|--------------------|----------------------------------------------------------------|
| `"skip"` (default) | Log a warning and start the proxy without that plugin.        |
| `"abort"`          | Proxy start fails with `load pluginv2 plugins: ...`.          |

Use `"abort"` while developing so a broken script is reported at once. A config error — an invalid `on_error` value, an empty `path`, or the removed `protocol` / `hooks` fields — fails boot regardless of `on_error`.

`on_error` does not affect hooks at runtime. A hook that raises, times out, or returns something the engine refuses always fails open: the message continues as CONTINUE (with mutations applied before an error kept), the next hook in the chain still runs, a warning is logged, and the outcome is counted in `plugin_introspect`.

### Step budget and timeouts

Each hook call runs under the plugin's `max_steps` budget (default 1,000,000 Starlark steps); exceeding it ends the call as a runtime error. The `connection.*` and `socks5.on_connect` lifecycle hooks additionally run under a 5-second deadline; a hook that overruns it is counted as `hook_timeout` and treated as CONTINUE — on `connection.on_connect` / `socks5.on_connect` the connection is then let through.

### print() for logging

`print()` in Starlark emits an Info-level log entry with the `plugin`, `hook`, and `message` fields (at load time, `plugin` and `message` only):

```python
def trace(msg, ctx):
    print("method=%s path=%s" % (msg["method"], msg["path"]))

register_hook("http", "on_request", trace)
```

### `plugin_introspect`

The `plugin_introspect` MCP tool surfaces every loaded plugin, its `(protocol, event, phase)` registrations, and its fail-open counts. Use it to confirm that your `register_hook()` calls landed as expected and that your hooks are not failing open. See [plugin_introspect](plugin_introspect.md).

## Related pages

- [plugin-hooks](plugin-hooks.md) — The 17-entry surface table.
- [plugin-data](plugin-data.md) — Per-protocol `msg` dict shape.
- [plugin-examples](plugin-examples.md) — Ready-to-use plugin samples.
