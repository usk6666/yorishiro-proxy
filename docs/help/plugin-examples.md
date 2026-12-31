# Examples

Ready-to-use Starlark plugins for common scenarios. Each example is a complete script body — drop it into a `.star` file, point a `plugins[]` config entry at it, and restart the proxy.

For the syntax of `register_hook`, the `msg` mutation API, and the sandbox modules, see [Writing plugins](plugin-writing.md).

## Add an Authorization header on outbound HTTP

Stamp `Authorization` onto every outbound HTTP request, including resends and fuzz requests. Registering at `phase="post_pipeline"` makes the hook fire after Transform and on the requests the `resend_http` and `fuzz_http` MCP tools send — so the header is present whether the request came from the wire or from one of those tools.

```python
def stamp_auth(msg, ctx):
    msg["headers"].delete_first("Authorization")
    msg["headers"].append("Authorization", config["token"])
    return None  # CONTINUE

register_hook("http", "on_request", stamp_auth, phase="post_pipeline")
```

Configuration:

```json
{
  "plugins": [
    {
      "path": "plugins/add_auth_header.star",
      "vars": {
        "token": "Bearer eyJhbGciOiJIUzI1NiJ9.example"
      }
    }
  ]
}
```

`delete_first` is called before `append` so the request carries exactly one `Authorization` header, whatever the client sent.

## Filter inbound WebSocket messages by content

WebSocket message events accept `CONTINUE` only — there is no `DROP` for `ws.on_message` because mid-stream termination uses native Close frames, not an action enum. To suppress a forbidden command from reaching the upstream server, replace the payload with an empty binary frame.

```python
BLOCKED = "FORBIDDEN_COMMAND"

def filter_ws(msg, ctx):
    # Opcode 0x1 = text, 0x2 = binary.
    if msg["opcode"] != 0x1:
        return None
    if BLOCKED in str(msg["payload"]):
        # Replace the frame with an empty payload so the wire framing stays
        # well-formed but the forbidden command never reaches the server.
        msg["payload"] = b""
        print("ws filter: stripped %s" % BLOCKED)
    return None

register_hook("ws", "on_message", filter_ws, phase="pre_pipeline")
```

Configuration:

```json
{
  "plugins": [
    {"path": "plugins/ws_filter.star"}
  ]
}
```

To genuinely terminate the channel from a plugin, send a Close frame from the upstream side via your own application logic — `ws.on_message` is the wrong layer for connection-level decisions.

## Synthesize a 401 for unauthorized requests

Use `action.RESPOND` to short-circuit unauthorized requests with a synthesized 401 response. The upstream is never contacted; the client sees the synthetic envelope as if the server had returned it.

```python
def require_auth(msg, ctx):
    # Exempt the health endpoint.
    if msg["path"] == "/health":
        return None

    auth = msg["headers"].get_first("Authorization")
    if auth == None or not auth.startswith("Bearer "):
        return action.RESPOND(
            401,
            [
                ("WWW-Authenticate", "Bearer"),
                ("Content-Type", "application/json"),
            ],
            b'{"error":"unauthorized"}',
        )
    return None

register_hook("http", "on_request", require_auth, phase="pre_pipeline")
```

Configuration:

```json
{
  "plugins": [
    {"path": "plugins/require_auth.star"}
  ]
}
```

`pre_pipeline` is the right phase for access-control checks — they fire on the request as received, before Intercept and Transform rules see it. The synthesized 401 is recorded as the flow's receive message, marked `synthetic`. Treat such a check as a testing aid, not an enforcement boundary: a request whose body exceeds `plugin_max_body_size` or is streamed is not handed to the hook (see [plugin-data](plugin-data.md#body-fields)), and a hook that raises or times out lets the message continue as if it had returned `CONTINUE` (see [plugins](plugins.md)); in both cases the request reaches the upstream unchanged.

## Carry a value from the request to the response using `ctx.stream_state`

`ctx.stream_state` is keyed on the connection and the stream, so an HTTP request and its response share it. (`ctx.transaction_state` does not work here: for HTTP it is scoped to one message, and the request and the response are different messages.) Use it to stash a value on a request that a response hook then reads.

```python
def tag_request(msg, ctx):
    # Remember the request's correlation ID for its response.
    correlation = msg["headers"].get_first("X-Correlation-ID")
    if correlation == None:
        return None
    ctx.stream_state.set("tag_flow.correlation", correlation)

def tag_response(msg, ctx):
    correlation = ctx.stream_state.get("tag_flow.correlation")
    if correlation == None:
        return None
    # Mirror the correlation header onto the response so the client sees it.
    msg["headers"].delete_first("X-Correlation-ID")
    msg["headers"].append("X-Correlation-ID", correlation)
    print("flow %s tagged" % correlation)

register_hook("http", "on_request", tag_request, phase="pre_pipeline")
register_hook("http", "on_response", tag_response, phase="post_pipeline")
```

Configuration:

```json
{
  "plugins": [
    {"path": "plugins/tag_flow.star"}
  ]
}
```

The scope is shared by every plugin that hooks the same stream, so the key carries the plugin name as a prefix. The Layer releases the stream scope when the stream ends; after release, captured references read empty and writes silently drop. You don't need to clean up entries yourself.

## See also

- [plugin-writing](plugin-writing.md) — `register_hook`, mutation API, sandbox modules.
- [plugin-hooks](plugin-hooks.md) — The 17-entry surface table.
- [plugin-data](plugin-data.md) — Per-protocol `msg` dict shape.
