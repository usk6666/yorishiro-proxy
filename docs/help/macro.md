# macro

Define and execute macro workflows for multi-step security testing.

## Parameters

### action (string, required)
The action to execute. One of: `define_macro`, `run_macro`, `delete_macro`.

### params (object, required)
Action-specific parameters (see below).

## Actions

### define_macro
Save a macro definition (upsert) with steps, extraction rules, and guards. If a macro with the same name exists, it is updated.

**Parameters:**
- **name** (string, required): Unique macro identifier.
- **description** (string, optional): Human-readable description.
- **steps** (array, required): Ordered list of macro steps. Each step:
  - **id** (string, required): Unique step identifier within the macro.
  - **flow_id** (string, required): Recorded flow to use as a template.
  - **override_method** (string, optional): Override HTTP method. Supports `§variable§` templates (see "Variable substitution syntax" below).
  - **override_url** (string, optional): Override request URL. Supports `§variable§` templates (see "Variable substitution syntax" below).
  - **override_headers** (object, optional): Header overrides as key-value pairs. Supports `§variable§` templates in values.
  - **override_body** (string, optional): Override request body. Supports `§variable§` templates.
  - **on_error** (string, optional): Error handling: `"abort"` (default), `"skip"`, or `"retry"`.
  - **retry_count** (integer, optional): Retry count when on_error is "retry" (default: 3).
  - **retry_delay_ms** (integer, optional): Delay between retries in ms (default: 1000).
  - **timeout_ms** (integer, optional): Step timeout in ms (default: 60000).
  - **extract** (array, optional): Value extraction rules. Each rule: `name`, `from` ("request"/"response"), `source` ("header"/"body"/"body_json"/"status"/"url"), `header_name`, `regex`, `group`, `json_path`, `default`, `required`.
  - **when** (object, optional): Step guard condition: `step`, `status_code`, `status_code_range`, `header_match`, `body_match`, `extracted_var`, `negate`.
- **initial_vars** (object, optional): Pre-populated KV Store entries.
- **macro_timeout_ms** (integer, optional): Overall macro timeout in ms (default: 300000).

Returns: name, step_count, created (true if new, false if updated), and `warnings[]` — non-fatal template diagnostics from the static check (see "Unknown §variable§ names" below). The macro is always saved; a warning is never an error.

### run_macro
Execute a stored macro for testing. The macro is loaded from DB and run with the macro engine.

**Parameters:**
- **name** (string, required): Name of the macro to run.
- **vars** (object, optional): Runtime variable overrides for the KV Store.

Returns: macro_name, status ("completed"/"error"/"timeout"), steps_executed, kv_store, step_results[], error. `kv_store` values (not keys) are masked by SafetyFilter Output Filter `body`-target rules when active, whatever `source` the value was extracted from — `header` / `headers`-target rules are not applied, so a value extracted with `source: "header"` (e.g. a `Set-Cookie` token) is masked only if a `body`-target rule matches it. Only the returned copy is masked, and later steps of the run receive the original values; a masked value cannot be carried into the next call's `vars` / `initial_vars`, so extract it again inside the macro instead. Each step_results entry includes `id`, `status` ("completed"/"warning"/"skipped"/"error"), `status_code`, `duration_ms`, `error`, and `warnings[]` (populated when a template detector matches — either a foreign syntax that was not substituted, or a `§name§` the KV Store could not resolve; see "Variable substitution syntax" below).

**Security limits per step**: every macro step that is sent — from `run_macro` and from a fuzz `pre_macro` / `post_macro` hook alike — is checked after `§variable§` expansion, in this order: `target_scope`, SafetyFilter Input Filter, rate limit, diagnostic budget. A step refused by `target_scope` or the SafetyFilter consumes no rate-limit token and no budget count. The rate limit is a wait, not a refusal: the step waits for a token from the global bucket and the per-host bucket of its expanded URL's host, and that wait counts against the step's `timeout_ms` — if it would outlast it, the step fails with a `rate limit` error and its `on_error` policy applies. Each sent step counts as one request toward the budget; once the budget is exhausted the step fails with `request blocked: budget exhausted`. A fuzz variant and the hook macro steps around it are counted separately (one token / one budget count each), never twice. A refused step is reported only in its `step_results[].error` (budget usage is also visible through `security` `get_budget`). By design it is not recorded as a flow or as a `blocked_by` audit Stream, unlike a refused `resend_*` / `fuzz_*` request, so `query` `filter.blocked_by` does not list macro-step refusals.

### delete_macro
Remove a stored macro definition.

**Parameters:**
- **name** (string, required): Name of the macro to delete.

Returns: name, deleted.

## Usage Examples

### Define a macro
```json
// macro
{
  "action": "define_macro",
  "params": {
    "name": "auth-flow",
    "description": "Login and get CSRF token",
    "steps": [
      {
        "id": "login",
        "flow_id": "recorded-login-flow",
        "override_body": "username=admin&password=§password§",
        "extract": [
          {
            "name": "session_cookie",
            "from": "response",
            "source": "header",
            "header_name": "Set-Cookie",
            "regex": "PHPSESSID=([^;]+)",
            "group": 1
          }
        ]
      },
      {
        "id": "get-csrf",
        "flow_id": "recorded-csrf-flow",
        "override_headers": {"Cookie": "PHPSESSID=§session_cookie§"},
        "extract": [
          {
            "name": "csrf_token",
            "from": "response",
            "source": "body",
            "regex": "name=\"csrf\" value=\"([^\"]+)\"",
            "group": 1
          }
        ]
      }
    ],
    "initial_vars": {"password": "admin123"}
  }
}
```

### Run a macro
```json
// macro
{
  "action": "run_macro",
  "params": {
    "name": "auth-flow",
    "vars": {"password": "override-password"}
  }
}
```

### Delete a macro
```json
// macro
{
  "action": "delete_macro",
  "params": {"name": "auth-flow"}
}
```

## Variable substitution syntax

The **only** supported template syntax is `§name§` (U+00A7 section sign on both
sides). Variable references using the supported syntax are replaced from the KV
Store before the request is sent. Unknown variables are left literally as
`§name§` on the wire — but no longer silently: both `define_macro` and
`run_macro` report them in `warnings[]` (see "Unknown §variable§ names" below).

```text
override_method:  "§http_verb§"
override_headers: {"Cookie": "PHPSESSID=§session_cookie§"}
override_body:    "user=admin&token=§csrf_token§"
override_url:     "https://api.example.com/users/§user_id§"
```

These four `override_*` fields are the **only** template expansion sites. In
`override_headers` only the values are expanded; header names are copied
verbatim. Fields under `extract` and `when` are never expanded.

An `override_headers` key replaces the recorded flow's header only when it
matches the recorded name **case-sensitively**. HTTP/2 flows record lowercase
header names (RFC 9113), so on an h2-recorded flow use `cookie`, not `Cookie` —
otherwise the override is added alongside the recorded header instead of
replacing it.

### Encoder chain

A template expression may pipe the value through one or more encoders:
`§name | encoder1 | encoder2§`. Available encoders: `url_encode`, `base64`,
`base64_decode`, `hex`, `html_encode`, `lower`, `upper`, `md5`, `sha256`. An
unknown encoder name (or an empty variable/encoder name) fails the step, unlike
an unknown *variable*, which is left literal.

```text
override_url:  "https://example.com/?q=§payload | url_encode§"
override_body: "auth=§credentials | base64§"
```

### Foreign syntaxes are NOT substituted

Common templating syntaxes from other ecosystems are **not** recognised:

- `{{name}}` (Handlebars / Mustache / Vue / Angular)
- `${name}` (JSP / shell / JavaScript template literals)
- `%name%` (Windows batch / older config files)

If you write `override_headers: {"X-Session": "{{session_uuid}}"}`, the literal
string `{{session_uuid}}` is sent on the wire — the substitution engine treats
those characters as ordinary content. To avoid silent footguns, every step
result is scanned after substitution and any residual `{{name}}` / `${name}` /
`%name%` token with an identifier-shaped interior produces a non-fatal
warning:

- `StepResult.Status` is set to `"warning"` (instead of `"completed"`).
- `StepResult.Warnings` lists the locations and matched patterns
  (`url: ...`, `header:X-Session: ...`, `body: ...`), each rendered with the
  supported rewrite, e.g.
  `header:X-Session: {{session}} → §session§ — not expanded; ...`.
- A structured `slog.Warn` entry is emitted with `macro`, `step`, and detail.

The macro continues to run; the warning is observational only. To suppress the
warning, switch to the supported `§name§` syntax.

### False positives

The detector requires the interior to look like a valid identifier
(`[A-Za-z_][A-Za-z0-9_]{0,63}`) so URL percent-encoding (`%20`), CSS
interpolations such as `{{ foo.bar }}`, and arithmetic-style expressions
(`${1+2}`) do **not** trigger the warning. However, payloads that legitimately
ship literal `{{name}}` / `${name}` / `%name%` content (e.g. Liquid template
uploads, Postgres `pg_format` strings, shell heredocs containing `${VAR}`) WILL
trigger a warning. This is the documented tradeoff — surfacing a spurious
warning is preferred over silently shipping an unresolved variable on the wire.

The 64 KiB window bounds **this** scan only — the foreign-syntax check, which
is regex-based, so its CPU cost has to be capped. In `run_macro` the cap
applies to the body (URL and header values are scanned in full); in
`define_macro`'s static check every scanned `override_*` field is capped the
same way.

The `§name§` check described below is **not** capped: it is a regex-free
linear walk, and truncating its input would let a `§typo§` past the 64 KiB
mark reach the wire unwarned — the exact silent-send hole that check exists to
close.

### Unknown §variable§ names

Using the correct `§name§` syntax with a variable name that does not exist —
a typo such as `§sesion_cookie§` for `§session_cookie§` — also produces a
warning. The token itself is still sent on the wire verbatim (the engine never
rewrites operator-authored bytes), but it is no longer silent:

- **`define_macro`** runs a static check and returns `warnings[]`. A name is
  reported when it resolves against neither `initial_vars`, nor a **preceding**
  step's `extract[].name`, nor a reserved `__` key. Example:

  ```text
  step[get-csrf] header:Cookie: §sesion_cookie§ — not defined by initial_vars,
  a preceding step's extract, or a reserved __ key; it is sent literally on the
  wire unless run_macro supplies it via params.vars
  ```

  This is a **warning, never an error** — the macro is still saved. Supplying
  the value later through `run_macro`'s `params.vars` is a legitimate pattern,
  so ignore the warning when that is the plan. A step's own `extract` rules are
  not in scope for that same step: extraction runs after the request is sent.

- **`run_macro`** re-checks each step against the live KV Store just before the
  request goes out, and lists the variable names that *are* available:

  ```text
  header:Cookie: §sesion_cookie§ — variable not found in KV Store;
  available: csrf_token, session_cookie, __nonce
  ```

  The step's `status` becomes `"warning"` and a `slog.Warn` entry is emitted.
  The hint lists **key names only** — KV Store values may hold session tokens
  and are never echoed into a warning or a server log. Your own variable names
  are listed before reserved `__` keys, so the runtime-injected
  `__response_headers__<name>__` projection (up to 256 keys in the fuzz
  `post_macro` path) cannot crowd them out of the list. Individual names longer
  than 64 bytes are rendered truncated (`…(truncated)`); the KV Store entry
  itself is untouched and still resolves in full.

Scope and limits:

- Only the four `override_*` fields (`override_method`, `override_url`,
  `override_headers` values, `override_body`) are scanned. A `§name§` that
  appears in the **recorded base flow** is neither expanded nor warned about:
  that is recorded victim traffic, where a literal `§` is ordinary content
  (statute section numbers, SSTI probes).
- `§ name §` (inner whitespace) and `§name | base64§` (encoder chain) are both
  live lookup sites and are reported. `§unclosed`, a lone `§`, and `§§` are not
  lookup sites, so they never warn.
- A step skipped by its `when` guard is never scanned — it never reaches the
  wire.
- Unlike the foreign-syntax detector, this check has no false positives: a name
  is reported if and only if the expansion engine would have left it in place.
- Unlike the foreign-syntax detector, this check has **no 64 KiB window**: a
  `§typo§` a megabyte into `override_body` is still reported.
