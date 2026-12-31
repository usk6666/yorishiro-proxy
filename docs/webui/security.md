# Security

The Security page ("Target scope, rate limits, and diagnostic budget management.") manages target scope rules, rate limits, diagnostic budgets, and shows the safety filter rules. Policy-level configuration is read-only; agent-level controls are editable.

![Security](images/webui_security.png)

## Enforcement Mode

At the top of the page, the Enforcement Mode card displays the mode for each security layer:

- **Effective Mode** -- The combined mode that applies to all requests
- **Policy Layer** -- Mode derived from the policy rules (enforcing if any rules are defined, open otherwise)
- **Agent Layer** -- Mode derived from agent-managed rules

Each mode displays as a badge: **enforcing** (yellow) or **open** (default).

## Target scope

Target scope uses a two-layer model to control which hosts the proxy can interact with. See [security](../help/security.md#two-layer-architecture) for how the layers combine.

### Policy Layer

The Policy Layer section shows the rules the operator set at startup, from `-target-policy-file` or the config file's `target_scope_policy` section. These rules are **read-only** and marked with an "Immutable" badge.

The section displays two lists, **Allow Rules** and **Deny Rules** ("No allow rules" / "No deny rules" when empty). Each rule shows the hostname pattern and, when set, its ports, path prefix and schemes.

### Agent Layer

The Agent Layer section shows the rules managed through the MCP `security` tool, which you can add or remove at runtime. The **Allow Rules** and **Deny Rules** lists each have an **Add** button.

#### Adding a rule

Click **Add** to open the "Add Allow Rule" or "Add Deny Rule" form:

- **Hostname** (required) -- The target hostname pattern (e.g., `example.com` or `*.example.com`)
- **Ports** -- Optional comma-separated ports (e.g., `443, 8080`), each 1-65535
- **Path Prefix** -- Optional URL path prefix (e.g., `/api/`)
- **Schemes** -- Optional `http` / `https` checkboxes

Click **Add** to save the rule or **Cancel** to close the form.

#### Removing a rule

Each rule in the Agent Layer lists has a **Remove** button. Clicking it deletes the rule immediately, without a confirmation.

## URL Test

The URL Test section checks whether a URL would be allowed or denied by the current scope rules. Enter a full URL in **Test URL** (e.g., `https://example.com/api/v1/resource`) and click **Test** or press Enter.

The result shows:

- **Allowed** or **Denied** -- Color-coded badge (green for allowed, red for denied), followed by a badge naming the layer that decided
- **Reason** -- Explanation of why the URL was allowed or denied
- **Tested Target** -- The parsed URL components (scheme, hostname, port, path)
- **Matched Rule** -- The specific rule that matched, if any

## Safety Filter

The Safety Filter section displays the input and output filter rules defined in the configuration. These rules are **read-only** ("Input and output filter rules defined in the configuration file. Read-only.").

The header shows:

- **Enabled** / **Disabled** badge indicating whether the filter is active
- **Immutable** badge when the filter cannot be modified at runtime

The two filters run at different layers and serve different purposes. Each list carries a short description that spells this out, and a badge with its rule count. An empty list shows "No rules configured". Each rule shows its name, pattern, targets, action and category.

### Input Filter Rules

The Input Filter blocks Send-direction payloads on the live wire before they reach the upstream server. Recommended presets: `destructive-sql`, `destructive-os-command`.

### Output Filter Rules

The Output Filter masks sensitive bytes only when an MCP tool returns a recorded flow to the AI agent. The wire copy delivered to the DB, browser, and next hop is never modified. Recommended presets: `credit-card`, `japan-my-number`. Output rules additionally show their replacement text.

See [security](../help/security.md#safetyfilter-input-filter) for configuring both filters.

## Rate Limits

The Rate Limits section shows three cards, each with **Global RPS** (maximum requests per second across all targets) and **Per-Host RPS** (maximum requests per second to any single host):

- **Effective** ("Active" badge) -- The combined limits that currently apply
- **Policy Layer** ("Immutable" badge) -- Limits from the configuration file
- **Agent Layer** -- Limits you can adjust at runtime

Click **Edit** on the Agent Layer card to change its values; `0` means no limit (the fields show the placeholder "0 (no limit)"). The form prefills the current agent values as-is, so an explicit `0` (unlimited) is shown as `0` rather than an empty field and survives **Cancel**. Click **Save** to apply or **Cancel** to discard changes.

## Diagnostic Budget

The Diagnostic Budget section manages request and time limits for diagnostic sessions. It polls every 5 seconds.

### Current Usage

Shows real-time usage, with a "Stopped" badge once the budget has stopped the proxy:

- **Requests** -- Current request count with progress bar (when a max is set). The progress bar changes color at 70% (warning) and 90% (danger)
- **Duration Limit** -- Maximum session duration
- **Stop Reason** -- Displayed when the proxy was stopped because the budget ran out

### Effective, Policy Layer and Agent Layer

As with rate limits, the **Effective** card ("Active") shows the combined limits, the **Policy Layer** card ("Immutable") the limits from the configuration file, and the **Agent Layer** card the editable overrides. Each shows **Max Requests** and **Max Duration**.

Click **Edit** on the Agent Layer card to modify:

- **Max Total Requests** -- Maximum number of requests allowed (whole number); `0` means no limit and is prefilled as `0`
- **Max Duration** -- Maximum session duration in Go duration format (e.g., `30m`, `1h`, `1h30m`)

Click **Save** to apply or **Cancel** to discard changes.

## Related pages

- [security tool](../help/security.md) -- target scope, SafetyFilter, rate limits and budgets, and the MCP tool reference
