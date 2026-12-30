# Plugins

The Plugins page lists the Starlark plugins the proxy loaded and the hooks each one registered. It is read-only: it shows what the [`plugin_introspect`](../help/plugin_introspect.md) MCP tool returns and changes nothing.

Plugins are loaded once, at proxy start, from the `plugins` list in the config file. To add, remove or change a plugin, edit the config and restart the proxy; see [Plugin system overview](../help/plugins.md#loading-and-reloading).

## Plugin list

The page loads the list once when it opens. Click **Refresh** to load it again.

| Column | Content |
|--------|---------|
| **Name** | The plugin name (the `name` from the config, or the script file name without `.star`) |
| **Enabled** | An `enabled` or `disabled` badge |
| **Registrations** | The number of `register_hook` calls the script made |
| **Path** | The script path |

Enabled plugins are listed first, then the rest, each group sorted by name. Click a row to open that plugin's detail view.

When no plugin is loaded, the page says so instead of showing a table. When the call fails, it shows "Failed to load plugins:" followed by the error.

## Plugin detail

The detail view (`/plugins/<name>`) has **← Plugins** to return to the list, the plugin name as its title, the enabled badge, the script path and a **Refresh** button. Below that are two tables.

### Registrations

One row per `register_hook` call, with the **Protocol**, **Event** and **Phase** of the hook. A plugin that registered nothing shows "No register_hook calls recorded for this plugin."

See [Plugin system overview](../help/plugins.md#the-three-axis-hook-identity) for what the three values mean.

### Vars

The plugin's `vars` from the config, one row per **Key** and **Value**. Strings are shown as they are; numbers, booleans and other values are shown as JSON. A key listed in the plugin's `redact_keys` shows the value `<redacted>`. A plugin without `vars` shows "No PluginConfig.Vars set for this plugin."

If the name in the URL matches no loaded plugin, the view shows `Plugin "<name>" not found.` and a **Back to Plugins** button.

## Fail-open counters

The page does not show how often a plugin's hook was refused or failed and the message was forwarded unchanged. To see that, call the [`plugin_introspect`](../help/plugin_introspect.md) tool and read `fail_open_count` and `fail_open_by_kind`.

## Related pages

- [Plugin system overview](../help/plugins.md) -- Configuration, loading and the hook identity
- [plugin_introspect](../help/plugin_introspect.md) -- The MCP tool behind this page
- [Settings](settings.md) -- Proxy configuration
