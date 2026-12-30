# CA certificate

yorishiro-proxy performs HTTPS interception (MITM) by dynamically generating server certificates signed by its own CA. To inspect HTTPS traffic, you must install this CA certificate in your operating system or browser trust store.

## Automatic generation

On first startup, the CA certificate is automatically generated and saved to:

```
~/.yorishiro-proxy/ca/ca.crt   (certificate)
~/.yorishiro-proxy/ca/ca.key   (private key)
```

No manual action is required to generate the CA -- it is created the first time yorishiro-proxy runs. The generated CA has the common name `yorishiro-proxy CA`, an ECDSA P-256 key, and is valid for about 10 years.

To use a CA of your own instead, pass both `-ca-cert` and `-ca-key` (or `YP_CA_CERT` / `YP_CA_KEY`); giving only one of them fails at startup. See [cli](cli.md).

> [!WARNING]
> Once this CA is trusted, anyone holding `ca.key` can issue certificates your machine accepts for any site. Keep the key private: do not copy, commit or share it, and remove the trust when the assessment ends (see [Removing the CA trust](#removing-the-ca-trust)).

> [!TIP]
> Running `yorishiro-proxy install ca --trust` generates the CA certificate and registers it in your OS trust store automatically. On Linux it additionally registers the CA into the per-user NSSDB so Chromium and Firefox trust intercepted traffic out of the box (USK-857). You can skip the manual steps below.

## Check the CA certificate path

Use the `query` tool to confirm the CA certificate location:

```json
// query
{"resource": "ca_cert"}
```

The response includes `pem`, `fingerprint` (SHA-256 hash), `subject`, `not_after`, `persisted`, and `cert_path` (the file path; absent for an [ephemeral CA](#ephemeral-ca)).

## OS-specific installation

### macOS

```bash
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain \
  ~/.yorishiro-proxy/ca/ca.crt
```

### Linux

```bash
sudo cp ~/.yorishiro-proxy/ca/ca.crt \
  /usr/local/share/ca-certificates/yorishiro-proxy.crt
sudo update-ca-certificates
```

Chromium and Firefox on Linux read their own per-user NSSDB rather than the OS trust store. `yorishiro-proxy install ca --trust` registers the CA there automatically (USK-857). If you installed the CA manually instead, register it explicitly with `certutil`:

```bash
mkdir -p "$HOME/.pki/nssdb"
# only if the database does not exist yet
certutil -d sql:"$HOME/.pki/nssdb" -N --empty-password
certutil -d sql:"$HOME/.pki/nssdb" \
  -A -t "C,," -n "yorishiro-proxy" \
  -i ~/.yorishiro-proxy/ca/ca.crt
```

`certutil` is provided by `libnss3-tools` on Debian/Ubuntu and `nss-tools` on Fedora/RHEL.

### Windows

Run the following command in an Administrator command prompt:

```cmd
certutil -addstore "Root" %USERPROFILE%\.yorishiro-proxy\ca\ca.crt
```

## Removing the CA trust

Undo the steps above when you no longer need interception. The CA's common name is `yorishiro-proxy CA`.

macOS:

```bash
sudo security delete-certificate -c "yorishiro-proxy CA" \
  /Library/Keychains/System.keychain
```

Linux (OS store, then the per-user NSSDB):

```bash
sudo rm /usr/local/share/ca-certificates/yorishiro-proxy.crt
sudo update-ca-certificates --fresh
certutil -d sql:"$HOME/.pki/nssdb" -D -n "yorishiro-proxy"
```

Windows (Administrator command prompt):

```cmd
certutil -delstore "Root" "yorishiro-proxy CA"
```

## Alternative: skip CA installation with playwright-cli

If you are using playwright-cli for browser automation, you can skip CA certificate installation by enabling `ignoreHTTPSErrors` in the playwright configuration. This tells the browser to accept any certificate without verification.

Create `.playwright/cli.config.json` in your project root:

```json
{
  "browser": {
    "browserName": "chromium",
    "launchOptions": {
      "channel": "chromium",
      "proxy": {
        "server": "http://127.0.0.1:8080"
      }
    },
    "contextOptions": {
      "ignoreHTTPSErrors": true
    }
  }
}
```

With this configuration, playwright-cli will route traffic through the proxy and accept yorishiro-proxy's dynamically generated certificates without needing to install the CA in the OS trust store.

## Ephemeral CA

If you do not want to persist the CA certificate to disk, use the `-ca-ephemeral` flag:

```json
{
  "mcpServers": {
    "yorishiro-proxy": {
      "command": "/path/to/bin/yorishiro-proxy",
      "args": ["server", "-stdio-mcp", "-ca-ephemeral"]
    }
  }
}
```

An ephemeral CA is generated in memory on each launch and never written to disk, so `query` `ca_cert` reports `persisted: false` and no `cert_path`; take the certificate from its `pem` field. This is useful for testing, but the certificate changes on every restart, so a trust-store entry made from it stops working at the next launch.

## Next steps

- [getting-started](getting-started.md) -- capture your first traffic
- [protocol-https-mitm](protocol-https-mitm.md) -- how HTTPS interception works
- [tls](tls.md) -- advanced TLS settings
