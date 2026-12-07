# Import-ExchangeHybrid.ps1 — Exchange Hybrid Certificate Lifecycle Manager

Let's Encrypt certificate lifecycle manager for Exchange hybrid deployments — a single
PowerShell script built on [simple-acme](https://simple-acme.com) (win-acme) with
DNS-01 validation.

This is a consolidation of the former four-script suite (`Wacs-Initial`, `Wacs-Export`,
`Wacs-Import`, `Wacs-HA-Renewal`) into **one script with a mode dispatcher**. Every
former script is now a mode, a new read-only `verify` mode was added, and the shared
helpers are defined once at the top of the file. The original scripts are preserved
in [`Archive/Legacy`](Archive/Legacy) for reference.

## Install as a module (PowerShell Gallery)

```powershell
Install-Module ExchangeHybridCert
```

The `ExchangeHybridCert` module exports six functions – `Initialize-WacsSettings`,
`Initialize-WacsRenewal`, `Export-WacsRenewalArtifacts`, `Import-ExchangeHybridCert`,
`Invoke-WacsHaRenewal`, `Test-WacsPrerequisites` – one per mode, for direct use in your
own automation. From a repository clone, the `Import-ExchangeHybrid.ps1` wrapper below
remains the entry point for the scheduled task and the win-acme hook; it maps each
positional mode keyword to the matching module function, so existing scheduled tasks
and hook registrations keep working unchanged.

## Modes

```powershell
.\Import-ExchangeHybrid.ps1 <mode> [options]
```

| Mode       | Purpose                                                            | Run as / context                          |
|------------|--------------------------------------------------------------------|--------------------------------------------|
| `settings` | Bootstrap or inspect `wacs-settings.json` interactively           | Admin, interactive                         |
| `init`     | Create the initial win-acme renewal and wire the export hook       | Admin on the ACME host, run once           |
| `export`   | Post-renewal artifact generation (PFX/PEM/CER to the share)        | Called by win-acme as a post-install hook |
| `import`   | Deploy the latest certificate across Exchange (IIS/SMTP/IMAP/POP, send/receive connectors, hybrid) | Scheduled task as service account |
| `ha-renew` | HA recovery: force an immediate renewal on a rebuilt node          | Admin on the rebuilt node                  |
| `verify`   | Read-only prerequisite verification                               | Service account, anytime                   |
| `help`     | Show usage help                                                    | —                                          |

Module equivalents: `settings` → `Initialize-WacsSettings`, `init` → `Initialize-WacsRenewal`,
`export` → `Export-WacsRenewalArtifacts`, `import` → `Import-ExchangeHybridCert`,
`ha-renew` → `Invoke-WacsHaRenewal`, `verify` → `Test-WacsPrerequisites`.

Exit codes: `0` = success, `1` = failure.

## Configuration — `wacs-settings.json`

All modes read `wacs-settings.json` located next to the script (override with
`-SettingsPath`). Resolution precedence everywhere:

```
explicit parameter  >  settings file  >  built-in default
```

The file ships with good defaults for every knob the script uses. If the file is
missing or empty **and** the session is interactive, the script prompts once for the
core values — including which DNS validation provider you use — and writes the full
file (all keys included, so every knob stays discoverable). In non-interactive
contexts (scheduled tasks, win-acme hooks) it fails fast with remediation guidance
instead of hanging on a prompt.

| Key                      | Default                                   | Notes                                           |
|--------------------------|-------------------------------------------|-------------------------------------------------|
| `ShareRoot`              | `\\NETWORKDRIVE\Share`                    | Central UNC share for artifacts/secrets          |
| `BaseName`               | `example.com`                             | Base name for cert files & secrets lookup       |
| `RequiredDomainsCsv`     | `*.example.com,example.com`               | SANs the renewal covers                         |
| `FriendlyName`           | `example.com`                             | win-acme renewal friendly name                  |
| `WacsPath`               | `C:\Program Files\simple-acme\wacs.exe`   |                                                 |
| `SecretsFileName`        | `export-secrets.json`                     | Relative to `ShareRoot`                        |
| `Services`              | `IIS,SMTP`                                | Exchange services to enable                    |
| `SendConnectorName`      | `*Outbound to Office 365*`                | Wildcard pattern                                |
| `ReceiveConnectorPattern`| `` (empty)                                | Empty = `*Default Frontend <hostname>*`         |
| `DnsPlugin`              | `cloudflare`                              | `cloudflare` \| `script` \| `custom` — see below |
| `CloudflareApiToken`     | `vault://json/cloudflare-token`           | vault ref; used when `DnsPlugin=cloudflare`    |
| `DnsCreateScript`        | `` (empty)                               | TXT create script path; `DnsPlugin=script`    |
| `DnsDeleteScript`        | `` (empty)                               | optional TXT delete script; `DnsPlugin=script` |
| `DnsCreateScriptArgs`    | `{Identifier} {RecordName} {Token}`      | Argument template for the create script         |
| `DnsDeleteScriptArgs`    | `{Identifier} {RecordName} {Token}`      | Argument template for the delete script         |
| `WacsValidationArgs`    | `` (empty)                               | raw wacs validation args; `DnsPlugin=custom`   |
| `PfxPasswordVaultRef`   | `vault://json/pfx-password`              | vault ref used for `--pfxpassword`             |
| `EnableHybridUpdates`    | `true`                                    | Update hybrid config during import              |
| `CleanupOldCerts`        | `true`                                    | Remove superseded certs during import           |
| `RestartIIS`             | `false`                                   | Optional IIS restart after import               |

## DNS validation — no provider presumed

`init` and `ha-renew` build their DNS-01 validation arguments from the `DnsPlugin`
setting. The choice is made **once**, in the interactive `settings` bootstrap; the
renewal stages themselves never prompt.

- **`cloudflare`** — the simple-acme Cloudflare plugin (a separate download; unpack
  the plugin DLLs next to `wacs.exe`). Token is referenced by vault URI via
  `CloudflareApiToken`. `verify` checks the plugin DLL is actually installed.
- **`script`** — the simple-acme generic script plugin, for providers without a
  native plugin (OVH, and many others). Point `DnsCreateScript` (and optionally
  `DnsDeleteScript`) at provider scripts; argument templates are configurable.
  Provider credentials stay in the script's own configuration — never in this
  settings file.
- **`custom`** — a raw `WacsValidationArgs` string (space-separated) appended
  verbatim to the wacs.exe command line, covering any other plugin
  (Azure DNS, Route53, acme-dns, …). Use `vault://` references for any secrets.

## Secrets — never in settings

Actual secret values **never** go in `wacs-settings.json`; only vault references
(`vault://...`) do. Passwords live in `export-secrets.json` on the share root.

Canonical shape:

```json
[
  { "Key": "default",      "Secret": "..." },
  { "Key": "example.com",  "Secret": "..." }
]
```

A legacy object-map shape (`{ "default": { "pfxPassword": "..." } }`) is still
accepted for backwards compatibility. Export password resolution order:
explicit override → `BaseName` key → any SAN key → `default` key → the password
that imported the source PFX.

## Workflow

1. **Bootstrap** — run `.\Import-ExchangeHybrid.ps1 settings` once on the ACME host;
   answer the core prompts (ShareRoot, BaseName, SANs, FriendlyName, WacsPath) and
   pick your DNS validation plugin.
2. **Verify** — run `.\Import-ExchangeHybrid.ps1 verify` **as the service account** on
   each Exchange server. Checks (read-only): settings/secrets parseability, share
   writability probe, wacs.exe + DNS plugin presence (cloudflare DLL or script paths),
   Exchange cmdlets, Exchange Trusted Subsystem membership (token-group aware, handles
   nested/cross-domain groups), local `Exchange Servers` group, and remote Exchange
   access. Exits `1` with remediation text on any failure.
3. **Initial renewal** — run `.\Import-ExchangeHybrid.ps1 init`. This creates the
   win-acme renewal with your configured DNS-01 plugin and registers this script
   itself as the post-install hook.
4. **Automated lifecycle** — every subsequent win-acme renewal fires the `export` hook
   (fresh PFX/PEM/CER to the share); the scheduled `import` task deploys the new cert
   across Exchange.
5. **HA recovery** — on a rebuilt node, run `.\Import-ExchangeHybrid.ps1 ha-renew` to
   force an immediate renewal and rejoin the rotation.

### win-acme hook wiring (registered by `init`)

```
--script            <path-to>\Import-ExchangeHybrid.ps1
--scriptparameters  export -NewCertThumbprint '{CertThumbprint}' -OutputRoot '\\NETWORKDRIVE\Share' -RequiredDomainsCsv '*.example.com,example.com' -ExportPfxPassword '{CachePassword}'
```

### Scheduled import task (example)

```powershell
schtasks /Create /TN "Import-ExchangeHybrid" /SC DAILY /ST 03:30 `
  /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"C:\Scripts\Import-ExchangeHybrid.ps1\" import" `
  /RU CONTOSO\svc-wacs /RP /RL HIGHEST
```

The import task runs with **no parameters** — everything comes from
`wacs-settings.json`.

## Deployment semantics (import mode)

The import stage is deliberately strict about cert transitions:

- The new certificate is validated on **every** send-connector source transport
  server (present, `Status = Valid`, SMTP-enabled) before any connector change.
- Connector and hybrid TLS identities are **always (re)applied and verified** —
  successive Let's Encrypt certificates share the same `<I>issuer<S>subject` string,
  so an equal value does not prove the new thumbprint took over.
- If Exchange refuses removal of an old, connector-bound certificate, the script
  performs a controlled transition (stop transport services → clear connector
  bindings → remove the old cert → re-bind to the new cert → restart services,
  always in a `finally` block so transport is never left stopped).
- Any material failure fails the run (exit 1) — the script never reports success
  with an incomplete SMTP/connector transition.

## Service account (tenant-provisioned, not automated by this script)

- Local Administrator on all Exchange servers
- Member of `Exchange Trusted Subsystem` (and, where required by your topology, the
  local `Exchange Servers` group on each node)
- Exchange RBAC rights to manage certificates and connectors

The script **verifies** these (via the `verify` mode) but never provisions them.

## Legacy

The original four-script suite this consolidates lives in
[`Archive/Legacy`](Archive/Legacy). It is preserved for reference and is not
maintained; use `Import-ExchangeHybrid.ps1` instead.

## Consolidation notes

- One module plus a thin wrapper: six public functions in `Public/` (see the module
  equivalents above) plus the shared helpers in `Private/` (settings engine, logging,
  secrets normalization, PFX helpers, Exchange session/classification helpers,
  DNS-plugin argument builder) defined once. The root `Import-ExchangeHybrid.ps1` is a
  back-compat wrapper that maps the positional mode keyword to the matching function.
- Supersedes the legacy positional hook invocation; the mode keyword (`export`) is now
  always the first argument.
- Legacy secrets shapes and underscore-prefixed PFX names (`_.example.com.pfx`) remain
  supported for backwards compatibility.
