# Legacy four-script suite (archived)

These are the original standalone scripts that `Import-ExchangeHybrid.ps1`
(in the repository root) consolidates. They are preserved for reference and
for anyone still running the older deployment; **they are not maintained**.

| Legacy script | Consolidated into |
|---------------|-------------------|
| `Wacs-Initial.ps1` | `Import-ExchangeHybrid.ps1 init` (plus the interactive `settings` bootstrap) |
| `Wacs-Export.ps1` | `Import-ExchangeHybrid.ps1 export` |
| `Wacs-Import.ps1` | `Import-ExchangeHybrid.ps1 import` |
| `Wacs-HA-Renewal.ps1` | `Import-ExchangeHybrid.ps1 ha-renew` |

Differences worth knowing if you are migrating from these to the
consolidated script:

- The legacy `Wacs-Initial.ps1` presumed **Cloudflare** DNS validation; the
  consolidated script is provider-agnostic via the `DnsPlugin` setting
  (`cloudflare` | `script` | `custom`).
- The legacy suite used positional parameters between scripts; the
  consolidated script is settings-driven (`wacs-settings.json`) and
  non-interactive safe.
- The consolidated `import` mode adds transition validation the legacy
  `Wacs-Import.ps1` lacked: new-thumbprint verification on every source
  transport server, always-reapplied connector TLS identities, and a
  controlled connector-bound legacy-certificate transition.
