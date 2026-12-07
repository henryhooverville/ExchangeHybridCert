# =====================================================================
# 3. DNS-01 VALIDATION ARGUMENT BUILDER (plugin-agnostic)
# =====================================================================

function Get-WacsValidationArgs {
    <#
      Builds the wacs.exe arguments that implement DNS-01 validation for the
      configured DnsPlugin. Never prompts; throws with remediation when the
      plugin's required settings are missing.
    #>
    param([System.Collections.IDictionary]$Settings)

    $plugin = [string](Get-SettingValue -Settings $Settings -Key 'DnsPlugin')
    $plugin = $plugin.Trim().ToLowerInvariant()
    $valArgs = @('--validationmode', 'dns-01')

    switch ($plugin) {
        'cloudflare' {
            $token = [string](Get-SettingValue -Settings $Settings -Key 'CloudflareApiToken')
            if (-not $token -or -not $token.Trim()) {
                throw "DnsPlugin 'cloudflare' requires settings CloudflareApiToken (vault:// reference). Run 'Import-ExchangeHybrid.ps1 settings' to configure it."
            }
            $valArgs += @('--validation', 'cloudflare', '--cloudflareapitoken', $token)
        }
        'script' {
            $create = [string](Get-SettingValue -Settings $Settings -Key 'DnsCreateScript')
            $delete = [string](Get-SettingValue -Settings $Settings -Key 'DnsDeleteScript')
            if (-not $create -or -not $create.Trim()) {
                throw "DnsPlugin 'script' requires settings DnsCreateScript (path to your TXT-record create script). Run 'Import-ExchangeHybrid.ps1 settings' to configure it."
            }
            $valArgs += @('--validation', 'script', '--dnscreatescript', $create)
            $createArgs = [string](Get-SettingValue -Settings $Settings -Key 'DnsCreateScriptArgs')
            if ($createArgs -and $createArgs.Trim()) { $valArgs += @('--dnscreatescriptarguments', $createArgs) }
            if ($delete -and $delete.Trim()) {
                $valArgs += @('--dnsdeletescript', $delete)
                $deleteArgs = [string](Get-SettingValue -Settings $Settings -Key 'DnsDeleteScriptArgs')
                if ($deleteArgs -and $deleteArgs.Trim()) { $valArgs += @('--dnsdeletescriptarguments', $deleteArgs) }
            }
        }
        'custom' {
            $raw = [string](Get-SettingValue -Settings $Settings -Key 'WacsValidationArgs')
            if (-not $raw -or -not $raw.Trim()) {
                throw "DnsPlugin 'custom' requires settings WacsValidationArgs (raw wacs.exe validation arguments, space-separated). Run 'Import-ExchangeHybrid.ps1 settings' to configure it."
            }
            $valArgs += (@($raw.Trim() -split '\s+') | Where-Object { $_ })
        }
        default {
            throw "Unknown DnsPlugin '$plugin'. Supported: cloudflare, script, custom. Run 'Import-ExchangeHybrid.ps1 settings' to fix wacs-settings.json."
        }
    }
    return ,$valArgs
}
