<#
.SYNOPSIS
    Creates the initial win-acme renewal and wires the export hook.

.DESCRIPTION
    Builds the wacs.exe command line and runs it once on the ACME host.
    Resolution precedence everywhere: explicit parameter > settings file >
    built-in default. The DNS-01 validation arguments are built from the
    DnsPlugin setting (cloudflare | script | custom – no provider is
    presumed); an explicit -ApiToken only applies to the cloudflare plugin.

    The post-install hook is registered as the back-compat wrapper
    Import-ExchangeHybrid.ps1 (next to the module in a repository clone) with
    the mode keyword 'export' first, so the win-acme hook keeps working
    unchanged.

.PARAMETER SettingsPath
    Path to wacs-settings.json. Defaults to wacs-settings.json next to the module.
.PARAMETER WacsPath
    Path to wacs.exe. Defaults to the settings WacsPath value.
.PARAMETER ShareRoot
    Central UNC share for artifacts and secrets. Defaults to the settings ShareRoot value.
.PARAMETER Domains
    Comma-separated SAN list for the renewal. Defaults to the settings RequiredDomainsCsv value.
.PARAMETER ApiToken
    Cloudflare API token (vault:// reference). Only used when DnsPlugin is 'cloudflare'.
.PARAMETER PfxPassword
    PFX password vault reference used for --pfxpassword. Defaults to the settings PfxPasswordVaultRef value.

.EXAMPLE
    Initialize-WacsRenewal

    Creates the initial renewal from wacs-settings.json.
#>
function Initialize-WacsRenewal {
    [CmdletBinding()]
    param([string]$SettingsPath, [string]$WacsPath, [string]$ShareRoot, [string]$Domains, [string]$ApiToken, [string]$PfxPassword)

    $settings = Initialize-Settings -Path $SettingsPath

    if ($WacsPath -and $WacsPath.Trim()) { $wacsPath = $WacsPath } else { $wacsPath = [string](Get-SettingValue -Settings $settings -Key 'WacsPath') }
    if ($ShareRoot -and $ShareRoot.Trim()) { $shareRoot = $ShareRoot } else { $shareRoot = [string](Get-SettingValue -Settings $settings -Key 'ShareRoot') }
    if ($Domains -and $Domains.Trim()) { $domains = $Domains } else { $domains = [string](Get-SettingValue -Settings $settings -Key 'RequiredDomainsCsv') }
    $friendly  = [string](Get-SettingValue -Settings $settings -Key 'FriendlyName')
    if ($PfxPassword -and $PfxPassword.Trim()) { $pfxVault = $PfxPassword } else { $pfxVault = [string](Get-SettingValue -Settings $settings -Key 'PfxPasswordVaultRef') }

    if (-not (Test-Path -LiteralPath $wacsPath)) { throw "wacs.exe not found at '$wacsPath' (settings WacsPath). Install simple-acme or fix the path." }
    if (-not $shareRoot -or -not $domains) { throw "ShareRoot and RequiredDomainsCsv must be set (settings or parameters)." }

    # DNS validation arguments (plugin-agnostic). An explicit -ApiToken only
    # applies to the cloudflare plugin.
    $plugin = [string](Get-SettingValue -Settings $settings -Key 'DnsPlugin')
    if ($ApiToken -and $ApiToken.Trim() -and $plugin.Trim().ToLowerInvariant() -ne 'cloudflare') {
        Write-Log "-ApiToken ignored: DnsPlugin is '$plugin', not 'cloudflare'." 'WARN'
    }
    if ($ApiToken -and $ApiToken.Trim() -and $plugin.Trim().ToLowerInvariant() -eq 'cloudflare') {
        $settings['CloudflareApiToken'] = $ApiToken.Trim()
    }
    $valArgs = Get-WacsValidationArgs -Settings $settings

    $pfxOutDir = Ensure-Folder -Path (Join-Path $shareRoot 'Certs')

    # --script must point at this file, Import-ExchangeHybrid.ps1, with mode 'export' first.
    $hookScript = Join-Path $script:WacsScriptDir 'Import-ExchangeHybrid.ps1'
    if (-not (Test-Path -LiteralPath $hookScript)) { $hookScript = $PSCommandPath }
    $hookParameters = " export -NewCertThumbprint '{CertThumbprint}' -OutputRoot '$shareRoot' -RequiredDomainsCsv '$domains' -ExportPfxPassword '{CachePassword}'"

    $wacsArgs = @(
        '--target',          'manual',
        '--host',            $domains
    ) + $valArgs + @(
        '--store',           'pfxfile',
        '--pfxfilepath',     $pfxOutDir,
        '--pfxpassword',     $pfxVault,

        '--installation',    'script',
        '--script',          $hookScript,
        '--scriptparameters', $hookParameters,

        '--friendlyname',    $friendly,
        '--accepttos',
        '--verbose'
    )

    Write-Log "Creating initial win-acme renewal for: $domains"
    Write-Log "wacs.exe: $wacsPath"
    Write-Log "PFX store: $pfxOutDir ; hook: $hookScript"
    & $wacsPath $wacsArgs
    if ($LASTEXITCODE -ne 0) { throw "wacs.exe failed with exit code $LASTEXITCODE. Check DNS plugin settings (DnsPlugin = '$plugin') and the validation arguments." }
    Write-Log "Initial renewal created. Future renewals run 'export' via the hook, and the scheduled 'import' task deploys."
}
