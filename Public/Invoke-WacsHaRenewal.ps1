<#
.SYNOPSIS
    Forces an immediate win-acme renewal on a rebuilt (HA) node.

.DESCRIPTION
    HA recovery: re-creates the renewal definition on the rebuilt node (store
    and installation set to 'none' – the share holds the artifacts) and then
    forces an immediate renewal so the node rejoins the rotation. The
    scheduled import task on the node then deploys the new certificate.
    Never prompts; fails fast with remediation text when required settings are
    missing.

.PARAMETER SettingsPath
    Path to wacs-settings.json. Defaults to wacs-settings.json next to the module.
.PARAMETER WacsPath
    Path to wacs.exe. Defaults to the settings WacsPath value.
.PARAMETER ShareRoot
    Accepted for wrapper signature compatibility; the share is resolved from settings.
.PARAMETER Domains
    Comma-separated SAN list for the renewal. Defaults to the settings RequiredDomainsCsv value.
.PARAMETER ApiToken
    Cloudflare API token (vault:// reference). Only used when DnsPlugin is 'cloudflare'.
.PARAMETER PfxPassword
    Accepted for wrapper signature compatibility.

.EXAMPLE
    Invoke-WacsHaRenewal

    Forces an immediate renewal on this node using wacs-settings.json.
#>
function Invoke-WacsHaRenewal {
    [CmdletBinding()]
    param([string]$SettingsPath, [string]$WacsPath, [string]$ShareRoot, [string]$Domains, [string]$ApiToken, [string]$PfxPassword)

    $settings = Initialize-Settings -Path $SettingsPath

    if ($WacsPath -and $WacsPath.Trim()) { $wacsPath = $WacsPath } else { $wacsPath = [string](Get-SettingValue -Settings $settings -Key 'WacsPath') }
    if ($Domains -and $Domains.Trim()) { $domains = $Domains } else { $domains = [string](Get-SettingValue -Settings $settings -Key 'RequiredDomainsCsv') }
    $friendly  = [string](Get-SettingValue -Settings $settings -Key 'FriendlyName')

    if (-not (Test-Path -LiteralPath $wacsPath)) { throw "wacs.exe not found at '$wacsPath' (settings WacsPath)." }

    $plugin = [string](Get-SettingValue -Settings $settings -Key 'DnsPlugin')
    if ($ApiToken -and $ApiToken.Trim() -and $plugin.Trim().ToLowerInvariant() -eq 'cloudflare') {
        $settings['CloudflareApiToken'] = $ApiToken.Trim()
    }
    $valArgs = Get-WacsValidationArgs -Settings $settings

    # 1) Create (or refresh) the renewal definition with no store/installation:
    #    this node was rebuilt; the share holds the artifacts.
    $createArgs = @(
        '--target',        'manual',
        '--host',          $domains
    ) + $valArgs + @(
        '--store',         'none',
        '--installation',  'none',
        '--friendlyname',  $friendly,
        '--accepttos',
        '--verbose'
    )
    Write-Log "Creating renewal definition on rebuilt node for: $domains"
    & $wacsPath $createArgs
    if ($LASTEXITCODE -ne 0) { throw "Renewal creation failed (exit $LASTEXITCODE). Check DNS plugin settings (DnsPlugin = '$plugin')." }

    # 2) Trigger the renewal immediately on the recovered node
    $renewArgs = @('--renew','--force','--verbose','--friendlyname', $friendly)
    Write-Log "Forcing immediate renewal on this node"
    & $wacsPath $renewArgs
    if ($LASTEXITCODE -ne 0) { throw "Forced renewal failed (exit $LASTEXITCODE)." }
    Write-Log "HA renewal complete. The scheduled 'import' task on this node will pick up the new certificate."
}
