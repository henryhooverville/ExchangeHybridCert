<#
.SYNOPSIS
    Bootstraps or inspects the wacs-settings.json configuration file.

.DESCRIPTION
    Loads wacs-settings.json (next to the module by default; override with
    -SettingsPath). When the file exists, its values are merged over the
    built-in defaults so every knob is always present, and the current
    settings are displayed.

    If the file is missing or empty and the session is interactive, you are
    prompted once for the core values – including which DNS validation plugin
    your environment uses – and the full file is written. In non-interactive
    contexts (scheduled tasks, win-acme hooks) the function fails fast with
    remediation guidance instead of hanging on a prompt.

.PARAMETER SettingsPath
    Path to wacs-settings.json. Defaults to wacs-settings.json next to the module.

.EXAMPLE
    Initialize-WacsSettings

    Bootstraps or displays the default settings file.

.EXAMPLE
    Initialize-WacsSettings -SettingsPath 'D:\config\wacs-settings.json'
#>
function Initialize-WacsSettings {
    [CmdletBinding()]
    param([string]$SettingsPath)
    $settings = Initialize-Settings -Path $SettingsPath
    Write-Host ""
    Write-Host "Current settings ($($script:WacsSettingsPath)):"
    foreach ($k in $settings.Keys) {
        Write-Host ("  {0,-24} = {1}" -f $k, $settings[$k])
    }
    Write-Host ""
    Write-Log "Settings OK. Next: run 'Import-ExchangeHybrid.ps1 verify' as the service account."
}
