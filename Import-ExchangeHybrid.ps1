<#
.SYNOPSIS
  Import-ExchangeHybrid.ps1 – back-compat wrapper for the ExchangeHybridCert module.

.DESCRIPTION
  Thin dispatcher that keeps the original single-script entry point working
  unchanged: scheduled tasks and the win-acme post-install hook call this file
  with a positional mode keyword, and the wrapper maps the mode to the
  corresponding function of the ExchangeHybridCert module (same directory).

  MODES
    settings    Bootstrap or inspect wacs-settings.json interactively
    init        Create the initial win-acme renewal and wire the export hook
    export      Post-renewal artifact generation (win-acme hook)
    import      Deploy the latest certificate across Exchange (scheduled task)
    ha-renew    HA recovery: force an immediate renewal on a rebuilt node
    verify      Read-only prerequisite verification (as service account)
    help        Show usage help

  Exit codes: 0 = success, 1 = failure. Run as Administrator or SYSTEM.
#>
[CmdletBinding()]
param(
    # ---------------- Dispatcher ----------------
    [Parameter(Position=0)]
    [ValidateSet('Init','Export','Import','Ha-Renew','Verify','Settings','Help','')]
    [string] $Mode = '',

    # ---------------- Common ----------------
    [string] $SettingsPath,
    [switch]  $DebugOn,

    # ---------------- Init / Ha-Renew ----------------
    [string] $WacsPath,        # Default: settings WacsPath
    [string] $ShareRoot,       # Default: settings ShareRoot
    [string] $Domains,         # Default: settings RequiredDomainsCsv
    [string] $ApiToken,        # Default: settings CloudflareApiToken (vault:// ref, cloudflare plugin only)
    [string] $PfxPassword,     # Default: settings PfxPasswordVaultRef (vault:// ref)

    # ---------------- Export ----------------
    [string] $NewCertThumbprint,   # Expected for export mode
    [string] $FriendlyName,
    [string] $OutputRoot,          # Default: settings ShareRoot
    [string] $RequiredDomainsCsv,  # Default: settings RequiredDomainsCsv
    [string] $SecretsPath,         # Default: <ShareRoot>\<settings SecretsFileName>
    [string] $ExportPfxPassword,   # Overrides secrets resolution
    [switch]  $AllowStoreFallback,

    # ---------------- Import ----------------
    [string] $BaseName,             # Default: settings BaseName
    [string] $PfxOverridePath,
    [string] $Services,             # Default: settings Services
    [switch]  $NoHybridUpdates,     # Default: -not settings EnableHybridUpdates
    [string] $SendConnectorName,   # Default: settings SendConnectorName
    [string[]]$SendConnectorExact,
    [switch]  $AllSendConnectors,
    [string] $ReceiveConnectorPattern,  # Default: settings ReceiveConnectorPattern
    [switch]  $NoCleanup,            # Default: -not settings CleanupOldCerts
    [switch]  $RestartIIS,          # Default: settings RestartIIS
    [switch]  $Diagnose,
    [switch]  $StartTranscript,
    [string] $TranscriptPath,

    # ---------------- Verify ----------------
    [string[]]$Servers,
    [switch]  $SkipExchangeChecks
)

# Import the module that lives next to this wrapper.
$module = Import-Module -Name (Join-Path $PSScriptRoot 'ExchangeHybridCert.psd1') -Force -PassThru

if ($DebugOn) {
    & $module { $script:WacsDebugOn = $true }
    $DebugPreference   = 'Continue'
    $VerbosePreference = 'Continue'
}
if ($Diagnose) { & $module { $script:WacsDiagnose = $true } }

try {

    if (-not $Mode -or $Mode -ieq 'Help') { & $module { Show-Help }; exit 0 }

    & $module { Require-AdminOrSystem }

    switch ($Mode.ToLower()) {

        'settings' {
            Initialize-WacsSettings -SettingsPath $SettingsPath
            exit 0
        }

        'init' {
            Initialize-WacsRenewal -SettingsPath $SettingsPath -WacsPath $WacsPath -ShareRoot $ShareRoot -Domains $Domains -ApiToken $ApiToken -PfxPassword $PfxPassword
            exit 0
        }

        'export' {
            Export-WacsRenewalArtifacts -SettingsPath $SettingsPath -NewCertThumbprint $NewCertThumbprint -FriendlyName $FriendlyName -OutputRoot $OutputRoot -RequiredDomainsCsv $RequiredDomainsCsv -SecretsPath $SecretsPath -ExportPfxPassword $ExportPfxPassword -AllowStoreFallback:$AllowStoreFallback
            exit 0
        }

        'import' {
            Import-ExchangeHybridCert -SettingsPath $SettingsPath -BaseName $BaseName -PfxOverridePath $PfxOverridePath -Services $Services `
                -NoHybridUpdates:$NoHybridUpdates -SendConnectorName $SendConnectorName -SendConnectorExact $SendConnectorExact -AllSendConnectors:$AllSendConnectors `
                -ReceiveConnectorPattern $ReceiveConnectorPattern -NoCleanup:$NoCleanup -RestartIIS:$RestartIIS `
                -StartTranscript:$StartTranscript -TranscriptPath $TranscriptPath
            exit 0
        }

        'ha-renew' {
            Invoke-WacsHaRenewal -SettingsPath $SettingsPath -WacsPath $WacsPath -ShareRoot $ShareRoot -Domains $Domains -ApiToken $ApiToken -PfxPassword $PfxPassword
            exit 0
        }

        'verify' {
            $ok = Test-WacsPrerequisites -SettingsPath $SettingsPath -Servers $Servers -SkipExchangeChecks:$SkipExchangeChecks
            if ($ok) { exit 0 } else { exit 1 }
        }
    }
}
catch {
    $ex = $_
    & $module { param($e) Write-Log "ERROR: $($e.Exception.Message)" 'ERROR'; if ($script:WacsDebugOn -and $e.ScriptStackTrace) { Write-Log "Stack: $($e.ScriptStackTrace)" 'DEBUG' } } $ex
    exit 1
}