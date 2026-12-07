# ExchangeHybridCert – module entry point.
# Dot-sources the private engine first, then the public functions, and exports
# only the public surface. No logic lives here; everything was moved verbatim
# from the original single-file Import-ExchangeHybrid.ps1.

# Directory that contains this module. When the module is used from a
# repository clone this is the repository root – i.e. the directory that also
# holds the back-compat wrapper Import-ExchangeHybrid.ps1, which is registered
# as the win-acme post-install hook.
if ($PSScriptRoot) { $script:WacsScriptDir = $PSScriptRoot } else { $script:WacsScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }

$privateFiles = @(
    'Settings.ps1'
    'Logging.ps1'
    'DnsValidation.ps1'
    'Secrets.ps1'
    'PfxHelpers.ps1'
    'ExchangeHelpers.ps1'
    'VerifyHelpers.ps1'
)
foreach ($file in $privateFiles) {
    . (Join-Path $PSScriptRoot 'Private' $file)
}

$publicFiles = @(
    'Initialize-WacsSettings.ps1'
    'Initialize-WacsRenewal.ps1'
    'Export-WacsRenewalArtifacts.ps1'
    'Import-ExchangeHybridCert.ps1'
    'Invoke-WacsHaRenewal.ps1'
    'Test-WacsPrerequisites.ps1'
)
foreach ($file in $publicFiles) {
    . (Join-Path $PSScriptRoot 'Public' $file)
}

Export-ModuleMember -Function @(
    'Initialize-WacsSettings'
    'Initialize-WacsRenewal'
    'Export-WacsRenewalArtifacts'
    'Import-ExchangeHybridCert'
    'Invoke-WacsHaRenewal'
    'Test-WacsPrerequisites'
)
