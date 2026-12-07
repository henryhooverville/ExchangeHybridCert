@{
    RootModule        = 'ExchangeHybridCert.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = '9e187924-c11f-4146-a047-208ca1fa8f93'
    Author            = 'henryhooverville'
    CompanyName       = 'henryhooverville'
    Description       = "Let's Encrypt certificate lifecycle manager for Exchange hybrid deployments, built on simple-acme (win-acme) with DNS-01 validation. Manages the settings bootstrap, the initial renewal, post-renewal artifact export, Exchange-wide import (IIS/SMTP, send/receive connectors, hybrid configuration), HA recovery renewals and read-only prerequisite verification."
    PowerShellVersion = '5.1'

    FunctionsToExport = @(
        'Initialize-WacsSettings'
        'Initialize-WacsRenewal'
        'Export-WacsRenewalArtifacts'
        'Import-ExchangeHybridCert'
        'Invoke-WacsHaRenewal'
        'Test-WacsPrerequisites'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()

    PrivateData       = @{
        PSData = @{
            Tags       = @('Exchange', 'LetsEncrypt', 'PKI', 'win-acme', 'Certificate')
            ProjectUri = 'https://github.com/henryhooverville/ExchangeHybridCert'
            LicenseUri = 'https://github.com/henryhooverville/ExchangeHybridCert/blob/main/LICENSE.txt'
        }
    }
}
