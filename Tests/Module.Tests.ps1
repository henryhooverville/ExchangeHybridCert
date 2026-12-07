BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '..' 'ExchangeHybridCert.psd1'
    Import-Module $modulePath -Force
}

Describe 'Module surface' {
    It 'exports exactly the six approved-verb functions' {
        $names = Get-Command -Module ExchangeHybridCert | Select-Object -ExpandProperty Name | Sort-Object
        $names | Should -Be @(
            'Export-WacsRenewalArtifacts'
            'Import-ExchangeHybridCert'
            'Initialize-WacsRenewal'
            'Initialize-WacsSettings'
            'Invoke-WacsHaRenewal'
            'Test-WacsPrerequisites'
        )
    }

    It 'does not export private helpers' {
        $names = Get-Command -Module ExchangeHybridCert | Select-Object -ExpandProperty Name
        $names | Should -Not -Contain 'Write-Log'
        $names | Should -Not -Contain 'Resolve-PfxPassword'
        $names | Should -Not -Contain 'Invoke-ConnectorCertTransition'
    }

    It 'has manifest version 1.0.0 and requires PowerShell 5.1' {
        $m = Test-ModuleManifest (Join-Path $PSScriptRoot '..' 'ExchangeHybridCert.psd1')
        "$($m.Version)" | Should -Be '1.0.0'
        "$($m.PowerShellVersion)" | Should -Be '5.1'
    }

    It 'has a GUID and the required tags and URIs' {
        $m = Test-ModuleManifest (Join-Path $PSScriptRoot '..' 'ExchangeHybridCert.psd1')
        "$($m.Guid)" | Should -Match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        $tags = $m.PrivateData.PSData.Tags
        $tags | Should -Contain 'Exchange'
        $tags | Should -Contain 'LetsEncrypt'
        $tags | Should -Contain 'PKI'
        $tags | Should -Contain 'win-acme'
        $tags | Should -Contain 'Certificate'
        $m.PrivateData.PSData.ProjectUri | Should -Be 'https://github.com/henryhooverville/ExchangeHybridCert'
        $m.PrivateData.PSData.LicenseUri | Should -Be 'https://github.com/henryhooverville/ExchangeHybridCert/blob/main/LICENSE.txt'
    }
}

Describe 'Source hygiene (PS 5.1 compatibility)' {
    $moduleFiles = @(
        Get-Item (Join-Path $PSScriptRoot '..' 'ExchangeHybridCert.psd1')
        Get-Item (Join-Path $PSScriptRoot '..' 'ExchangeHybridCert.psm1')
        Get-Item (Join-Path $PSScriptRoot '..' 'Import-ExchangeHybrid.ps1')
    )
    $moduleFiles += @(Get-ChildItem (Join-Path $PSScriptRoot '..' 'Public') -Filter *.ps1)
    $moduleFiles += @(Get-ChildItem (Join-Path $PSScriptRoot '..' 'Private') -Filter *.ps1)

    It 'parses every module file without errors' {
        foreach ($f in $moduleFiles) {
            $tokens = $null; $errors = $null
            [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors) | Out-Null
            $errors | Should -BeNullOrEmpty -Because "$($f.Name) must parse cleanly"
        }
    }

    It 'contains no PS7-only statement-expression assignments (if/switch/foreach as expressions)' {
        foreach ($f in $moduleFiles) {
            $hits = Select-String -Path $f.FullName -Pattern '=\s*(if|switch|foreach)\s*\('
            $hits | Should -BeNullOrEmpty -Because "$($f.Name) must stay parseable on Windows PowerShell 5.1"
        }
    }

    It 'provides comment-based help on every public function' {
        foreach ($name in (Get-Command -Module ExchangeHybridCert).Name) {
            (Get-Help $name -ErrorAction SilentlyContinue).Synopsis | Should -Not -BeNullOrEmpty
        }
    }
}
