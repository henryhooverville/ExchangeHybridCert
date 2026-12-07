BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'ExchangeHybridCert.psd1') -Force
    function Invoke-Private {
        param([scriptblock]$Body, [object[]]$Arguments = @())
        & (Get-Module ExchangeHybridCert) $Body @Arguments
    }
}

Describe 'Get-RequiredDomains' {
    It 'splits, trims, lower-cases and de-duplicates a CSV' {
        $d = Invoke-Private { Get-RequiredDomains -Csv ' *.Example.COM, example.com ,MAIL.example.com,' }
        $d | Should -Be @('*.example.com', 'example.com', 'mail.example.com')
    }
}

Describe 'Test-RequiredDomainsPresent' {
    It 'returns the missing required domains' {
        $missing = Invoke-Private { Test-RequiredDomainsPresent -Required @('a.com','b.com') -Present @('a.com') }
        $missing | Should -Be @('b.com')
    }
}

Describe 'Choose-BaseName' {
    It 'prefers a non-wildcard required domain that is present' {
        Invoke-Private { Choose-BaseName -Required @('*.example.com','example.com') -Present @('example.com','*.example.com') } |
            Should -Be 'example.com'
    }

    It 'strips a leading wildcard when only a wildcard is present' {
        Invoke-Private { Choose-BaseName -Required @('*.example.com') -Present @('*.example.com') } |
            Should -Be 'example.com'
    }
}

Describe 'Find-PfxCandidates ordering' {
    BeforeAll {
        $dir = Join-Path $TestDrive 'Certs'
        New-Item -ItemType Directory -Path $dir | Out-Null
        $files = @{
            'example.com.pfx'        = '2026-01-03'
            '_.example.com.pfx'      = '2026-01-02'
            'old-example.com.pfx'    = '2026-01-04'
            'unrelated.pfx'          = '2026-01-05'
        }
        foreach ($k in $files.Keys) {
            $p = Join-Path $dir $k
            New-Item -ItemType File -Path $p | Out-Null
            (Get-Item -LiteralPath $p).LastWriteTime = [datetime]$files[$k]
        }
    }

    It 'prefers the underscore PFX first when a wildcard SAN is required, then pattern matches newest-first, then the newest PFX' {
        $c = Invoke-Private { param($d) Find-PfxCandidates -CertsDir $d -BaseName 'example.com' -WildcardPresent } @($dir)
        @($c | ForEach-Object { $_.Name }) | Should -Be @('_.example.com.pfx', 'example.com.pfx', 'old-example.com.pfx', 'unrelated.pfx')
    }

    It 'prefers the exact PFX first when no wildcard is required' {
        $c = Invoke-Private { param($d) Find-PfxCandidates -CertsDir $d -BaseName 'example.com' } @($dir)
        @($c | ForEach-Object { $_.Name }) | Should -Be @('example.com.pfx', '_.example.com.pfx', 'old-example.com.pfx', 'unrelated.pfx')
    }

    It 'never lists a candidate twice' {
        $c = Invoke-Private { param($d) Find-PfxCandidates -CertsDir $d -BaseName 'example.com' -WildcardPresent } @($dir)
        ($c | ForEach-Object { $_.FullName } | Select-Object -Unique).Count | Should -Be $c.Count
    }
}
