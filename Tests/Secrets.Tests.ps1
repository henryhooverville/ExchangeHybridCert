BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'ExchangeHybridCert.psd1') -Force
    function Invoke-Private {
        param([scriptblock]$Body, [object[]]$Arguments = @())
        & (Get-Module ExchangeHybridCert) $Body @Arguments
    }
}

Describe 'Get-SecretsEntries normalization' {
    It 'parses the canonical Key/Secret array and trims keys' {
        $raw = '[{"Key":"  default ","Secret":"pw-default"},{"Key":"example.com","Secret":"pw-example"}]' | ConvertFrom-Json
        $entries = Invoke-Private { param($s) Get-SecretsEntries -Secrets $s } (,$raw)
        $entries.Count | Should -Be 2
        $entries[0].Key | Should -Be 'default'
        $entries[0].Secret | Should -Be 'pw-default'
        $entries[1].Key | Should -Be 'example.com'
    }

    It 'accepts the legacy object-map shape with pfxPassword nodes and plain strings' {
        $raw = '{"default":{"pfxPassword":"pw-default"},"example.com":"pw-example"}' | ConvertFrom-Json
        $entries = Invoke-Private { param($s) Get-SecretsEntries -Secrets $s } (,$raw)
        $byKey = @{}
        foreach ($e in $entries) { $byKey[$e.Key] = $e.Secret }
        $byKey['default'] | Should -Be 'pw-default'
        $byKey['example.com'] | Should -Be 'pw-example'
    }

    It 'returns an empty list for null secrets' {
        $entries = Invoke-Private { param($s) Get-SecretsEntries -Secrets $s } @($null)
        $entries.Count | Should -Be 0
    }

    It 'skips array items without Key/Secret and empty values' {
        $raw = '[{"Key":"a","Secret":""},{"Key":"","Secret":"x"},{"Other":1},{"Key":"b","Secret":"pw-b"}]' | ConvertFrom-Json
        $entries = Invoke-Private { param($s) Get-SecretsEntries -Secrets $s } (,$raw)
        $entries.Count | Should -Be 1
        $entries[0].Key | Should -Be 'b'
    }
}

Describe 'Find-Secret' {
    It 'matches keys case-insensitively' {
        $entries = @(
            [pscustomobject]@{ Key = 'Example.COM'; Secret = 'pw' }
        )
        Invoke-Private { param($e) Find-Secret -Key 'example.com' -Entries $e } (,$entries) | Should -Be 'pw'
    }

    It 'returns null for a missing key' {
        $entries = @([pscustomobject]@{ Key = 'default'; Secret = 'pw' })
        Invoke-Private { param($e) Find-Secret -Key 'nope' -Entries $e } (,$entries) | Should -BeNullOrEmpty
    }
}

Describe 'Get-SecretPasswordCandidates ordering' {
    It 'lists unique passwords with the default secret first' {
        $entries = @(
            [pscustomobject]@{ Key = 'example.com'; Secret = 'pw-b' }
            [pscustomobject]@{ Key = 'default'; Secret = 'pw-a' }
            [pscustomobject]@{ Key = 'other'; Secret = 'pw-b' }
        )
        $cands = Invoke-Private { param($e) Get-SecretPasswordCandidates -Entries $e } (,$entries)
        $cands.Count | Should -Be 2
        $cands[0] | Should -Be 'pw-a'
        $cands[1] | Should -Be 'pw-b'
    }
}

Describe 'Resolve-PfxPassword precedence' {
    BeforeAll {
        $script:entries = @(
            [pscustomobject]@{ Key = 'default'; Secret = 'pw-default' }
            [pscustomobject]@{ Key = 'example.com'; Secret = 'pw-base' }
            [pscustomobject]@{ Key = 'mail.example.com'; Secret = 'pw-san' }
        )
    }

    It 'prefers the explicit parameter override' {
        Invoke-Private { param($e) Resolve-PfxPassword -Entries $e -BaseName 'example.com' -PresentDomains @('mail.example.com') -ParamOverride 'pw-param' -ImportPw 'pw-import' } (,$entries) |
            Should -Be 'pw-param'
    }

    It 'then the BaseName key' {
        Invoke-Private { param($e) Resolve-PfxPassword -Entries $e -BaseName 'example.com' -PresentDomains @('mail.example.com') -ImportPw 'pw-import' } (,$entries) |
            Should -Be 'pw-base'
    }

    It 'then any present SAN key' {
        Invoke-Private { param($e) Resolve-PfxPassword -Entries $e -BaseName 'other.org' -PresentDomains @('mail.example.com') } (,$entries) |
            Should -Be 'pw-san'
    }

    It 'then the default key' {
        Invoke-Private { param($e) Resolve-PfxPassword -Entries $e -BaseName 'other.org' -PresentDomains @('nope.example') } (,$entries) |
            Should -Be 'pw-default'
    }

    It 'then the password that imported the source PFX (when no default key exists)' {
        $noDefault = @(
            [pscustomobject]@{ Key = 'example.com'; Secret = 'pw-base' }
            [pscustomobject]@{ Key = 'mail.example.com'; Secret = 'pw-san' }
        )
        Invoke-Private { param($e) Resolve-PfxPassword -Entries $e -BaseName 'other.org' -ImportPw 'pw-import' } (,$noDefault) |
            Should -Be 'pw-import'
    }

    It 'returns null when nothing resolves' {
        $noDefault = @([pscustomobject]@{ Key = 'example.com'; Secret = 'pw-base' })
        Invoke-Private { param($e) Resolve-PfxPassword -Entries $e -BaseName 'other.org' } (,$noDefault) | Should -BeNullOrEmpty
        Invoke-Private { Resolve-PfxPassword -Entries @() -BaseName 'x' } | Should -BeNullOrEmpty
    }
}
