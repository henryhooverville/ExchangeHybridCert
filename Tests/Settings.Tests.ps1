BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'ExchangeHybridCert.psd1') -Force
    function Invoke-Private {
        param([scriptblock]$Body, [object[]]$Arguments = @())
        & (Get-Module ExchangeHybridCert) $Body @Arguments
    }
}

Describe 'Get-SettingValue precedence' {
    BeforeAll {
        $script:settings = [ordered]@{ ShareRoot = '\\NAS\Share'; BaseName = '' }
    }

    It 'returns the explicit settings value when present and non-empty' {
        Invoke-Private { param($s) Get-SettingValue -Settings $s -Key 'ShareRoot' } @($settings) | Should -Be '\\NAS\Share'
    }

    It 'falls back to the parameter default when the value is empty' {
        Invoke-Private { param($s) Get-SettingValue -Settings $s -Key 'BaseName' -Default 'fallback' } @($settings) | Should -Be 'fallback'
    }

    It 'falls back to the built-in defaults table for a missing key' {
        Invoke-Private { param($s) Get-SettingValue -Settings $s -Key 'DnsPlugin' } @($settings) | Should -Be 'cloudflare'
    }
}

Describe 'Read-JsonFile encodings' {
    It 'reads plain UTF-8, UTF-8 BOM and UTF-16 LE files' {
        $p1 = Join-Path $TestDrive 'a.json'; Set-Content -LiteralPath $p1 -Value '{"a":1}' -NoNewline -Encoding utf8NoBOM
        $p2 = Join-Path $TestDrive 'b.json'; Set-Content -LiteralPath $p2 -Value '{"a":2}' -NoNewline -Encoding utf8BOM
        $p3 = Join-Path $TestDrive 'c.json'; Set-Content -LiteralPath $p3 -Value '{"a":3}' -NoNewline -Encoding unicode
        (Invoke-Private { param($p) Read-JsonFile -Path $p } @($p1)).a | Should -Be 1
        (Invoke-Private { param($p) Read-JsonFile -Path $p } @($p2)).a | Should -Be 2
        (Invoke-Private { param($p) Read-JsonFile -Path $p } @($p3)).a | Should -Be 3
    }

    It 'returns null for missing or empty files' {
        Invoke-Private { param($p) Read-JsonFile -Path $p } @((Join-Path $TestDrive 'missing.json')) | Should -BeNullOrEmpty
        $empty = Join-Path $TestDrive 'empty.json'; Set-Content -LiteralPath $empty -Value '' -NoNewline
        Invoke-Private { param($p) Read-JsonFile -Path $p } @($empty) | Should -BeNullOrEmpty
    }
}

Describe 'Initialize-Settings merge' {
    It 'merges an existing settings file over the defaults so all 20 keys exist' {
        $path = Join-Path $TestDrive 'wacs-settings.json'
        [ordered]@{ ShareRoot = '\\NAS\Prod'; BaseName = 'example.com'; RequiredDomainsCsv = '*.example.com,example.com' } |
            ConvertTo-Json | Set-Content -LiteralPath $path -Encoding utf8BOM

        $merged = Invoke-Private { param($p) Initialize-Settings -Path $p } @($path)
        $merged.Count | Should -Be 20
        $merged['ShareRoot'] | Should -Be '\\NAS\Prod'
        $merged['DnsPlugin'] | Should -Be 'cloudflare'      # default filled in
        $merged['SecretsFileName'] | Should -Be 'export-secrets.json'
        $merged['EnableHybridUpdates'] | Should -Be $true
    }

    It 'throws when the file exists but lacks the core keys' {
        $path = Join-Path $TestDrive 'bad-settings.json'
        [ordered]@{ ShareRoot = '\\NAS\Prod' } | ConvertTo-Json | Set-Content -LiteralPath $path -Encoding utf8BOM
        { Invoke-Private { param($p) Initialize-Settings -Path $p } @($path) } | Should -Throw '*incomplete*'
    }
}
