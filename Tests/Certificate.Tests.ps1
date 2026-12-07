BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'ExchangeHybridCert.psd1') -Force
    function Invoke-Private {
        param([scriptblock]$Body, [object[]]$Arguments = @())
        & (Get-Module ExchangeHybridCert) $Body @Arguments
    }

    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=mail.example.com', $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $script:cert = $req.CreateSelfSigned([System.DateTimeOffset]::Now.AddDays(-1), [System.DateTimeOffset]::Now.AddYears(1))
}

Describe 'TLS name construction' {
    It 'builds the <I>issuer<S>subject TLS name' {
        $tls = Invoke-Private { param($c) Get-CertTlsName -Cert $c } @($cert)
        $tls | Should -Be ('<I>{0}<S>{1}' -f $cert.Issuer, $cert.Subject)
        $tls | Should -Match '^<I>CN=mail\.example\.com<S>CN=mail\.example\.com$'
    }

    It 'extracts the CN from a subject string' {
        Invoke-Private { Get-CN -Subject 'CN=mail.example.com,O=Org,C=GB' } | Should -Be 'mail.example.com'
    }

    It 'detects a self-signed certificate' {
        Invoke-Private { param($c) Is-SelfSigned -Cert $c } @($cert) | Should -Be $true
    }

    It 'lists the CN as a present domain' {
        $domains = Invoke-Private { param($c) Get-CertDomains -Cert $c } @($cert)
        $domains | Should -Contain 'mail.example.com'
    }
}

Describe 'Classify-RemoteError' {
    It 'classifies access denied, connectivity, not found and other' {
        Invoke-Private { Classify-RemoteError -Message 'Access is denied. 0x5' } | Should -Be 'AccessDenied'
        Invoke-Private { Classify-RemoteError -Message 'The RPC server is unavailable. (0x6ba)' } | Should -Be 'Connectivity'
        Invoke-Private { Classify-RemoteError -Message "The term couldn't be found" } | Should -Be 'NotFound'
        Invoke-Private { Classify-RemoteError -Message 'something else entirely' } | Should -Be 'Other'
    }
}
