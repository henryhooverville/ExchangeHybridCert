# =====================================================================
# 5. CERTIFICATE & PFX HELPERS
# =====================================================================

function Get-RequiredDomains {
    param([string]$Csv)
    ($Csv -split ',') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' } | Sort-Object -Unique
}

function Get-CertDomains {
    <#
      Returns lower-cased list of SAN DNS names (plus CN as fallback) from a cert.
      Note: Detect SAN by OID to avoid localized FriendlyName lookups.
    #>
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    $dns = New-Object System.Collections.Generic.List[string]
    $cn = $Cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false)
    if ($cn) { [void]$dns.Add($cn.ToLowerInvariant()) }
    foreach ($ext in $Cert.Extensions) {
        if ($ext.Oid.Value -eq '2.5.29.17') {
            $data = $ext.Format($true)
            $data -split "`n" | ForEach-Object {
                $line = $_.Trim()
                if ($line -match '^DNS Name=(.+)$') {
                    [void]$dns.Add($Matches[1].Trim().ToLowerInvariant())
                }
            }
        }
    }
    return ,($dns | Sort-Object -Unique)
}

function Test-RequiredDomainsPresent {
    param([string[]]$Required, [string[]]$Present)
    $missing = @()
    foreach ($r in $Required) { if ($Present -notcontains $r) { $missing += $r } }
    return ,$missing
}

function Choose-BaseName {
    param([string[]]$Required, [string[]]$Present)
    $candidate = $Required | Where-Object { $_ -notmatch '^\*\.' } | Where-Object { $Present -contains $_ } | Select-Object -First 1
    if (-not $candidate) { $candidate = $Present | Where-Object { $_ -notmatch '^\*\.' } | Select-Object -First 1 }
    if (-not $candidate) { $candidate = ($Present | Select-Object -First 1) }
    if ($candidate -like '*.*') { return $candidate -replace '^\*\.', '' }
    return $candidate
}

function Get-CN {
    param([string]$Subject)
    ($Subject -split ',') | Where-Object { $_ -like 'CN=*' } |
        ForEach-Object { $_.Split('=')[1].Trim() } | Select-Object -First 1
}

function Get-CertTlsName {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    return ("<I>{0}<S>{1}" -f $Cert.Issuer, $Cert.Subject)
}

function Is-SelfSigned {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    return ($Cert.Subject -eq $Cert.Issuer)
}

function Get-CertChain {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    $chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::IgnoreWrongUsage
    [void]$chain.Build($Cert)
    return ,($chain.ChainElements | ForEach-Object { $_.Certificate })
}

function To-Pem {
    param([byte[]]$Raw, [string]$Header, [string]$Footer)
    $b64 = [System.Convert]::ToBase64String($Raw)
    $chunks = ($b64 -split "(.{1,64})" | Where-Object { $_ -ne '' })
    return @($Header) + $chunks + @($Footer) -join "`r`n"
}

function Export-LeafCer {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [string]$CerPath)
    Export-Certificate -Cert $Cert -FilePath $CerPath -Type CERT -Force | Out-Null
}

function Export-LeafPem {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [string]$PemPath)
    $raw = $Cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    $pem = To-Pem -Raw $raw -Header '-----BEGIN CERTIFICATE-----' -Footer '-----END CERTIFICATE-----'
    Set-Content -LiteralPath $PemPath -Value $pem -NoNewline -Encoding ascii
}

function Export-FullChainPem {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [string]$FullChainPemPath)
    $chain = Get-CertChain -Cert $Cert
    if ($chain.Count -gt 0 -and (Is-SelfSigned -Cert $chain[-1])) {
        $chain = @($chain[0..($chain.Count-2)])
    }
    $parts = @()
    foreach ($c in $chain) {
        $parts += To-Pem -Raw $c.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert) -Header '-----BEGIN CERTIFICATE-----' -Footer '-----END CERTIFICATE-----'
    }
    Set-Content -LiteralPath $FullChainPemPath -Value ($parts -join "`r`n") -NoNewline -Encoding ascii
}

function Export-PfxWithPassword {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        [string]$DestPfxPath,
        [string]$Password
    )
    if (-not $Password) { throw "Export PFX password not resolved. Check secrets file or pass -ExportPfxPassword." }

    $sec = ConvertTo-SecureString -String $Password -AsPlainText -Force

    # Open a temporary Current User store so the native cmdlet can see the key
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store("My", "CurrentUser")
    $store.Open("ReadWrite")
    try {
        $store.Add($Cert)
        Export-PfxCertificate -Cert $Cert -FilePath $DestPfxPath -Password $sec -Force | Out-Null
    }
    finally {
        # Clean up immediately so no zombie keys are left behind
        $store.Remove($Cert)
        $store.Close()
    }
}

# Attempt to import PFX bytes with a set of candidate passwords (provider-safe).
# Returns the imported X509Certificate2 and sets $UsedPassword, or $null.
function Import-PfxBytes {
    param(
        [byte[]]$Bytes,
        [string[]]$CandidatePasswords,
        [ref]$UsedPassword
    )
    $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet `
        -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet `
        -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable

    if ($CandidatePasswords) {
        foreach ($pw in $CandidatePasswords) {
            try {
                $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2
                $cert.Import($Bytes, $pw, $flags)
                $UsedPassword.Value = $pw
                return $cert
            } catch {
                Write-Log "Password attempt failed (masked)." 'DEBUG'
            }
        }
    }

    # Last attempt: empty password
    try {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2
        $cert.Import($Bytes, "", $flags)
        $UsedPassword.Value = ""
        return $cert
    } catch {
        Write-Log "Empty password attempt failed." 'DEBUG'
    }
    return $null
}

# Wildcard-aware PFX candidate ordering for the export stage:
#   exact <base>.pfx and _.<base>.pfx (underscore preferred when wildcard SANs
#   are required), then *<base>*.pfx newest-first, then the newest *.pfx.
function Find-PfxCandidates {
    param(
        [Parameter(Mandatory=$true)][string]$CertsDir,
        [Parameter(Mandatory=$true)][string]$BaseName,
        [switch]$WildcardPresent
    )

    $candidates = New-Object System.Collections.Generic.List[System.IO.FileInfo]

    $exactPath      = Join-Path $CertsDir ("{0}.pfx" -f $BaseName)
    $underscorePath = Join-Path $CertsDir ("_.{0}.pfx" -f $BaseName)

    if ($WildcardPresent) { $orderedPreferred = @($underscorePath, $exactPath) } else { $orderedPreferred = @($exactPath, $underscorePath) }
    foreach ($p in $orderedPreferred) {
        if (Test-Path -LiteralPath $p) {
            $item = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
            if ($item) { [void]$candidates.Add($item) }
        }
    }

    $patternMatches = Get-ChildItem -LiteralPath $CertsDir -Filter '*.pfx' -File -ErrorAction SilentlyContinue |
                      Where-Object { $_.Name -like ("*{0}*" -f $BaseName) } |
                      Sort-Object LastWriteTime -Descending
    foreach ($m in $patternMatches) {
        if (-not ($candidates | Where-Object { $_.FullName -ieq $m.FullName })) { [void]$candidates.Add($m) }
    }

    $newest = Get-ChildItem -LiteralPath $CertsDir -Filter '*.pfx' -File -ErrorAction SilentlyContinue |
              Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($newest -and -not ($candidates | Where-Object { $_.FullName -ieq $newest.FullName })) { [void]$candidates.Add($newest) }

    return ,$candidates
}

function Get-CertificateFromStores {
    param([string]$Thumbprint)
    $thumb = $Thumbprint -replace '\s','' -replace '[^0-9A-Fa-f]',''
    $stores = @('Cert:\LocalMachine\My', 'Cert:\LocalMachine\WebHosting')
    foreach ($store in $stores) {
        try {
            Write-Log "Searching store $store for thumbprint $thumb" 'DEBUG'
            $c = Get-ChildItem -Path $store -ErrorAction SilentlyContinue |
                 Where-Object { $_.Thumbprint -ieq $thumb } |
                 Select-Object -First 1
            if ($c) {
                Write-Log "Found certificate in $store"
                return $c
            }
        } catch {
            Write-Log "Error accessing $store $($_.Exception.Message)" 'WARN'
        }
    }
    return $null
}
