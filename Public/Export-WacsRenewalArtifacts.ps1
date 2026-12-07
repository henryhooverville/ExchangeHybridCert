<#
.SYNOPSIS
    Generates the post-renewal certificate artifacts (PFX/PEM/CER) on the share.

.DESCRIPTION
    The win-acme post-install hook entry point. Acquires the new certificate
    using the wildcard-aware PFX candidate ordering in <ShareRoot>\Certs (or,
    with -AllowStoreFallback, from the local certificate store by thumbprint),
    validates the required SANs, resolves the export password (explicit
    override > BaseName key > any SAN key > default key > the password that
    imported the source PFX), archives timestamped copies under
    <ShareRoot>\Archive and refreshes the current artifacts in
    <ShareRoot>\Certs. Never prompts; fails fast when the password cannot be
    resolved.

.PARAMETER SettingsPath
    Path to wacs-settings.json. Defaults to wacs-settings.json next to the module.
.PARAMETER NewCertThumbprint
    Thumbprint of the new certificate (passed by win-acme as {CertThumbprint}); used for logging and the store fallback.
.PARAMETER FriendlyName
    Optional renewal friendly name, used for logging.
.PARAMETER OutputRoot
    Share root. Defaults to the settings ShareRoot value.
.PARAMETER RequiredDomainsCsv
    Comma-separated SAN list. Defaults to the settings RequiredDomainsCsv value.
.PARAMETER SecretsPath
    Path to the secrets file. Defaults to <ShareRoot>\<SecretsFileName>.
.PARAMETER ExportPfxPassword
    Explicit export password override (win-acme passes {CachePassword}).
.PARAMETER AllowStoreFallback
    Allow falling back to the local certificate store by thumbprint when no PFX candidate imports.

.EXAMPLE
    Export-WacsRenewalArtifacts -NewCertThumbprint 'A1B2...' -OutputRoot '\\NAS\Share' -RequiredDomainsCsv '*.example.com,example.com' -ExportPfxPassword 'secret'
#>
function Export-WacsRenewalArtifacts {
    [CmdletBinding()]
    param([string]$SettingsPath, [string]$NewCertThumbprint, [string]$FriendlyName, [string]$OutputRoot, [string]$RequiredDomainsCsv, [string]$SecretsPath, [string]$ExportPfxPassword, [switch]$AllowStoreFallback)

    $settings = Initialize-Settings -Path $SettingsPath

    if ($OutputRoot -and $OutputRoot.Trim()) { $shareRoot = $OutputRoot } else { $shareRoot = [string](Get-SettingValue -Settings $settings -Key 'ShareRoot') }
    if ($RequiredDomainsCsv -and $RequiredDomainsCsv.Trim()) { $domainsCsv = $RequiredDomainsCsv } else { $domainsCsv = [string](Get-SettingValue -Settings $settings -Key 'RequiredDomainsCsv') }
    if (-not $shareRoot -or -not $domainsCsv) { throw "OutputRoot/ShareRoot and RequiredDomainsCsv must be resolvable (parameters or settings)." }

    Write-Log "Thumbprint $NewCertThumbprint"
    if ($FriendlyName) { Write-Log "FriendlyName $FriendlyName" }
    Write-Log "OutputRoot $shareRoot"
    Write-Log "RequiredDomainsCsv $domainsCsv"

    $outRoot    = Ensure-Folder -Path $shareRoot
    $archiveDir = Ensure-Folder -Path (Join-Path $outRoot 'Archive')
    $certsDir   = Ensure-Folder -Path (Join-Path $outRoot 'Certs')

    if (-not $SecretsPath -or -not $SecretsPath.Trim()) {
        $SecretsPath = Join-Path $outRoot ([string](Get-SettingValue -Settings $settings -Key 'SecretsFileName'))
    }
    Write-Log "Secrets path: $SecretsPath"

    $secretsRaw = Load-Secrets -Path $SecretsPath
    $secretEntries = Get-SecretsEntries -Secrets $secretsRaw
    if ($script:WacsDebugOn) {
        if ($secretEntries) { $keys = ($secretEntries | ForEach-Object { $_.Key }) -join ', ' } else { $keys = '(none)' }
        Write-Log "secrets keys detected: $keys" 'DEBUG'
    }
    if (-not $secretEntries -or $secretEntries.Count -eq 0) {
        Write-Log "No usable secrets found. Import/export will require -ExportPfxPassword." 'WARN'
    }
    $secretCandidates = Get-SecretPasswordCandidates -Entries $secretEntries

    $requiredDomains = Get-RequiredDomains -Csv $domainsCsv
    Write-Log "Required domains: $($requiredDomains -join ', ')"

    # Tentative base from required domains (prefer non-wildcard; else first entry)
    $tentativeBase = ($requiredDomains | Where-Object { $_ -notmatch '^\*\.' } | Select-Object -First 1)
    if (-not $tentativeBase) { $tentativeBase = ($requiredDomains | Select-Object -First 1) }
    if ($tentativeBase -like '*.*') { $tentativeBase = ($tentativeBase -replace '^\*\.', '') }
    $hasWildcard = (($requiredDomains | Where-Object { $_ -match '^\*\.' }) -ne $null)

    # Acquire the certificate: PFX candidates in wildcard-aware order
    $candidates = Find-PfxCandidates -CertsDir $certsDir -BaseName $tentativeBase -WildcardPresent:$hasWildcard
    if ($script:WacsDebugOn) {
        Write-Log ("PFX candidate order: {0}" -f (($candidates | ForEach-Object { $_.Name }) -join ' | ')) 'DEBUG'
    }

    $cert = $null
    $usedImportPw = $null
    foreach ($file in $candidates) {
        Write-Log "Attempting to import candidate PFX: $($file.FullName)"
        $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
        $pwRef = [ref] $null
        $cert = Import-PfxBytes -Bytes $bytes -CandidatePasswords $secretCandidates -UsedPassword $pwRef
        if ($cert) {
            $usedImportPw = $pwRef.Value
            Write-Log "Imported certificate from candidate PFX"
            break
        } else {
            Write-Log "Failed to import candidate: $($file.Name) with provided secrets" 'WARN'
        }
    }

    # Optional fallback to the Windows cert store by thumbprint
    if (-not $cert -and $AllowStoreFallback -and $NewCertThumbprint) {
        Write-Log "Falling back to certificate store lookup by thumbprint" 'WARN'
        $cert = Get-CertificateFromStores -Thumbprint $NewCertThumbprint
    }

    if (-not $cert) {
        throw "Certificate not found. Could not import from \Certs (and no store fallback allowed)."
    }

    $present = Get-CertDomains -Cert $cert
    Write-Log "Certificate SAN/subjects: $($present -join ', ')"
    $missing = Test-RequiredDomainsPresent -Required $requiredDomains -Present $present
    if ($missing.Count -gt 0) {
        Write-Log "Certificate is missing required SAN(s): $($missing -join ', ')" 'WARN'
    }

    $baseName = Choose-BaseName -Required $requiredDomains -Present $present
    if (-not $baseName) { $baseName = $NewCertThumbprint.ToLower() }
    Write-Log "Base name for files: $baseName"

    $timestamp   = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $archiveBase = Join-Path $archiveDir ("{0}_{1}" -f $baseName, $timestamp)

    # Resolve export password (ParamOverride -> BaseName -> SAN -> default -> import pw)
    if ($script:WacsDebugOn) {
        Write-Log ("Matching keys sought -> BaseName: {0}; SANs: {1}" -f $baseName, ($present -join ', ')) 'DEBUG'
        if ([string]::IsNullOrEmpty($ExportPfxPassword)) { $paramOverrideFlag = 'No' } else { $paramOverrideFlag = 'Yes' }
        if ([string]::IsNullOrEmpty($usedImportPw)) { $importPwFlag = 'No' } else { $importPwFlag = 'Yes' }
        Write-Log ("Password resolution inputs -> BaseName: {0}; ParamOverride: {1}; ImportPwPresent: {2}" -f $baseName, $paramOverrideFlag, $importPwFlag) 'DEBUG'
    }

    $resolvedExportPw = Resolve-PfxPassword -Entries $secretEntries -BaseName $baseName -PresentDomains $present -ParamOverride $ExportPfxPassword -ImportPw $usedImportPw
    if (-not $resolvedExportPw) {
        throw "Export PFX password not found. Provide -ExportPfxPassword or configure a secrets entry (default/BaseName/SAN) in $SecretsPath."
    }

    $pwSource = '(none)'
    if ($ExportPfxPassword) { $pwSource = 'parameter' }
    elseif ($usedImportPw -and $resolvedExportPw -eq $usedImportPw) { $pwSource = 'import password' }
    elseif ($secretEntries) { $pwSource = 'secrets file' }
    Write-Log "Resolved export PFX password source: $pwSource"

    # Paths for artifacts (Archive)
    $archivePfx     = "${archiveBase}.pfx"
    $archiveCer     = "${archiveBase}.cer"
    $archivePem     = "${archiveBase}.pem"
    $archiveFullPem = "${archiveBase}-fullchain.pem"

    Export-PfxWithPassword -Cert $cert -DestPfxPath $archivePfx -Password $resolvedExportPw
    Write-Log "Archived PFX: $archivePfx"

    Export-LeafCer      -Cert $cert -CerPath $archiveCer
    Export-LeafPem      -Cert $cert -PemPath $archivePem
    Export-FullChainPem -Cert $cert -FullChainPemPath $archiveFullPem
    Write-Log "Archived CER/PEM: $archiveCer ; $archivePem ; $archiveFullPem"

    # Copy "current" artifacts to \Certs (overwrite)
    $currentPfx     = Join-Path $certsDir ("{0}.pfx" -f $baseName)
    $currentCer     = Join-Path $certsDir ("{0}.cer" -f $baseName)
    $currentPem     = Join-Path $certsDir ("{0}.pem" -f $baseName)
    $currentFullPem = Join-Path $certsDir ("{0}-fullchain.pem" -f $baseName)

    Copy-Item -LiteralPath $archivePfx     -Destination $currentPfx     -Force
    Copy-Item -LiteralPath $archiveCer     -Destination $currentCer     -Force
    Copy-Item -LiteralPath $archivePem     -Destination $currentPem     -Force
    Copy-Item -LiteralPath $archiveFullPem -Destination $currentFullPem -Force

    Write-Log "Updated current \Certs:"
    Write-Log "  $currentPfx"
    Write-Log "  $currentCer"
    Write-Log "  $currentPem"
    Write-Log "  $currentFullPem"
    Write-Log "Export completed successfully."
}
