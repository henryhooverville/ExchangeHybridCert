<#
.SYNOPSIS
    Deploys the latest certificate across Exchange (scheduled-task entry point).

.DESCRIPTION
    Imports the newest PFX from <ShareRoot>\Certs into LocalMachine\My, enables
    the configured services, and applies the hybrid and connector TLS
    identities. The import stage is deliberately strict about certificate
    transitions:

    - The new certificate is validated (present, Status = Valid,
      SMTP-enabled) on every send-connector source transport server before
      any connector change.
    - Connector and hybrid TLS identities are always (re)applied and verified –
      successive Let's Encrypt certificates share the same <I>issuer<S>subject
      string, so an equal value does not prove the new thumbprint took over.
    - If Exchange refuses removal of an old, connector-bound certificate, a
      controlled transition runs (stop transport services, clear connector
      bindings, remove the old certificate, re-bind to the new one, restart
      services – services are always restarted in a finally block).
    - Any material failure throws: the run never reports success with an
      incomplete transition.

.PARAMETER SettingsPath
    Path to wacs-settings.json. Defaults to wacs-settings.json next to the module.
.PARAMETER BaseName
    Base name for cert files and secrets lookup. Defaults to the settings BaseName value.
.PARAMETER PfxOverridePath
    Explicit PFX file to import instead of searching <ShareRoot>\Certs.
.PARAMETER Services
    Exchange services to enable (e.g. 'IIS,SMTP'). Defaults to the settings Services value.
.PARAMETER NoHybridUpdates
    Skip the hybrid configuration and connector updates. Defaults to -not settings EnableHybridUpdates.
.PARAMETER SendConnectorName
    Wildcard pattern for send connectors. Defaults to the settings SendConnectorName value.
.PARAMETER SendConnectorExact
    Exact send connector identities to update.
.PARAMETER AllSendConnectors
    Update all send connectors.
.PARAMETER ReceiveConnectorPattern
    Receive connector pattern. Empty defaults to '*Default Frontend <hostname>*'.
.PARAMETER NoCleanup
    Keep superseded certificates. Defaults to -not settings CleanupOldCerts.
.PARAMETER RestartIIS
    Additionally restart IIS after import. Defaults to the settings RestartIIS value.
.PARAMETER StartTranscript
    Record a transcript to <ShareRoot>\Logs.
.PARAMETER TranscriptPath
    Explicit transcript path for -StartTranscript.

.EXAMPLE
    Import-ExchangeHybridCert

    Runs the scheduled-task deployment with everything resolved from wacs-settings.json.
#>
function Import-ExchangeHybridCert {
    [CmdletBinding()]
    param(
        [string]$SettingsPath, [string]$BaseName, [string]$PfxOverridePath, [string]$Services,
        [switch]$NoHybridUpdates, [string]$SendConnectorName, [string[]]$SendConnectorExact, [switch]$AllSendConnectors,
        [string]$ReceiveConnectorPattern, [switch]$NoCleanup, [switch]$RestartIIS,
        [switch]$StartTranscript, [string]$TranscriptPath
    )

    $settings = Initialize-Settings -Path $SettingsPath
    $shareRoot = [string](Get-SettingValue -Settings $settings -Key 'ShareRoot')
    if ($BaseName -and $BaseName.Trim()) { $baseName = $BaseName } else { $baseName = [string](Get-SettingValue -Settings $settings -Key 'BaseName') }
    if ($Services -and $Services.Trim()) { $services = $Services } else { $services = [string](Get-SettingValue -Settings $settings -Key 'Services') }

    # Transcript (default: <ShareRoot>\Logs\Import-ExchangeHybrid_<host>_<ts>.log)
    if ($StartTranscript) {
        try {
            if (-not $TranscriptPath -or -not $TranscriptPath.Trim()) {
                $logsDir = Join-Path $shareRoot "Logs"
                if (-not (Test-Path -LiteralPath $logsDir)) { New-Item -ItemType Directory -Path $logsDir -Force | Out-Null }
                $ts = (Get-Date).ToString('yyyyMMdd-HHmmss')
                $TranscriptPath = Join-Path $logsDir ("Import-ExchangeHybrid_{0}_{1}.log" -f $env:COMPUTERNAME, $ts)
            }
            Start-Transcript -Path $TranscriptPath -Append | Out-Null
            Write-Log "Transcript started: $TranscriptPath" 'INFO'
        } catch {
            Write-Log "Failed to start transcript: $($_.Exception.Message)" 'WARN'
        }
    }

    try {
        Ensure-ExchangePSSession

        $certsDir = Join-Path $shareRoot 'Certs'

        # Secrets path: settings name, then legacy candidates
        $secretsFile = Join-Path $shareRoot ([string](Get-SettingValue -Settings $settings -Key 'SecretsFileName'))
        if (-not (Test-Path -LiteralPath $secretsFile)) {
            foreach ($cand in @('import.secrets.json','secrets.json')) {
                $p = Join-Path $shareRoot $cand
                if (Test-Path -LiteralPath $p) { $secretsFile = $p; break }
            }
        }
        Write-Log "Secrets path: $secretsFile"

        # Multi-pattern candidate search (simple-acme naming variants)
        if ($PfxOverridePath) {
            if (-not (Test-Path -LiteralPath $PfxOverridePath)) { throw "PFX override file missing: $PfxOverridePath" }
            $candidateFiles = @(Get-Item -LiteralPath $PfxOverridePath -ErrorAction Stop)
            Write-Log "Override path specified: using $PfxOverridePath"
        } else {
            if (-not (Test-Path -LiteralPath $certsDir)) { throw "Certs directory not found: $certsDir" }
            Write-Log "Searching for latest PFX in: $certsDir"
            $patterns = @("$baseName*.pfx", "_.$baseName*.pfx", "*$baseName*.pfx", "*.pfx")
            $candidateFiles = @()
            foreach ($pat in $patterns) {
                $found = Get-ChildItem -Path $certsDir -Filter $pat -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
                if ($found) { $candidateFiles += $found }
            }
            $candidateFiles = @($candidateFiles | Select-Object -Unique FullName)
        }
        if (-not $candidateFiles -or $candidateFiles.Count -eq 0) {
            throw "No candidate PFX files found under $certsDir matching '$baseName'"
        }

        # Resolve password (BaseName -> default; explicit param handled by Resolve-PfxPassword)
        $secretEntries = Get-SecretsEntries -Secrets (Load-Secrets -Path $secretsFile)
        $pfxPw = Resolve-PfxPassword -Entries $secretEntries -BaseName $baseName
        if (-not $pfxPw) { throw "No PFX password found. Ensure $secretsFile contains Key='$baseName' or Key='default'." }

        # Iterative decryption attempt (resolved password first, then all secret candidates)
        $candidatePws = @($pfxPw)
        foreach ($c in (Get-SecretPasswordCandidates -Entries $secretEntries)) {
            if ($candidatePws -notcontains $c) { $candidatePws += $c }
        }

        $x509 = $null
        $pfxPath = $null
        $bytes = $null
        foreach ($file in $candidateFiles) {
            if ($file.FullName) { $filePath = $file.FullName } else { $filePath = $file }
            try {
                $testBytes = [System.IO.File]::ReadAllBytes($filePath)
                $pwRef = [ref] $null
                $testCert = Import-PfxBytes -Bytes $testBytes -CandidatePasswords $candidatePws -UsedPassword $pwRef
                if ($testCert) {
                    $bytes = $testBytes
                    $x509 = $testCert
                    $pfxPath = $filePath
                    break
                }
            } catch {
                Write-Log "Failed parsing candidate $filePath with resolved secret. Trying next candidate..." 'DEBUG'
            }
        }
        if (-not $x509) {
            throw "Found PFX candidates under $certsDir, but none could be decrypted using the resolved secret."
        }

        if (-not $ReceiveConnectorPattern -or -not $ReceiveConnectorPattern.Trim()) {
            $ReceiveConnectorPattern = "*Default Frontend $(hostname)*"
        }

        $thumb = $x509.Thumbprint.ToUpperInvariant()
        $cn    = Get-CN -Subject $x509.Subject
        $tlsName = Get-CertTlsName -Cert $x509

        Write-Log "Selected PFX: $pfxPath"
        Write-Log "Thumbprint:   $thumb"
        if ($cn) { Write-Log "Subject CN:   $cn" }
        Write-Log "New TLS name: $tlsName"

        # Settings-driven behaviour switches
        if ($NoHybridUpdates) { $hybridEnabled = $false } else { $hybridEnabled = [bool](Get-SettingValue -Settings $settings -Key 'EnableHybridUpdates' $true) }
        if ($NoCleanup) { $cleanupEnabled = $false } else { $cleanupEnabled = [bool](Get-SettingValue -Settings $settings -Key 'CleanupOldCerts'  $true) }
        $restartIIS    = $RestartIIS -or [bool](Get-SettingValue -Settings $settings -Key 'RestartIIS' $false)
        if ($SendConnectorName -and $SendConnectorName.Trim()) { $sendConnName = $SendConnectorName } else { $sendConnName = [string](Get-SettingValue -Settings $settings -Key 'SendConnectorName') }

        # Optional diagnostics pre-flight
        if ($script:WacsDiagnose) {
            Write-Log "Running diagnostics (pre-flight)..." 'DIAG'
            try {
                $srvList = @()
                $sendConnDiag = $null
                try {
                    if ($AllSendConnectors) {
                        $sendConnDiag = Get-SendConnector -ErrorAction Stop
                    } elseif ($SendConnectorExact -and $SendConnectorExact.Count -gt 0) {
                        $sendConnDiag = @(foreach ($name in $SendConnectorExact) { Get-SendConnector -Identity $name -ErrorAction Stop })
                    } else {
                        $sendConnDiag = Get-SendConnector $sendConnName -ErrorAction Stop
                    }
                } catch { Write-Log "Diagnostic: Get-SendConnector failed: $($_.Exception.Message)" 'WARN' }

                if ($sendConnDiag) {
                    foreach ($sc in $sendConnDiag) { if ($sc.SourceTransportServers) { $srvList += @($sc.SourceTransportServers) } }
                    $srvList = $srvList | Select-Object -Unique
                    if ($srvList.Count -gt 0) {
                        Write-Log ("Diagnostic: Found {0} unique source servers: {1}" -f $srvList.Count, ($srvList -join ', ')) 'DIAG'
                        foreach ($s in $srvList) {
                            $res = Test-RemoteExchangeAccess -Server $s
                            if ($res.Access -eq 'OK') { $msg = 'OK' } else { $msg = "$($res.Access): $($res.Error)" }
                            Write-Log ("Diagnostic: Access test for '{0}': {1}" -f $res.Server, $msg) 'DIAG'
                        }
                    }
                }

                if ($hybridEnabled) {
                    try {
                        $hy = Get-HybridConfiguration -ErrorAction Stop
                        if ($hy -and $hy.TlsCertificateName) { $cur = $hy.TlsCertificateName } else { $cur = '<null>' }
                        Write-Log "Diagnostic: HybridConfiguration current TLS name: $cur" 'DIAG'
                    } catch {
                        Write-Log "Diagnostic: Get-HybridConfiguration failed: $($_.Exception.Message)" 'WARN'
                    }
                }
            } catch {
                Write-Log "Diagnostics encountered an error: $($_.Exception.Message)" 'WARN'
            }
        }

        # Local Import
        $existing = @(Get-ExchangeCertificate) | Where-Object Thumbprint -eq $thumb
        if (-not $existing) {
            Write-Log "Importing PFX into LocalMachine\My (local)"
            Import-ExchangeCertificate -FileData $bytes -Password (ConvertTo-SecureString -String $pfxPw -AsPlainText -Force) -PrivateKeyExportable:$true | Out-Null
        }
        Write-Log "Enabling services (local): $services"
        Enable-ExchangeCertificate -Thumbprint $thumb -Services $services -Force | Out-Null

        # Deployment health flag: any material hybrid/connector/transition
        # failure flips this to $false and the run reports failure (exit 1)
        # instead of claiming success.
        $deploymentHealthy = $true

        # Hybrid & Connectors
        if ($hybridEnabled) {
            try {
                # Always (re)apply and verify: an equal <I>issuer<S>subject
                # string does NOT prove the new thumbprint took over.
                Write-Log "Applying HybridConfiguration -TlsCertificateName: $tlsName"
                Set-HybridConfiguration -TlsCertificateName $tlsName -ErrorAction Stop
                Start-Sleep -Seconds 1
                $post = Get-HybridConfiguration -ErrorAction Stop
                if ($post.TlsCertificateName) { $postVal = $post.TlsCertificateName } else { $postVal = '<null>' }
                if ($postVal -ine $tlsName) {
                    throw "HybridConfiguration verification failed (expected '$tlsName', found '$postVal')"
                }
                Write-Log "HybridConfiguration TLS identity verified." 'DEBUG'
            } catch {
                Write-Log "Set-HybridConfiguration failed: $($_.Exception.Message)" 'ERROR'
                $deploymentHealthy = $false
            }

            # Send Connectors
            $sendConnectorsToUpdate = @()
            try {
                if ($AllSendConnectors) {
                    $sendConnectorsToUpdate = Get-SendConnector -ErrorAction Stop
                } elseif ($SendConnectorExact -and $SendConnectorExact.Count -gt 0) {
                    foreach ($name in $SendConnectorExact) {
                        $sc = Get-SendConnector -Identity $name -ErrorAction Stop
                        if ($sc) { $sendConnectorsToUpdate += $sc }
                    }
                } else {
                    $sendConnectorsToUpdate = Get-SendConnector $sendConnName -ErrorAction Stop
                }
            } catch {
                Write-Log "Failed to resolve send connectors: $($_.Exception.Message)" 'WARN'
            }

            if ($sendConnectorsToUpdate -and $sendConnectorsToUpdate.Count -gt 0) {
                foreach ($sc in $sendConnectorsToUpdate) {
                    $currentTls = $null
                    try { $currentTls = $sc.TlsCertificateName } catch {}

                    $srcServers = @()
                    try { $srcServers = @($sc.SourceTransportServers) } catch {}
                    if (-not $srcServers -or $srcServers.Count -eq 0) { $srcServers = @("$(hostname)") }

                    Write-Log ("Connector '{0}' sources: {1}" -f $sc.Name, ($srcServers -join ', '))

                    $missing = @()
                    foreach ($srv in $srcServers) {
                        if (-not (Test-CertPresentOnServer -Server $srv -Thumb $thumb)) {
                            Write-Log "Server '$srv' missing cert; importing via Exchange -Server..."
                            $ok = Ensure-CertOnServerExchange -Server $srv -PfxBytes $bytes -SecPassword (ConvertTo-SecureString -String $pfxPw -AsPlainText -Force)
                            if (-not $ok) { $missing += $srv }
                        }
                    }
                    if ($missing.Count -gt 0) {
                        Write-Log ("Send Connector '{0}': new certificate {1} could not be installed on: {2}" -f $sc.Name, $thumb, ($missing -join ', ')) 'ERROR'
                        $deploymentHealthy = $false
                    }

                    # The new thumbprint must be present, Valid and SMTP-enabled
                    # on EVERY source transport server before the old certificate
                    # is removed anywhere.
                    foreach ($srv in $srcServers) {
                        if (-not (Test-CertDeploymentOnServer -Server $srv -Thumb $thumb)) { $deploymentHealthy = $false }
                    }

                    # Always (re)apply and verify the connector TLS identity: a
                    # matching <I>issuer<S>subject string is NOT proof that the
                    # new thumbprint replaced the old certificate.
                    if ($null -ne $currentTls -and $currentTls -ne "") { $oldShown = $currentTls } else { $oldShown = "<null>" }
                    Write-Log ("Applying Send Connector '{0}' TLS identity (old='{1}' -> new='{2}')" -f $sc.Name, $oldShown, $tlsName)
                    try {
                        $sc | Set-SendConnector -TlsCertificateName $tlsName -ErrorAction Stop
                        $verified = Get-SendConnector -Identity $sc.Identity -ErrorAction Stop
                        if ($verified.TlsCertificateName -ine $tlsName) {
                            throw "verification failed (expected '$tlsName', found '$($verified.TlsCertificateName)')"
                        }
                        Write-Log ("Send Connector '{0}' TLS identity verified." -f $sc.Name) 'DEBUG'
                    } catch {
                        Write-Log ("Set-SendConnector '{0}' failed: {1}" -f $sc.Name, $_.Exception.Message) 'ERROR'
                        $deploymentHealthy = $false
                    }
                }
            }

            # Receive Connectors
            Write-Log "Checking Receive Connector '$ReceiveConnectorPattern' -TlsCertificateName"
            try {
                $rcs = @(Get-ReceiveConnector $ReceiveConnectorPattern -ErrorAction Stop)
                foreach ($rc in $rcs) {
                    $rcCurrent = $null
                    try { $rcCurrent = $rc.TlsCertificateName } catch {}
                    # Always (re)apply and verify (thumbprint-change safe).
                    if ($null -ne $rcCurrent -and $rcCurrent -ne "") { $oldRCShown = $rcCurrent } else { $oldRCShown = "<null>" }
                    Write-Log ("Applying Receive Connector '{0}' TLS identity (old='{1}' -> new='{2}')" -f $rc.Name, $oldRCShown, $tlsName)
                    try {
                        $rc | Set-ReceiveConnector -TlsCertificateName $tlsName -ErrorAction Stop
                        $verifiedRc = Get-ReceiveConnector -Identity $rc.Identity -ErrorAction Stop
                        if ($verifiedRc.TlsCertificateName -ine $tlsName) {
                            throw "verification failed (expected '$tlsName', found '$($verifiedRc.TlsCertificateName)')"
                        }
                        Write-Log ("Receive Connector '{0}' TLS identity verified." -f $rc.Name) 'DEBUG'
                    } catch {
                        Write-Log ("Set-ReceiveConnector '{0}' failed: {1}" -f $rc.Name, $_.Exception.Message) 'ERROR'
                        $deploymentHealthy = $false
                    }
                }
            } catch { Write-Log "ReceiveConnector query failed: $($_.Exception.Message)" 'WARN' }
        }

        # Cleanup Old Certs - only after a fully validated transition.
        if ($cleanupEnabled -and -not $deploymentHealthy) {
            throw "Certificate cleanup skipped because connector deployment did not fully validate (see ERROR lines above). The new certificate is imported, but the Exchange connector transition is incomplete; resolve the errors and re-run before removing older certificates."
        }
        if ($cleanupEnabled) {
            Write-Log "Removing older Exchange certificates matching subject (excluding $thumb)"
            try {
                $exNew = $null
                try { $exNew = Get-ExchangeCertificate -Thumbprint $thumb -ErrorAction Stop } catch {}
                $toRemove = @()

                if ($exNew) {
                    $domains = @()
                    if ($exNew.CertificateDomains) {
                        $domains = $exNew.CertificateDomains |
                            ForEach-Object { ($_ -replace '^\*\.', '') } |
                            Where-Object { $_ -and ($_ -match '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$') } |
                            Select-Object -Unique
                    }
                    if ($domains -and $domains.Count -gt 0) {
                        $cand = $null
                        try { $cand = Get-ExchangeCertificate -DomainName $domains -ErrorAction Stop } catch {}
                        if ($cand) { $toRemove += ($cand | Where-Object { $_.Thumbprint -ne $thumb }) }
                    }
                    if (-not $toRemove -or $toRemove.Count -eq 0) {
                        $subj = $exNew.Subject
                        if ($subj) {
                            $toRemove += (Get-ExchangeCertificate | Where-Object { $_.Thumbprint -ne $thumb -and $_.Subject -eq $subj })
                        }
                    }
                }

                $toRemove = @($toRemove | Select-Object -Unique)
                if ($toRemove -and $toRemove.Count -gt 0) {
                    Write-Log ("Cleanup: removing {0} older certificate(s)" -f $toRemove.Count)
                    $failedRemovals = @()
                    foreach ($oldCert in $toRemove) {
                        try {
                            Remove-ExchangeCertificate -Thumbprint $oldCert.Thumbprint -Confirm:$false -ErrorAction Stop
                            Write-Log ("Removed older cert {0}" -f $oldCert.Thumbprint)
                        } catch {
                            $removalError = $_.Exception.Message
                            if ($removalError -match '(?i)tagged with|break the mail flow') {
                                # Exchange is protecting a connector-bound legacy certificate.
                                # Run the controlled transition: stop transport -> clear bindings
                                # -> remove old cert -> re-bind to new cert -> restart transport.
                                Write-Log ("Removal of {0} refused: certificate is still bound to connector(s). Running controlled transition (brief transport stop)." -f $oldCert.Thumbprint) 'WARN'
                                $transitioned = Invoke-ConnectorCertTransition -OldThumb $oldCert.Thumbprint -NewThumb $thumb -TlsName $tlsName `
                                    -SendConnectors $sendConnectorsToUpdate -ReceiveConnectors $rcs
                                if ($transitioned) { continue }
                            }
                            Write-Log ("Failed to remove older cert {0}: {1}" -f $oldCert.Thumbprint, $removalError) 'ERROR'
                            $failedRemovals += $oldCert.Thumbprint
                        }
                    }
                    if ($failedRemovals.Count -gt 0) {
                        # Removal of the old certificate is the final validation of
                        # a completed transition. Exchange refusing removal
                        # (typically because a Send Connector still tags it) means
                        # the transition is incomplete - never bypass that
                        # protection; fix the connector TLS identities instead.
                        $deploymentHealthy = $false
                        Write-Log ("Old-certificate removal refused for {0} certificate(s): {1}. Even the controlled transition (stop transport, clear bindings, remove, re-bind) failed - check the connector states manually before re-running." -f $failedRemovals.Count, ($failedRemovals -join ', ')) 'ERROR'
                    }
                } else {
                    Write-Log "Cleanup: no older matching certificates found."
                }
            } catch {
                Write-Log "Cleanup failed: $($_.Exception.Message)" 'ERROR'
                $deploymentHealthy = $false
            }
        }

        if ($restartIIS) {
            Write-Log "Restarting IIS"
            iisreset /noforce | Out-Null
        }

        if (-not $deploymentHealthy) {
            throw "Certificate imported, but Exchange connector deployment was incomplete - see ERROR lines above. This run must be treated as failed, not as a clean completion."
        }

        Write-Log "Import/Configure completed successfully."

    } catch {
        Write-Log "ERROR: $($_.Exception.Message)" 'ERROR'
        if ($script:WacsDebugOn -and $_.ScriptStackTrace) {
            Write-Log "Stack: $($_.ScriptStackTrace)" 'DEBUG'
        }
        throw
    } finally {
        if ($StartTranscript) {
            try { Stop-Transcript | Out-Null } catch {}
        }
    }
}
