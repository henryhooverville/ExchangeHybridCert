# =====================================================================
# 6. EXCHANGE HELPERS
# =====================================================================

function Ensure-ExchangePSSession {
    if (Get-Command Import-ExchangeCertificate -ErrorAction SilentlyContinue) { return }
    $ps1 = $env:ExchangeInstallPath
    if ($ps1) { $ps1 = Join-Path $ps1 "bin\RemoteExchange.ps1" }
    if (-not $ps1 -or -not (Test-Path -LiteralPath $ps1)) {
        $ps1 = "C:\Program Files\Microsoft\Exchange Server\V15\bin\RemoteExchange.ps1"
    }
    if (Test-Path -LiteralPath $ps1) {
        . $ps1
        try { Connect-ExchangeServer -auto -ErrorAction Stop | Out-Null; Write-Log "Connected Exchange PS session." 'DIAG' } catch { Write-Log "Connect-ExchangeServer failed: $($_.Exception.Message)" 'WARN' }
    }
    if (-not (Get-Command Import-ExchangeCertificate -ErrorAction SilentlyContinue)) {
        throw "Exchange cmdlets unavailable. Run from EMS or ensure RemoteExchange.ps1 is present."
    }
}

function Classify-RemoteError {
    param([string]$Message)
    if ($Message -match '(?i)access is denied|0x5') { return 'AccessDenied' }
    if ($Message -match '(?i)rpc server is unavailable|0x6ba|winrm|endpoint not found') { return 'Connectivity' }
    if ($Message -match "(?i)couldn.?t be found|not recognized") { return 'NotFound' }
    return 'Other'
}

function Test-CertPresentOnServer {
    param([string]$Server, [string]$Thumb)
    try { $null = Get-ExchangeCertificate -Server $Server -Thumbprint $Thumb -ErrorAction Stop; return $true } catch { return $false }
}

function Test-RemoteExchangeAccess {
    param([string]$Server)
    try {
        $null = Get-ExchangeCertificate -Server $Server -ErrorAction Stop | Select-Object -First 1
        return [pscustomobject]@{ Server=$Server; Access='OK'; Note='Get-ExchangeCertificate succeeded' }
    } catch {
        $msg = $_.Exception.Message
        $kind = Classify-RemoteError -Message $msg
        return [pscustomobject]@{ Server=$Server; Access=$kind; Error=$msg }
    }
}

function Ensure-CertOnServerExchange {
    param(
        [string]$Server,
        [byte[]]$PfxBytes,
        [SecureString]$SecPassword,
        [switch]$EnableIIS
    )
    try {
        # If running locally, omit -Server parameter for speed and reliability
        if ($Server -ieq $env:COMPUTERNAME -or $Server -ieq 'localhost') {
            $imported = Import-ExchangeCertificate -FileData $PfxBytes -Password $SecPassword -PrivateKeyExportable:$true -ErrorAction Stop
        } else {
            $imported = Import-ExchangeCertificate -Server $Server -FileData $PfxBytes -Password $SecPassword -PrivateKeyExportable:$true -ErrorAction Stop
        }

        $thumbLocal = $null
        if ($imported -and $imported.Thumbprint) {
            $thumbLocal = $imported.Thumbprint
        } else {
            $thumbLocal = (Get-ExchangeCertificate -Server $Server | Sort-Object NotAfter -Descending | Select-Object -First 1).Thumbprint
        }
        if (-not $thumbLocal) { throw "Import on $Server succeeded but thumbprint couldn't be determined." }

        Enable-ExchangeCertificate -Server $Server -Thumbprint $thumbLocal -Services SMTP -Force | Out-Null
        if ($EnableIIS) { Enable-ExchangeCertificate -Server $Server -Thumbprint $thumbLocal -Services IIS -Force | Out-Null }

        Write-Log "Exchange(remote): '$Server' imported/enabled cert $thumbLocal" 'DEBUG'
        return $true
    } catch {
        $msg = $_.Exception.Message
        $kind = Classify-RemoteError -Message $msg
        Write-Log "Exchange(remote) on '$Server' failed [$kind]: $msg" 'WARN'
        return $false
    }
}

# Post-deployment validation: the new thumbprint must exist, be Valid, and be
# SMTP-enabled on a server. An equal connector TLS identity string is NOT
# proof of a completed transition - successive Let's Encrypt certificates
# share the same <I>issuer<S>subject while the thumbprint changes.
function Test-CertDeploymentOnServer {
    param([string]$Server, [string]$Thumb)
    $serverCert = $null
    try {
        $serverCert = Get-ExchangeCertificate -Server $Server -Thumbprint $Thumb -ErrorAction Stop
    } catch {
        Write-Log "Thumbprint $Thumb not found on server '$Server': $($_.Exception.Message)" 'ERROR'
        return $false
    }
    if ($serverCert.Status -ne 'Valid') {
        Write-Log "Certificate $Thumb is not valid on server '$Server' (Status: $($serverCert.Status))" 'ERROR'
        return $false
    }
    if ("$($serverCert.Services)" -notmatch 'SMTP') {
        Write-Log "Certificate $Thumb is not SMTP-enabled on server '$Server' (Services: $($serverCert.Services))" 'ERROR'
        return $false
    }
    return $true
}

# Controlled legacy-certificate transition. Exchange refuses to remove a
# certificate that is still bound to a connector: when the new certificate
# has the SAME <I>issuer<S>subject string, reapplying -TlsCertificateName
# can leave the binding resolving to the OLD thumbprint, and Remove-
# ExchangeCertificate fails with "Removing and replacing certificates from
# Send Connector would break the mail flow". The known-good remediation is:
#   1) stop the transport services,
#   2) clear the connector bindings (-TlsCertificateName $null),
#   3) remove the old certificate,
#   4) re-bind the connectors to the new certificate,
#   5) restart the transport services.
# Services are restarted in a finally block so mail flow is never left down,
# even if a step fails mid-transition. Returns $true on success.
function Invoke-ConnectorCertTransition {
    param(
        [string]$OldThumb,
        [string]$NewThumb,
        [string]$TlsName,
        [object[]]$SendConnectors = @(),
        [object[]]$ReceiveConnectors = @()
    )

    # Tolerate null/undefined connector lists (e.g. hybrid updates disabled)
    if ($null -eq $SendConnectors)    { $SendConnectors = @() }
    if ($null -eq $ReceiveConnectors) { $ReceiveConnectors = @() }

    $svcNames = @('MSExchangeTransport', 'MSExchangeFrontEndTransport')
    $svcStates = @{}
    foreach ($svc in $svcNames) {
        try { $svcStates[$svc] = (Get-Service -Name $svc -ErrorAction Stop).Status } catch { $svcStates[$svc] = $null }
    }

    try {
        foreach ($svc in $svcNames) {
            if ($svcStates[$svc] -eq 'Running') {
                Write-Log "Stopping service $svc for controlled certificate transition" 'WARN'
                Stop-Service -Name $svc -Force -ErrorAction Stop
            }
        }

        # 1) Clear the connector bindings so the old certificate is released
        foreach ($sc in $SendConnectors) {
            try { $sc | Set-SendConnector -TlsCertificateName $null -ErrorAction Stop }
            catch { throw "Failed to clear TLS binding on Send Connector '$($sc.Name)': $($_.Exception.Message)" }
        }
        foreach ($rc in $ReceiveConnectors) {
            try { $rc | Set-ReceiveConnector -TlsCertificateName $null -ErrorAction Stop }
            catch { throw "Failed to clear TLS binding on Receive Connector '$($rc.Name)': $($_.Exception.Message)" }
        }
        Write-Log "Connector TLS bindings cleared."

        # 2) Remove the old certificate (now unbound)
        Remove-ExchangeCertificate -Thumbprint $OldThumb -Confirm:$false -ErrorAction Stop
        Write-Log "Removed older cert $OldThumb (after clearing connector bindings)"

        # 3) Re-bind the connectors to the new certificate and verify
        foreach ($sc in $SendConnectors) {
            $sc | Set-SendConnector -TlsCertificateName $TlsName -ErrorAction Stop
            $verified = Get-SendConnector -Identity $sc.Identity -ErrorAction Stop
            if ($verified.TlsCertificateName -ine $TlsName) {
                throw "Send Connector '$($sc.Name)' rebinding verification failed"
            }
        }
        foreach ($rc in $ReceiveConnectors) {
            $rc | Set-ReceiveConnector -TlsCertificateName $TlsName -ErrorAction Stop
            $verifiedRc = Get-ReceiveConnector -Identity $rc.Identity -ErrorAction Stop
            if ($verifiedRc.TlsCertificateName -ine $TlsName) {
                throw "Receive Connector '$($rc.Name)' rebinding verification failed"
            }
        }
        Write-Log "Connector TLS identities re-bound to the new certificate ($NewThumb)."
        return $true
    } catch {
        Write-Log "Controlled certificate transition failed: $($_.Exception.Message)" 'ERROR'
        return $false
    } finally {
        # Services are ALWAYS restarted - never leave transport stopped.
        foreach ($svc in $svcNames) {
            if ($svcStates[$svc] -eq 'Running') {
                try { Start-Service -Name $svc -ErrorAction Stop; Write-Log "Restarted service $svc" }
                catch { Write-Log "Failed to restart service $svc - start it manually: $($_.Exception.Message)" 'ERROR' }
            }
        }
    }
}
