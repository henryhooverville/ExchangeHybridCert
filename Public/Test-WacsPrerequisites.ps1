<#
.SYNOPSIS
    Read-only prerequisite verification (run as the service account).

.DESCRIPTION
    Checks, without changing anything: settings and secrets parseability,
    share reachability and writability, wacs.exe and DNS plugin presence
    (cloudflare DLL or script paths), Exchange cmdlets, Exchange Trusted
    Subsystem membership (token-group aware, handles nested and cross-domain
    groups), the local 'Exchange Servers' group, and remote Exchange access
    to the send-connector source servers (or -Servers). Returns $true when all
    checks pass, $false otherwise; failures include remediation text.

.PARAMETER SettingsPath
    Path to wacs-settings.json. Defaults to wacs-settings.json next to the module.
.PARAMETER Servers
    Explicit server list for the remote-access checks. Defaults to the source transport servers of the configured send connectors.
.PARAMETER SkipExchangeChecks
    Skip all Exchange-related checks (settings, share, secrets, wacs.exe and DNS plugin are still checked).

.EXAMPLE
    Test-WacsPrerequisites

.EXAMPLE
    Test-WacsPrerequisites -Servers 'EX01', 'EX02' -SkipExchangeChecks
#>
function Test-WacsPrerequisites {
    [OutputType([bool])]
    [CmdletBinding()]
    param([string]$SettingsPath, [string[]]$Servers, [switch]$SkipExchangeChecks)

    $settings = Initialize-Settings -Path $SettingsPath
    $shareRoot = [string](Get-SettingValue -Settings $settings -Key 'ShareRoot')

    Write-Log "Verification starting (read-only checks)."

    # ---------------- Settings ----------------
    Add-VerifyResult -Check 'Settings file' -Result 'OK' -Details $script:WacsSettingsPath

    # ---------------- Share ----------------
    if (Test-Path -LiteralPath $shareRoot) {
        Add-VerifyResult -Check 'Share reachable' -Result 'OK' -Details $shareRoot
        $probePath = Join-Path $shareRoot ('.wacs-verify-probe_{0}' -f (Get-Date -Format 'yyyyMMddHHmmss'))
        try {
            Set-Content -LiteralPath $probePath -Value 'probe' -Encoding ASCII -ErrorAction Stop
            Remove-Item -LiteralPath $probePath -Force -ErrorAction Stop
            Add-VerifyResult -Check 'Share writability' -Result 'OK' -Details 'write/delete probe succeeded'
        } catch {
            Add-VerifyResult -Check 'Share writability' -Result 'FAIL' -Details "cannot write to $shareRoot - grant the service account Modify rights on the share"
        }
    } else {
        Add-VerifyResult -Check 'Share reachable' -Result 'FAIL' -Details "$shareRoot not reachable - check share permissions and network"
    }

    # ---------------- Secrets ----------------
    $secretsFile = Join-Path $shareRoot ([string](Get-SettingValue -Settings $settings -Key 'SecretsFileName'))
    if (Test-Path -LiteralPath $secretsFile) {
        try {
            $entries = Get-SecretsEntries -Secrets (Load-Secrets -Path $secretsFile)
            if ($entries -and $entries.Count -gt 0) {
                Add-VerifyResult -Check 'Secrets file' -Result 'OK' -Details ("$secretsFile ($($entries.Count) entries)")
            } else {
                Add-VerifyResult -Check 'Secrets file' -Result 'WARN' -Details "$secretsFile has no usable entries - import will need an explicit password"
            }
        } catch {
            Add-VerifyResult -Check 'Secrets file' -Result 'FAIL' -Details "$secretsFile cannot be parsed: $($_.Exception.Message)"
        }
    } else {
        Add-VerifyResult -Check 'Secrets file' -Result 'FAIL' -Details "$secretsFile not found - create it (Key/Secret JSON, never in settings)"
    }

    # ---------------- wacs.exe + DNS plugin ----------------
    $wacsPath = [string](Get-SettingValue -Settings $settings -Key 'WacsPath')
    $plugin   = ([string](Get-SettingValue -Settings $settings -Key 'DnsPlugin')).Trim().ToLowerInvariant()
    if (Test-Path -LiteralPath $wacsPath) {
        Add-VerifyResult -Check 'wacs.exe' -Result 'OK' -Details $wacsPath
        $wacsDir = Split-Path -Parent $wacsPath
        switch ($plugin) {
            'cloudflare' {
                $dll = Get-ChildItem -LiteralPath $wacsDir -Filter '*Cloudflare*.dll' -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($dll) {
                    Add-VerifyResult -Check 'DNS plugin (cloudflare)' -Result 'OK' -Details $dll.Name
                } else {
                    Add-VerifyResult -Check 'DNS plugin (cloudflare)' -Result 'FAIL' -Details 'Cloudflare validation plugin DLL not found next to wacs.exe - download it from the simple-acme releases page and unpack it there'
                }
            }
            'script' {
                $create = [string](Get-SettingValue -Settings $settings -Key 'DnsCreateScript')
                if ($create -and (Test-Path -LiteralPath $create)) {
                    Add-VerifyResult -Check 'DNS plugin (script)' -Result 'OK' -Details $create
                    $del = [string](Get-SettingValue -Settings $settings -Key 'DnsDeleteScript')
                    if ($del -and -not (Test-Path -LiteralPath $del)) {
                        Add-VerifyResult -Check 'DNS delete script' -Result 'WARN' -Details "DnsDeleteScript not found: $del"
                    }
                } else {
                    Add-VerifyResult -Check 'DNS plugin (script)' -Result 'FAIL' -Details "DnsCreateScript not found: '$create' - fix settings DnsCreateScript"
                }
            }
            'custom' {
                $raw = [string](Get-SettingValue -Settings $settings -Key 'WacsValidationArgs')
                if ($raw -and $raw.Trim()) {
                    Add-VerifyResult -Check 'DNS plugin (custom)' -Result 'OK' -Details 'raw validation arguments configured'
                } else {
                    Add-VerifyResult -Check 'DNS plugin (custom)' -Result 'FAIL' -Details 'WacsValidationArgs is empty - set raw wacs.exe validation arguments in settings'
                }
            }
        }
    } else {
        Add-VerifyResult -Check 'wacs.exe' -Result 'WARN' -Details "$wacsPath not found - only required on the ACME host"
    }

    # ---------------- Exchange ----------------
    if (-not $SkipExchangeChecks) {
        $haveCmdlets = $true
        foreach ($c in @('Import-ExchangeCertificate','Enable-ExchangeCertificate','Get-ExchangeCertificate','Get-SendConnector','Get-HybridConfiguration')) {
            if (-not (Get-Command $c -ErrorAction SilentlyContinue)) {
                $haveCmdlets = $false
                Add-VerifyResult -Check 'Exchange cmdlets' -Result 'FAIL' -Details "$c unavailable - run from Exchange Management Shell or ensure RemoteExchange.ps1 is present"
            }
        }
        if ($haveCmdlets) { Add-VerifyResult -Check 'Exchange cmdlets' -Result 'OK' -Details 'certificate/connector cmdlets available' }

        if (Test-TokenGroupMember -GroupAccountName 'Exchange Trusted Subsystem') {
            Add-VerifyResult -Check 'Exchange Trusted Subsystem' -Result 'OK' -Details 'membership present in logon token (nested/cross-domain aware)'
        } else {
            Add-VerifyResult -Check 'Exchange Trusted Subsystem' -Result 'FAIL' -Details 'account is not a member (via its token groups) - add the service account to the Exchange Trusted Subsystem group, then start a fresh logon session'
        }

        $localGrp = Test-LocalGroupContains -GroupName 'Exchange Servers'
        if ($localGrp -eq $null) {
            Add-VerifyResult -Check "Local group 'Exchange Servers'" -Result 'WARN' -Details 'cannot be determined on this host (group or cmdlet missing) - topology-dependent'
        } elseif ($localGrp) {
            Add-VerifyResult -Check "Local group 'Exchange Servers'" -Result 'OK' -Details 'account (or a token group) is a member'
        } else {
            Add-VerifyResult -Check "Local group 'Exchange Servers'" -Result 'WARN' -Details 'not a member - required in some multi-domain topologies'
        }

        # Remote Exchange access: explicit -Servers, else derived from send connectors
        $serverList = @()
        if ($Servers -and $Servers.Count -gt 0) {
            $serverList = $Servers
        } elseif ($haveCmdlets) {
            try {
                $sendConnName = [string](Get-SettingValue -Settings $settings -Key 'SendConnectorName')
                $conns = Get-SendConnector $sendConnName -ErrorAction Stop
                foreach ($sc in $conns) { if ($sc.SourceTransportServers) { $serverList += @($sc.SourceTransportServers) } }
                $serverList = @($serverList | Select-Object -Unique)
            } catch {
                Write-Log "Could not derive server list from send connectors: $($_.Exception.Message)" 'WARN'
            }
        }

        if ($serverList.Count -eq 0) {
            Add-VerifyResult -Check 'Remote Exchange access' -Result 'WARN' -Details 'no servers to test (pass -Servers or match a send connector in settings)'
        } else {
            foreach ($srv in $serverList) {
                $res = Test-RemoteExchangeAccess -Server $srv
                if ($res.Access -eq 'OK') {
                    Add-VerifyResult -Check "Remote access: $srv" -Result 'OK' -Details 'Get-ExchangeCertificate succeeded'
                } else {
                    switch ($res.Access) {
                        'AccessDenied' { $remedy = 'verify local Administrator membership and Exchange RBAC on that server' }
                        'Connectivity'  { $remedy = 'verify WinRM/RPC connectivity and that the server is online' }
                        default        { $remedy = 'verify the server name and Exchange configuration' }
                    }
                    Add-VerifyResult -Check "Remote access: $srv" -Result 'FAIL' -Details "$($res.Access): $($res.Error) - $remedy"
                }
            }
        }
    }

    # ---------------- Summary ----------------
    Write-Host ""
    $script:VerifyResults | Format-Table -AutoSize
    $failures = @($script:VerifyResults | Where-Object { $_.Result -eq 'FAIL' })

    if ($failures.Count -gt 0) {
        Write-Log "$($failures.Count) check(s) FAILED. Remediation:" 'ERROR'
        foreach ($f in $failures) {
            Write-Log ("  - {0}: {1}" -f $f.Check, $f.Details) 'ERROR'
        }
        Write-Log "Fix the issues above and re-run 'Import-ExchangeHybrid.ps1 verify'." 'ERROR'
        return $false
    }

    Write-Log "All verification checks passed. You are ready to run 'init' (ACME host) and schedule the 'import' task."
    return $true
}