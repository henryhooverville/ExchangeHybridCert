# =====================================================================
# 7. VERIFY HELPERS
# =====================================================================

$script:VerifyResults = New-Object System.Collections.Generic.List[object]

function Add-VerifyResult {
    param([string]$Check, [ValidateSet('OK','WARN','FAIL')][string]$Result = 'OK', [string]$Details = '')
    [void]$script:VerifyResults.Add([pscustomobject]@{ Check=$Check; Result=$Result; Details=$Details })
    if ($Result -eq 'OK') { $lvl = 'INFO' } elseif ($Result -eq 'WARN') { $lvl = 'WARN' } else { $lvl = 'ERROR' }
    Write-Log ("{0,-40} {1,-4} {2}" -f $Check, $Result, $Details) $lvl
}

# Token-group inspection: reports membership as materialized in the current
# logon token, which reflects nested and cross-domain group nesting.
function Test-TokenGroupMember {
    param([string]$GroupAccountName)
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $wanted = $GroupAccountName.Trim('\').ToLowerInvariant()
        foreach ($g in $id.Groups) {
            try {
                $name = $g.Translate([Security.Principal.NTAccount]).Value
                if ($name) {
                    $leaf = ($name -split '\\')[-1]
                    if ($leaf -ieq $GroupAccountName -or $name -ieq $GroupAccountName) { return $true }
                    if ($leaf.Trim('\').ToLowerInvariant() -eq $wanted) { return $true }
                }
            } catch {}
        }
    } catch {}
    return $false
}

# Returns $true / $false, or $null when membership cannot be determined
# (group or cmdlet missing on this OS).
function Test-LocalGroupContains {
    param([string]$GroupName)
    if (-not (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue)) { return $null }
    $members = $null
    try { $members = @(Get-LocalGroupMember -Group $GroupName -ErrorAction Stop) } catch { return $null }

    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $sidSet = @{}
    foreach ($g in $id.Groups) { try { $sidSet["$($g.Value)"] = $true } catch {} }

    foreach ($m in $members) {
        if ($m.Name -ieq $id.Name) { return $true }
        try { if ($m.SID -and $sidSet.ContainsKey("$($m.SID)")) { return $true } } catch {}
    }
    return $false
}
