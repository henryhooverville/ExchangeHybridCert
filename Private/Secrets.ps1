# =====================================================================
# 4. SECRETS
# =====================================================================

# Encoding- and provider-safe loader
function Load-Secrets {
    param([string]$Path)
    if (-not $Path) { return $null }
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        return (Read-JsonFile -Path $Path)
    } catch {
        throw "Failed to parse secrets file at '$Path' $($_.Exception.Message)"
    }
}

# Normalize secrets to a list of @{ Key=..., Secret=... } (case-insensitive, trimmed)
# Accepts the canonical Key/Secret array and legacy object-map shapes.
function Get-SecretsEntries {
    param([object]$Secrets)
    $entries = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Secrets) { return ,$entries }

    if ($Secrets -is [System.Array]) {
        foreach ($it in $Secrets) {
            if ($null -ne $it -and ($it.PSObject.Properties.Name -contains 'Key') -and ($it.PSObject.Properties.Name -contains 'Secret')) {
                $key = ([string]$it.Key).Trim()
                $sec = ([string]$it.Secret)
                if ($key -and $sec) { [void]$entries.Add([ordered]@{ Key=$key; Secret=$sec }) }
            }
        }
    } else {
        # Legacy back-compat: object with named properties -> entries
        foreach ($p in $Secrets.PSObject.Properties) {
            $name = ([string]$p.Name).Trim()
            $node = $p.Value
            $pw = $null
            if     ($node -is [string])                                                       { $pw = [string]$node }
            elseif ($null -ne $node -and ($node.PSObject.Properties.Name -contains 'pfxPassword')) { $pw = [string]$node.pfxPassword }
            if ($name -and $pw) { [void]$entries.Add([ordered]@{ Key=$name; Secret=$pw }) }
        }
    }
    return ,$entries
}

function Find-Secret {
    param([string]$Key, [object[]]$Entries)
    if (-not $Key) { return $null }
    $norm = $Key.Trim()
    $hit = $Entries | Where-Object { $_.Key.Trim() -ieq $norm } | Select-Object -First 1
    if ($hit) { return [string]$hit.Secret }
    return $null
}

# Unique password candidate list, default's secret first
function Get-SecretPasswordCandidates {
    param([object[]]$Entries)
    $list = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Entries -or $Entries.Count -eq 0) { return ,$list }

    foreach ($e in $Entries) {
        $pw = [string]$e.Secret
        if ($pw -and -not $list.Contains($pw)) { [void]$list.Add($pw) }
    }
    $default = $Entries | Where-Object { $_.Key -ieq 'default' } | Select-Object -First 1
    if ($default) {
        $defPw = [string]$default.Secret
        if ($defPw -and $list.Contains($defPw)) {
            $list.Remove($defPw) | Out-Null
            $list.Insert(0, $defPw)
        }
    }
    return ,$list
}

# Resolve export password: ParamOverride first, then BaseName -> any SAN ->
# default -> the password that successfully imported the source PFX.
function Resolve-PfxPassword {
    param(
        [object[]]$Entries,
        [string]$BaseName,
        [string[]]$PresentDomains,
        [string]$ParamOverride,
        [string]$ImportPw
    )

    if ($ParamOverride) { return $ParamOverride }

    if ($Entries -and $Entries.Count -gt 0) {
        $pw = Find-Secret -Key $BaseName -Entries $Entries
        if ($pw) { return $pw }

        if ($PresentDomains) {
            foreach ($d in $PresentDomains) {
                $pw = Find-Secret -Key $d -Entries $Entries
                if ($pw) { return $pw }
            }
        }

        $pw = Find-Secret -Key 'default' -Entries $Entries
        if ($pw) { return $pw }
    }

    if ($ImportPw) { return $ImportPw }
    return $null
}
