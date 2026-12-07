# =====================================================================
# 1. SETTINGS
# =====================================================================

# Good defaults: every knob the suite uses, in one place. Values here are
# placeholders that work for a single-domain lab; the first-run bootstrap
# replaces the core ones for real deployments.
$script:WacsSettingsDefaults = [ordered]@{
    ShareRoot               = '\\NETWORKDRIVE\Share'       # Central UNC share for artifacts/secrets
    BaseName                = 'example.com'               # Base name for cert files & secrets lookup
    RequiredDomainsCsv      = '*.example.com,example.com'  # SANs the renewal covers
    FriendlyName            = 'example.com'                # win-acme renewal friendly name
    WacsPath                = 'C:\Program Files\simple-acme\wacs.exe'
    SecretsFileName         = 'export-secrets.json'        # Relative to ShareRoot
    Services                = 'IIS,SMTP'                   # Exchange services to enable
    SendConnectorName       = '*Outbound to Office 365*'
    ReceiveConnectorPattern = ''                           # Empty = "*Default Frontend <hostname>*"
    DnsPlugin               = 'cloudflare'                 # cloudflare | script | custom
    CloudflareApiToken      = 'vault://json/cloudflare-token'   # vault:// ref (DnsPlugin=cloudflare)
    DnsCreateScript         = ''                           # TXT create script (DnsPlugin=script)
    DnsDeleteScript         = ''                           # TXT delete script, optional (DnsPlugin=script)
    DnsCreateScriptArgs     = '{Identifier} {RecordName} {Token}'   # Argument template for create script
    DnsDeleteScriptArgs     = '{Identifier} {RecordName} {Token}'   # Argument template for delete script
    WacsValidationArgs      = ''                           # Raw wacs validation args (DnsPlugin=custom)
    PfxPasswordVaultRef     = 'vault://json/pfx-password'   # vault:// ref used for --pfxpassword
    EnableHybridUpdates     = $true
    CleanupOldCerts         = $true
    RestartIIS              = $false
}
$script:WacsSettingsPath = $null
$script:WacsDebugOn = $false
$script:WacsDiagnose = $false

function Get-SettingsPath {
    param([string]$OverridePath)
    if ($OverridePath -and $OverridePath.Trim()) { return $OverridePath }
    if ($script:WacsSettingsPath) { return $script:WacsSettingsPath }
    return (Join-Path $script:WacsScriptDir 'wacs-settings.json')
}

# Encoding- and provider-safe JSON file reader (UTF-8 BOM/no BOM, UTF-16 LE/BE)
function Read-JsonFile {
    param([string]$Path)
    if (-not $Path) { return $null }
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    # Normalize to a pure filesystem path (strip provider prefix)
    $fsPath = (Get-Item -LiteralPath $Path -ErrorAction Stop).FullName
    $bytes = [System.IO.File]::ReadAllBytes($fsPath)
    if (-not $bytes -or $bytes.Length -eq 0) { return $null }

    $raw = $null
    if     ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $raw = [System.Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3) }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE)                           { $raw = [System.Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2) }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF)                           { $raw = [System.Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2) }
    else                                                                                                   { $raw = [System.Text.Encoding]::UTF8.GetString($bytes) }

    if (-not $raw -or -not $raw.Trim()) { return $null }
    return $raw | ConvertFrom-Json -ErrorAction Stop
}

function Save-Settings {
    param([string]$Path, [System.Collections.IDictionary]$Settings)
    $Settings | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Path -Encoding UTF8
    Write-Log "Saved settings to $Path"
}

function Test-InteractiveHost {
    try {
        $interactive = [Environment]::UserInteractive -and ($Host.Name -eq 'ConsoleHost')
        try { $interactive = $interactive -and -not [Console]::IsOutputRedirected } catch {}
        return $interactive
    } catch { return $false }
}

function Initialize-Settings {
    <#
      Loads wacs-settings.json. If missing/empty:
      - Interactive session: prompts for the core values (including the DNS
        validation plugin), writes the file (with all defaults included so
        every knob is visible/discoverable), returns settings.
      - Non-interactive: throws with remediation guidance (never hangs a task).
    #>
    param([string]$Path)

    $settingsPath = Get-SettingsPath -OverridePath $Path
    $settings = $null
    if (Test-Path -LiteralPath $settingsPath) {
        try { $settings = Read-JsonFile -Path $settingsPath }
        catch { throw "Settings file '$settingsPath' could not be parsed: $($_.Exception.Message)" }
    }

    if ($settings) {
        $props = @($settings.PSObject.Properties.Name)
        $hasCore = ($props -contains 'ShareRoot') -and ($props -contains 'BaseName')
        if (-not $hasCore) {
            throw "Settings file incomplete: '$settingsPath'. Expected at minimum: ShareRoot, BaseName, RequiredDomainsCsv. Run 'Import-ExchangeHybrid.ps1 settings' interactively to rebuild it."
        }
        # Merge with defaults so every knob exists even in older settings files
        $merged = [ordered]@{}
        foreach ($k in $script:WacsSettingsDefaults.Keys) {
            if ($props -contains $k) { $merged[$k] = $settings.$k } else { $merged[$k] = $script:WacsSettingsDefaults[$k] }
        }
        $script:WacsSettingsPath = $settingsPath
        Write-Log "Loaded settings from $settingsPath" 'DEBUG'
        return $merged
    }

    # ---------------- First-run bootstrap (interactive only) ----------------
    if (-not (Test-InteractiveHost)) {
        throw "Settings file not found or empty: '$settingsPath'. Run 'Import-ExchangeHybrid.ps1 settings' once interactively to bootstrap it, or create the file manually. Expected at minimum: ShareRoot, BaseName, RequiredDomainsCsv."
    }

    Write-Host "No settings found at $settingsPath - starting first-run bootstrap."
    Write-Host "You will be prompted for the core values; every other knob gets a sensible default."
    Write-Host ""

    $answers = @{}
    foreach ($key in @('ShareRoot','BaseName','RequiredDomainsCsv','FriendlyName','WacsPath')) {
        $def = [string]$script:WacsSettingsDefaults[$key]
        $v = Read-Host ("{0} [{1}]" -f $key, $def)
        if (-not $v -or -not $v.Trim()) { $v = $def }
        $answers[$key] = $v
    }

    Write-Host ""
    Write-Host "Which DNS-01 validation plugin does your environment use?"
    Write-Host "  cloudflare - Cloudflare API token (simple-acme Cloudflare plugin)"
    Write-Host "  script     - generic script plugin (OVH or any provider without a native plugin)"
    Write-Host "  custom     - raw wacs.exe validation arguments (Azure DNS, Route53, acme-dns, ...)"
    $plugin = Read-Host "DnsPlugin [cloudflare]"
    if (-not $plugin -or -not $plugin.Trim()) { $plugin = 'cloudflare' }
    $plugin = $plugin.Trim().ToLowerInvariant()
    if (@('cloudflare','script','custom') -notcontains $plugin) {
        throw "Unknown DnsPlugin '$plugin'. Supported: cloudflare, script, custom."
    }
    $answers['DnsPlugin'] = $plugin

    switch ($plugin) {
        'cloudflare' {
            $v = Read-Host ("CloudflareApiToken (vault:// ref) [{0}]" -f $script:WacsSettingsDefaults['CloudflareApiToken'])
            if ($v -and $v.Trim()) { $answers['CloudflareApiToken'] = $v.Trim() } else { $answers['CloudflareApiToken'] = [string]$script:WacsSettingsDefaults['CloudflareApiToken'] }
        }
        'script' {
            $v = Read-Host 'DnsCreateScript (path to your TXT-record create script)'
            if ($v) { $answers['DnsCreateScript'] = $v.Trim() } else { $answers['DnsCreateScript'] = '' }
            if (-not $answers['DnsCreateScript']) { throw "DnsPlugin 'script' requires DnsCreateScript." }
            $v = Read-Host 'DnsDeleteScript (optional path to your TXT-record delete script)'
            if ($v) { $answers['DnsDeleteScript'] = $v.Trim() } else { $answers['DnsDeleteScript'] = '' }
        }
        'custom' {
            $v = Read-Host 'WacsValidationArgs (raw wacs.exe validation arguments, space-separated)'
            if ($v) { $answers['WacsValidationArgs'] = $v.Trim() } else { $answers['WacsValidationArgs'] = '' }
            if (-not $answers['WacsValidationArgs']) { throw "DnsPlugin 'custom' requires WacsValidationArgs." }
        }
    }

    # Build the FULL settings file: defaults + prompted answers
    $full = [ordered]@{}
    foreach ($k in $script:WacsSettingsDefaults.Keys) { $full[$k] = $script:WacsSettingsDefaults[$k] }
    foreach ($k in $answers.Keys) { $full[$k] = $answers[$k] }
    Save-Settings -Path $settingsPath -Settings $full
    $script:WacsSettingsPath = $settingsPath
    return $full
}

function Get-SettingValue {
    param([System.Collections.IDictionary]$Settings, [string]$Key, $Default = $null)
    if ($Settings -and $Settings.Contains($Key)) {
        $v = $Settings[$Key]
        if ($null -ne $v -and "$v".Trim() -ne '') { return $v }
    }
    if ($null -ne $Default) { return $Default }
    return $script:WacsSettingsDefaults[$Key]
}
