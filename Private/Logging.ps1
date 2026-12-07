# =====================================================================
# 2. LOGGING & SAFETY
# =====================================================================

function Write-Log {
    param([string]$Message, [ValidateSet('INFO','WARN','ERROR','DEBUG','DIAG')][string]$Level = 'INFO')
    $stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    switch ($Level) {
        'INFO'  { Write-Host    "[$stamp][INFO ] $Message" }
        'WARN'  { Write-Warning "[$stamp][WARN ] $Message" }
        'ERROR' { Write-Error   "[$stamp][ERROR] $Message" }
        'DEBUG' { if ($script:WacsDebugOn)  { Write-Host "[$stamp][DEBUG] $Message" -ForegroundColor DarkGray } }
        'DIAG'  { if ($script:WacsDebugOn -or $script:WacsDiagnose) { Write-Host "[$stamp][DIAG ] $Message" -ForegroundColor Cyan } }
    }
}

function Require-AdminOrSystem {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    $isAdmin  = $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $isSystem = $id.Name -eq "NT AUTHORITY\SYSTEM"
    if (-not ($isAdmin -or $isSystem)) {
        throw "Run as Administrator or SYSTEM (recommended: service account with local admin + Exchange RBAC)."
    }
    Write-Log "Running as: $($id.Name)" 'DIAG'
}

function Ensure-Folder {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
        Write-Log "Created folder $Path"
    }
    (Resolve-Path -LiteralPath $Path).Path
}


function Show-Help {
    Write-Host @"
Import-ExchangeHybrid.ps1 - Let's Encrypt certificate lifecycle manager for Exchange

Usage:
  .\Import-ExchangeHybrid.ps1 <mode> [options]

Modes:
  init        Create the initial win-acme renewal (ACME host, run once)
  export      Post-renewal artifact generation (win-acme hook)
  import      Deploy latest cert across Exchange (scheduled task)
  ha-renew    HA recovery: force immediate renewal on a rebuilt node
  verify      Read-only prerequisite verification (as service account)
  settings    Bootstrap / inspect wacs-settings.json interactively
  help        Show this help

Examples:
  .\Import-ExchangeHybrid.ps1 settings
  .\Import-ExchangeHybrid.ps1 init
  .\Import-ExchangeHybrid.ps1 verify
  .\Import-ExchangeHybrid.ps1 import
  .\Import-ExchangeHybrid.ps1 ha-renew
  .\Import-ExchangeHybrid.ps1 export -NewCertThumbprint "<thumb>" -ExportPfxPassword "<pw>"

Settings: wacs-settings.json next to this script (param > settings > default).
          DnsPlugin: cloudflare | script | custom (no provider is presumed).
Secrets:  export-secrets.json on the share (never in settings).
"@
}