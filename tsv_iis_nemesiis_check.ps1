<#
  TSV-NEMESIIS-CHECK-SELF   (marker: the script skips copies of itself when it searches for indicators)
===================================================================================================
  tsv_iis_nemesiis_check.ps1   v1.0.3 (2026-12-11)   TSV Group DFIR
  Microsoft IIS / ASP.NET - NemesIIS (CVE-2026-142748)

  1) CHECK   looks for the traces a NemesIIS exploitation leaves on an IIS server and grades every
             result HIGH (matches a real intrusion), MED (review) or INFO (context):
               - exploit requests in the IIS logs (all sites), who sent them, and which ones compiled
               - compiled exploit pages under "Temporary ASP.NET Files"
               - command-output files (o, e, o_*.txt), dropped tools and backdoors in temp folders
               - ASP.NET event 1309 (attacker IP, request, and the account the code ran as)
               - w3wp.exe starting shells or tools (Security 4688, Sysmon 1), PowerShell script blocks
               - live processes and network connections, DNS cache, known IPs, domains and hashes
               - new services, tasks, Run keys, accounts and web shells since the start date
               - exposure: OS version (2012 / 2012 R2 have no patch), app pool identities, machine keys
  2) COLLECT packs what an investigator needs into two archives in the output folder:
               <name>_HUNT.zip  findings, CSV tables, copies of suspicious files (small)
               <name>_LOGS.zip  IIS logs since the start date and the Application, System, Security,
                                PowerShell and Sysmon event logs (can be large)

  SAFETY  Read-only: nothing on the server is changed, stopped, restarted or deleted, and IIS is not
          touched. Output is written only under the output folder. Runs at low priority. NOT collected:
          passwords. App pool and site passwords and machine-key values are removed from the
          configuration copies. Event logs are exported with wevtutil (a read-only copy).

  RUN     PowerShell as Administrator, on EVERY IIS server (each web farm member):
            powershell -ExecutionPolicy Bypass -File .\tsv_iis_nemesiis_check.ps1
            powershell -ExecutionPolicy Bypass -File .\tsv_iis_nemesiis_check.ps1 -Yes
            powershell -ExecutionPolicy Bypass -File .\tsv_iis_nemesiis_check.ps1 -HuntOnly -Yes
  OPTIONS
    -OutDir DIR        output parent folder (default C:\TSV_NemesIIS)
    -Since YYYY-MM-DD  start of the period of interest (default 2026-12-01)
    -ExtraIoc FILE     extra indicators, one per line: IPv4 address, domain, SHA-256 or text string
    -LogDir DIR        extra IIS log folder(s) to scan, for logs moved off the default location
    -HuntOnly          check only: no log archive
    -MaxLogGB N        cap for IIS logs in the LOGS archive, newest first (default 5)
    -Keep              keep the working folder next to the archives
    -Yes               do not ask for confirmation

  Works on Windows Server 2008 R2 to 2025 (PowerShell 2.0 and later).
  Send both archives and their .sha256 files to TSV over the agreed secure channel (not over chat).
  A clean result is not proof that the server was not compromised.
===================================================================================================
#>
[CmdletBinding()]
param(
  [string]$OutDir = 'C:\TSV_NemesIIS',
  [string]$Since = '2026-12-01',
  [string]$ExtraIoc = '',
  [string[]]$LogDir = @(),
  [switch]$HuntOnly,
  [int]$MaxLogGB = 5,
  [switch]$Keep,
  [switch]$Yes
)

$VERSION = '1.0.3 (2026-12-11)'
$SELF_TAG = 'TSV-NEMESIIS-CHECK-SELF'
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

# ------------------------------------------------------------------ indicators (TSV case + public reporting)
$IOC_IP = @(
  '104.243.43.115',
  '129.226.91.205',
  '132.243.175.158',
  '134.255.225.217',
  '135.136.18.14',
  '149.104.111.71',
  '149.56.17.168',
  '179.43.175.22',
  '180.71.194.241',
  '202.79.161.61',
  '206.189.117.150',
  '38.102.85.181',
  '38.242.137.130',
  '45.39.198.18',
  '59.96.60.100',
  '72.251.215.4'
)
$IOC_DOMAIN = @(
  '888317.xyz',
  'c05.45-39-198-18.sslip.io',
  'kaquanhao.oss-cn-hongkong.aliyuncs.com',
  'pub-9156483da38d45109355f96a7ae12cc1.r2.dev',
  'td-pool-01.f1push-eino.workers.dev',
  'un.info.np'
)
$IOC_SHA256 = @(
  '0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3',
  '1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0',
  '1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96',
  '29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa',
  '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2',
  '3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb',
  '5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257',
  '7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe',
  '904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9',
  '90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64',
  '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd',
  '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820',
  '9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28',
  '9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b',
  'a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636',
  'a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0',
  'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41'
)
$IOC_FILENAME = @()  # set below from the encoded block
$IOC_PATH = @(
  'C:\ProgramData\netsvc',
  'C:\Windows\Temp\gp.exe',
  'C:\Windows\Temp\svchost.exe'
)
$IOC_PORTS = @(5004, 8008, 8081)
# Detection patterns are stored encoded so that antivirus does not mistake this script for the
# malware it looks for (it contains the same strings). Decoded only in memory, never executed.
$SIGBLOB = 'HwIKZ3JlM3NyOykqND8uBS0/ODs+NzM0BThqaTxvPG08a2s+b2o7aTsmCTI7KD8+AXpxBwkvOAF6cQcUPy0meRM8AXpxBwpnaiZ/aGkTPAFxf2hqBwpnaiZ5GTU0KS4BenEHCmdrJh4zOz00NSkuMzkpBnQKKDU5PykpJgooNTk/KSkJLjsoLhM0PDUmEi4uKhk1NC4/Ii4GdBkvKCg/NC4GdAg/Ky8/KS4GdBI/Oz4/KCkmFB8XHwkTEwl3CBkfJnJ1BnQGdAZ0cyFvdidzUBkXHmdyZTNzCig1OT8pKQkuOyguEzQ8NSYKKDU5PykpBnQJLjsoLlAZEhFncmUzcxQfFx8JExMJdwgZHyYIPykqNTQpPwZ0DSgzLj8mGyoqPzQ+Ej87Pj8oJhs+PhI/Oz4/KFAKCB9ncmUzc3ItPzg7PjczNCYJLzgmf2hpJnkTPCZ5GTU0KS4mBnQGdAZ0dSYGL2hqaxkmBi9oamseJgYvaGpoYiZ/H2h/YmomBSwuMwUmHjM7PTQ1KS4zOSkmEi4uKhk1NC4/Ii5QCwobEwhncmUzcx80PgF6cQcJLzgmeRM8JjspKiJQDQkCZ3JlM3MNMzQJIgl1cgEEdQdwOykqND8uBS0/ODs+NzM0AQR1B3BzUA0fGBseFxMUZ3JlM3M7KSo0Py4FLT84Oz43MzRQFxsIER8ICWc7KSo0Py4FLT84Oz43MzQmCig1OT8pKQkuOyguEzQ8NSYUHxcfCRMTCSYdPy4OPzcqCjsuMiYJMjsoPz56CS84ehQ/LSZ5Ezx6CmdqUB8CChcbCBFnOykqND8uBS0/ODs+NzM0JgooNTk/KSkJLjsoLhM0PDUmFB8XHwkTEwkmHT8uDj83Kgo7LjImCTI7KD8+egkvOHoUPy1QGwkOCBscExYfZ3JlM3MEOykuKDsFLjspMQVQDQkXGwgRZwooNTk/KSl0CS47KC4mCig1OT8pKQkuOyguEzQ8NSY5Nz50PyI/Jj8sOzZyJgg/Ky8/KS50HDUoNyYbKSk/Nzg2I3QWNTs+JhwoNTcYOyk/bG4JLigzND1QGRceFhMUH2dyZTNzOT8oLi8uMzZ0cS8oNjk7OTI/JhwzNDs2FDM3Gz0/NC4mMzMpaAZ0PyI/UBgbHhkXHmdyZTNzLyg2OTs5Mj8mHDM0OzYUMzcbPT80LiYzMyloBnQ/Ij8mEzQsNTE/dyYeNS00NjU7PgkuKDM0PSZ3PzQ5UAoJGBYRZ3JlM3MbNykzCTk7NBgvPDw/KCY7NykzGTU0Lj8iLiYTNCw1MT93FzM3MzE7LiAmOykuKDsFLjspMQUmGwkOCBsFCgkFHhUUHyYTNCw1MT93GTU0Ci4jCTI/NjYmHTU+CjUuOy41Jh41LTQ2NTs+CS4oMzQ9JhQ/LgZ0DT84GTYzPzQuJhwoNTcYOyk/bG4JLigzND10cRM0LDUxPyY3OzkyMzQ/ET8jUBMVGQkOCGc7KS4oOwUuOykxBSYbCQ4IGwUKCQUeFRQfJhQfFx8JExMJdwgZHyYcMzQ7NhQzNxs9PzQuJhQzN3cyLi4qOTYzPzQuJhM0LDUxP3cXMzczMTsuICYdNT4KNS47LjUmEzQsNTE/dxk1NAouIwkyPzY2UBMVGRwTFh9nHDM0OzYUMzcbPT80LnQ/Ij8mHTU+CjUuOy41dxQfDm50PyI/Jj0qdD8iPyYzMylodD8iPyY3a290PjY2JjQ/LiksOXQ/Ij8mNDd3Mj82Kj8odD8iP1AJDggVFB1nOykqND8uBS0/ODs+NzM0JhQfFx8JExMJJgkyOyg/PnoJLzh6FD8tJnkTPHoKZ2pQDR8bEWcKKDU5PykpCS47KC4TNDw1Jh0/Lg4/NyoKOy4y'
$SIG = @{}
$sb = [Convert]::FromBase64String($SIGBLOB); for ($i = 0; $i -lt $sb.Length; $i++) { $sb[$i] = $sb[$i] -bxor 0x5A }
foreach ($ln in ([System.Text.Encoding]::UTF8.GetString($sb) -split "`n")) { $ix = $ln.IndexOf('='); if ($ix -gt 0) { $SIG[$ln.Substring(0, $ix)] = $ln.Substring($ix + 1) } }
$IOC_FILENAME = $SIG['IOCFILE'] -split '\|'
$IOC_STRINGS = $SIG['IOCSTR'] -split '\|'

# Exploit request signatures, matched on the raw line and on its URL-decoded form
$RX_EXPLOIT = $SIG['EXP']
$RX_QUOTE   = '[\u201C\u201D\u2028\u2029]|%E2%80%9[CD]|%E2%80%A[89]'
$RX_CMD     = $SIG['CMD']
$RX_READ    = '(?i)WriteFile|GetTempPath'
$RX_CHECK   = $SIG['CHK']
$RX_WEBSHELL= '(?i)/_vti_[0-9a-f]{6}\.aspx'
$BAD_CHILD  = '^(?i)(cmd|powershell|pwsh|certutil|whoami|hostname|net|net1|nltest|bitsadmin|mshta|rundll32|regsvr32|wmic|curl|wget|tasklist|systeminfo|ipconfig|route|quser|reg|schtasks|sc|ntdsutil|vssadmin|procdump|rar|7z|bash|conhost|msbuild|installutil)\.exe$'

# ------------------------------------------------------------------ helpers
$script:Findings = New-Object System.Collections.ArrayList
function Add-Finding([string]$Grade, [string]$Area, [string]$Title, [string]$Detail) {
  [void]$script:Findings.Add((New-Object PSObject -Property @{ Grade = $Grade; Area = $Area; Title = $Title; Detail = $Detail }))
  $c = @{ HIGH = 'Red'; MED = 'Yellow'; INFO = 'Gray' }[$Grade]
  Write-Host ("  [{0,-4}] {1}: {2}" -f $Grade, $Area, $Title) -ForegroundColor $c
}
function Say([string]$m) {
  $line = "[{0}] {1}" -f (Get-Date).ToUniversalTime().ToString('HH:mm:ss'), $m
  Write-Host $line -ForegroundColor Cyan
  if ($script:Work) { try { Add-Content -Path (Join-Path $script:Work 'progress.log') -Value $line } catch {} }
}
function Step-Failed([string]$label, $err) {
  Say ("  ERROR in this step: " + $err.Exception.Message + ' ' + $err.InvocationInfo.PositionMessage)
  Add-Finding 'INFO' 'Script' ("Step failed and was skipped: " + $label) $err.Exception.Message
}
function Save-Csv($rows, [string]$name) { if ($rows) { $rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $script:Work $name) } }
function Save-Txt($text, [string]$name) { $text | Out-File -Encoding UTF8 -FilePath (Join-Path $script:Work $name) }
function Get-Sha256([string]$path) {
  try {
    $fs = [System.IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
    try { $h = [System.Security.Cryptography.SHA256]::Create().ComputeHash($fs) } finally { $fs.Close() }
    return ([BitConverter]::ToString($h) -replace '-', '').ToLower()
  } catch { return '' }
}
function Test-BytesContain([string]$path, [string[]]$needles, [int]$maxBytes = 20MB) {
  # Looks for ASCII and UTF-16LE copies of each needle in the first maxBytes of a file. Read-only.
  try {
    $fi = Get-Item -LiteralPath $path -Force
    if ($fi.Length -gt $maxBytes) { return @() }
    $b = [System.IO.File]::ReadAllBytes($path)
    $a = [System.Text.Encoding]::GetEncoding(28591).GetString($b)
    $u = [System.Text.Encoding]::Unicode.GetString($b)
    $hit = @()
    foreach ($n in $needles) { if ($a.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $u.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit += $n } }
    return $hit
  } catch { return @() }
}
function Copy-Evidence([string]$path) {
  try {
    $dst = Join-Path $script:Work ('evidence\' + ($path -replace '[:\\/]', '_'))
    if (-not (Test-Path (Split-Path $dst))) { New-Item -ItemType Directory -Path (Split-Path $dst) -Force | Out-Null }
    $fi = Get-Item -LiteralPath $path -Force
    if ($fi.Length -le 50MB) { Copy-Item -LiteralPath $path -Destination $dst -Force }
  } catch {}
}
function Get-Files([string]$root, [string]$filter = '*') {
  if (-not (Test-Path -LiteralPath $root)) { return @() }
  Get-ChildItem -LiteralPath $root -Recurse -Force -Filter $filter -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer }
}
function Url-Decode([string]$s) { try { return [Uri]::UnescapeDataString(($s -replace '\+', ' ')) } catch { return $s } }

# ------------------------------------------------------------------ start
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'ERROR: run PowerShell as Administrator.' -ForegroundColor Red; exit 1 }
try { $SinceDate = [datetime]::ParseExact($Since, 'yyyy-MM-dd', $null) } catch { Write-Host 'ERROR: -Since must be YYYY-MM-DD' -ForegroundColor Red; exit 1 }
try { (Get-Process -Id $PID).PriorityClass = 'BelowNormal' } catch {}

$hostName = $env:COMPUTERNAME
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$name = "tsv_nemesiis_${hostName}_$stamp"
Write-Host ""
Write-Host "TSV Group NemesIIS check v$VERSION  host $hostName  period from $Since (UTC)" -ForegroundColor White
Write-Host "Read-only. Output: $OutDir\$name*" -ForegroundColor White
if (-not $Yes) { $ans = Read-Host 'Start? (y/n)'; if ($ans -notmatch '^[yY]') { exit 0 } }
$script:Work = Join-Path $OutDir $name
New-Item -ItemType Directory -Path $script:Work -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $script:Work 'evidence') -Force | Out-Null
$t0 = Get-Date

if ($ExtraIoc -and (Test-Path $ExtraIoc)) {
  foreach ($l in Get-Content $ExtraIoc) {
    $l = $l.Trim(); if (-not $l -or $l.StartsWith('#')) { continue }
    if ($l -match '^\d{1,3}(\.\d{1,3}){3}$') { $IOC_IP += $l }
    elseif ($l -match '^[0-9a-fA-F]{64}$') { $IOC_SHA256 += $l.ToLower() }
    elseif ($l -match '^[a-z0-9.-]+\.[a-z]{2,}$') { $IOC_DOMAIN += $l }
    else { $IOC_STRINGS += $l }
  }
}

# ------------------------------------------------------------------ 1. context and exposure
$stepLabel = '1/9 System, IIS and exposure'
Say $stepLabel
try {
$os = Get-WmiObject Win32_OperatingSystem
$cs = Get-WmiObject Win32_ComputerSystem
$isDC = ($cs.DomainRole -ge 4)
$ctx = @()
$ctx += "Host: $hostName  Domain: $($cs.Domain)  Role: $(if ($isDC) {'DOMAIN CONTROLLER'} else {'member/standalone'})"
$ctx += "OS: $($os.Caption) $($os.Version) build $($os.BuildNumber)  Last boot: $([Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime).ToUniversalTime().ToString('u'))"
$iisVer = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue).VersionString
$ctx += "IIS: $iisVer"
$ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
$ctx += ".NET 4 release key: $($ndp.Release)  version: $($ndp.Version)"
$ctx += "PowerShell: $($PSVersionTable.PSVersion)"
if (-not $iisVer) { Add-Finding 'INFO' 'System' 'IIS is not installed on this host (log checks may find nothing)' '' }
if ($os.Version -match '^6\.(2|3)\.' -or $os.Version -match '^6\.1\.') {
  Add-Finding 'MED' 'Exposure' "Windows $($os.Caption): no public NemesIIS update for this version" 'Take the site off the internet, move it to a supported server, or filter the exploit pattern in front of IIS.'
}
if ($isDC -and $iisVer) { Add-Finding 'MED' 'Exposure' 'IIS runs on a domain controller' 'Code run through IIS runs on a DC. If the app pool account is privileged, treat the domain as exposed.' }
$hf = Get-WmiObject Win32_QuickFixEngineering | Select-Object HotFixID, Description, InstalledOn
Save-Csv $hf 'hotfixes.csv'
$recent = $hf | Where-Object { try { $_.InstalledOn -and ([datetime]$_.InstalledOn) -ge [datetime]'2026-12-08' } catch { $false } }
if ($iisVer -and -not $recent -and $os.Version -notmatch '^6\.') { Add-Finding 'MED' 'Exposure' 'No update installed since 8 Dec 2026 (the NemesIIS .NET update was released that day)' 'Check that the December .NET Framework update is installed and the server was restarted.' }
Save-Txt $ctx 'context.txt'

# App pools, sites, log folders, machine keys (from applicationHost.config, read as XML, secrets removed)
$ahc = "$env:windir\System32\inetsrv\config\applicationHost.config"
$pools = @(); $sites = @(); $logDirs = New-Object System.Collections.ArrayList; $physPaths = @()
if (Test-Path $ahc) {
  [xml]$x = Get-Content $ahc -Raw -ErrorAction SilentlyContinue
  if (-not $x) { [xml]$x = (Get-Content $ahc) -join "`n" }
  $admins = @()
  try { $raw = net.exe localgroup administrators 2>$null; $admins = @($raw | Select-Object -Skip 6 | Where-Object { $_ -and $_ -notmatch '^The command' } | ForEach-Object { ($_.Trim() -split '\\')[-1] }) } catch {}
  foreach ($p in $x.configuration.'system.applicationHost'.applicationPools.add) {
    $pm = $p.processModel
    $idt = if ($pm -and $pm.identityType) { $pm.identityType } else { 'ApplicationPoolIdentity' }
    $user = if ($pm -and $pm.userName) { $pm.userName } else { '' }
    $risk = ''
    if ($idt -eq 'LocalSystem') { $risk = 'runs as SYSTEM' }
    elseif ($idt -eq 'SpecificUser') {
      $short = ($user -split '\\')[-1]
      if ($admins -contains $short -or $user -match '(?i)admin') { $risk = 'custom account, admin or admin-named' } else { $risk = 'custom account' }
    }
    $pools += New-Object PSObject -Property @{ Pool = $p.name; Identity = $idt; User = $user; Runtime = $p.managedRuntimeVersion; Pipeline = $p.managedPipelineMode; Risk = $risk }
    if ($risk -match 'SYSTEM|admin') { Add-Finding 'MED' 'Exposure' "App pool '$($p.name)' $risk ($user)" 'A NemesIIS request runs with this identity. Move the pool to ApplicationPoolIdentity.' }
  }
  $logDef = $x.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory
  if (-not $logDef) { $logDef = '%SystemDrive%\inetpub\logs\LogFiles' }
  foreach ($s in $x.configuration.'system.applicationHost'.sites.site) {
    $ld = if ($s.logFile -and $s.logFile.directory) { $s.logFile.directory } else { $logDef }
    $ld = [Environment]::ExpandEnvironmentVariables($ld)
    $full = Join-Path $ld ("W3SVC" + $s.id)
    if (-not $logDirs.Contains($full)) { [void]$logDirs.Add($full) }
    foreach ($a in $s.application) {
      $vd = $a.virtualDirectory | Select-Object -First 1
      $pp = [Environment]::ExpandEnvironmentVariables($vd.physicalPath)
      $physPaths += $pp
      $sites += New-Object PSObject -Property @{ Site = $s.name; Id = $s.id; App = $a.path; Pool = $a.applicationPool; Path = $pp; Bindings = (($s.bindings.binding | ForEach-Object { $_.protocol + ' ' + $_.bindingInformation }) -join '; '); LogDir = $full }
    }
  }
  # redacted copy of the configuration
  $red = (Get-Content $ahc) -replace '(?i)(password|validationKey|decryptionKey)="[^"]*"', '$1="[REDACTED]"'
  Save-Txt $red 'applicationHost.config.redacted.txt'
}
$defLogs = [Environment]::ExpandEnvironmentVariables('%SystemDrive%\inetpub\logs\LogFiles')
if (Test-Path $defLogs) { Get-ChildItem $defLogs -Force | Where-Object { $_.PSIsContainer } | ForEach-Object { if (-not $logDirs.Contains($_.FullName)) { [void]$logDirs.Add($_.FullName) } } }
foreach ($d in $LogDir) { if ($d -and -not $logDirs.Contains($d)) { [void]$logDirs.Add($d) } }
Save-Csv ($pools | Select-Object Pool, Identity, User, Runtime, Pipeline, Risk) 'apppools.csv'
Save-Csv ($sites | Select-Object Site, Id, App, Pool, Path, Bindings, LogDir) 'sites.csv'

# Machine keys: explicit keys in web.config / machine.config (values not copied)
$mk = @()
$cfgs = @()
foreach ($pp in ($physPaths | Select-Object -Unique)) { $cfgs += (Get-Files $pp 'web.config' | Select-Object -First 200) }
foreach ($fw in @("$env:windir\Microsoft.NET\Framework\v4.0.30319\Config", "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Config", "$env:windir\Microsoft.NET\Framework\v2.0.50727\CONFIG", "$env:windir\Microsoft.NET\Framework64\v2.0.50727\CONFIG")) {
  foreach ($n in 'machine.config', 'web.config') { if (Test-Path "$fw\$n") { $cfgs += Get-Item "$fw\$n" } }
}
foreach ($c in $cfgs) {
  $t = [IO.File]::ReadAllText($c.FullName)
  if ($t -match '(?is)<machineKey[^>]*validationKey="(?!AutoGenerate)[^"]+') { $mk += $c.FullName }
}
if ($mk.Count) {
  Add-Finding 'MED' 'Exposure' "$($mk.Count) config file(s) hold an explicit machineKey" ((($mk | Select-Object -First 5) -join '; ') + ' -- NemesIIS operators steal machine keys; rotate them after patching.')
}
Save-Txt $mk 'machinekeys_explicit.txt'
} catch { Step-Failed $stepLabel $_ }

# ------------------------------------------------------------------ 2. IIS logs
$stepLabel = "2/9 IIS logs ($($logDirs.Count) folder(s))"
Say $stepLabel
try {
$hits = New-Object System.Collections.ArrayList
$shellHits = New-Object System.Collections.ArrayList
$iocIpHits = New-Object System.Collections.ArrayList
$rawOut = Join-Path $script:Work 'iis_exploit_lines.txt'
$rawW = New-Object System.IO.StreamWriter($rawOut, $false, (New-Object System.Text.UTF8Encoding($false)))
$scanned = 0; $lines = 0
$logFiles = @()
foreach ($d in $logDirs) { $logFiles += Get-Files $d '*.log' | Where-Object { $_.LastWriteTime -ge $SinceDate.AddDays(-1) } }
$ipSet = @{}; foreach ($i in $IOC_IP) { $ipSet[$i] = 1 }
$pre = $SIG['PRE'] + $(if ($IOC_IP.Count) { '|' + (($IOC_IP | ForEach-Object { [regex]::Escape($_) }) -join '|') } else { '' }) + ')'
$RX_PRE = New-Object System.Text.RegularExpressions.Regex($pre, [System.Text.RegularExpressions.RegexOptions]::Compiled)
foreach ($f in $logFiles) {
  $scanned++
  $fields = @()
  try { $sr = New-Object System.IO.StreamReader($f.FullName, [System.Text.Encoding]::UTF8, $true) } catch { continue }
  while (($l = $sr.ReadLine()) -ne $null) {
    $lines++
    if ($l.StartsWith('#')) { if ($l.StartsWith('#Fields:')) { $fields = $l.Substring(9).Trim().Split(' ') }; continue }
    if ($l.Length -lt 20) { continue }
    $d8 = $l.Substring(0, 10)
    if ($d8 -lt $Since) { continue }
    if (-not $RX_PRE.IsMatch($l)) { continue }
    $dec = Url-Decode $l
    $isExp = ($l -match $RX_EXPLOIT) -or ($dec -match $RX_EXPLOIT) -or (($l -match $RX_QUOTE -or $dec -match $RX_QUOTE) -and ($dec -match $SIG['QPAIR']))
    $isShell = ($l -match $RX_WEBSHELL)
    # field split: the URI stem may contain spaces, so take fixed fields from both ends
    $tok = $l.Split(' ')
    $iStem = [Array]::IndexOf($fields, 'cs-uri-stem')
    $after = if ($iStem -ge 0) { $fields.Count - $iStem - 1 } else { 0 }
    $get = { param($n) $ix = [Array]::IndexOf($fields, $n); if ($ix -lt 0) { return '' }; if ($iStem -ge 0 -and $ix -gt $iStem) { return $tok[$tok.Count - ($fields.Count - $ix)] } else { return $tok[$ix] } }
    $cip = & $get 'c-ip'; $st = & $get 'sc-status'
    $ipHit = $cip -and $ipSet.ContainsKey($cip)
    if (-not ($isExp -or $isShell -or $ipHit)) { continue }
    $kind = 'other'
    if ($dec -match $RX_CMD) { $kind = 'command' } elseif ($dec -match $RX_READ) { $kind = 'read-back' } elseif ($dec -match $RX_CHECK) { $kind = 'check' }
    $tgt = ''; if ($dec -match $SIG['WSX']) { $tgt = $matches[1] }
    $row = New-Object PSObject -Property @{ Time = ($l.Substring(0, 19)); ClientIP = $cip; Status = $st; Kind = $kind; Target = $tgt; KnownIOC = [bool]$ipHit; WebShell = $isShell; File = $f.Name }
    if ($isExp) { [void]$hits.Add($row) } elseif ($isShell) { [void]$shellHits.Add($row) } else { [void]$iocIpHits.Add($row) }
    if ($hits.Count + $shellHits.Count + $iocIpHits.Count -le 20000) { $rawW.WriteLine($f.FullName + ' :: ' + $l) }
  }
  $sr.Close()
}
$rawW.Close()
Say "  scanned $scanned file(s), $lines line(s)"
if ($scanned -eq 0 -and $iisVer) { Add-Finding 'MED' 'IIS logs' "No IIS log files found from $Since" 'Logging may be off or logs moved. Rerun with -LogDir <folder>.' }
Save-Csv ($hits | Select-Object Time, ClientIP, Status, Kind, Target, KnownIOC, File) 'iis_exploit_hits.csv'
Save-Csv ($shellHits | Select-Object Time, ClientIP, Status, File) 'iis_webshell_requests.csv'
Save-Csv ($iocIpHits | Select-Object Time, ClientIP, Status, File) 'iis_known_ip_requests.csv'
if ($hits.Count) {
  $byIp = $hits | Group-Object ClientIP | ForEach-Object {
    $g = $_.Group
    New-Object PSObject -Property @{ ClientIP = $_.Name; Requests = $_.Count; First = ($g | Sort-Object Time | Select-Object -First 1).Time; Last = ($g | Sort-Object Time | Select-Object -Last 1).Time
      S200 = @($g | Where-Object { $_.Status -eq '200' }).Count; S500 = @($g | Where-Object { $_.Status -eq '500' }).Count; S404 = @($g | Where-Object { $_.Status -eq '404' }).Count
      Commands = @($g | Where-Object { $_.Kind -eq 'command' }).Count; KnownIOC = [bool]($g | Where-Object { $_.KnownIOC }) }
  }
  Save-Csv ($byIp | Sort-Object Requests -Descending | Select-Object ClientIP, Requests, First, Last, S200, S500, S404, Commands, KnownIOC) 'iis_exploit_by_ip.csv'
  $ran = @($hits | Where-Object { $_.Status -eq '500' -or $_.Status -eq '200' })
  if ($ran.Count) {
    $cmds = @($ran | Where-Object { $_.Kind -eq 'command' -and $_.Status -eq '500' }).Count
    $ranIps = @($ran | Select-Object -ExpandProperty ClientIP -Unique).Count
    Add-Finding 'HIGH' 'IIS logs' "NemesIIS exploit requests that compiled on this server: $($ran.Count) (HTTP 500/200), from $ranIps source IP(s); $(@($byIp).Count) IP(s) tried" ("Likely commands that ran (500): $cmds. First $((($hits | Sort-Object Time)[0]).Time). See iis_exploit_by_ip.csv. In this exploit HTTP 500 means the code ran.")
  } else {
    Add-Finding 'MED' 'IIS logs' "EXPLOITATION ATTEMPT SEEN: $($hits.Count) exploit request(s), all answered 404" 'The path guesses did not reach a compilable page. Confirm with the file checks below.'
  }
}
if ($shellHits.Count) { Add-Finding 'HIGH' 'IIS logs' "Requests to keyed web shells (_vti_xxxxxx.aspx): $($shellHits.Count)" 'Pattern used by NemesIIS operators for follow-on access.' }
if ($iocIpHits.Count) { Add-Finding 'MED' 'IIS logs' "Requests from known NemesIIS IPs (non-exploit): $($iocIpHits.Count)" 'See iis_known_ip_requests.csv.' }
} catch { Step-Failed $stepLabel $_ }

# ------------------------------------------------------------------ 3. compiled exploit pages
$stepLabel = '3/9 Temporary ASP.NET Files'
Say $stepLabel
try {
$taf = @()
foreach ($fw in 'Framework', 'Framework64') { foreach ($v in 'v4.0.30319', 'v2.0.50727') { $taf += "$env:windir\Microsoft.NET\$fw\$v\Temporary ASP.NET Files" } }
$compiled = @(); $markers = $SIG['MARKERS'] -split '\|'
foreach ($t in $taf) {
  foreach ($f in (Get-Files $t | Where-Object { $_.CreationTime -ge $SinceDate -or $_.LastWriteTime -ge $SinceDate })) {
    if ($f.FullName -match '(?i)\\assembly\\dl3\\') { continue }   # shadow copies of the site's own libraries
    if ($f.Name -notmatch '(?i)^App_Web_|\.(vb|cs|cmdline|out|err|compiled)$') { continue }
    $m = @()
    if ($f.Name -match '(?i)\.(vb|cs|cmdline|out|err|dll)$') { $m = Test-BytesContain $f.FullName $markers 5MB }
    $compiled += New-Object PSObject -Property @{ Path = $f.FullName; Created = $f.CreationTime.ToUniversalTime().ToString('u'); Size = $f.Length; Markers = ($m -join ',') }
    if ($m.Count -ge 2) { Copy-Evidence $f.FullName }
  }
}
Save-Csv ($compiled | Select-Object Created, Size, Markers, Path) 'aspnet_temp_files.csv'
$exp = @($compiled | Where-Object { ($_.Markers -split ',' | Where-Object { ($SIG['STRONG'] -split '\|') -contains $_ }) -or ($_.Path -match '(?i)\\App_Web_default\.aspx\.' -and ($_.Markers -split ',' | Where-Object { ($SIG['WEAK'] -split '\|') -contains $_ })) })
if ($exp.Count) { Add-Finding 'HIGH' 'ASP.NET' "Compiled NemesIIS payloads in Temporary ASP.NET Files: $($exp.Count)" 'Copies saved under evidence\. Each file is one exploit request that reached the compiler.' }
$webadminDll = @($compiled | Where-Object { $_.Path -match '(?i)App_Web_default\.aspx\.' })
if ($webadminDll.Count -ge 10 -and -not $exp.Count) { Add-Finding 'MED' 'ASP.NET' "$($webadminDll.Count) App_Web_default.aspx.* files compiled since $Since" 'Many fresh compilations of a default page; compare their times with the IIS log.' }
} catch { Step-Failed $stepLabel $_ }

# ------------------------------------------------------------------ 4. temp folders, dropped files, web shells
$stepLabel = '4/9 Temp folders, dropped files and web roots'
Say $stepLabel
try {
$tempDirs = @("$env:windir\Temp", "$env:SystemDrive\inetpub\temp", "$env:SystemDrive\ProgramData")
foreach ($u in (Get-ChildItem "$env:SystemDrive\Users" -Force | Where-Object { $_.PSIsContainer })) { $tempDirs += (Join-Path $u.FullName 'AppData\Local\Temp') }
foreach ($sp in (Get-ChildItem "$env:windir\ServiceProfiles" -Force | Where-Object { $_.PSIsContainer })) { $tempDirs += (Join-Path $sp.FullName 'AppData\Local\Temp') }
$tf = @()
foreach ($td in ($tempDirs | Select-Object -Unique)) {
  $deep = ($td -notmatch '(?i)ProgramData$')
  $items = if ($deep) { Get-Files $td } else { Get-ChildItem -LiteralPath $td -Force | Where-Object { -not $_.PSIsContainer } }
  foreach ($f in $items) {
    if ($f.FullName -match '(?i)\\(Temporary Internet Files|INetCache|Microsoft\\Windows Defender)\\') { continue }
    if ($f.LastWriteTime -lt $SinceDate -and $f.CreationTime -lt $SinceDate) { continue }
    $why = @()
    if ($f.Name -ceq 'o' -or $f.Name -ceq 'e' -or $f.Name -match '^(?i)o_[a-z0-9]{6}\.txt$') { $why += 'exploit output file' }
    if ($IOC_FILENAME -contains $f.Name) { $why += 'known tool name' }
    foreach ($p in $IOC_PATH) { if ($f.FullName -like "$p*") { $why += 'known path' } }
    if ($f.Name -match $SIG['ASTRAFILE']) { $why += 'ASTRA task file' }
    if ($f.Name -match '(?i)\.(exe|dll|ps1|bat|cmd|vbs|js|hta|scr|sys|aspx|ashx)$') { $why += 'executable/script' }
    if (-not $why.Count) { continue }
    if ($f.Name -match '(?i)\.ps1$' -and (Test-BytesContain $f.FullName @($SELF_TAG) 2MB).Count) { continue }
    $sha = ''; if ($f.Length -le 100MB) { $sha = Get-Sha256 $f.FullName }
    if ($sha -and $IOC_SHA256 -contains $sha) { $why += 'KNOWN HASH' }
    $tf += New-Object PSObject -Property @{ Path = $f.FullName; Created = $f.CreationTime.ToUniversalTime().ToString('u'); Modified = $f.LastWriteTime.ToUniversalTime().ToString('u'); Size = $f.Length; SHA256 = $sha; Why = ($why -join ', ') }
    if ($why -match 'exploit output|known|ASTRA') { Copy-Evidence $f.FullName }
  }
}
Save-Csv ($tf | Select-Object Created, Modified, Size, Why, SHA256, Path) 'temp_files.csv'
$tfH = @($tf | Where-Object { $_.Why -match 'exploit output|known|ASTRA' })
foreach ($x in $tfH) {
  $prev = ''
  if ($x.Why -match 'exploit output' -and $x.Size -le 65536) { try { $prev = ([IO.File]::ReadAllText($x.Path)).Trim(); if ($prev.Length -gt 200) { $prev = $prev.Substring($prev.Length - 200) } } catch {} }
  Add-Finding 'HIGH' 'Files' "$($x.Why): $($x.Path)" ("modified $($x.Modified) " + $(if ($prev) { "last output: $prev" } else { "sha256 $($x.SHA256)" }))
}
$tfM = @($tf | Where-Object { $_.Why -eq 'executable/script' })
if ($tfM.Count) { Add-Finding 'MED' 'Files' "New executables or scripts in temp folders since ${Since}: $($tfM.Count)" 'See temp_files.csv (hashes included).' }
foreach ($p in $IOC_PATH) { if (Test-Path $p) { Add-Finding 'HIGH' 'Files' "Known NemesIIS follow-on path exists: $p" '' } }

# web roots: new pages since the start date, keyed _vti_ shells
$wr = @()
$roots = @($physPaths) + @("$env:SystemDrive\inetpub")
foreach ($r in ($roots | Where-Object { $_ } | Select-Object -Unique)) {
  foreach ($f in (Get-Files $r | Where-Object { $_.Name -match '(?i)\.(aspx|ashx|asmx|asp|cshtml|config|dll|exe|ps1)$' -and ($_.CreationTime -ge $SinceDate -or $_.LastWriteTime -ge $SinceDate) } | Select-Object -First 2000)) {
    $m = Test-BytesContain $f.FullName ($SIG['WSMARK'] -split '\|') 2MB
    $wr += New-Object PSObject -Property @{ Path = $f.FullName; Created = $f.CreationTime.ToUniversalTime().ToString('u'); Modified = $f.LastWriteTime.ToUniversalTime().ToString('u'); Size = $f.Length; Markers = ($m -join ',') }
    if ($f.Name -match '(?i)^_vti_[0-9a-f]{6}\.aspx$') { Add-Finding 'HIGH' 'Web root' "Keyed web shell name: $($f.FullName)" ''; Copy-Evidence $f.FullName }
    elseif ($m.Count -ge 2 -and $f.Name -match '(?i)\.(aspx|ashx|asmx|asp)$') { Add-Finding 'HIGH' 'Web root' "New page with web-shell code: $($f.FullName)" ($m -join ', '); Copy-Evidence $f.FullName }
  }
}
Save-Csv ($wr | Select-Object Created, Modified, Size, Markers, Path) 'webroot_new_files.csv'
} catch { Step-Failed $stepLabel $_ }

# ------------------------------------------------------------------ 5. event logs
$stepLabel = '5/9 Event logs'
Say $stepLabel
try {
function Get-Ev($log, $ids, $prov = $null) {
  $h = @{ LogName = $log; StartTime = $SinceDate }
  if ($ids) { $h.Id = $ids }
  if ($prov) { $h.ProviderName = $prov }
  try { Get-WinEvent -FilterHashtable $h -ErrorAction Stop } catch { @() }
}
# ASP.NET 1309
$e1309 = @()
foreach ($ev in (Get-Ev 'Application' 1309)) {
  $msg = $ev.Message
  $ip = if ($msg -match 'User host address:\s*(\S+)') { $matches[1] } else { '' }
  $url = if ($msg -match 'Request URL:\s*(.+)') { $matches[1].Trim() } else { '' }
  $acct = if ($msg -match 'Thread account name:\s*(.+)') { $matches[1].Trim() } else { '' }
  $proc = if ($msg -match 'Process name:\s*(.+)') { $matches[1].Trim() } else { '' }
  $isX = ($url -match $RX_EXPLOIT) -or ($url -match $RX_QUOTE) -or ($msg -match $SIG['WEBADMIN'])
  $e1309 += New-Object PSObject -Property @{ Time = $ev.TimeCreated.ToUniversalTime().ToString('u'); ClientIP = $ip; Account = $acct; Process = $proc; Exploit = $isX; Url = ($url.Substring(0, [Math]::Min(400, $url.Length))) }
}
Save-Csv ($e1309 | Select-Object Time, ClientIP, Account, Exploit, Process, Url) 'event1309.csv'
$x1309 = @($e1309 | Where-Object { $_.Exploit })
if ($x1309.Count) {
  $accts = ($x1309 | Select-Object -ExpandProperty Account -Unique) -join ', '
  Add-Finding 'HIGH' 'Event 1309' "ASP.NET errors from exploit requests: $($x1309.Count). Code ran as: $accts" "First $((($x1309 | Sort-Object Time)[0]).Time) from $((($x1309 | Sort-Object Time)[0]).ClientIP). If that account is an administrator, assume the attacker was one."
}
# process creation under w3wp (Security 4688, Sysmon 1)
$pc = @()
$ev4688 = @(Get-Ev 'Security' 4688)
foreach ($ev in $ev4688) {
  $xml = [xml]$ev.ToXml(); $d = @{}; foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
  $parent = [IO.Path]::GetFileName([string]$d['ParentProcessName']); $child = [IO.Path]::GetFileName([string]$d['NewProcessName'])
  if ($parent -match '(?i)^w3wp\.exe$' -or ([string]$d['CommandLine']) -match $SIG['CMDLINE']) {
    $pc += New-Object PSObject -Property @{ Time = $ev.TimeCreated.ToUniversalTime().ToString('u'); Source = '4688'; Parent = $parent; Child = $child; User = ($d['SubjectDomainName'] + '\' + $d['SubjectUserName']); CommandLine = $d['CommandLine'] }
  }
}
foreach ($ev in (Get-Ev 'Microsoft-Windows-Sysmon/Operational' 1)) {
  $xml = [xml]$ev.ToXml(); $d = @{}; foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
  $parent = [IO.Path]::GetFileName([string]$d['ParentImage']); $child = [IO.Path]::GetFileName([string]$d['Image'])
  if ($parent -match '(?i)^w3wp\.exe$' -or ([string]$d['CommandLine']) -match $SIG['CMDLINE']) {
    $pc += New-Object PSObject -Property @{ Time = $ev.TimeCreated.ToUniversalTime().ToString('u'); Source = 'Sysmon1'; Parent = $parent; Child = $child; User = $d['User']; CommandLine = $d['CommandLine'] }
  }
}
Save-Csv ($pc | Select-Object Time, Source, Parent, Child, User, CommandLine) 'w3wp_children.csv'
$bad = @($pc | Where-Object { $_.Child -match $BAD_CHILD -or $_.CommandLine -match $SIG['BADCMD'] })
if ($bad.Count) { Add-Finding 'HIGH' 'Processes' "w3wp.exe started shells or tools: $($bad.Count) event(s)" (($bad | Select-Object -First 3 | ForEach-Object { "$($_.Time) $($_.Child): $($_.CommandLine)" }) -join ' | ') }
elseif (-not $ev4688.Count) { Add-Finding 'INFO' 'Processes' 'No process-creation events (4688) in the period' 'Process auditing is probably off, so commands run through IIS leave no trace here.' }
# PowerShell script blocks
$ps = @()
foreach ($ev in (Get-Ev 'Microsoft-Windows-PowerShell/Operational' 4104)) {
  $m = $ev.Message
  if ($m -match "(?i)$([regex]::Escape($SELF_TAG))") { continue }
  if ($m -match $SIG['PSBLK']) {
    $ps += New-Object PSObject -Property @{ Time = $ev.TimeCreated.ToUniversalTime().ToString('u'); Snippet = ($m.Substring(0, [Math]::Min(500, $m.Length)) -replace "`r?`n", ' ') }
  }
}
Save-Csv ($ps | Select-Object Time, Snippet) 'powershell_suspicious.csv'
if ($ps.Count) { Add-Finding 'HIGH' 'PowerShell' "Suspicious PowerShell script blocks: $($ps.Count) (AMSI tampering, credential theft, backdoor or downloader patterns)" 'See powershell_suspicious.csv.' }
# services, tasks, accounts
$svc = @(); foreach ($ev in (Get-Ev 'System' 7045)) { $svc += New-Object PSObject -Property @{ Time = $ev.TimeCreated.ToUniversalTime().ToString('u'); Detail = ($ev.Message -replace "`r?`n", ' ') } }
Save-Csv ($svc | Select-Object Time, Detail) 'new_services.csv'
$svcBad = @($svc | Where-Object { $_.Detail -match '(?i)\\Temp\\|\\Users\\Public|ProgramData\\netsvc|powershell|cmd(\.exe)? /c' })
$svcPd = @($svc | Where-Object { $_.Detail -match '(?i)\\ProgramData\\' -and $_.Detail -notmatch '(?i)\\ProgramData\\Microsoft\\' })
if ($svcBad.Count) { Add-Finding 'HIGH' 'Persistence' "New services from temp/ProgramData or with shell command lines: $($svcBad.Count)" (($svcBad | Select-Object -First 2 | ForEach-Object { $_.Detail.Substring(0, [Math]::Min(200, $_.Detail.Length)) }) -join ' | ') }
if ($svcPd.Count) { Add-Finding 'MED' 'Persistence' "New services running from ProgramData since ${Since}: $($svcPd.Count)" 'Often legitimate software (backup, AV agents); confirm each one in new_services.csv.' }
if ($svc.Count) { Add-Finding 'INFO' 'Persistence' "Services installed since ${Since}: $($svc.Count)" 'See new_services.csv.' }
$acc = @(); foreach ($ev in (Get-Ev 'Security' @(4720, 4722, 4724, 4728, 4732, 4738, 4756))) { $acc += New-Object PSObject -Property @{ Time = $ev.TimeCreated.ToUniversalTime().ToString('u'); Id = $ev.Id; Detail = (($ev.Message -split "`n")[0..12] -join ' ' -replace '\s+', ' ') } }
Save-Csv ($acc | Select-Object Time, Id, Detail) 'account_changes.csv'
if ($acc.Count) { Add-Finding 'MED' 'Accounts' "Account created/enabled/reset or group membership changed since ${Since}: $($acc.Count) event(s)" 'Review account_changes.csv against change records.' }
$clr = @(Get-Ev 'Security' 1102) + @(Get-Ev 'System' 104)
if ($clr.Count) { Add-Finding 'HIGH' 'Event logs' "Event logs were cleared since ${Since}: $($clr.Count) event(s)" '' }
} catch { Step-Failed $stepLabel $_ }

# ------------------------------------------------------------------ 6. persistence (current state)
$stepLabel = '6/9 Scheduled tasks, Run keys, services'
Say $stepLabel
try {
$tasks = @()
try { $tasks = schtasks.exe /query /fo csv /v 2>$null | ConvertFrom-Csv | Where-Object { $_.TaskName -and $_.TaskName -ne 'TaskName' } } catch {}
$taskBad = @($tasks | Where-Object { ($_.'Task To Run' -match '(?i)\\Temp\\|\\Users\\Public|ProgramData\\netsvc|powershell.+-e|certutil|mshta|xmrig' -and $_.'Task To Run' -notmatch '(?i)\\ProgramData\\Microsoft\\') -or $_.TaskName -match '(?i)MicrosoftEdgeUpdateTask[0-9a-f]{4}$' } | Sort-Object TaskName -Unique)
Save-Csv ($tasks | Select-Object TaskName, 'Task To Run', Author, 'Run As User', 'Next Run Time', 'Last Run Time', Status) 'scheduled_tasks.csv'
foreach ($t in $taskBad) { Add-Finding 'HIGH' 'Persistence' "Suspicious scheduled task $($t.TaskName)" $t.'Task To Run' }
$rk = @()
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'Registry::HKEY_USERS\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run', 'Registry::HKEY_USERS\S-1-5-18\Software\Microsoft\Windows\CurrentVersion\Run') {
  $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
  if ($p) { foreach ($n in ($p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) { $rk += New-Object PSObject -Property @{ Key = $k; Name = $n.Name; Value = [string]$n.Value } } }
}
Save-Csv ($rk | Select-Object Key, Name, Value) 'run_keys.csv'
foreach ($r in ($rk | Where-Object { $_.Value -match '(?i)\\Temp\\|\\ProgramData\\|\\Users\\Public|powershell|mshta|netsvc' })) { Add-Finding 'MED' 'Persistence' "Run key $($r.Name)" $r.Value }
$services = Get-WmiObject Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName
Save-Csv $services 'services.csv'
foreach ($s in ($services | Where-Object { $_.PathName -match '(?i)\\Windows\\Temp\\|\\AppData\\Local\\Temp\\|\\Users\\Public\\|ProgramData\\netsvc' })) { Add-Finding 'HIGH' 'Persistence' "Service runs from a temp folder: $($s.Name)" $s.PathName }
} catch { Step-Failed $stepLabel $_ }

# ------------------------------------------------------------------ 7. live processes, network, DNS
$stepLabel = '7/9 Live processes, connections, DNS cache'
Say $stepLabel
try {
$procs = Get-WmiObject Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, @{n = 'Created'; e = { try { [Management.ManagementDateTimeConverter]::ToDateTime($_.CreationDate).ToUniversalTime().ToString('u') } catch { '' } } }
$procs = $procs | ForEach-Object { $_.CommandLine = ([string]$_.CommandLine) -replace '(?i)(password|pwd|pass)([=: ]+)\S+', '$1$2[REDACTED]'; $_ }
Save-Csv $procs 'processes.csv'
$w3 = @($procs | Where-Object { $_.Name -match '(?i)^w3wp\.exe$' } | Select-Object -ExpandProperty ProcessId)
foreach ($p in $procs) {
  if ($w3 -contains $p.ParentProcessId -and $p.Name -match $BAD_CHILD) { Add-Finding 'HIGH' 'Live' "Running under w3wp.exe now: $($p.Name) (pid $($p.ProcessId))" $p.CommandLine }
  if ($p.ExecutablePath -match '(?i)\\Windows\\Temp\\|\\AppData\\Local\\Temp\\|\\ProgramData\\netsvc' -or $IOC_FILENAME -contains $p.Name) { Add-Finding 'HIGH' 'Live' "Process running from a temp folder or with a known name: $($p.Name) (pid $($p.ProcessId))" $p.ExecutablePath }
}
$ns = netstat.exe -ano 2>$null
Save-Txt $ns 'netstat.txt'
foreach ($l in ($ns | Where-Object { $_ -match '^\s*(TCP|UDP)' })) {
  $c = ($l.Trim() -split '\s+')
  if ($c.Count -lt 4) { continue }
  $rem = $c[2]; $rip = ($rem -replace ':\d+$', '') -replace '[\[\]]', ''; $rport = ($rem -split ':')[-1]
  if ($ipSet.ContainsKey($rip)) { Add-Finding 'HIGH' 'Live' "Connection to a known NemesIIS IP: $l" '' }
  elseif ($rport -match '^\d+$' -and $IOC_PORTS -contains [int]$rport -and $rip -notmatch '^(0\.0\.0\.0|127\.|\*|::)') { Add-Finding 'MED' 'Live' "Outbound connection on a port used by NemesIIS payloads ($rport): $l" '' }
}
$dns = ipconfig.exe /displaydns 2>$null
Save-Txt $dns 'dns_cache.txt'
foreach ($d in $IOC_DOMAIN) { if ($dns -match [regex]::Escape($d)) { Add-Finding 'HIGH' 'Live' "Known NemesIIS domain in the DNS cache: $d" '' } }
} catch { Step-Failed $stepLabel $_ }

# ------------------------------------------------------------------ 8. hash sweep of likely drop folders
$stepLabel = '8/9 Hash sweep'
Say $stepLabel
try {
$sweep = @("$env:windir\Temp", "$env:SystemDrive\ProgramData", "$env:SystemDrive\Users\Public", "$env:SystemDrive\inetpub") + @($physPaths)
$known = @()
foreach ($r in ($sweep | Where-Object { $_ } | Select-Object -Unique)) {
  foreach ($f in (Get-Files $r | Where-Object { $_.Name -match '(?i)\.(exe|dll|bin|dat)$' -and $_.Length -le 60MB -and ($_.CreationTime -ge $SinceDate.AddDays(-30) -or $_.LastWriteTime -ge $SinceDate.AddDays(-30)) } | Select-Object -First 3000)) {
    $h = Get-Sha256 $f.FullName
    if ($h -and $IOC_SHA256 -contains $h) { $known += $f.FullName; Add-Finding 'HIGH' 'Files' "File matches a published NemesIIS hash: $($f.FullName)" $h; Copy-Evidence $f.FullName }
    else {
      $s = Test-BytesContain $f.FullName $IOC_STRINGS 20MB
      if ($s.Count) { Add-Finding 'HIGH' 'Files' "File contains NemesIIS/ASTRA strings: $($f.FullName)" ($s -join ', '); Copy-Evidence $f.FullName }
    }
  }
}
} catch { Step-Failed $stepLabel $_ }

# ------------------------------------------------------------------ 9. collect and package
Say '9/9 Packaging'
$high = @($script:Findings | Where-Object { $_.Grade -eq 'HIGH' })
$med = @($script:Findings | Where-Object { $_.Grade -eq 'MED' })
$verdict = if ($high.Count) { 'COMPROMISE INDICATORS FOUND' } elseif ($med | Where-Object { $_.Title -like 'EXPLOITATION ATTEMPT SEEN*' }) { 'EXPLOITATION ATTEMPT SEEN (review)' } elseif ($med.Count) { 'REVIEW NEEDED (exposure or items to check)' } else { 'NO INDICATORS FOUND' }
$rep = @()
$rep += "TSV Group NemesIIS check v$VERSION"
$rep += "Host: $hostName   Run (UTC): $stamp   Period from: $Since   Duration: $([int]((Get-Date) - $t0).TotalMinutes) min"
$rep += ''
$rep += "VERDICT: $verdict   (HIGH $($high.Count), MED $($med.Count), INFO $(@($script:Findings | Where-Object { $_.Grade -eq 'INFO' }).Count))"
$rep += ''
if ($high.Count) {
  $rep += 'DO NOT reboot, reimage, clean or patch this server yet. Isolate it from the internet and contact TSV:'
  $rep += 'the compiled payloads, output files, event 1309 and memory are the evidence and are lost on cleanup.'
  $rep += ''
}
$rep += $ctx
$rep += ''
foreach ($g in 'HIGH', 'MED', 'INFO') { foreach ($f in ($script:Findings | Where-Object { $_.Grade -eq $g })) { $rep += "[$g] $($f.Area): $($f.Title)"; if ($f.Detail) { $rep += "        $($f.Detail)" } } }
$rep += ''
$rep += 'A clean result is not proof that the server was not compromised. Send both archives and the .sha256 files to TSV.'
Save-Txt $rep 'FINDINGS.txt'
Save-Csv ($script:Findings | Select-Object Grade, Area, Title, Detail) 'findings.csv'
Copy-Item (Join-Path $script:Work 'FINDINGS.txt') (Join-Path $OutDir "${name}_FINDINGS.txt") -Force

function Zip-Folder([string]$src, [string]$zip) {
  try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop; [IO.Compression.ZipFile]::CreateFromDirectory($src, $zip, 'Optimal', $false); return $true }
  catch {
    try {  # fallback for old .NET: Windows shell zip
      Set-Content -Path $zip -Value ([byte[]](@(80, 75, 5, 6) + (@(0) * 18))) -Encoding Byte
      $sh = New-Object -ComObject Shell.Application; $sh.NameSpace($zip).CopyHere($sh.NameSpace($src).Items(), 16)
      Start-Sleep -Seconds 5; return $true
    } catch { return $false }
  }
}
function Write-Sha([string]$p) { if (Test-Path $p) { "$(Get-Sha256 $p)  $(Split-Path $p -Leaf)" | Out-File -Encoding ASCII "$p.sha256" } }

$huntZip = Join-Path $OutDir "${name}_HUNT.zip"
if (Zip-Folder $script:Work $huntZip) { Write-Sha $huntZip } else { Say "  could not zip; folder left at $script:Work"; $Keep = $true }

if (-not $HuntOnly) {
  $logsDir = Join-Path $OutDir "${name}_logs"
  New-Item -ItemType Directory -Path "$logsDir\iis" -Force | Out-Null
  New-Item -ItemType Directory -Path "$logsDir\evtx" -Force | Out-Null
  foreach ($ln in 'Application', 'System', 'Security', 'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell', 'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-IIS-Configuration/Operational') {
    $fn = ($ln -replace '[/ ]', '_') + '.evtx'
    wevtutil.exe epl "$ln" (Join-Path "$logsDir\evtx" $fn) 2>$null | Out-Null
  }
  $cap = [int64]$MaxLogGB * 1GB; $sum = 0
  foreach ($f in ($logFiles | Sort-Object LastWriteTime -Descending)) {
    if ($sum + $f.Length -gt $cap) { break }
    $dst = Join-Path "$logsDir\iis" ((Split-Path (Split-Path $f.FullName) -Leaf) + '_' + $f.Name)
    Copy-Item -LiteralPath $f.FullName -Destination $dst -Force; $sum += $f.Length
  }
  $logsZip = Join-Path $OutDir "${name}_LOGS.zip"
  if (Zip-Folder $logsDir $logsZip) { Write-Sha $logsZip; Remove-Item $logsDir -Recurse -Force } else { Say "  could not zip logs; folder left at $logsDir" }
}
if (-not $Keep) { Remove-Item $script:Work -Recurse -Force }

Write-Host ''
$vc = if ($high.Count) { 'Red' } elseif ($med.Count) { 'Yellow' } else { 'Green' }
Write-Host "VERDICT: $verdict" -ForegroundColor $vc
Write-Host "Results in ${OutDir}:" -ForegroundColor White
Get-ChildItem $OutDir -Filter "$name*" | ForEach-Object { Write-Host "  $($_.Name)  ($([math]::Round($_.Length / 1MB, 1)) MB)" }
if ($high.Count) { Write-Host 'Do not reboot, clean or patch before talking to TSV. Isolate the server from the internet.' -ForegroundColor Red }
