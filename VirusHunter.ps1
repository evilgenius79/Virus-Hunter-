#Requires -Version 5.1
<#
.SYNOPSIS
    Virus Hunter - finds and repairs the "Synaptics.exe" (Xred) worm, restores the
    programs and spreadsheets it wrapped, and checks for the other common reasons
    programs stop opening after an infection.

.DESCRIPTION
    By default the script ONLY SCANS AND REPORTS. Nothing is changed until you add
    -Fix. Everything -Fix removes is moved into an encrypted quarantine folder and
    every registry key it edits is exported first, so a run can be rolled back
    with -Undo.

    What it looks for
      Xred / "Synaptics.exe" worm
        * Infected programs. Xred replaces a program with a copy of itself and
          carries the real program inside it as a resource named EXERESX. The
          original is extracted from the infected file itself, so it can be
          repaired even when no "._cache_" copy exists.
        * Hidden "._cache_<name>.exe" originals whose program has gone missing
          (usually because antivirus deleted the infected wrapper).
        * The worm itself (Synaptics.exe, "~$cache1"), its folders, its Run keys,
          and infected .xlsm workbooks (the macro is removed, sheets are un-hidden
          and the file is saved back as .xlsx).
      Other file infectors (detected and reported, not repaired)
        * Neshta (svchost.com) and Ramnit (.rmnet section).
      Reasons programs will not start
        * Broken or hijacked .exe / .bat / .cmd / .com file associations.
        * "Image File Execution Options" debugger entries that block a program.
        * Policy locks (Task Manager, Registry Editor, CMD, DisallowRun ...).
        * Damaged programs: empty, zero-filled, truncated or not really a program.
      Things left for you to review (never changed automatically)
        * Suspicious autostart entries, scheduled tasks, services and WMI
          consumers, Winlogon / AppInit values, Defender policies and exclusions,
          software-restriction rules, proxy settings.
      Archives (.zip / .rar / .7z) - reported, never changed
        * Archives packed from an infected folder: they contain a program next
          to its hidden "._cache_" original, and re-infect the PC every time
          they are extracted and run.
      Also
        * hosts-file entries that block antivirus / Windows Update.
        * Office macro-security values the worm lowers, XLSTART droppers.
        * USB drives: autorun.inf, shortcut-worm decoys.

.PARAMETER Fix
    Apply repairs. Without it the script is read-only.

.PARAMETER Path
    Folders (or drives) to scan for infected files. Default: every fixed and
    removable drive, skipping the Windows folder. For several, give one quoted,
    comma-separated list: -Path "D:,E:\Installers"

.PARAMETER Quick
    Scan only C:\Users and removable drives instead of every drive.

.PARAMETER IncludeDll
    Also inspect .dll files (slower; only useful for the Ramnit check).

.PARAMETER SkipArchives
    Do not look inside .zip / .rar / .7z archives. By default every archive is
    listed (never extracted, never changed) and reported when it was packed
    from an infected folder. Reading .rar and .7z needs 7-Zip or WinRAR.

.PARAMETER PreferHiddenOriginal
    For a program that has a hidden "._cache_" twin beside it which differs
    from it, and which the tool could not prove to be an infected wrapper:
    replace the program with the hidden twin anyway (the program goes to
    quarantine). Use it when you know the named program is the bad one. Never
    applied to a program with a valid digital signature.

.PARAMETER SkipFileScan
    Run the system checks only.

.PARAMETER SkipSystemChecks
    Run the file scan only.

.PARAMETER NoRestorePoint
    With -Fix: do not create a System Restore point first.

.PARAMETER Diagnose
    One or more program files (or folders). Explains, per file, anything that
    would stop it from starting. Read-only.

.PARAMETER Undo
    A session folder created by an earlier -Fix run (for example
    C:\VirusHunter\20260101_120000). Puts quarantined files back and re-imports
    the registry backups.

.PARAMETER WorkDir
    Where logs, reports and the quarantine are kept. Default: C:\VirusHunter.
    Each run makes its own dated folder there holding report.html (open it in
    a browser), VirusHunter.log (plain text) and report.json (for programs).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\VirusHunter.ps1
    Scan everything and report. Changes nothing.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\VirusHunter.ps1 -Fix
    Scan and repair.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\VirusHunter.ps1 -Diagnose "D:\Tools\thing.exe"
    Explain why one program will not start.

.NOTES
    Exit codes: 0 = nothing found, 1 = -Fix/-Undo needs Administrator,
    2 = malware or damage found (see the log), 3 = one or more errors.

    A focused repair tool, not an antivirus. Reboot and run a full antivirus scan
    afterwards.

    Dot-sourcing the script loads its functions without running anything; the
    Pester tests rely on that.
#>

[CmdletBinding(DefaultParameterSetName = 'Scan')]
param(
    [Parameter(ParameterSetName = 'Scan')] [switch]$Fix,
    [Parameter(ParameterSetName = 'Scan')] [string[]]$Path,
    [Parameter(ParameterSetName = 'Scan')] [switch]$Quick,
    [Parameter(ParameterSetName = 'Scan')] [switch]$IncludeDll,
    [Parameter(ParameterSetName = 'Scan')] [switch]$SkipArchives,
    [Parameter(ParameterSetName = 'Scan')] [switch]$PreferHiddenOriginal,
    [Parameter(ParameterSetName = 'Scan')] [switch]$SkipFileScan,
    [Parameter(ParameterSetName = 'Scan')] [switch]$SkipSystemChecks,
    [Parameter(ParameterSetName = 'Scan')] [switch]$NoRestorePoint,
    [Parameter(ParameterSetName = 'Diagnose', Mandatory = $true)] [string[]]$Diagnose,
    [Parameter(ParameterSetName = 'Undo', Mandatory = $true)] [string]$Undo,
    [string]$WorkDir
)

# ============================================================================
# Constants
# ============================================================================

$script:VHVersion = '2.0.0'
$script:OnWindows = ($env:OS -eq 'Windows_NT')

# --- Xred / Synaptics indicators -------------------------------------------
# RCDATA resource names inside an Xred binary. EXEVSNX = worm version marker,
# EXERESX = the wrapped original program, XLSM = the macro workbook template.
# _114514 is the decoy marker the open-source "synaptics-recover" tool carries
# so the worm thinks that tool is already infected.
$script:XredVersionResource  = 'EXEVSNX'
$script:XredPayloadResource  = 'EXERESX'
$script:XredWorkbookResource = 'XLSM'
$script:XredDecoyResource    = '_114514'
$script:XredProductName      = 'Synaptics Pointing Device Driver'
$script:XredRunValue         = 'Synaptics Pointing Device Driver'
$script:XredRunNotifyValue   = 'StartupTNotiSynaptics Pointing Device Driver'
$script:XredCachePrefix      = '._cache_'
$script:XredWorkbookDropper  = '~$cache1'
# Download locations hard-coded in the worm's macro; any one of them inside a
# workbook's vbaProject.bin identifies the Xred macro.
$script:XredMacroMarkers = @('zhp1b06imehwylq', 'xred.site50.net', '0BxsMXGfPIZfSVzUyaHFYVkQxeFk')

# --- Neshta indicators ------------------------------------------------------
$script:NeshtaBodySize = 41472
$script:NeshtaMarkers  = @('Delphi-the best.', 'Neshta 1.0')

# --- Ramnit indicator -------------------------------------------------------
$script:RamnitSection = '.rmnet'

# File extensions Windows treats as directly runnable.
$script:RunnableExtensions = @('.exe', '.com', '.scr', '.pif')
$script:ScriptExtensions   = @('.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.bat', '.cmd', '.scr', '.pif', '.hta', '.ps1')

# Names of Windows system programs that malware likes to imitate from the
# wrong folder.
$script:SystemBinaryNames = @(
    'svchost.exe', 'csrss.exe', 'lsass.exe', 'winlogon.exe', 'services.exe', 'smss.exe',
    'explorer.exe', 'spoolsv.exe', 'taskhostw.exe', 'dllhost.exe', 'conhost.exe',
    'runtimebroker.exe', 'sihost.exe', 'ctfmon.exe', 'wininit.exe', 'dwm.exe'
)

# Debuggers that are legitimately registered under Image File Execution Options.
$script:KnownDebuggers = @(
    'vsjitdebugger.exe', 'procexp.exe', 'procexp64.exe', 'procexp64a.exe', 'systeminformer.exe',
    'processhacker.exe', 'windbg.exe', 'windbgx.exe', 'ntsd.exe', 'cdb.exe', 'drwtsn32.exe',
    'taskmgr.exe', 'procmon.exe', 'procmon64.exe'
)

# hosts-file check: a line that points one of these at a dead address stops
# antivirus or Windows updates from working.
$script:SinkholeAddresses = @('0.0.0.0', '127.0.0.1', '::1', '::', '0')
$script:ProtectedDomains = @(
    'windowsupdate.com', 'update.microsoft.com', 'wdcp.microsoft.com', 'wdcpalt.microsoft.com',
    'definitionupdates.microsoft.com', 'virustotal.com',
    'avast.com', 'avg.com', 'avira.com', 'bitdefender.com', 'eset.com', 'kaspersky.com',
    'mcafee.com', 'norton.com', 'symantec.com', 'sophos.com', 'malwarebytes.com',
    'trendmicro.com', 'f-secure.com', 'drweb.com', 'comodo.com', 'clamav.net', 'emsisoft.com'
)

$script:Latin1 = [System.Text.Encoding]::GetEncoding(28591)

# ============================================================================
# Session state, logging, findings
# ============================================================================

$script:Session   = $null
$script:LogLines  = New-Object System.Collections.Generic.List[string]
$script:Findings  = New-Object System.Collections.Generic.List[object]
$script:Stats     = @{}
$script:Quiet     = $false
$script:VerdictCache = @{}
$script:RegHook   = $null
$script:VerdictHook = $null
$script:ArchiveListHook = $null
$script:ArchiveTool = $null
$script:ArchiveToolSearched = $false
$script:PreferHidden = $false
$script:ComShell  = $null
$script:NativeType = $null
$script:AvBlocked = 0

function Reset-VirusHunterState {
    # Clears everything a previous run (or test) accumulated.
    $script:Session  = $null
    $script:LogLines = New-Object System.Collections.Generic.List[string]
    $script:Findings = New-Object System.Collections.Generic.List[object]
    $script:Stats    = @{ MALWARE = 0; DAMAGED = 0; BLOCKER = 0; WEAKENED = 0; REVIEW = 0; FIXED = 0; WOULD = 0; ERROR = 0; INFO = 0; OK = 0 }
    $script:VerdictCache = @{}
    $script:AvBlocked = 0
}

function Write-VHLog {
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Message,
        [ValidateSet('INFO', 'OK', 'MALWARE', 'DAMAGED', 'BLOCKER', 'WEAKENED', 'REVIEW', 'FIXED', 'WOULD', 'ERROR', 'HEAD')]
        [string]$Level = 'INFO'
    )
    if ($Level -eq 'HEAD') {
        $line = ''
        $script:LogLines.Add('')
        $script:LogLines.Add("=== $Message ===")
        if (-not $script:Quiet) { Write-Host ''; Write-Host "=== $Message ===" -ForegroundColor White }
        return
    }
    if (-not $script:Stats.ContainsKey($Level)) { $script:Stats[$Level] = 0 }
    $script:Stats[$Level]++
    $line = '[{0}] [{1,-8}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
    $script:LogLines.Add($line)
    if ($script:Quiet) { return }
    switch ($Level) {
        'MALWARE' { Write-Host $line -ForegroundColor Red }
        'DAMAGED' { Write-Host $line -ForegroundColor Yellow }
        'BLOCKER' { Write-Host $line -ForegroundColor Yellow }
        'WEAKENED' { Write-Host $line -ForegroundColor Yellow }
        'REVIEW'  { Write-Host $line -ForegroundColor Magenta }
        'FIXED'   { Write-Host $line -ForegroundColor Green }
        'WOULD'   { Write-Host $line -ForegroundColor Cyan }
        'ERROR'   { Write-Host $line -ForegroundColor Red }
        'OK'      { Write-Host $line -ForegroundColor DarkGreen }
        default   { Write-Host $line }
    }
}

function Add-Finding {
    # Records one finding for the report and writes it to the log.
    #   MALWARE  = confirmed by content (removed / repaired with -Fix)
    #   BLOCKER  = stops programs starting (repaired with -Fix where possible)
    #   WEAKENED = a security setting was lowered (reset with -Fix)
    #   DAMAGED  = broken file (reported only)
    #   REVIEW   = suspicious; a human should decide (never changed)
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('MALWARE', 'DAMAGED', 'BLOCKER', 'WEAKENED', 'REVIEW', 'INFO')] [string]$Severity,
        [Parameter(Mandatory = $true)] [string]$Category,
        [Parameter(Mandatory = $true)] [string]$Item,
        [string]$Detail = ''
    )
    $script:Findings.Add([pscustomobject]@{
        Severity = $Severity
        Category = $Category
        Item     = $Item
        Detail   = $Detail
    })
    $text = if ($Detail) { "$Category`: $Item  ($Detail)" } else { "$Category`: $Item" }
    Write-VHLog -Message $text -Level $Severity
}

function Test-FixMode {
    return [bool]($script:Session -and $script:Session.Fix)
}

function Initialize-Session {
    # Creates the per-run folder that holds the log, the report and (with -Fix)
    # the quarantine and registry backups.
    param(
        [Parameter(Mandatory = $true)] [string]$Root,
        [bool]$FixMode = $false,
        [string]$Name = (Get-Date -Format 'yyyyMMdd_HHmmss')
    )
    $dir = Join-VHPath $Root $Name
    $null = [System.IO.Directory]::CreateDirectory($dir)
    $keyBytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($keyBytes)
    $rng.Dispose()
    $script:Session = @{
        Root          = $Root
        Dir           = $dir
        QuarantineDir = (Join-VHPath $dir 'quarantine')
        RegistryDir   = (Join-VHPath $dir 'registry')
        ManifestPath  = (Join-VHPath $dir 'manifest.json')
        LogPath       = (Join-VHPath $dir 'VirusHunter.log')
        ReportPath    = (Join-VHPath $dir 'report.json')
        HtmlPath      = (Join-VHPath $dir 'report.html')
        Fix           = $FixMode
        Key           = [Convert]::ToBase64String($keyBytes)
        Entries       = (New-Object System.Collections.Generic.List[object])
        NextId        = 1
        Started       = (Get-Date)
    }
    return $script:Session
}

function Save-Manifest {
    if (-not $script:Session) { return }
    if ($script:Session.Entries.Count -eq 0) { return }
    $doc = [pscustomobject]@{
        Tool    = 'VirusHunter'
        Version = $script:VHVersion
        Created = $script:Session.Started.ToString('s')
        Key     = $script:Session.Key
        Entries = $script:Session.Entries.ToArray()
    }
    $json = $doc | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($script:Session.ManifestPath, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Add-ManifestEntry {
    param([Parameter(Mandatory = $true)] [hashtable]$Entry)
    $Entry['Id']   = $script:Session.NextId
    $Entry['Time'] = (Get-Date).ToString('s')
    $script:Session.NextId++
    $script:Session.Entries.Add([pscustomobject]$Entry)
    Save-Manifest
    return $Entry['Id']
}

function ConvertTo-HtmlText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

function Get-HtmlReport {
    # Builds the human-readable report: findings grouped by kind, then the log.
    param([string]$Mode)
    $groups = @(
        @{ Key = 'MALWARE';  Title = 'Confirmed malware';        Help = 'Proven by the contents of the file or entry. Removed or repaired by -Fix - except archives, which are only reported.' },
        @{ Key = 'BLOCKER';  Title = 'Stops programs starting';  Help = 'Repaired by -Fix where possible.' },
        @{ Key = 'WEAKENED'; Title = 'Security setting lowered'; Help = 'Reset by -Fix.' },
        @{ Key = 'DAMAGED';  Title = 'Damaged programs';         Help = 'No tool can repair these. Reinstall or download them again.' },
        @{ Key = 'REVIEW';   Title = 'For you to review';        Help = 'Suspicious but not proven. Never changed automatically.' },
        @{ Key = 'INFO';     Title = 'For information';          Help = '' }
    )
    $sb = New-Object System.Text.StringBuilder
    $null = $sb.AppendLine('<!DOCTYPE html>')
    $null = $sb.AppendLine('<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">')
    $null = $sb.AppendLine('<title>Virus Hunter report</title>')
    $null = $sb.AppendLine('<style>')
    $null = $sb.AppendLine('body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1b1b1b;background:#fff;line-height:1.4}')
    $null = $sb.AppendLine('h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 4px}')
    $null = $sb.AppendLine('.meta,.help{color:#555;font-size:13px;margin:0 0 8px}')
    $null = $sb.AppendLine('.counts span{display:inline-block;margin:8px 8px 0 0;padding:6px 10px;border-radius:4px;background:#eee;font-size:14px}')
    $null = $sb.AppendLine('.counts .bad{background:#fde7e9}.counts .warn{background:#fff4ce}.counts .ok{background:#dff6dd}')
    $null = $sb.AppendLine('table{border-collapse:collapse;width:100%;font-size:13px}')
    $null = $sb.AppendLine('th,td{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top;word-break:break-word}')
    $null = $sb.AppendLine('th{background:#f3f3f3}td.item{font-family:Consolas,monospace}')
    $null = $sb.AppendLine('pre{background:#f6f6f6;border:1px solid #ddd;padding:10px;font-size:12px;white-space:pre-wrap;word-break:break-word}')
    $null = $sb.AppendLine('</style></head><body>')
    $null = $sb.AppendLine("<h1>Virus Hunter $(ConvertTo-HtmlText $script:VHVersion) report</h1>")
    $null = $sb.AppendLine(('<p class="meta">{0} &middot; computer {1} &middot; user {2}<br>Mode: <b>{3}</b></p>' -f `
            (ConvertTo-HtmlText ([string](Get-Date))), (ConvertTo-HtmlText $env:COMPUTERNAME), (ConvertTo-HtmlText $env:USERNAME), (ConvertTo-HtmlText $Mode)))

    $s = $script:Stats
    $null = $sb.AppendLine('<div class="counts">')
    foreach ($c in @(
            @{ Label = 'Confirmed malware'; Value = $s.MALWARE; Class = 'bad' },
            @{ Label = 'Start blockers'; Value = $s.BLOCKER; Class = 'bad' },
            @{ Label = 'Weakened settings'; Value = $s.WEAKENED; Class = 'warn' },
            @{ Label = 'Damaged programs'; Value = $s.DAMAGED; Class = 'warn' },
            @{ Label = 'To review'; Value = $s.REVIEW; Class = 'warn' },
            @{ Label = 'Repairs made'; Value = $s.FIXED; Class = 'ok' },
            @{ Label = 'Errors'; Value = $s.ERROR; Class = 'bad' })) {
        $class = if ([int]$c.Value -gt 0) { $c.Class } else { '' }
        $null = $sb.AppendLine(('<span class="{0}">{1}: <b>{2}</b></span>' -f $class, $c.Label, [int]$c.Value))
    }
    $null = $sb.AppendLine('</div>')
    if ($script:Findings.Count -eq 0) { $null = $sb.AppendLine('<h2>Nothing was found.</h2>') }

    foreach ($g in $groups) {
        $rows = @($script:Findings | Where-Object { $_.Severity -eq $g.Key })
        if ($rows.Count -eq 0) { continue }
        $null = $sb.AppendLine(("<h2>{0} ({1})</h2>" -f (ConvertTo-HtmlText $g.Title), $rows.Count))
        if ($g.Help) { $null = $sb.AppendLine(('<p class="help">{0}</p>' -f (ConvertTo-HtmlText $g.Help))) }
        $null = $sb.AppendLine('<table><tr><th style="width:22%">What</th><th style="width:43%">Where</th><th>Details</th></tr>')
        foreach ($r in $rows) {
            $null = $sb.AppendLine(('<tr><td>{0}</td><td class="item">{1}</td><td>{2}</td></tr>' -f `
                    (ConvertTo-HtmlText $r.Category), (ConvertTo-HtmlText $r.Item), (ConvertTo-HtmlText $r.Detail)))
        }
        $null = $sb.AppendLine('</table>')
    }

    $null = $sb.AppendLine('<h2>Full log</h2>')
    $null = $sb.AppendLine('<pre>' + (ConvertTo-HtmlText ($script:LogLines.ToArray() -join "`n")) + '</pre>')
    $null = $sb.AppendLine('</body></html>')
    return $sb.ToString()
}

function Save-SessionFiles {
    # Writes the text log and the JSON report.
    if (-not $script:Session) { return }
    try {
        $mode = if ($script:Session.Fix) { 'FIX (changes applied)' } else { 'SCAN ONLY (nothing was changed)' }
        $header = @(
            '============================================================',
            " Virus Hunter $($script:VHVersion)",
            (' Generated : {0}' -f (Get-Date)),
            (' Computer  : {0}' -f $env:COMPUTERNAME),
            (' User      : {0}' -f $env:USERNAME),
            (' Mode      : {0}' -f $mode),
            '============================================================'
        )
        [System.IO.File]::WriteAllLines($script:Session.LogPath, [string[]]($header + $script:LogLines.ToArray()), (New-Object System.Text.UTF8Encoding($false)))
        $report = [pscustomobject]@{
            Tool     = 'VirusHunter'
            Version  = $script:VHVersion
            Mode     = $mode
            Counts   = $script:Stats
            Findings = $script:Findings.ToArray()
        }
        [System.IO.File]::WriteAllText($script:Session.ReportPath, ($report | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
        # BOM on purpose: it makes every browser read the page as UTF-8.
        [System.IO.File]::WriteAllText($script:Session.HtmlPath, (Get-HtmlReport -Mode $mode), (New-Object System.Text.UTF8Encoding($true)))
        Save-Manifest
    }
    catch {
        Write-Host "Could not write the log files to '$($script:Session.Dir)': $($_.Exception.Message)" -ForegroundColor Red
    }
}

# ============================================================================
# Small helpers
# ============================================================================

function Join-VHPath {
    # Joins two path parts as plain text. Unlike Join-Path / Path.Combine it
    # never fails on a missing drive or on characters that are not legal in a
    # path (startup commands found in the registry can contain anything).
    param([string]$Parent, [string]$Child)
    if ([string]::IsNullOrEmpty($Parent)) { return $Child }
    if ([string]::IsNullOrEmpty($Child)) { return $Parent }
    if ($Child -notmatch '^[A-Za-z]:') { $Child = $Child.TrimStart('\', '/') }
    else { return $Child }
    if ($Parent.EndsWith('\') -or $Parent.EndsWith('/')) { return ($Parent + $Child) }
    # A bare drive ("C:") must become "C:\name", never the drive-relative "C:name".
    if ($Parent -match '^[A-Za-z]:$') { return ($Parent + '\' + $Child) }
    $sep = [string][System.IO.Path]::DirectorySeparatorChar
    return ($Parent + $sep + $Child)
}

function Test-VHPath {
    # Does this file / folder exist? Never throws, whatever the text contains
    # (Test-Path raises an error on characters such as " < > | under Windows
    # PowerShell 5.1).
    param([string]$LiteralPath, [switch]$Leaf, [switch]$Container)
    if ([string]::IsNullOrWhiteSpace($LiteralPath)) { return $false }
    try {
        if ($Leaf) { return [System.IO.File]::Exists($LiteralPath) }
        if ($Container) { return [System.IO.Directory]::Exists($LiteralPath) }
        return ([System.IO.File]::Exists($LiteralPath) -or [System.IO.Directory]::Exists($LiteralPath))
    }
    catch { return $false }
}

function Get-VHExtension {
    # Lower-case extension including the dot ('' when there is none). Text
    # only, so it cannot fail on odd characters.
    param([string]$LiteralPath)
    if ([string]::IsNullOrEmpty($LiteralPath)) { return '' }
    if ($LiteralPath -match '(\.[^\\/.:"<>|*?\s]+)$') { return $Matches[1].ToLowerInvariant() }
    return ''
}

function Get-SystemDriveRoot {
    # "C:\" - always with the trailing backslash. A bare "C:" followed by a
    # name ("C:VirusHunter") means "relative to the current folder on C:",
    # which is not what anyone wants here.
    $drive = [string]$env:SystemDrive
    if ([string]::IsNullOrWhiteSpace($drive)) { $drive = 'C:' }
    return ($drive.TrimEnd('\', '/') + '\')
}

function Get-UserProfileDirectory {
    # Full paths of the folders under C:\Users.
    $usersRoot = (Get-SystemDriveRoot) + 'Users'
    if (-not (Test-VHPath $usersRoot -Container)) { return @() }
    try { return @([System.IO.Directory]::GetDirectories($usersRoot)) } catch { return @() }
}

function Test-IsAdmin {
    if (-not $script:OnWindows) { return $true }
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($id)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

function Get-Win32ErrorCode {
    # Digs the Win32 error number out of a PowerShell error record.
    param($ErrorRecord)
    $ex = $null
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ex = $ErrorRecord.Exception }
    elseif ($ErrorRecord -is [System.Exception]) { $ex = $ErrorRecord }
    $depth = 0
    while ($ex -and $depth -lt 8) {
        if ($ex -is [System.IO.IOException] -or $ex -is [System.UnauthorizedAccessException] -or $ex -is [System.ComponentModel.Win32Exception]) {
            return ($ex.HResult -band 0xFFFF)
        }
        $ex = $ex.InnerException
        $depth++
    }
    return 0
}

function Test-IsAntivirusBlock {
    # ERROR_VIRUS_INFECTED (225) / ERROR_VIRUS_DELETED (226): the antivirus
    # refused to let us open the file.
    param($ErrorRecord)
    $code = Get-Win32ErrorCode $ErrorRecord
    return ($code -eq 225 -or $code -eq 226)
}

function Format-Size {
    param([long]$Bytes)
    if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N0} KB' -f ($Bytes / 1KB)) }
    return "$Bytes bytes"
}

function Open-ReadStream {
    # Opens a file for reading without getting in the way of whoever else has it
    # open. Throws on failure.
    param([Parameter(Mandatory = $true)] [string]$LiteralPath)
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    return (New-Object System.IO.FileStream($LiteralPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share))
}

function Read-FileSpan {
    # Reads exactly $Count bytes at $Offset, or returns $null when the file does
    # not contain that range.
    param([System.IO.Stream]$Stream, [long]$Offset, [int]$Count)
    if ($Offset -lt 0 -or $Count -le 0) { return $null }
    if (($Offset + $Count) -gt $Stream.Length) { return $null }
    $buf = New-Object byte[] $Count
    $null = $Stream.Seek($Offset, [System.IO.SeekOrigin]::Begin)
    $done = 0
    while ($done -lt $Count) {
        $n = $Stream.Read($buf, $done, $Count - $done)
        if ($n -le 0) { return $null }
        $done += $n
    }
    return , $buf
}

function Copy-StreamRange {
    # Copies $Size bytes starting at $Offset from an open stream into a new file.
    param([System.IO.Stream]$Stream, [long]$Offset, [long]$Size, [string]$Destination)
    $out = New-Object System.IO.FileStream($Destination, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $null = $Stream.Seek($Offset, [System.IO.SeekOrigin]::Begin)
        $buf = New-Object byte[] (1024 * 1024)
        $left = $Size
        while ($left -gt 0) {
            $want = [int][Math]::Min([long]$buf.Length, $left)
            $n = $Stream.Read($buf, 0, $want)
            if ($n -le 0) { throw "Unexpected end of file while copying ($left bytes short)." }
            $out.Write($buf, 0, $n)
            $left -= $n
        }
    }
    finally { $out.Dispose() }
}

function Get-FileSha256 {
    param([string]$LiteralPath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = $null
    try {
        $fs = Open-ReadStream $LiteralPath
        $hash = $sha.ComputeHash($fs)
        return ([System.BitConverter]::ToString($hash) -replace '-', '')
    }
    finally {
        if ($fs) { $fs.Dispose() }
        $sha.Dispose()
    }
}

function Clear-ProtectiveAttributes {
    # Removes ReadOnly / Hidden / System so a file can be moved or deleted.
    param([string]$LiteralPath)
    try { [System.IO.File]::SetAttributes($LiteralPath, [System.IO.FileAttributes]::Normal) } catch { $null = $_ }
}

function Get-SignatureSummary {
    # 'signed by <subject>' / 'NOT signed' / 'signature invalid' / 'unknown'.
    param([string]$LiteralPath)
    if (-not $script:OnWindows) { return 'unknown' }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $LiteralPath -ErrorAction Stop
        if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate) {
            $subject = $sig.SignerCertificate.Subject
            if ($subject -match 'CN="?([^,"]+)') { return "signed by $($Matches[1].Trim())" }
            return 'signed'
        }
        if ($sig.Status -eq 'NotSigned') { return 'NOT signed' }
        return "signature $($sig.Status)"
    }
    catch { return 'unknown' }
}

# ============================================================================
# PE (Windows program) parsing
# ============================================================================

function Get-PEHeader {
    # Parses just enough of a program file to locate its sections and resources.
    # Returns a hashtable; IsPE is $false (with a Reason) for anything that is
    # not a valid Windows program.
    param([Parameter(Mandatory = $true)] [System.IO.Stream]$Stream)

    $r = @{
        IsPE = $false; Reason = ''; FileLength = [long]$Stream.Length; Sections = @()
        ResourceRva = [long]0; ResourceSize = [long]0; Is64 = $false; IsDll = $false
        Machine = 0; TimeDateStamp = [long]0; MissingBytes = [long]0
        FileAlignment = [long]512; SizeOfHeaders = [long]0; Legacy = $false
    }
    $len = [long]$Stream.Length
    if ($len -eq 0) { $r.Reason = 'the file is empty (0 bytes)'; return $r }
    if ($len -lt 64) { $r.Reason = 'the file is too small to be a program'; return $r }

    $dos = Read-FileSpan $Stream 0 64
    if ($null -eq $dos) { $r.Reason = 'the file could not be read'; return $r }
    if ($dos[0] -ne 0x4D -or $dos[1] -ne 0x5A) {
        $allZero = $true
        foreach ($b in $dos) { if ($b -ne 0) { $allZero = $false; break } }
        if ($allZero) { $r.Reason = 'the file is filled with zeros (its contents were wiped)' }
        else { $r.Reason = 'the file does not start with a program header (MZ)' }
        return $r
    }

    # Old DOS / 16-bit Windows programs also start with MZ but have no "PE"
    # header. They are not damaged, just not something this tool inspects.
    $lfanew = [long][System.BitConverter]::ToInt32($dos, 60)
    if ($lfanew -lt 64) {
        $r.Legacy = $true
        $r.Reason = 'an old DOS program (no Windows program header)'
        return $r
    }
    if (($lfanew + 24) -gt $len) {
        $r.Reason = 'the file ends before its program header (truncated)'
        return $r
    }
    $coff = Read-FileSpan $Stream $lfanew 24
    if ($null -eq $coff) { $r.Reason = 'the file could not be read'; return $r }
    if ($coff[0] -ne 0x50 -or $coff[1] -ne 0x45 -or $coff[2] -ne 0 -or $coff[3] -ne 0) {
        $r.Legacy = $true
        $r.Reason = 'an old 16-bit or DOS program (no Windows program header)'
        return $r
    }

    $r.Machine       = [int][System.BitConverter]::ToUInt16($coff, 4)
    $sectionCount    = [int][System.BitConverter]::ToUInt16($coff, 6)
    $r.TimeDateStamp = [long][System.BitConverter]::ToUInt32($coff, 8)
    $optSize         = [int][System.BitConverter]::ToUInt16($coff, 20)
    $characteristics = [int][System.BitConverter]::ToUInt16($coff, 22)
    $r.IsDll = (($characteristics -band 0x2000) -ne 0)
    if ($sectionCount -gt 96) { $r.Reason = 'the program header is damaged (impossible section count)'; return $r }

    $restSize = $optSize + (40 * $sectionCount)
    if ($restSize -le 0) { $r.Reason = 'the program header is damaged (no sections)'; return $r }
    $rest = Read-FileSpan $Stream ($lfanew + 24) $restSize
    if ($null -eq $rest) { $r.Reason = 'the file ends in the middle of the program header (truncated)'; return $r }

    if ($optSize -ge 64) {
        $magic = [int][System.BitConverter]::ToUInt16($rest, 0)
        $ddOff = 0; $numOff = 0
        if ($magic -eq 0x10B) { $ddOff = 96; $numOff = 92 }
        elseif ($magic -eq 0x20B) { $ddOff = 112; $numOff = 108; $r.Is64 = $true }
        $r.FileAlignment = [long][System.BitConverter]::ToUInt32($rest, 36)
        $r.SizeOfHeaders = [long][System.BitConverter]::ToUInt32($rest, 60)
        if ($ddOff -gt 0 -and $optSize -ge ($ddOff + 24)) {
            $dirCount = [long][System.BitConverter]::ToUInt32($rest, $numOff)
            if ($dirCount -gt 2) {
                $r.ResourceRva  = [long][System.BitConverter]::ToUInt32($rest, $ddOff + 16)
                $r.ResourceSize = [long][System.BitConverter]::ToUInt32($rest, $ddOff + 20)
            }
        }
    }

    $sections = New-Object System.Collections.Generic.List[hashtable]
    $missing = [long]0
    for ($i = 0; $i -lt $sectionCount; $i++) {
        $o = $optSize + (40 * $i)
        $nameLen = 0
        while ($nameLen -lt 8 -and $rest[$o + $nameLen] -ne 0) { $nameLen++ }
        $s = @{
            Name           = [System.Text.Encoding]::ASCII.GetString($rest, $o, $nameLen)
            VirtualSize    = [long][System.BitConverter]::ToUInt32($rest, $o + 8)
            VirtualAddress = [long][System.BitConverter]::ToUInt32($rest, $o + 12)
            RawSize        = [long][System.BitConverter]::ToUInt32($rest, $o + 16)
            RawPointer     = [long][System.BitConverter]::ToUInt32($rest, $o + 20)
        }
        $sections.Add($s)
        if ($s.RawSize -gt 0) {
            $short = ($s.RawPointer + $s.RawSize) - $len
            if ($short -gt $missing) { $missing = $short }
        }
    }
    $r.Sections = $sections.ToArray()
    $r.MissingBytes = $missing
    $r.IsPE = $true
    return $r
}

function ConvertTo-FileOffset {
    # Translates an in-memory address (RVA) to a position in the file, or -1.
    param([hashtable]$PE, [long]$Rva)
    foreach ($s in $PE.Sections) {
        $span = [Math]::Max($s.VirtualSize, $s.RawSize)
        if ($Rva -ge $s.VirtualAddress -and $Rva -lt ($s.VirtualAddress + $span)) {
            return ($s.RawPointer + ($Rva - $s.VirtualAddress))
        }
    }
    if ($Rva -ge 0 -and $Rva -lt $PE.SizeOfHeaders) { return $Rva }
    return [long]-1
}

function Read-ResourceDirectory {
    # Reads one level of the resource tree. Each entry: Named, Id (or the offset
    # of the name when Named), IsDir, Offset (both relative to the tree's base).
    param([System.IO.Stream]$Stream, [long]$Base, [long]$DirOffset)
    $entries = New-Object System.Collections.Generic.List[hashtable]
    $hdr = Read-FileSpan $Stream ($Base + $DirOffset) 16
    if ($null -eq $hdr) { return , $entries.ToArray() }
    $count = [int][System.BitConverter]::ToUInt16($hdr, 12) + [int][System.BitConverter]::ToUInt16($hdr, 14)
    if ($count -le 0 -or $count -gt 8192) { return , $entries.ToArray() }
    $raw = Read-FileSpan $Stream ($Base + $DirOffset + 16) (8 * $count)
    if ($null -eq $raw) { return , $entries.ToArray() }
    for ($i = 0; $i -lt $count; $i++) {
        $name = [long][System.BitConverter]::ToUInt32($raw, 8 * $i)
        $data = [long][System.BitConverter]::ToUInt32($raw, (8 * $i) + 4)
        $entries.Add(@{
            Named  = (($name -band 2147483648) -ne 0)
            Id     = ($name -band 2147483647)
            IsDir  = (($data -band 2147483648) -ne 0)
            Offset = ($data -band 2147483647)
        })
    }
    return , $entries.ToArray()
}

function Read-ResourceName {
    param([System.IO.Stream]$Stream, [long]$Base, [long]$NameOffset)
    $lenBytes = Read-FileSpan $Stream ($Base + $NameOffset) 2
    if ($null -eq $lenBytes) { return $null }
    $chars = [int][System.BitConverter]::ToUInt16($lenBytes, 0)
    if ($chars -le 0 -or $chars -gt 512) { return $null }
    $raw = Read-FileSpan $Stream ($Base + $NameOffset + 2) (2 * $chars)
    if ($null -eq $raw) { return $null }
    return [System.Text.Encoding]::Unicode.GetString($raw)
}

function Get-PEResourceMap {
    # Returns @{ NAME = @{ Offset; Size } } for the resources of one type
    # (10 = RCDATA, 16 = VERSION). Named resources are keyed by their upper-case
    # name, numbered ones by '#<id>'. When -Wanted is given, only those names are
    # resolved (the rest are skipped, which keeps big Delphi programs - hundreds
    # of named resources - fast).
    param(
        [System.IO.Stream]$Stream,
        [hashtable]$PE,
        [int]$TypeId,
        [string[]]$Wanted
    )
    $map = @{}
    if (-not $PE.IsPE -or $PE.ResourceRva -le 0) { return $map }
    $base = ConvertTo-FileOffset $PE $PE.ResourceRva
    if ($base -lt 0 -or $base -ge $PE.FileLength) { return $map }

    $typeDir = $null
    foreach ($e in (Read-ResourceDirectory $Stream $base 0)) {
        if (-not $e.Named -and $e.Id -eq $TypeId -and $e.IsDir) { $typeDir = $e; break }
    }
    if ($null -eq $typeDir) { return $map }

    # Read the name-level directory as one raw block and walk it in place.
    $hdr = Read-FileSpan $Stream ($base + $typeDir.Offset) 16
    if ($null -eq $hdr) { return $map }
    $namedCount = [int][System.BitConverter]::ToUInt16($hdr, 12)
    $count = $namedCount + [int][System.BitConverter]::ToUInt16($hdr, 14)
    if ($count -le 0 -or $count -gt 8192) { return $map }
    $raw = Read-FileSpan $Stream ($base + $typeDir.Offset + 16) (8 * $count)
    if ($null -eq $raw) { return $map }

    # All the name strings normally sit together; fetch them with one read.
    $names = $null; $namesStart = [long]0
    if ($namedCount -gt 0) {
        $lo = [long]::MaxValue; $hi = [long]0
        for ($i = 0; $i -lt $count; $i++) {
            $n = [long][System.BitConverter]::ToUInt32($raw, 8 * $i)
            if (($n -band 2147483648) -eq 0) { continue }
            $n = $n -band 2147483647
            if ($n -lt $lo) { $lo = $n }
            if ($n -gt $hi) { $hi = $n }
        }
        $want = ($hi - $lo) + 2 + 1024
        $available = $PE.FileLength - ($base + $lo)
        if ($want -gt $available) { $want = $available }
        if ($want -gt 0 -and $want -le 4MB) {
            $names = Read-FileSpan $Stream ($base + $lo) ([int]$want)
            $namesStart = $lo
        }
    }
    $wantedLengths = @{}
    if ($Wanted) { foreach ($w in $Wanted) { $wantedLengths[$w.Length] = $true } }

    for ($i = 0; $i -lt $count; $i++) {
        $nameField = [long][System.BitConverter]::ToUInt32($raw, 8 * $i)
        $dataField = [long][System.BitConverter]::ToUInt32($raw, (8 * $i) + 4)
        $key = $null
        if (($nameField -band 2147483648) -ne 0) {
            $nameOffset = $nameField -band 2147483647
            if ($null -ne $names) {
                $at = [int]($nameOffset - $namesStart)
                if ($at -lt 0 -or ($at + 2) -gt $names.Length) { continue }
                $chars = [int][System.BitConverter]::ToUInt16($names, $at)
                if ($chars -le 0 -or $chars -gt 512 -or ($at + 2 + (2 * $chars)) -gt $names.Length) { continue }
                if ($Wanted -and -not $wantedLengths.ContainsKey($chars)) { continue }
                $key = [System.Text.Encoding]::Unicode.GetString($names, $at + 2, 2 * $chars).ToUpperInvariant()
            }
            else {
                $n = Read-ResourceName $Stream $base $nameOffset
                if ($null -eq $n) { continue }
                $key = $n.ToUpperInvariant()
            }
        }
        else { $key = "#$nameField" }
        if ($Wanted -and ($Wanted -notcontains $key)) { continue }

        $leafOffset = $dataField -band 2147483647
        if (($dataField -band 2147483648) -ne 0) {
            $langs = Read-ResourceDirectory $Stream $base $leafOffset
            if ($langs.Count -eq 0) { continue }
            if ($langs[0].IsDir) { continue }
            $leafOffset = $langs[0].Offset
        }
        $dataEntry = Read-FileSpan $Stream ($base + $leafOffset) 16
        if ($null -eq $dataEntry) { continue }
        $rva  = [long][System.BitConverter]::ToUInt32($dataEntry, 0)
        $size = [long][System.BitConverter]::ToUInt32($dataEntry, 4)
        $map[$key] = @{ Offset = (ConvertTo-FileOffset $PE $rva); Size = $size }
    }
    return $map
}

function Test-XredVersionInfo {
    # True when the program's version block names itself "Synaptics Pointing
    # Device Driver" - how the worm labels its own copies.
    param([System.IO.Stream]$Stream, [hashtable]$PE)
    $versions = Get-PEResourceMap -Stream $Stream -PE $PE -TypeId 16
    foreach ($k in $versions.Keys) {
        $v = $versions[$k]
        if ($v.Offset -lt 0 -or $v.Size -le 0) { continue }
        $take = [int][Math]::Min([long]65536, $v.Size)
        $raw = Read-FileSpan $Stream $v.Offset $take
        if ($null -eq $raw) { continue }
        $text = [System.Text.Encoding]::Unicode.GetString($raw)
        if ($text.IndexOf($script:XredProductName, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}

# ============================================================================
# File verdicts
# ============================================================================

function New-Verdict {
    param([string]$LiteralPath, [string]$Verdict, [string]$Detail = '')
    return @{
        Path = $LiteralPath; Verdict = $Verdict; Detail = $Detail
        PayloadOffset = [long]-1; PayloadSize = [long]0; PE = $null
    }
}

function Get-FileVerdict {
    <#
        Decides what a program file is by looking at its contents.

        Verdict values
          Clean                ordinary program
          XredInfected         Xred wrapper with the original program inside (repairable)
          XredInfectedDamaged  Xred wrapper whose embedded original is unusable
          XredBody             the worm itself (no original inside)
          XredSuspect          carries one Xred marker but not enough to be sure
          XredDecoy            the synaptics-recover tool's harmless look-alike
          NeshtaInfected       program with the Neshta virus prepended
          NeshtaBody           the Neshta virus itself (svchost.com)
          RamnitInfected       program with a Ramnit ".rmnet" section
          Truncated            program is shorter than its own header says
          NotPE                has a program extension but is not a program
          AntivirusBlocked     the antivirus would not let us read it
          Unreadable           could not be opened (locked / access denied)
    #>
    param([Parameter(Mandatory = $true)] [string]$LiteralPath)

    # Tests use this to stand in for "the antivirus refused to open the file",
    # which cannot be produced on demand.
    if ($script:VerdictHook) {
        $forced = & $script:VerdictHook $LiteralPath
        if ($forced) { return (New-Verdict $LiteralPath $forced 'forced by test hook') }
    }

    $fs = $null
    try { $fs = Open-ReadStream $LiteralPath }
    catch {
        if (Test-IsAntivirusBlock $_) { return (New-Verdict $LiteralPath 'AntivirusBlocked' 'your antivirus detects this file and blocked access to it') }
        return (New-Verdict $LiteralPath 'Unreadable' $_.Exception.Message)
    }
    try {
        $pe = Get-PEHeader $fs
        if (-not $pe.IsPE) {
            $v = New-Verdict $LiteralPath 'NotPE' $pe.Reason
            $v.PE = $pe
            return $v
        }
        $v = New-Verdict $LiteralPath 'Clean'
        $v.PE = $pe

        # --- Xred --------------------------------------------------------
        $wanted = @($script:XredVersionResource, $script:XredPayloadResource, $script:XredWorkbookResource, $script:XredDecoyResource)
        $rc = Get-PEResourceMap -Stream $fs -PE $pe -TypeId 10 -Wanted $wanted
        $hasVersion = $rc.ContainsKey($script:XredVersionResource)
        $hasPayload = $rc.ContainsKey($script:XredPayloadResource)
        if ($hasVersion -or $hasPayload) {
            if ($rc.ContainsKey($script:XredDecoyResource)) {
                $v.Verdict = 'XredDecoy'
                $v.Detail  = 'the synaptics-recover tool, which imitates an infected file on purpose'
                return $v
            }
            if ($hasVersion -and $hasPayload) {
                $p = $rc[$script:XredPayloadResource]
                $ok = ($p.Offset -ge 0 -and $p.Size -ge 64 -and ($p.Offset + $p.Size) -le $pe.FileLength)
                if ($ok) {
                    $head = Read-FileSpan $fs $p.Offset 2
                    $ok = ($null -ne $head -and $head[0] -eq 0x4D -and $head[1] -eq 0x5A)
                }
                if ($ok) {
                    $v.Verdict = 'XredInfected'
                    $v.PayloadOffset = $p.Offset
                    $v.PayloadSize = $p.Size
                    $v.Detail = "original program ($(Format-Size $p.Size)) is embedded and can be extracted"
                }
                else {
                    $v.Verdict = 'XredInfectedDamaged'
                    $v.Detail = 'Xred wrapper, but the embedded original is missing or incomplete'
                }
                return $v
            }
            if ($hasVersion) {
                if ($rc.ContainsKey($script:XredWorkbookResource) -or (Test-XredVersionInfo $fs $pe)) {
                    $v.Verdict = 'XredBody'
                    $v.Detail = 'the Xred worm itself (no original program inside)'
                }
                else {
                    $v.Verdict = 'XredSuspect'
                    $v.Detail = 'carries the Xred version marker but nothing else that identifies the worm'
                }
                return $v
            }
            # EXERESX but no EXEVSNX: seen when the worm's own body is packed, so
            # its internal markers are hidden while the original it wrapped is
            # still stored in plain view. A whole program inside a resource of
            # that name is the wrapper's signature either way.
            $p = $rc[$script:XredPayloadResource]
            $ok = ($p.Offset -ge 0 -and $p.Size -ge 64 -and ($p.Offset + $p.Size) -le $pe.FileLength)
            if ($ok) {
                $head = Read-FileSpan $fs $p.Offset 2
                $ok = ($null -ne $head -and $head[0] -eq 0x4D -and $head[1] -eq 0x5A)
            }
            if ($ok) {
                $v.Verdict = 'XredInfected'
                $v.PayloadOffset = $p.Offset
                $v.PayloadSize = $p.Size
                $v.Detail = "original program ($(Format-Size $p.Size)) is embedded and can be extracted (variant without the usual version marker)"
                return $v
            }
            $v.Verdict = 'XredSuspect'
            $v.Detail = 'carries an EXERESX resource that does not hold a program'
            return $v
        }

        # --- Ramnit ------------------------------------------------------
        foreach ($s in $pe.Sections) {
            if ($s.Name -eq $script:RamnitSection) {
                $v.Verdict = 'RamnitInfected'
                $v.Detail = 'contains the ".rmnet" section the Ramnit virus adds'
                return $v
            }
        }

        # --- Neshta ------------------------------------------------------
        # Neshta is an old Borland Delphi program (sections DATA and BSS) and an
        # infected file starts with the complete 41,472-byte virus body.
        if ($pe.FileLength -ge $script:NeshtaBodySize) {
            $hasData = $false; $hasBss = $false
            foreach ($s in $pe.Sections) {
                if ($s.Name -eq 'DATA') { $hasData = $true }
                elseif ($s.Name -eq 'BSS') { $hasBss = $true }
            }
            if ($hasData -and $hasBss) {
                $body = Read-FileSpan $fs 0 $script:NeshtaBodySize
                if ($null -ne $body) {
                    $text = $script:Latin1.GetString($body)
                    $hits = 0
                    foreach ($m in $script:NeshtaMarkers) {
                        if ($text.IndexOf($m, [System.StringComparison]::Ordinal) -ge 0) { $hits++ }
                    }
                    if ($hits -eq $script:NeshtaMarkers.Count) {
                        if ($pe.FileLength -eq $script:NeshtaBodySize) {
                            $v.Verdict = 'NeshtaBody'
                            $v.Detail = 'the Neshta virus itself'
                        }
                        else {
                            $v.Verdict = 'NeshtaInfected'
                            $v.Detail = 'the Neshta virus is attached to the front of this program'
                        }
                        return $v
                    }
                }
            }
        }

        # --- Structural damage -------------------------------------------
        if ($pe.MissingBytes -gt $pe.FileAlignment) {
            $v.Verdict = 'Truncated'
            $v.Detail = "the file is $(Format-Size $pe.MissingBytes) shorter than its header says it should be"
        }
        return $v
    }
    catch {
        return (New-Verdict $LiteralPath 'Unreadable' $_.Exception.Message)
    }
    finally {
        if ($fs) { $fs.Dispose() }
    }
}

function Get-CachedVerdict {
    # Get-FileVerdict with a per-run cache (autostart checks hit the same files
    # many times).
    param([string]$LiteralPath)
    if ([string]::IsNullOrWhiteSpace($LiteralPath)) { return (New-Verdict '' 'Unreadable' 'no path') }
    $key = $LiteralPath.ToLowerInvariant()
    if ($script:VerdictCache.ContainsKey($key)) { return $script:VerdictCache[$key] }
    $v = Get-FileVerdict -LiteralPath $LiteralPath
    $script:VerdictCache[$key] = $v
    return $v
}

function Test-MalwareVerdict {
    param([string]$Verdict)
    return (@('XredInfected', 'XredInfectedDamaged', 'XredBody', 'NeshtaInfected', 'NeshtaBody', 'RamnitInfected') -contains $Verdict)
}

function Export-XredOriginal {
    <#
        Pulls the original program out of an Xred wrapper and writes it to
        -Destination. Handles a wrapper inside a wrapper (up to 5 deep). The
        source file is not touched.
        Returns @{ Success; Levels; Detail; FinalVerdict }.
    #>
    param(
        [Parameter(Mandatory = $true)] [string]$LiteralPath,
        [Parameter(Mandatory = $true)] [string]$Destination
    )
    $result = @{ Success = $false; Levels = 0; Detail = ''; FinalVerdict = '' }
    $current = $LiteralPath
    $temps = New-Object System.Collections.Generic.List[string]
    try {
        for ($level = 1; $level -le 5; $level++) {
            $v = Get-FileVerdict -LiteralPath $current
            if ($v.Verdict -ne 'XredInfected') { break }
            $out = "$Destination.vh$level"
            $fs = Open-ReadStream $current
            try { Copy-StreamRange -Stream $fs -Offset $v.PayloadOffset -Size $v.PayloadSize -Destination $out }
            finally { $fs.Dispose() }
            $temps.Add($out)
            $current = $out
            $result.Levels = $level
        }
        if ($result.Levels -eq 0) {
            $result.Detail = 'the file is not an Xred wrapper'
            return $result
        }
        $final = Get-FileVerdict -LiteralPath $current
        $result.FinalVerdict = $final.Verdict
        if (@('XredInfected', 'XredInfectedDamaged', 'XredBody', 'NotPE', 'Truncated', 'Unreadable', 'AntivirusBlocked') -contains $final.Verdict) {
            $result.Detail = "the embedded original is not usable ($($final.Verdict): $($final.Detail))"
            return $result
        }
        if (Test-VHPath $Destination) { Remove-Item -LiteralPath $Destination -Force -ErrorAction Stop }
        [System.IO.File]::Move($current, $Destination)
        $null = $temps.Remove($current)
        $result.Success = $true
        if ($final.Verdict -ne 'Clean') { $result.Detail = "note: the original itself is flagged $($final.Verdict)" }
        return $result
    }
    catch {
        $result.Detail = $_.Exception.Message
        return $result
    }
    finally {
        foreach ($t in $temps) {
            if (Test-VHPath $t) { Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue }
        }
    }
}

# ============================================================================
# Excel workbooks (.xlsm) carrying the Xred macro
# ============================================================================

function Initialize-ZipSupport {
    try { Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop } catch { $null = $_ }
    try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop } catch { $null = $_ }
}

function Read-ZipEntryBytes {
    param($Entry)
    $s = $Entry.Open()
    $ms = New-Object System.IO.MemoryStream
    try {
        $s.CopyTo($ms)
        return , $ms.ToArray()
    }
    finally { $s.Dispose(); $ms.Dispose() }
}

function Test-VbaPartName {
    # The macro project and the two parts that only exist alongside it.
    param([string]$Name)
    return ($Name -match '(?i)(^|/)(vbaProject\.bin|vbaProjectSignature\.bin|vbaProjectSignatureAgile\.bin|vbaProjectSignatureV3\.bin)$' -or
            $Name -match '(?i)(^|/)_rels/vbaProject\.bin\.rels$')
}

function Test-XredWorkbook {
    # True when a workbook's macro project contains one of the Xred download
    # addresses. Returns @{ Infected; Detail }.
    param([Parameter(Mandatory = $true)] [string]$LiteralPath)
    Initialize-ZipSupport
    $result = @{ Infected = $false; Detail = '' }
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($LiteralPath)
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName -notmatch '(?i)(^|/)vbaProject\.bin$') { continue }
            if ($entry.Length -gt 64MB) { continue }
            $text = $script:Latin1.GetString((Read-ZipEntryBytes $entry))
            foreach ($m in $script:XredMacroMarkers) {
                if ($text.IndexOf($m, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    $result.Infected = $true
                    $result.Detail = "macro project contains the Xred download address ($m)"
                    return $result
                }
            }
        }
        return $result
    }
    catch {
        if (Test-IsAntivirusBlock $_) { $result.Detail = 'AntivirusBlocked' }
        else { $result.Detail = "could not be opened as a workbook: $($_.Exception.Message)" }
        return $result
    }
    finally { if ($zip) { $zip.Dispose() } }
}

function ConvertTo-CleanWorkbookXml {
    # Rewrites one of the three XML parts that mention the macro project.
    # Returns the new bytes, or the original bytes when nothing had to change
    # or the XML could not be parsed.
    param([string]$PartName, [byte[]]$Bytes)
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $in = New-Object System.IO.MemoryStream(, $Bytes)
    try { $doc.Load($in) } catch { return , $Bytes } finally { $in.Dispose() }
    $root = $doc.DocumentElement
    if ($null -eq $root) { return , $Bytes }
    $changed = $false

    if ($PartName -eq '[Content_Types].xml') {
        foreach ($node in @($root.ChildNodes)) {
            if ($node.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
            $ct = $node.GetAttribute('ContentType')
            if ($ct -like 'application/vnd.ms-office.vbaProject*') {
                $null = $root.RemoveChild($node); $changed = $true
            }
            elseif ($ct -eq 'application/vnd.ms-excel.sheet.macroEnabled.main+xml') {
                $node.SetAttribute('ContentType', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml')
                $changed = $true
            }
            elseif ($ct -eq 'application/vnd.ms-excel.template.macroEnabled.main+xml') {
                $node.SetAttribute('ContentType', 'application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml')
                $changed = $true
            }
        }
    }
    elseif ($PartName -match '(?i)_rels/workbook\.xml\.rels$') {
        foreach ($node in @($root.ChildNodes)) {
            if ($node.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
            $type = $node.GetAttribute('Type')
            $target = $node.GetAttribute('Target')
            if ($type -match '(?i)/vbaProject$' -or $target -match '(?i)vbaProject\.bin$') {
                $null = $root.RemoveChild($node); $changed = $true
            }
        }
    }
    elseif ($PartName -match '(?i)(^|/)workbook\.xml$') {
        # The macro hides the real sheets; make every sheet visible again.
        foreach ($node in @($root.ChildNodes)) {
            if ($node.NodeType -ne [System.Xml.XmlNodeType]::Element -or $node.LocalName -ne 'sheets') { continue }
            foreach ($sheet in @($node.ChildNodes)) {
                if ($sheet.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
                if ($sheet.HasAttribute('state')) { $sheet.RemoveAttribute('state'); $changed = $true }
            }
        }
    }
    if (-not $changed) { return , $Bytes }

    $out = New-Object System.IO.MemoryStream
    $settings = New-Object System.Xml.XmlWriterSettings
    $settings.Encoding = New-Object System.Text.UTF8Encoding($false)
    $writer = [System.Xml.XmlWriter]::Create($out, $settings)
    try { $doc.Save($writer) } finally { $writer.Dispose() }
    $bytesOut = $out.ToArray()
    $out.Dispose()
    return , $bytesOut
}

function Repair-XredWorkbook {
    # Writes a macro-free copy of an infected .xlsm to -Destination (.xlsx).
    # The source file is not touched. Returns @{ Success; Detail }.
    param(
        [Parameter(Mandatory = $true)] [string]$LiteralPath,
        [Parameter(Mandatory = $true)] [string]$Destination
    )
    Initialize-ZipSupport
    $result = @{ Success = $false; Detail = '' }
    $src = $null; $dstStream = $null; $dst = $null
    try {
        $src = [System.IO.Compression.ZipFile]::OpenRead($LiteralPath)
        $dstStream = New-Object System.IO.FileStream($Destination, [System.IO.FileMode]::Create, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $dst = New-Object System.IO.Compression.ZipArchive($dstStream, [System.IO.Compression.ZipArchiveMode]::Create)
        $kept = 0
        foreach ($entry in $src.Entries) {
            if (Test-VbaPartName $entry.FullName) { continue }
            $new = $dst.CreateEntry($entry.FullName, [System.IO.Compression.CompressionLevel]::Optimal)
            try { $new.LastWriteTime = $entry.LastWriteTime } catch { $null = $_ }
            if ($entry.FullName.EndsWith('/')) { continue }
            $bytes = Read-ZipEntryBytes $entry
            if ($entry.FullName -eq '[Content_Types].xml' -or
                $entry.FullName -match '(?i)_rels/workbook\.xml\.rels$' -or
                $entry.FullName -match '(?i)^xl/workbook\.xml$') {
                $bytes = ConvertTo-CleanWorkbookXml -PartName $entry.FullName -Bytes $bytes
            }
            $w = $new.Open()
            try { $w.Write($bytes, 0, $bytes.Length) } finally { $w.Dispose() }
            $kept++
        }
        $dst.Dispose(); $dst = $null
        $dstStream.Dispose(); $dstStream = $null
        if ($kept -eq 0) { throw 'the workbook is empty' }
        $result.Success = $true
        return $result
    }
    catch {
        $result.Detail = $_.Exception.Message
        if ($dst) { $dst.Dispose(); $dst = $null }
        if ($dstStream) { $dstStream.Dispose(); $dstStream = $null }
        if (Test-VHPath $Destination) { Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue }
        return $result
    }
    finally {
        if ($dst) { $dst.Dispose() }
        if ($dstStream) { $dstStream.Dispose() }
        if ($src) { $src.Dispose() }
    }
}

# ============================================================================
# Quarantine (reversible removal)
# ============================================================================

function Protect-FileCopy {
    # Writes an AES-encrypted copy of a file. The key lives in the session
    # manifest: this is not secrecy, it just stops the stored copy from being
    # run by accident or deleted by an antivirus. Returns the IV (base64).
    param([string]$Source, [string]$Destination, [string]$KeyBase64)
    $aes = [System.Security.Cryptography.Aes]::Create()
    $in = $null; $out = $null; $crypto = $null; $enc = $null
    try {
        $aes.Key = [Convert]::FromBase64String($KeyBase64)
        $aes.GenerateIV()
        $iv = [Convert]::ToBase64String($aes.IV)
        $enc = $aes.CreateEncryptor()
        $in = Open-ReadStream $Source
        $out = New-Object System.IO.FileStream($Destination, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $crypto = New-Object System.Security.Cryptography.CryptoStream($out, $enc, [System.Security.Cryptography.CryptoStreamMode]::Write)
        $in.CopyTo($crypto)
        $crypto.FlushFinalBlock()
        return $iv
    }
    finally {
        if ($crypto) { $crypto.Dispose() }
        if ($out) { $out.Dispose() }
        if ($in) { $in.Dispose() }
        if ($enc) { $enc.Dispose() }
        $aes.Dispose()
    }
}

function Unprotect-FileCopy {
    param([string]$Source, [string]$Destination, [string]$KeyBase64, [string]$IvBase64)
    $aes = [System.Security.Cryptography.Aes]::Create()
    $in = $null; $out = $null; $crypto = $null; $dec = $null
    try {
        $aes.Key = [Convert]::FromBase64String($KeyBase64)
        $aes.IV  = [Convert]::FromBase64String($IvBase64)
        $dec = $aes.CreateDecryptor()
        $in = Open-ReadStream $Source
        $crypto = New-Object System.Security.Cryptography.CryptoStream($in, $dec, [System.Security.Cryptography.CryptoStreamMode]::Read)
        $out = New-Object System.IO.FileStream($Destination, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $crypto.CopyTo($out)
    }
    finally {
        if ($out) { $out.Dispose() }
        if ($crypto) { $crypto.Dispose() }
        if ($in) { $in.Dispose() }
        if ($dec) { $dec.Dispose() }
        $aes.Dispose()
    }
}

function Register-DeleteOnReboot {
    # Asks Windows to delete a locked file during the next restart.
    param([string]$LiteralPath)
    if (-not $script:OnWindows) { return $false }
    try {
        if (-not $script:NativeType) {
            $script:NativeType = Add-Type -Name 'Native' -Namespace 'VirusHunter' -PassThru -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool MoveFileEx(string lpExistingFileName, string lpNewFileName, int dwFlags);
'@
        }
        return [bool]$script:NativeType::MoveFileEx($LiteralPath, $null, 4)
    }
    catch { return $false }
}

function Stop-ProcessesByImage {
    # Ends every process that was started from the given file.
    param([string]$LiteralPath)
    $killed = 0
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
        $image = $null
        try { $image = $p.Path } catch { $image = $null }
        if (-not $image) { continue }
        if ([string]::Equals($image, $LiteralPath, [System.StringComparison]::OrdinalIgnoreCase)) {
            try {
                Stop-Process -Id $p.Id -Force -ErrorAction Stop
                $killed++
                Write-VHLog "Ended process $($p.ProcessName) (PID $($p.Id)) so its file can be replaced." -Level FIXED
            }
            catch { Write-VHLog "Could not end process $($p.ProcessName) (PID $($p.Id)): $($_.Exception.Message)" -Level ERROR }
        }
    }
    if ($killed -gt 0) { Start-Sleep -Milliseconds 400 }
    return $killed
}

function Move-ToQuarantine {
    <#
        Moves one file into the session quarantine (encrypted copy + delete).
        Returns $true when the original path is free afterwards. In scan-only
        mode it logs what would happen and returns $false.
    #>
    param(
        [Parameter(Mandatory = $true)] [string]$LiteralPath,
        [Parameter(Mandatory = $true)] [string]$Reason
    )
    if (-not (Test-FixMode)) {
        Write-VHLog "Would quarantine: $LiteralPath" -Level WOULD
        return $false
    }
    if (-not (Test-VHPath $LiteralPath -Leaf)) { return $true }
    try {
        $null = New-Item -ItemType Directory -Path $script:Session.QuarantineDir -Force
        $attributes = [int][System.IO.File]::GetAttributes($LiteralPath)
        $size = (New-Object System.IO.FileInfo($LiteralPath)).Length
        $hash = Get-FileSha256 $LiteralPath
        $storedName = 'q{0:D5}.vhq' -f $script:Session.NextId
        $stored = Join-VHPath $script:Session.QuarantineDir $storedName
        $iv = Protect-FileCopy -Source $LiteralPath -Destination $stored -KeyBase64 $script:Session.Key
        $null = Add-ManifestEntry @{
            Type = 'File'; OriginalPath = $LiteralPath; Stored = $storedName; IV = $iv
            Sha256 = $hash; Size = $size; Attributes = $attributes; Reason = $Reason
        }
    }
    catch {
        if (Test-IsAntivirusBlock $_) {
            $script:AvBlocked++
            Write-VHLog "Antivirus blocked access while quarantining: $LiteralPath" -Level ERROR
        }
        else { Write-VHLog "Could not quarantine '$LiteralPath': $($_.Exception.Message)" -Level ERROR }
        return $false
    }

    # The encrypted copy is safe; now free the original path.
    Clear-ProtectiveAttributes $LiteralPath
    try {
        [System.IO.File]::Delete($LiteralPath)
        Write-VHLog "Quarantined: $LiteralPath" -Level FIXED
        return $true
    }
    catch { $null = $_ }
    $null = Stop-ProcessesByImage $LiteralPath
    try {
        [System.IO.File]::Delete($LiteralPath)
        Write-VHLog "Quarantined: $LiteralPath" -Level FIXED
        return $true
    }
    catch { $null = $_ }
    # Still locked: a file that is in use can be renamed even when it cannot be
    # deleted, which frees the name. Windows removes the renamed file at reboot.
    try {
        $aside = '{0}.vh-remove-{1}' -f $LiteralPath, ([Guid]::NewGuid().ToString('N').Substring(0, 6))
        [System.IO.File]::Move($LiteralPath, $aside)
        $queued = Register-DeleteOnReboot $aside
        $tail = if ($queued) { 'it will be deleted at the next restart' } else { 'delete it by hand after restarting' }
        Write-VHLog "Quarantined (file was in use; renamed to '$aside', $tail): $LiteralPath" -Level FIXED
        return $true
    }
    catch {
        Write-VHLog "A copy of '$LiteralPath' is in quarantine but the original is locked and could not be removed: $($_.Exception.Message)" -Level ERROR
        $null = Register-DeleteOnReboot $LiteralPath
        return $false
    }
}

function Move-FolderToQuarantine {
    # Quarantines every file under a folder, then removes the empty folders.
    param([string]$LiteralPath, [string]$Reason)
    if (-not (Test-FixMode)) {
        Write-VHLog "Would quarantine the whole folder: $LiteralPath" -Level WOULD
        return
    }
    $files = @(Get-ChildItem -LiteralPath $LiteralPath -Recurse -Force -File -ErrorAction SilentlyContinue)
    foreach ($f in $files) { $null = Move-ToQuarantine -LiteralPath $f.FullName -Reason $Reason }
    try {
        Get-ChildItem -LiteralPath $LiteralPath -Recurse -Force -ErrorAction SilentlyContinue |
            ForEach-Object { try { $_.Attributes = 'Normal' } catch { $null = $_ } }
        (Get-Item -LiteralPath $LiteralPath -Force).Attributes = 'Directory'
        Remove-Item -LiteralPath $LiteralPath -Recurse -Force -ErrorAction Stop
        Write-VHLog "Removed folder: $LiteralPath" -Level FIXED
    }
    catch { Write-VHLog "Folder '$LiteralPath' could not be removed completely: $($_.Exception.Message)" -Level ERROR }
}

function Invoke-Undo {
    # Puts back everything a previous -Fix run recorded in its manifest.
    param([Parameter(Mandatory = $true)] [string]$SessionDir)
    $manifestPath = $SessionDir
    if (Test-VHPath $SessionDir -Container) { $manifestPath = Join-VHPath $SessionDir 'manifest.json' }
    if (-not (Test-VHPath $manifestPath -Leaf)) {
        Write-VHLog "No manifest.json found at '$SessionDir' - nothing to undo." -Level ERROR
        return
    }
    $baseDir = Split-Path -Parent $manifestPath
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $entries = @($manifest.Entries)
    [array]::Reverse($entries)
    Write-VHLog "Undoing $($entries.Count) recorded change(s) from $baseDir" -Level INFO
    foreach ($e in $entries) {
        try {
            switch ($e.Type) {
                'File' {
                    $stored = Join-VHPath (Join-VHPath $baseDir 'quarantine') $e.Stored
                    if (-not (Test-VHPath $stored)) { Write-VHLog "Quarantined copy is missing for: $($e.OriginalPath)" -Level ERROR; break }
                    if (Test-VHPath $e.OriginalPath) {
                        $keep = '{0}.vh-replaced' -f $e.OriginalPath
                        if (Test-VHPath $keep) { $keep = '{0}.vh-replaced-{1}' -f $e.OriginalPath, $e.Id }
                        [System.IO.File]::Move($e.OriginalPath, $keep)
                        Write-VHLog "Kept the current file as: $keep" -Level INFO
                    }
                    $parent = Split-Path -Parent $e.OriginalPath
                    if ($parent -and -not (Test-VHPath $parent)) { $null = New-Item -ItemType Directory -Path $parent -Force }
                    Unprotect-FileCopy -Source $stored -Destination $e.OriginalPath -KeyBase64 $manifest.Key -IvBase64 $e.IV
                    if ((Get-FileSha256 $e.OriginalPath) -ne $e.Sha256) { Write-VHLog "Restored file does not match its recorded checksum: $($e.OriginalPath)" -Level ERROR; break }
                    try { [System.IO.File]::SetAttributes($e.OriginalPath, [System.IO.FileAttributes][int]$e.Attributes) } catch { $null = $_ }
                    Write-VHLog "Restored: $($e.OriginalPath)" -Level FIXED
                }
                'Renamed' {
                    if ((Test-VHPath $e.To) -and -not (Test-VHPath $e.From)) {
                        [System.IO.File]::Move($e.To, $e.From)
                        try { [System.IO.File]::SetAttributes($e.From, [System.IO.FileAttributes][int]$e.Attributes) } catch { $null = $_ }
                        Write-VHLog "Moved back: $($e.To) -> $($e.From)" -Level FIXED
                    }
                    else { Write-VHLog "Skipped (files have changed since): $($e.To) -> $($e.From)" -Level INFO }
                }
                'FileBackup' {
                    $stored = Join-VHPath $baseDir $e.Stored
                    Copy-Item -LiteralPath $stored -Destination $e.OriginalPath -Force -ErrorAction Stop
                    Write-VHLog "Restored: $($e.OriginalPath)" -Level FIXED
                }
                'Registry' {
                    $stored = Join-VHPath $baseDir $e.Stored
                    if ($script:OnWindows) {
                        $null = & reg.exe import $stored /reg:64 2>&1
                        if ($LASTEXITCODE -eq 0) { Write-VHLog "Re-imported registry key: $($e.Key)" -Level FIXED }
                        else { Write-VHLog "reg import failed for: $($e.Key)" -Level ERROR }
                    }
                }
                default { Write-VHLog "Nothing to undo for entry type '$($e.Type)' ($($e.Note))" -Level INFO }
            }
        }
        catch { Write-VHLog "Undo failed for entry $($e.Id): $($_.Exception.Message)" -Level ERROR }
    }
}

# ============================================================================
# Registry access
# ============================================================================
# Keys are written "HKLM\Software\...", "HKU\<sid>\...", "HKCU\..." or
# "HKCR\...". All access goes through these few functions so the checks built
# on top of them can be tested against an in-memory registry ($script:RegHook).

function Open-RegKeyInternal {
    param([string]$KeyPath, [bool]$Writable)
    $i = $KeyPath.IndexOf('\')
    $hiveName = $KeyPath; $sub = ''
    if ($i -ge 0) { $hiveName = $KeyPath.Substring(0, $i); $sub = $KeyPath.Substring($i + 1) }
    $hive = $null
    switch ($hiveName.ToUpperInvariant()) {
        'HKLM' { $hive = [Microsoft.Win32.RegistryHive]::LocalMachine }
        'HKU'  { $hive = [Microsoft.Win32.RegistryHive]::Users }
        'HKCU' { $hive = [Microsoft.Win32.RegistryHive]::CurrentUser }
        'HKCR' { $hive = [Microsoft.Win32.RegistryHive]::ClassesRoot }
        default { return $null }
    }
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, [Microsoft.Win32.RegistryView]::Registry64)
        if ($sub -eq '') { return $base }
        return $base.OpenSubKey($sub, $Writable)
    }
    catch { return $null }
}

function Test-RegKey {
    param([string]$KeyPath)
    if ($script:RegHook) { return [bool](& $script:RegHook.Exists $KeyPath) }
    $k = Open-RegKeyInternal $KeyPath $false
    if ($k) { $k.Dispose(); return $true }
    return $false
}

function Get-RegValue {
    # Returns the raw value ('' = the key's default value), or $null.
    param([string]$KeyPath, [string]$Name = '')
    if ($script:RegHook) { return (& $script:RegHook.Get $KeyPath $Name) }
    $k = Open-RegKeyInternal $KeyPath $false
    if (-not $k) { return $null }
    try { return $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    catch { return $null }
    finally { $k.Dispose() }
}

function Get-RegValueName {
    param([string]$KeyPath)
    if ($script:RegHook) { return @(& $script:RegHook.ValueNames $KeyPath) }
    $k = Open-RegKeyInternal $KeyPath $false
    if (-not $k) { return @() }
    try { return @($k.GetValueNames()) } catch { return @() } finally { $k.Dispose() }
}

function Get-RegSubKeyName {
    param([string]$KeyPath)
    if ($script:RegHook) { return @(& $script:RegHook.SubKeys $KeyPath) }
    $k = Open-RegKeyInternal $KeyPath $false
    if (-not $k) { return @() }
    try { return @($k.GetSubKeyNames()) } catch { return @() } finally { $k.Dispose() }
}

function Backup-RegKey {
    # Exports a key (once per run) before it is changed, and records the export
    # in the manifest so -Undo can import it again.
    param([string]$KeyPath)
    if (-not (Test-FixMode)) { return }
    if ($script:RegHook) {
        if ($script:RegHook.ContainsKey('Backup')) { & $script:RegHook.Backup $KeyPath }
        return
    }
    if (-not $script:Session.ContainsKey('RegBackups')) { $script:Session['RegBackups'] = @{} }
    $id = $KeyPath.ToLowerInvariant()
    if ($script:Session.RegBackups.ContainsKey($id)) { return }
    $script:Session.RegBackups[$id] = $true
    if (-not (Test-RegKey $KeyPath)) { return }
    try {
        $null = New-Item -ItemType Directory -Path $script:Session.RegistryDir -Force
        $name = 'reg{0:D4}.reg' -f ($script:Session.RegBackups.Count)
        $file = Join-VHPath $script:Session.RegistryDir $name
        $null = & reg.exe export $KeyPath $file /y /reg:64 2>&1
        if ($LASTEXITCODE -eq 0 -and (Test-VHPath $file)) {
            $null = Add-ManifestEntry @{ Type = 'Registry'; Key = $KeyPath; Stored = (Join-VHPath 'registry' $name) }
        }
        else { Write-VHLog "Could not export registry key before changing it: $KeyPath" -Level ERROR }
    }
    catch { Write-VHLog "Could not export registry key '$KeyPath': $($_.Exception.Message)" -Level ERROR }
}

function Format-RegValueName {
    param([string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return '(Default)' }
    return $Name
}

function Set-RegValueTracked {
    # Changes a registry value (only with -Fix), after backing the key up.
    param([string]$KeyPath, [string]$Name, $Value, [string]$Kind = 'String')
    $label = "$KeyPath -> $(Format-RegValueName $Name)"
    if (-not (Test-FixMode)) { Write-VHLog "Would set $label = $Value" -Level WOULD; return $false }
    try {
        Backup-RegKey $KeyPath
        if ($script:RegHook) { & $script:RegHook.Set $KeyPath $Name $Value }
        else {
            $k = Open-RegKeyInternal $KeyPath $true
            if (-not $k) {
                # The key does not exist yet: create it under its hive.
                $i = $KeyPath.IndexOf('\')
                if ($i -lt 0) { throw 'not a registry key path' }
                $hiveKey = Open-RegKeyInternal $KeyPath.Substring(0, $i) $true
                if (-not $hiveKey) { throw 'the registry hive could not be opened' }
                try { $k = $hiveKey.CreateSubKey($KeyPath.Substring($i + 1)) } finally { $hiveKey.Dispose() }
            }
            if (-not $k) { throw 'the key could not be opened for writing' }
            try { $k.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]$Kind) } finally { $k.Dispose() }
        }
        Write-VHLog "Set $label = $Value" -Level FIXED
        return $true
    }
    catch { Write-VHLog "Could not set ${label}: $($_.Exception.Message)" -Level ERROR; return $false }
}

function Remove-RegValueTracked {
    param([string]$KeyPath, [string]$Name)
    $label = "$KeyPath -> $(Format-RegValueName $Name)"
    if (-not (Test-FixMode)) { Write-VHLog "Would remove registry value $label" -Level WOULD; return $false }
    try {
        Backup-RegKey $KeyPath
        if ($script:RegHook) { & $script:RegHook.RemoveValue $KeyPath $Name }
        else {
            $k = Open-RegKeyInternal $KeyPath $true
            if (-not $k) { throw 'the key could not be opened for writing' }
            try { $k.DeleteValue($Name, $false) } finally { $k.Dispose() }
        }
        Write-VHLog "Removed registry value $label" -Level FIXED
        return $true
    }
    catch { Write-VHLog "Could not remove ${label}: $($_.Exception.Message)" -Level ERROR; return $false }
}

function Remove-RegKeyTracked {
    param([string]$KeyPath)
    if (-not (Test-FixMode)) { Write-VHLog "Would remove registry key $KeyPath" -Level WOULD; return $false }
    try {
        Backup-RegKey $KeyPath
        if ($script:RegHook) { & $script:RegHook.RemoveKey $KeyPath }
        else {
            $i = $KeyPath.LastIndexOf('\')
            if ($i -lt 0) { throw 'refusing to delete a registry hive' }
            $parent = Open-RegKeyInternal $KeyPath.Substring(0, $i) $true
            if (-not $parent) { throw 'the parent key could not be opened for writing' }
            try { $parent.DeleteSubKeyTree($KeyPath.Substring($i + 1), $false) } finally { $parent.Dispose() }
        }
        Write-VHLog "Removed registry key $KeyPath" -Level FIXED
        return $true
    }
    catch { Write-VHLog "Could not remove registry key ${KeyPath}: $($_.Exception.Message)" -Level ERROR; return $false }
}

function Test-RegistryReadable {
    # Sanity check before any registry-based conclusion is drawn: if a key that
    # exists on every Windows cannot be read, the registry checks are skipped
    # rather than reporting everything as "missing".
    if ($script:RegHook) { return $true }
    if (-not $script:OnWindows) { return $false }
    $root = Get-RegValue 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'SystemRoot'
    return (-not [string]::IsNullOrWhiteSpace([string]$root))
}

function Get-UserHiveRoot {
    # Registry roots of every signed-in user ("HKU\S-1-5-21-..."), so per-user
    # settings are checked even when the script runs elevated as someone else.
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($sid in (Get-RegSubKeyName 'HKU')) {
        if ($sid -match '^S-1-5-21-[\d-]+$') { $roots.Add("HKU\$sid") }
    }
    if ($roots.Count -eq 0) { $roots.Add('HKCU') }
    return $roots.ToArray()
}

# ============================================================================
# Command-line analysis (pure string logic)
# ============================================================================

function Get-WindowsDirectory {
    if ($env:SystemRoot) { return $env:SystemRoot.TrimEnd('\') }
    return 'C:\Windows'
}

function Expand-EnvironmentText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    return [System.Environment]::ExpandEnvironmentVariables($Text)
}

function Get-ExeFromCommand {
    # The program a command line starts: the quoted first token, else an
    # absolute path up to its extension (which may contain spaces), else the
    # first word.
    param([string]$Command)
    $c = (Expand-EnvironmentText $Command).Trim()
    if ($c -eq '') { return $null }
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '^((?:[A-Za-z]:\\|\\\\)[^"<>|]*?\.(?:exe|com|scr|pif|bat|cmd))(?=\s|,|$)') { return $Matches[1] }
    return ($c -split '[\s,]+')[0]
}

function Get-PathsFromCommand {
    # Every file path mentioned in a command line (program, DLLs, scripts).
    param([string]$Command)
    $c = Expand-EnvironmentText $Command
    $found = New-Object System.Collections.Generic.List[string]
    $pattern = '"([^"]+\.[A-Za-z0-9]{2,4})"|((?:[A-Za-z]:\\|\\\\)[^\s"<>|,]+\.[A-Za-z0-9]{2,4})'
    foreach ($m in [regex]::Matches($c, $pattern)) {
        $p = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
        if (-not $found.Contains($p)) { $found.Add($p) }
    }
    $exe = Get-ExeFromCommand $Command
    if ($exe -and -not $found.Contains($exe)) { $found.Insert(0, $exe) }
    return $found.ToArray()
}

function Resolve-ProgramPath {
    # Turns a bare program name ("svchost.exe") into a full path by looking in
    # the Windows folders. Returns $null when it cannot be found.
    param([string]$Program)
    if ([string]::IsNullOrWhiteSpace($Program)) { return $null }
    if ($Program -match '^(?:[A-Za-z]:\\|\\\\|/)') { return $Program }
    $win = Get-WindowsDirectory
    $names = @($Program)
    if ((Get-VHExtension $Program) -eq '') { $names += "$Program.exe" }
    foreach ($dir in @((Join-VHPath $win 'System32'), $win, (Join-VHPath $win 'SysWOW64'))) {
        foreach ($n in $names) {
            $candidate = Join-VHPath $dir $n
            if (Test-VHPath $candidate -Leaf) { return $candidate }
        }
    }
    return $null
}

function Test-XredInstallPath {
    # The two places the worm installs itself.
    param([string]$LiteralPath)
    if ([string]::IsNullOrWhiteSpace($LiteralPath)) { return $false }
    return ($LiteralPath -match '(?i)\\ProgramData\\Synaptics\\Synaptics\.exe$' -or
            $LiteralPath -match '(?i)\\Windows\\(System32|SysWOW64)\\Synaptics\\Synaptics\.exe$')
}

function Get-CommandSuspicion {
    # Reasons (possibly none) why a startup command looks like malware. Looks
    # only at the text; never touches the disk.
    param([string]$Command)
    $reasons = New-Object System.Collections.Generic.List[string]
    $c = Expand-EnvironmentText $Command
    if ([string]::IsNullOrWhiteSpace($c)) { return $reasons.ToArray() }
    $lc = $c.ToLowerInvariant()

    if ($lc -match '\b(powershell|pwsh)(\.exe)?\b') {
        if ($lc -match '\s-e(c|nc|nco|ncod|ncode|ncoded|ncodedcommand)?\s+[a-z0-9+/=]{16,}' -or
            $lc -match 'frombase64string|downloadstring|downloadfile|invoke-webrequest|invoke-expression|\biex\b|\biwr\b|net\.webclient|start-bitstransfer' -or
            $lc -match '-w(in|indowstyle)?\s+h(idden)?\b') {
            $reasons.Add('PowerShell started hidden, encoded, or downloading something')
        }
    }
    if ($lc -match '\bmshta(\.exe)?\b' -and $lc -match 'https?:|javascript:|vbscript:') { $reasons.Add('mshta running a remote or inline script') }
    if ($lc -match '\bregsvr32(\.exe)?\b' -and $lc -match '/i:\s*https?:|scrobj\.dll') { $reasons.Add('regsvr32 loading a remote scriptlet') }
    if ($lc -match '\brundll32(\.exe)?\b' -and $lc -match 'javascript:|vbscript:') { $reasons.Add('rundll32 running an inline script') }
    if ($lc -match '\bcertutil(\.exe)?\b' -and $lc -match '-urlcache|-decode\b') { $reasons.Add('certutil used to download or decode a file') }
    if ($lc -match '\bbitsadmin(\.exe)?\b' -and $lc -match '/transfer') { $reasons.Add('bitsadmin used to download a file') }
    if ($lc -match '\b(wscript|cscript)(\.exe)?\b' -and $lc -match '\\appdata\\|\\temp\\|\\programdata\\|\\users\\public\\') {
        $reasons.Add('script host running a script from a temporary or data folder')
    }

    $exe = Get-ExeFromCommand $c
    if ($exe) {
        $le = $exe.ToLowerInvariant()
        if ($le -match '\\appdata\\local\\temp\\|\\windows\\temp\\|\\users\\public\\|\\\$recycle\.bin\\' -or
            $le -match '^[a-z]:\\programdata\\[^\\]+\.(exe|com|scr|pif)$' -or
            $le -match '^[a-z]:\\users\\[^\\]+\\[^\\]+\.(exe|com|scr|pif)$') {
            $reasons.Add('program runs from a temporary, public or profile-root folder')
        }
        $leaf = ($le -split '[\\/]')[-1]
        if (($script:SystemBinaryNames -contains $leaf) -and $le -match '^[a-z]:\\') {
            $win = (Get-WindowsDirectory).ToLowerInvariant()
            if (-not $le.StartsWith($win + '\')) { $reasons.Add('uses the name of a Windows system program but lives outside the Windows folder') }
        }
        if ($leaf -match '\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp3|mp4|avi|zip|rar)\.(exe|scr|com|pif|bat|cmd)$') {
            $reasons.Add('double file extension made to look like a document')
        }
    }
    return $reasons.ToArray()
}

function Get-AutostartAssessment {
    <#
        Rates a startup command.
          Malware    - a file it references is confirmed infected, or it is the
                       worm's own install path
          Suspicious - looks like a malware technique (see Reasons)
          Dead       - points at a program that no longer exists
          Ok         - nothing remarkable
    #>
    param([string]$Command)
    $a = @{ Level = 'Ok'; Reasons = @(); Exe = $null }
    if ([string]::IsNullOrWhiteSpace($Command)) { return $a }
    $exe = Get-ExeFromCommand $Command
    $resolved = Resolve-ProgramPath $exe
    $a.Exe = if ($resolved) { $resolved } else { $exe }

    $paths = New-Object System.Collections.Generic.List[string]
    if ($resolved) { $paths.Add($resolved) }
    foreach ($p in @(Get-PathsFromCommand $Command)) { if (-not $paths.Contains($p)) { $paths.Add($p) } }

    foreach ($p in $paths) {
        if (Test-VHPath $p -Leaf) {
            $ext = Get-VHExtension $p
            if (($script:RunnableExtensions -contains $ext) -or $ext -eq '.dll') {
                $v = Get-CachedVerdict $p
                if (Test-MalwareVerdict $v.Verdict) {
                    $a.Level = 'Malware'
                    $a.Reasons = @("$p is $($v.Verdict)")
                    return $a
                }
            }
        }
        elseif (Test-XredInstallPath $p) {
            $a.Level = 'Malware'
            $a.Reasons = @("leftover entry for the Xred worm ($p no longer exists)")
            return $a
        }
    }

    $reasons = @(Get-CommandSuspicion $Command)
    if ($reasons.Count -gt 0) {
        $a.Level = 'Suspicious'
        $a.Reasons = $reasons
        return $a
    }
    if ($a.Exe -and ($a.Exe -match '^(?:[A-Za-z]:\\|\\\\)') -and -not (Test-VHPath $a.Exe)) {
        $a.Level = 'Dead'
        $a.Reasons = @('the program it starts no longer exists')
    }
    return $a
}

function Test-HostsLineIsMalicious {
    # True when a hosts line points an antivirus or Windows Update address at
    # nowhere. Comments, blanks and ordinary entries are never flagged.
    param([string]$Line)
    $trimmed = ([string]$Line).Trim()
    if ($trimmed -eq '' -or $trimmed.StartsWith('#')) { return $false }
    $hash = $trimmed.IndexOf('#')
    if ($hash -ge 0) { $trimmed = $trimmed.Substring(0, $hash).Trim() }
    $tokens = @($trimmed -split '\s+')
    if ($tokens.Count -lt 2) { return $false }
    if ($script:SinkholeAddresses -notcontains $tokens[0]) { return $false }
    for ($i = 1; $i -lt $tokens.Count; $i++) {
        $name = $tokens[$i].ToLowerInvariant().TrimEnd('.')
        foreach ($d in $script:ProtectedDomains) {
            if ($name -eq $d -or $name.EndsWith(".$d")) { return $true }
        }
    }
    return $false
}

# ============================================================================
# File scan and repair
# ============================================================================

$script:Scan = @{}

function Reset-ScanCounters {
    $script:Scan = @{
        Folders = 0; Programs = 0; Workbooks = 0; Infected = 0; Repaired = 0
        RestoredFromCache = 0; WorkbooksRepaired = 0; Unreadable = 0; Legacy = 0
        CloudOnly = 0; DeniedFolders = 0
        Archives = 0; ArchiveCarriers = 0; ArchivesUnreadable = 0; ArchivesNoTool = 0
    }
}
Reset-ScanCounters

function Get-StreamRangeSha256 {
    # SHA-256 of $Size bytes starting at $Offset of an open stream.
    param([System.IO.Stream]$Stream, [long]$Offset, [long]$Size)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $null = $Stream.Seek($Offset, [System.IO.SeekOrigin]::Begin)
        $buf = New-Object byte[] (1024 * 1024)
        $left = $Size
        while ($left -gt 0) {
            $want = [int][Math]::Min([long]$buf.Length, $left)
            $n = $Stream.Read($buf, 0, $want)
            if ($n -le 0) { return '' }
            $null = $sha.TransformBlock($buf, 0, $n, $null, 0)
            $left -= $n
        }
        $null = $sha.TransformFinalBlock($buf, 0, 0)
        return ([System.BitConverter]::ToString($sha.Hash) -replace '-', '')
    }
    finally { $sha.Dispose() }
}

function Find-EmbeddedCopy {
    <#
        Looks for a complete, byte-for-byte copy of one file inside another.
        Returns the position of the copy inside -ContainerPath, or -1.

        This is what identifies a wrapper no matter how it is built: to be able
        to start your program, the infected file has to carry all of it.
    #>
    param(
        [Parameter(Mandatory = $true)] [string]$ContainerPath,
        [Parameter(Mandatory = $true)] [string]$InnerPath,
        [int]$ChunkSize = 4194304
    )
    $needleLength = 512
    $container = $null; $inner = $null
    try {
        $inner = Open-ReadStream $InnerPath
        $container = Open-ReadStream $ContainerPath
        $innerLength = [long]$inner.Length
        if ($innerLength -lt $needleLength -or $container.Length -le $innerLength) { return [long]-1 }
        $needleBytes = Read-FileSpan $inner 0 $needleLength
        if ($null -eq $needleBytes) { return [long]-1 }
        $needle = $script:Latin1.GetString($needleBytes)
        $innerHash = Get-StreamRangeSha256 $inner 0 $innerLength
        if (-not $innerHash) { return [long]-1 }

        $lastStart = [long]$container.Length - $innerLength
        $buf = New-Object byte[] ($ChunkSize + $needleLength)
        $position = [long]0
        $verified = 0
        while ($position -le $lastStart) {
            $null = $container.Seek($position, [System.IO.SeekOrigin]::Begin)
            $read = 0
            while ($read -lt $buf.Length) {
                $n = $container.Read($buf, $read, $buf.Length - $read)
                if ($n -le 0) { break }
                $read += $n
            }
            if ($read -lt $needleLength) { break }
            $text = $script:Latin1.GetString($buf, 0, $read)
            $from = 0
            while ($true) {
                $hit = $text.IndexOf($needle, $from, [System.StringComparison]::Ordinal)
                if ($hit -lt 0) { break }
                $at = $position + $hit
                if ($at -le $lastStart) {
                    $verified++
                    if ((Get-StreamRangeSha256 $container $at $innerLength) -eq $innerHash) { return [long]$at }
                    if ($verified -ge 16) { return [long]-1 }
                }
                $from = $hit + 1
            }
            # step by ChunkSize; the extra needle-length bytes read above make
            # sure a match that straddles two chunks is still seen
            $position += $ChunkSize
        }
        return [long]-1
    }
    catch { return [long]-1 }
    finally {
        if ($container) { $container.Dispose() }
        if ($inner) { $inner.Dispose() }
    }
}

function Measure-EmbeddedSimilarity {
    <#
        How much of one file is present, in order and unchanged, inside
        another? Returns @{ Fraction; Offset; Blocks; Matched } where Fraction
        is 0..1 and Offset is where the inner file's first byte would sit in
        the container.

        A wrapper sometimes holds a copy of the program that is not perfectly
        identical to the hidden twin on disk (a few header bytes or a resource
        can differ), so a 100% match is too strict a test.
    #>
    param(
        [Parameter(Mandatory = $true)] [string]$ContainerPath,
        [Parameter(Mandatory = $true)] [string]$InnerPath,
        [int]$ChunkSize = 4194304
    )
    $r = @{ Fraction = [double]0; Offset = [long]-1; Blocks = 0; Matched = 0 }
    $needleLength = 64
    $container = $null; $inner = $null
    try {
        $inner = Open-ReadStream $InnerPath
        $container = Open-ReadStream $ContainerPath
        $innerLength = [long]$inner.Length
        $containerLength = [long]$container.Length
        if ($innerLength -lt 16384 -or $containerLength -lt 16384) { return $r }

        # 1. A dozen short samples spread through the inner file. Samples made
        #    of one repeated byte (padding) are useless and are skipped.
        $samples = New-Object System.Collections.Generic.List[hashtable]
        $wanted = 12
        $step = [long][Math]::Floor(($innerLength - 2048) / $wanted)
        for ($i = 0; $i -lt $wanted; $i++) {
            for ($try = 0; $try -lt 8; $try++) {
                $pos = 1024 + ($i * $step) + ($try * 4 * $needleLength)
                $bytes = Read-FileSpan $inner $pos $needleLength
                if ($null -eq $bytes) { break }
                $distinct = New-Object 'System.Collections.Generic.HashSet[byte]'
                foreach ($b in $bytes) { $null = $distinct.Add($b) }
                if ($distinct.Count -ge 16) {
                    $samples.Add(@{ Pos = [long]$pos; Text = $script:Latin1.GetString($bytes) })
                    break
                }
            }
        }
        if ($samples.Count -lt 3) { return $r }

        # 2. One pass over the container: where does each sample turn up? Each
        #    hit votes for the offset the whole inner file would have.
        $votes = @{}
        $buf = New-Object byte[] ($ChunkSize + $needleLength)
        $position = [long]0
        while ($position -lt $containerLength) {
            $null = $container.Seek($position, [System.IO.SeekOrigin]::Begin)
            $read = 0
            while ($read -lt $buf.Length) {
                $n = $container.Read($buf, $read, $buf.Length - $read)
                if ($n -le 0) { break }
                $read += $n
            }
            if ($read -lt $needleLength) { break }
            $text = $script:Latin1.GetString($buf, 0, $read)
            foreach ($sample in $samples) {
                $from = 0
                $hits = 0
                while ($hits -lt 32) {
                    $hit = $text.IndexOf($sample.Text, $from, [System.StringComparison]::Ordinal)
                    if ($hit -lt 0 -or $hit -ge $ChunkSize) { break }
                    $delta = [string](($position + $hit) - $sample.Pos)
                    if ($votes.ContainsKey($delta)) { $votes[$delta]++ } else { $votes[$delta] = 1 }
                    $from = $hit + 1
                    $hits++
                }
            }
            $position += $ChunkSize
        }
        if ($votes.Count -eq 0) { return $r }

        # 3. Check the best-supported offsets block by block.
        $candidates = @($votes.GetEnumerator() | Where-Object { $_.Value -ge 2 } | Sort-Object -Property Value -Descending | Select-Object -First 3)
        $blockSize = [int][Math]::Min(1048576, [Math]::Max(4096, [Math]::Ceiling($innerLength / 256)))
        foreach ($c in $candidates) {
            $delta = [long]$c.Key
            $blocks = 0; $matched = 0
            for ($pos = [long]0; $pos -lt $innerLength; $pos += $blockSize) {
                $n = [int][Math]::Min([long]$blockSize, $innerLength - $pos)
                $blocks++
                $at = $pos + $delta
                if ($at -lt 0 -or ($at + $n) -gt $containerLength) { continue }
                $a = Read-FileSpan $inner $pos $n
                $b = Read-FileSpan $container $at $n
                if ($null -eq $a -or $null -eq $b) { continue }
                if ([string]::CompareOrdinal($script:Latin1.GetString($a), $script:Latin1.GetString($b)) -eq 0) { $matched++ }
            }
            if ($blocks -gt 0) {
                $fraction = [double]$matched / [double]$blocks
                if ($fraction -gt $r.Fraction) { $r = @{ Fraction = $fraction; Offset = $delta; Blocks = $blocks; Matched = $matched } }
            }
        }
        return $r
    }
    catch { return $r }
    finally {
        if ($container) { $container.Dispose() }
        if ($inner) { $inner.Dispose() }
    }
}

function Get-WrapperProof {
    # Is -ProgramPath a wrapper around -TwinPath? Returns @{ Proven; Text;
    # Fraction }: Text says what was found, in words for the report.
    param([string]$ProgramPath, [string]$TwinPath)
    $twinLeaf = Split-Path -Leaf $TwinPath
    $result = @{ Proven = $false; Text = ''; Fraction = [double]0 }
    $at = Find-EmbeddedCopy -ContainerPath $ProgramPath -InnerPath $TwinPath
    if ($at -ge 0) {
        $result.Proven = $true
        $result.Fraction = [double]1
        $result.Text = "contains a complete copy of $twinLeaf at byte $at"
        return $result
    }
    $sim = Measure-EmbeddedSimilarity -ContainerPath $ProgramPath -InnerPath $TwinPath
    $result.Fraction = $sim.Fraction
    $percent = [int][Math]::Floor($sim.Fraction * 100)
    # 90% of the twin, in order, starting past the program's own first bytes:
    # two separately built programs never share that much.
    if ($sim.Fraction -ge 0.90 -and $sim.Offset -ge 512) {
        $result.Proven = $true
        $result.Text = "contains $percent% of $twinLeaf, in order, starting at byte $($sim.Offset)"
    }
    else { $result.Text = "contains $percent% of $twinLeaf" }
    return $result
}

function Get-PEResourceList {
    # Every resource in a program: @{ Type; Name; Size; Offset }. Used for the
    # -Diagnose fingerprint.
    param([System.IO.Stream]$Stream, [hashtable]$PE, [int]$Limit = 600)
    $list = New-Object System.Collections.Generic.List[hashtable]
    if (-not $PE.IsPE -or $PE.ResourceRva -le 0) { return $list.ToArray() }
    $base = ConvertTo-FileOffset $PE $PE.ResourceRva
    if ($base -lt 0 -or $base -ge $PE.FileLength) { return $list.ToArray() }
    $labels = @{ 1 = 'CURSOR'; 2 = 'BITMAP'; 3 = 'ICON'; 4 = 'MENU'; 5 = 'DIALOG'; 6 = 'STRING'; 9 = 'ACCELERATOR'; 10 = 'RCDATA'; 11 = 'MESSAGETABLE'; 12 = 'GROUP_CURSOR'; 14 = 'GROUP_ICON'; 16 = 'VERSION'; 24 = 'MANIFEST' }
    foreach ($t in (Read-ResourceDirectory $Stream $base 0)) {
        if (-not $t.IsDir) { continue }
        $typeName = ''
        if ($t.Named) { $typeName = [string](Read-ResourceName $Stream $base $t.Id) }
        elseif ($labels.ContainsKey([int]$t.Id)) { $typeName = $labels[[int]$t.Id] }
        else { $typeName = "#$($t.Id)" }
        foreach ($n in (Read-ResourceDirectory $Stream $base $t.Offset)) {
            if ($list.Count -ge $Limit) { break }
            $name = if ($n.Named) { [string](Read-ResourceName $Stream $base $n.Id) } else { "#$($n.Id)" }
            $leaf = $n
            if ($n.IsDir) {
                $langs = Read-ResourceDirectory $Stream $base $n.Offset
                if ($langs.Count -eq 0) { continue }
                $leaf = $langs[0]
                if ($leaf.IsDir) { continue }
            }
            $entry = Read-FileSpan $Stream ($base + $leaf.Offset) 16
            if ($null -eq $entry) { continue }
            $rva = [long][System.BitConverter]::ToUInt32($entry, 0)
            $size = [long][System.BitConverter]::ToUInt32($entry, 4)
            $list.Add(@{ Type = $typeName; Name = $name; Size = $size; Offset = (ConvertTo-FileOffset $PE $rva) })
        }
    }
    return $list.ToArray()
}

function Get-ProgramFingerprint {
    # Plain-text facts about how a program file is put together. Nothing here
    # runs the file. These lines are what to send when a file is not being
    # recognised.
    param([Parameter(Mandatory = $true)] [string]$LiteralPath)
    $lines = New-Object System.Collections.Generic.List[string]
    $fs = $null
    try {
        $lines.Add("SHA-256: $(Get-FileSha256 $LiteralPath)")
        $fs = Open-ReadStream $LiteralPath
        $pe = Get-PEHeader $fs
        if (-not $pe.IsPE) { $lines.Add("Not a Windows program: $($pe.Reason)"); return $lines.ToArray() }
        $end = [long]0
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($s in $pe.Sections) {
            $parts.Add("$($s.Name) $(Format-Size $s.RawSize)")
            $stop = $s.RawPointer + $s.RawSize
            if ($s.RawSize -gt 0 -and $stop -gt $end) { $end = $stop }
        }
        $lines.Add("Sections: $($parts -join ', ')")
        $lines.Add(("Build stamp: 0x{0:X8}   Data after the last section: {1}" -f $pe.TimeDateStamp, (Format-Size ([Math]::Max([long]0, $pe.FileLength - $end)))))
        $resources = @(Get-PEResourceList $fs $pe)
        if ($resources.Count -eq 0) { $lines.Add('Resources: none') }
        else {
            $byType = @($resources | Group-Object -Property { $_.Type } | ForEach-Object { "$($_.Name) x$($_.Count)" })
            $lines.Add("Resources: $($byType -join ', ')")
            $big = @($resources | Sort-Object -Property { $_.Size } -Descending | Select-Object -First 8)
            foreach ($res in $big) {
                $note = ''
                if ($res.Offset -ge 0 -and $res.Size -ge 2) {
                    $head = Read-FileSpan $fs $res.Offset 2
                    if ($null -ne $head -and $head[0] -eq 0x4D -and $head[1] -eq 0x5A) { $note = '  <- holds a program' }
                }
                $lines.Add("  $($res.Type) / $($res.Name): $(Format-Size $res.Size)$note")
            }
            $names = @($resources | Where-Object { $_.Type -eq 'RCDATA' } | ForEach-Object { $_.Name } | Select-Object -First 40)
            if ($names.Count -gt 0) { $lines.Add("RCDATA names: $($names -join ' ')") }
            $version = @($resources | Where-Object { $_.Type -eq 'VERSION' } | Select-Object -First 1)
            if ($version.Count -gt 0 -and $version[0].Offset -ge 0 -and $version[0].Size -gt 0) {
                $raw = Read-FileSpan $fs $version[0].Offset ([int][Math]::Min([long]8192, $version[0].Size))
                if ($null -ne $raw) {
                    $words = @([System.Text.Encoding]::Unicode.GetString($raw) -split '[^\x20-\x7E]+' | Where-Object { $_.Trim().Length -ge 3 } | Select-Object -First 24)
                    $text = ($words -join ' | ')
                    if ($text.Length -gt 400) { $text = $text.Substring(0, 400) + '...' }
                    $lines.Add("Version text: $text")
                }
            }
        }
    }
    catch { $lines.Add("Fingerprint stopped: $($_.Exception.Message)") }
    finally { if ($fs) { $fs.Dispose() } }
    return $lines.ToArray()
}

function Remove-RedundantCache {
    # After a program has been restored, its hidden "._cache_" twin is just a
    # duplicate. Remove it when it is byte-identical; otherwise leave it.
    param([string]$ProgramPath, [string]$MatchNote = '')
    $dir = Split-Path -Parent $ProgramPath
    $cache = Join-VHPath $dir ($script:XredCachePrefix + (Split-Path -Leaf $ProgramPath))
    if (-not (Test-VHPath $cache -Leaf)) { return }
    try {
        if ((Get-FileSha256 $cache) -ne (Get-FileSha256 $ProgramPath)) {
            $programSize = (New-Object System.IO.FileInfo($ProgramPath)).Length
            $cacheSize = (New-Object System.IO.FileInfo($cache)).Length
            Add-Finding -Severity REVIEW -Category 'Hidden copy differs from the program' -Item $cache -Detail "both left in place. Program: $(Format-Size $programSize), $(Get-SignatureSummary $ProgramPath). Hidden copy: $(Format-Size $cacheSize), $(Get-SignatureSummary $cache). $(if ($MatchNote) { "The program $MatchNote, " } else { 'This is ' })not enough to prove it is a wrapper. If you know the named program is the bad one, run again with -Fix -PreferHiddenOriginal"
            return
        }
        if (-not (Test-FixMode)) { Write-VHLog "Would remove the hidden duplicate: $cache" -Level WOULD; return }
        Clear-ProtectiveAttributes $cache
        try {
            [System.IO.File]::Delete($cache)
            Write-VHLog "Removed hidden duplicate: $cache" -Level FIXED
        }
        catch {
            $queued = Register-DeleteOnReboot $cache
            $tail = if ($queued) { 'it will be removed at the next restart' } else { 'delete it by hand later' }
            Write-VHLog "Hidden duplicate is in use ($tail): $cache" -Level INFO
        }
    }
    catch { Write-VHLog "Could not compare '$cache' with its program: $($_.Exception.Message)" -Level ERROR }
}

function Repair-XredProgram {
    # Replaces an Xred wrapper with the original program it carries.
    param([Parameter(Mandatory = $true)] [string]$LiteralPath)
    if (-not (Test-FixMode)) {
        Write-VHLog "Would extract the original program and put it back in place of: $LiteralPath" -Level WOULD
        return $false
    }
    $tmp = "$LiteralPath.vhnew"
    $r = Export-XredOriginal -LiteralPath $LiteralPath -Destination $tmp
    if (-not $r.Success) {
        Write-VHLog "Could not extract the original from '$LiteralPath': $($r.Detail)" -Level ERROR
        return $false
    }
    if (-not (Move-ToQuarantine -LiteralPath $LiteralPath -Reason 'Xred-infected program; the original was restored in its place')) {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        return $false
    }
    try { [System.IO.File]::Move($tmp, $LiteralPath) }
    catch {
        Write-VHLog "The infected file was quarantined, but the original could not be renamed into place. It is saved as: $tmp" -Level ERROR
        return $false
    }
    $script:VerdictCache.Remove($LiteralPath.ToLowerInvariant())
    $script:Scan.Repaired++
    $note = if ($r.Levels -gt 1) { " (was wrapped $($r.Levels) times)" } else { '' }
    Write-VHLog "Restored original program$note`: $LiteralPath [$(Get-SignatureSummary $LiteralPath)]" -Level FIXED
    if ($r.Detail) { Write-VHLog "$LiteralPath - $($r.Detail)" -Level REVIEW }
    Remove-RedundantCache -ProgramPath $LiteralPath
    return $true
}

function Invoke-ProgramFileCheck {
    # Examines one program file and acts on the verdict.
    param([Parameter(Mandatory = $true)] [string]$LiteralPath)
    $script:Scan.Programs++
    $v = Get-FileVerdict -LiteralPath $LiteralPath
    $leaf = Split-Path -Leaf $LiteralPath
    switch ($v.Verdict) {
        'Clean' { }
        'XredInfected' {
            if ($leaf -ieq 'Synaptics.exe' -or (Test-XredInstallPath $LiteralPath)) {
                Add-Finding -Severity MALWARE -Category 'Xred worm' -Item $LiteralPath -Detail 'the worm''s own copy'
                $null = Move-ToQuarantine -LiteralPath $LiteralPath -Reason 'Xred worm copy'
            }
            else {
                $script:Scan.Infected++
                Add-Finding -Severity MALWARE -Category 'Xred-infected program' -Item $LiteralPath -Detail $v.Detail
                $null = Repair-XredProgram -LiteralPath $LiteralPath
            }
        }
        'XredBody' {
            Add-Finding -Severity MALWARE -Category 'Xred worm' -Item $LiteralPath -Detail $v.Detail
            $null = Move-ToQuarantine -LiteralPath $LiteralPath -Reason 'Xred worm file'
        }
        'XredInfectedDamaged' {
            $script:Scan.Infected++
            Add-Finding -Severity MALWARE -Category 'Xred-infected program (original not recoverable from this file)' -Item $LiteralPath -Detail $v.Detail
            $null = Move-ToQuarantine -LiteralPath $LiteralPath -Reason 'Xred wrapper with unusable embedded original'
        }
        'XredSuspect' { Add-Finding -Severity REVIEW -Category 'Possible Xred file' -Item $LiteralPath -Detail $v.Detail }
        'XredDecoy'   { Add-Finding -Severity INFO -Category 'Harmless look-alike' -Item $LiteralPath -Detail $v.Detail }
        'NeshtaInfected' {
            Add-Finding -Severity MALWARE -Category 'Neshta-infected program' -Item $LiteralPath -Detail 'not repaired by this tool. Do NOT delete it (your program is still inside); disinfect it with an antivirus that cleans Neshta'
        }
        'NeshtaBody' {
            Add-Finding -Severity MALWARE -Category 'Neshta virus' -Item $LiteralPath -Detail $v.Detail
            $null = Move-ToQuarantine -LiteralPath $LiteralPath -Reason 'Neshta virus body'
        }
        'RamnitInfected' {
            Add-Finding -Severity MALWARE -Category 'Ramnit-infected file' -Item $LiteralPath -Detail 'not repaired by this tool; disinfect or replace it with an antivirus that cleans Ramnit'
        }
        'Truncated' { Add-Finding -Severity DAMAGED -Category 'Damaged program' -Item $LiteralPath -Detail $v.Detail }
        'NotPE' {
            if ($v.PE -and $v.PE.ContainsKey('Legacy') -and $v.PE.Legacy) { $script:Scan.Legacy++ }
            else { Add-Finding -Severity DAMAGED -Category 'Damaged program' -Item $LiteralPath -Detail $v.Detail }
        }
        'AntivirusBlocked' {
            $script:AvBlocked++
            Add-Finding -Severity BLOCKER -Category 'Blocked by antivirus' -Item $LiteralPath -Detail 'your antivirus detects this file and will not let it be opened'
        }
        default { $script:Scan.Unreadable++ }
    }
}

function Remove-UnreadableFile {
    # Frees the path of a file that cannot be read (so cannot be quarantined):
    # delete it, or if it is locked, rename it aside for removal at restart.
    param([string]$LiteralPath)
    Clear-ProtectiveAttributes $LiteralPath
    try {
        [System.IO.File]::Delete($LiteralPath)
        if (-not (Test-VHPath $LiteralPath -Leaf)) { return $true }
    }
    catch { $null = $_ }
    $null = Stop-ProcessesByImage $LiteralPath
    try {
        [System.IO.File]::Delete($LiteralPath)
        if (-not (Test-VHPath $LiteralPath -Leaf)) { return $true }
    }
    catch { $null = $_ }
    try {
        $aside = '{0}.vh-remove-{1}' -f $LiteralPath, ([Guid]::NewGuid().ToString('N').Substring(0, 6))
        [System.IO.File]::Move($LiteralPath, $aside)
        $null = Register-DeleteOnReboot $aside
        Write-VHLog "Renamed the blocked file out of the way (delete it after restarting if it is still there): $aside" -Level INFO
        return $true
    }
    catch {
        Write-VHLog "Could not remove or rename '$LiteralPath': $($_.Exception.Message)" -Level ERROR
        return $false
    }
}

function Invoke-CacheFileCheck {
    # Handles a hidden "._cache_<name>.exe" file: the clean original Xred keeps
    # beside a program it has wrapped.
    param([Parameter(Mandatory = $true)] [string]$CachePath)
    if (-not (Test-VHPath $CachePath -Leaf)) { return }
    $dir = Split-Path -Parent $CachePath
    $name = (Split-Path -Leaf $CachePath).Substring($script:XredCachePrefix.Length)
    if ($name -eq '') { return }
    $program = Join-VHPath $dir $name
    $cv = Get-FileVerdict -LiteralPath $CachePath

    if ($name -ieq 'Synaptics.exe' -or (Test-MalwareVerdict $cv.Verdict)) {
        Add-Finding -Severity MALWARE -Category 'Xred working copy' -Item $CachePath -Detail "hidden copy used by the worm ($($cv.Verdict))"
        $null = Move-ToQuarantine -LiteralPath $CachePath -Reason 'Xred working copy'
        return
    }
    if ($cv.Verdict -eq 'AntivirusBlocked') {
        $script:AvBlocked++
        Add-Finding -Severity BLOCKER -Category 'Blocked by antivirus' -Item $CachePath -Detail 'hidden original could not be read'
        return
    }
    if ($cv.Verdict -ne 'Clean' -and $cv.Verdict -ne 'XredSuspect' -and $cv.Verdict -ne 'XredDecoy') {
        Add-Finding -Severity REVIEW -Category 'Hidden "._cache_" file is not a usable program' -Item $CachePath -Detail "$($cv.Verdict): $($cv.Detail)"
        return
    }

    $replace = $false
    if (-not (Test-VHPath $program)) {
        Add-Finding -Severity BLOCKER -Category 'Program missing, hidden original found' -Item $program -Detail "the infected copy is gone (usually removed by antivirus) but the clean original is still here, hidden, as $(Split-Path -Leaf $CachePath)"
        $replace = $true
    }
    else {
        $pv = Get-FileVerdict -LiteralPath $program
        # In scan mode an infected program is reported (and later repaired) on
        # its own. If it is STILL infected during a -Fix run, that repair has
        # just failed, and the hidden original is the way to get it back.
        if ($pv.Verdict -eq 'XredInfected' -and -not (Test-FixMode)) { return }
        if ($pv.Verdict -eq 'AntivirusBlocked' -or $pv.Verdict -eq 'XredInfected') {
            $why = if ($pv.Verdict -eq 'AntivirusBlocked') { 'your antivirus blocks this program (it is very likely the infected copy)' } else { 'this infected program could not be repaired from its own contents' }
            Add-Finding -Severity BLOCKER -Category 'Blocked program has a hidden good copy' -Item $program -Detail "$why; its clean original is beside it as $(Split-Path -Leaf $CachePath)"
            if (Test-FixMode) {
                $freed = $false
                if ($pv.Verdict -eq 'XredInfected') { $freed = Move-ToQuarantine -LiteralPath $program -Reason 'infected program replaced from its hidden original' }
                if (-not $freed) {
                    $freed = Remove-UnreadableFile $program
                    if ($freed) { $null = Add-ManifestEntry @{ Type = 'Note'; Note = "Removed $program without a quarantine copy (it could not be read); the original was restored from $CachePath" } }
                }
                if (-not $freed) { return }
                if ($pv.Verdict -eq 'AntivirusBlocked' -and $script:AvBlocked -gt 0) { $script:AvBlocked-- }
            }
            $replace = $true
        }
        elseif ($pv.Verdict -eq 'NotPE' -or $pv.Verdict -eq 'Truncated' -or $pv.Verdict -eq 'XredInfectedDamaged') {
            Add-Finding -Severity BLOCKER -Category 'Damaged program has a hidden good copy' -Item $program -Detail "$($pv.Detail); a working original exists as $(Split-Path -Leaf $CachePath)"
            if (Test-FixMode) {
                if (-not (Move-ToQuarantine -LiteralPath $program -Reason 'damaged program replaced from its hidden original')) { return }
            }
            $replace = $true
        }
        else {
            # The program looks ordinary. If it carries the hidden original
            # inside it (all of it, or nearly all), it is a wrapper all the
            # same - one built in a way the resource markers did not reveal.
            $proof = Get-WrapperProof -ProgramPath $program -TwinPath $CachePath
            if ($proof.Proven) {
                $script:Scan.Infected++
                Add-Finding -Severity MALWARE -Category 'Infected program (wrapper around its hidden original)' -Item $program -Detail "$($proof.Text) - it is a wrapper around your real program, of a kind the usual Xred markers did not identify ($($pv.Verdict))"
                if (Test-FixMode) {
                    if (-not (Move-ToQuarantine -LiteralPath $program -Reason "wrapper around its hidden original ($($proof.Text))")) { return }
                }
                $replace = $true
            }
            elseif ($script:PreferHidden -and (Get-SignatureSummary $program) -notlike 'signed by*' -and (Get-FileSha256 $program) -ne (Get-FileSha256 $CachePath)) {
                Add-Finding -Severity BLOCKER -Category 'Program replaced by its hidden original at your request' -Item $program -Detail "not proven to be a wrapper (it $($proof.Text)); replaced because -PreferHiddenOriginal was given. The program goes to quarantine and can be put back with -Undo"
                if (Test-FixMode) {
                    if (-not (Move-ToQuarantine -LiteralPath $program -Reason 'replaced by its hidden original at the user''s request (-PreferHiddenOriginal)')) { return }
                }
                $replace = $true
            }
            else {
                Remove-RedundantCache -ProgramPath $program -MatchNote $proof.Text
                return
            }
        }
    }
    if (-not $replace) { return }
    if (-not (Test-FixMode)) {
        Write-VHLog "Would restore '$program' from its hidden original." -Level WOULD
        return
    }
    try {
        $attributes = [int][System.IO.File]::GetAttributes($CachePath)
        Clear-ProtectiveAttributes $CachePath
        [System.IO.File]::Move($CachePath, $program)
        $null = Add-ManifestEntry @{ Type = 'Renamed'; From = $CachePath; To = $program; Attributes = $attributes }
        $script:Scan.RestoredFromCache++
        Write-VHLog "Restored program from its hidden original: $program [$(Get-SignatureSummary $program)]" -Level FIXED
    }
    catch {
        # In use (the program is running from the hidden copy): copy instead.
        try {
            Copy-Item -LiteralPath $CachePath -Destination $program -Force -ErrorAction Stop
            Clear-ProtectiveAttributes $program
            $null = Add-ManifestEntry @{ Type = 'Note'; Note = "Copied $CachePath to $program (original was in use)" }
            $script:Scan.RestoredFromCache++
            Write-VHLog "Restored program by copying its hidden original (which is in use): $program" -Level FIXED
        }
        catch { Write-VHLog "Could not restore '$program' from '$CachePath': $($_.Exception.Message)" -Level ERROR }
    }
}

function Get-UniquePath {
    # "X.xlsx", or "X (recovered).xlsx", "X (recovered 2).xlsx" ... if taken.
    param([string]$Directory, [string]$BaseName, [string]$Extension)
    $candidate = Join-VHPath $Directory ($BaseName + $Extension)
    if (-not (Test-VHPath $candidate)) { return $candidate }
    $candidate = Join-VHPath $Directory ("$BaseName (recovered)$Extension")
    $n = 2
    while (Test-VHPath $candidate) {
        $candidate = Join-VHPath $Directory ("$BaseName (recovered $n)$Extension")
        $n++
    }
    return $candidate
}

function Invoke-WorkbookFileCheck {
    param([Parameter(Mandatory = $true)] [string]$LiteralPath)
    $script:Scan.Workbooks++
    $t = Test-XredWorkbook -LiteralPath $LiteralPath
    if ($t.Detail -eq 'AntivirusBlocked') {
        $script:AvBlocked++
        Add-Finding -Severity BLOCKER -Category 'Blocked by antivirus' -Item $LiteralPath -Detail 'workbook could not be read'
        return
    }
    if (-not $t.Infected) { return }
    Add-Finding -Severity MALWARE -Category 'Xred-infected workbook' -Item $LiteralPath -Detail $t.Detail
    if (-not (Test-FixMode)) {
        Write-VHLog "Would save a macro-free copy as .xlsx and quarantine: $LiteralPath" -Level WOULD
        return
    }
    $dir = Split-Path -Parent $LiteralPath
    $base = [System.IO.Path]::GetFileNameWithoutExtension($LiteralPath)
    $dest = Get-UniquePath -Directory $dir -BaseName $base -Extension '.xlsx'
    $r = Repair-XredWorkbook -LiteralPath $LiteralPath -Destination $dest
    if (-not $r.Success) {
        Write-VHLog "Could not rebuild '$LiteralPath' without its macro: $($r.Detail)" -Level ERROR
        return
    }
    $null = Add-ManifestEntry @{ Type = 'Note'; Note = "Created clean workbook $dest from $LiteralPath" }
    Write-VHLog "Saved a macro-free copy: $dest" -Level FIXED
    $script:Scan.WorkbooksRepaired++
    $null = Move-ToQuarantine -LiteralPath $LiteralPath -Reason 'workbook carrying the Xred macro; clean copy saved as .xlsx'
}

function Invoke-DropperFileCheck {
    # "~$cache1": the copy of the worm that sits next to infected workbooks.
    param([Parameter(Mandatory = $true)] [string]$LiteralPath)
    $v = Get-FileVerdict -LiteralPath $LiteralPath
    if (Test-MalwareVerdict $v.Verdict) {
        Add-Finding -Severity MALWARE -Category 'Xred worm' -Item $LiteralPath -Detail 'copy of the worm dropped beside infected workbooks'
        $null = Move-ToQuarantine -LiteralPath $LiteralPath -Reason 'Xred worm copy (~$cache1)'
    }
}

# ----------------------------------------------------------------------------
# Archives (.zip / .rar / .7z): listed, never extracted, never changed
# ----------------------------------------------------------------------------

function Find-ArchiveTool {
    # Locates a program that can list .rar / .7z archives: 7-Zip, then WinRAR's
    # command-line tools, then the tar that ships with Windows. Returns
    # @{ Kind; Path } or $null. The answer is remembered for the run.
    if ($script:ArchiveToolSearched) { return $script:ArchiveTool }
    $script:ArchiveToolSearched = $true
    $script:ArchiveTool = $null
    $pf = [string]$env:ProgramFiles
    $pf86 = [string]${env:ProgramFiles(x86)}
    $candidates = New-Object System.Collections.Generic.List[hashtable]
    foreach ($base in @($pf, $pf86)) {
        if (-not $base) { continue }
        $candidates.Add(@{ Kind = '7z'; Path = (Join-VHPath $base '7-Zip\7z.exe') })
    }
    foreach ($name in @('7z.exe', '7z', '7za.exe', '7za')) { $candidates.Add(@{ Kind = '7z'; Path = $name; Lookup = $true }) }
    foreach ($base in @($pf, $pf86)) {
        if (-not $base) { continue }
        $candidates.Add(@{ Kind = 'unrar'; Path = (Join-VHPath $base 'WinRAR\UnRAR.exe') })
        $candidates.Add(@{ Kind = 'unrar'; Path = (Join-VHPath $base 'WinRAR\Rar.exe') })
    }
    foreach ($name in @('UnRAR.exe', 'unrar', 'Rar.exe')) { $candidates.Add(@{ Kind = 'unrar'; Path = $name; Lookup = $true }) }
    if ($script:OnWindows) { $candidates.Add(@{ Kind = 'tar'; Path = (Join-VHPath (Get-WindowsDirectory) 'System32\tar.exe') }) }

    foreach ($c in $candidates) {
        if ($c.ContainsKey('Lookup')) {
            $cmd = Get-Command -Name $c.Path -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cmd) { $script:ArchiveTool = @{ Kind = $c.Kind; Path = $cmd.Source }; break }
        }
        elseif (Test-VHPath $c.Path -Leaf) { $script:ArchiveTool = @{ Kind = $c.Kind; Path = $c.Path }; break }
    }
    return $script:ArchiveTool
}

function Get-ArchiveEntryName {
    <#
        Lists the file names stored in an archive without extracting anything.
        Returns @{ Status; Names }. Status is 'Ok', 'NoTool' (a .rar / .7z and
        neither 7-Zip nor WinRAR is installed) or 'Unreadable' (damaged,
        password-protected listing, or a format the tool cannot read).
    #>
    param([Parameter(Mandatory = $true)] [string]$LiteralPath)
    $result = @{ Status = 'Unreadable'; Names = @() }
    if ($script:ArchiveListHook) {
        $forced = & $script:ArchiveListHook $LiteralPath
        if ($null -ne $forced) { return $forced }
    }
    $ext = Get-VHExtension $LiteralPath
    if ($ext -eq '.zip') {
        Initialize-ZipSupport
        $zip = $null
        try {
            $zip = [System.IO.Compression.ZipFile]::OpenRead($LiteralPath)
            $result.Names = @($zip.Entries | ForEach-Object { $_.FullName })
            $result.Status = 'Ok'
        }
        catch { $result.Status = 'Unreadable' }
        finally { if ($zip) { $zip.Dispose() } }
        return $result
    }

    $tool = Find-ArchiveTool
    if (-not $tool) { $result.Status = 'NoTool'; return $result }
    try {
        $lines = @()
        # Empty input and "-p-" make the tools give up on a password-protected
        # archive instead of waiting for someone to type a password.
        if ($tool.Kind -eq '7z') {
            $lines = @($null | & $tool.Path l -slt -p- -- $LiteralPath 2>$null)
            if ($LASTEXITCODE -ne 0) { return $result }
            $names = New-Object System.Collections.Generic.List[string]
            $inList = $false
            foreach ($line in $lines) {
                $text = [string]$line
                if (-not $inList) { if ($text -eq '----------') { $inList = $true }; continue }
                if ($text.StartsWith('Path = ')) { $names.Add($text.Substring(7)) }
            }
            $result.Names = $names.ToArray()
        }
        elseif ($tool.Kind -eq 'unrar') {
            # WinRAR's command-line tools read rar only.
            if ($ext -ne '.rar') { $result.Status = 'NoTool'; return $result }
            $lines = @($null | & $tool.Path lb -p- -- $LiteralPath 2>$null)
            if ($LASTEXITCODE -ne 0) { return $result }
            $result.Names = @($lines | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' })
            # UnRAR reports success with no names for a file that is not a rar.
            if ($result.Names.Count -eq 0) { return $result }
        }
        else {
            $lines = @($null | & $tool.Path -tf $LiteralPath 2>$null)
            if ($LASTEXITCODE -ne 0) { return $result }
            $result.Names = @($lines | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' })
            if ($result.Names.Count -eq 0) { return $result }
        }
        $result.Status = 'Ok'
        return $result
    }
    catch { return $result }
}

function Get-ArchiveAssessment {
    <#
        Decides, from the names inside an archive, whether it was packed from a
        folder Xred had infected. Pure logic; never touches the disk.
          Carrier   - holds a program AND its hidden "._cache_" original (the
                      named program is the worm's wrapper), or the worm's
                      "~$cache1" dropper
          CacheOnly - holds a "._cache_" original with no program of that name
          Clean     - neither
        Returns @{ Level; Pairs; Orphans; Droppers }.
    #>
    param([string[]]$Names)
    $a = @{ Level = 'Clean'; Pairs = @(); Orphans = @(); Droppers = @() }
    if (-not $Names -or $Names.Count -eq 0) { return $a }
    $all = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $clean = New-Object System.Collections.Generic.List[string]
    foreach ($n in $Names) {
        if ([string]::IsNullOrWhiteSpace($n)) { continue }
        $norm = $n.Replace('\', '/').TrimEnd('/')
        # macOS stores a "._name" companion for every file; those are not ours.
        if ($norm -match '(?i)(^|/)__MACOSX/') { continue }
        $null = $all.Add($norm)
        $clean.Add($norm)
    }
    $pairs = New-Object System.Collections.Generic.List[string]
    $orphans = New-Object System.Collections.Generic.List[string]
    $droppers = New-Object System.Collections.Generic.List[string]
    foreach ($norm in $clean) {
        $slash = $norm.LastIndexOf('/')
        $dir = if ($slash -ge 0) { $norm.Substring(0, $slash + 1) } else { '' }
        $leaf = if ($slash -ge 0) { $norm.Substring($slash + 1) } else { $norm }
        if ($leaf -ieq $script:XredWorkbookDropper) { $droppers.Add($norm); continue }
        # needs a real name between the prefix and ".exe"
        if ($leaf.Length -le ($script:XredCachePrefix.Length + 4)) { continue }
        if (-not $leaf.StartsWith($script:XredCachePrefix, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        if (-not $leaf.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $twin = $dir + $leaf.Substring($script:XredCachePrefix.Length)
        if ($all.Contains($twin)) { $pairs.Add($twin) } else { $orphans.Add($norm) }
    }
    $a.Pairs = $pairs.ToArray()
    $a.Orphans = $orphans.ToArray()
    $a.Droppers = $droppers.ToArray()
    if ($pairs.Count -gt 0 -or $droppers.Count -gt 0) { $a.Level = 'Carrier' }
    elseif ($orphans.Count -gt 0) { $a.Level = 'CacheOnly' }
    return $a
}

function Invoke-ArchiveFileCheck {
    # Reports an archive that will bring the infection back when it is
    # extracted. Archives are never modified, with or without -Fix.
    param([Parameter(Mandatory = $true)] [string]$LiteralPath)
    $script:Scan.Archives++
    $listing = Get-ArchiveEntryName -LiteralPath $LiteralPath
    if ($listing.Status -eq 'NoTool') { $script:Scan.ArchivesNoTool++; return }
    if ($listing.Status -ne 'Ok') { $script:Scan.ArchivesUnreadable++; return }
    $a = Get-ArchiveAssessment -Names $listing.Names
    if ($a.Level -eq 'Carrier') {
        $script:Scan.ArchiveCarriers++
        $parts = New-Object System.Collections.Generic.List[string]
        if ($a.Pairs.Count -gt 0) {
            $shown = @($a.Pairs | Select-Object -First 3) -join ', '
            $more = if ($a.Pairs.Count -gt 3) { " and $($a.Pairs.Count - 3) more" } else { '' }
            $parts.Add("$($a.Pairs.Count) program(s) stored together with their hidden originals: $shown$more")
        }
        if ($a.Droppers.Count -gt 0) { $parts.Add("the worm's workbook dropper ($($a.Droppers[0]))") }
        $detail = "packed from an infected folder - contains $($parts -join '; '). The named programs are the worm's wrappers. Extract it, run this tool with -Fix on that folder BEFORE opening anything, then re-pack it and delete this archive"
        Add-Finding -Severity MALWARE -Category 'Archive carries the Xred infection' -Item $LiteralPath -Detail $detail
    }
    elseif ($a.Level -eq 'CacheOnly') {
        Add-Finding -Severity REVIEW -Category 'Archive contains hidden "._cache_" originals' -Item $LiteralPath -Detail "$($a.Orphans.Count) hidden original(s) with no program of the same name beside them (for example $($a.Orphans[0])). The folder it was packed from had been infected; the programs in it will need renaming after extraction"
    }
}

function Invoke-FileScan {
    <#
        Walks the given folders looking for infected or damaged programs,
        hidden originals and infected workbooks. Junctions and symbolic links
        are not followed; cloud-only (OneDrive placeholder) files are skipped so
        nothing gets downloaded.
    #>
    param(
        [Parameter(Mandatory = $true)] [string[]]$Roots,
        [string[]]$SkipDirectories = @(),
        [bool]$IncludeDll = $false,
        [bool]$IncludeArchives = $true
    )
    $skip = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($s in $SkipDirectories) { if ($s) { $null = $skip.Add($s.TrimEnd('\', '/')) } }
    $skipNames = @('$Recycle.Bin', 'System Volume Information', '$WinREAgent', '$SysReset')

    $reparse = [System.IO.FileAttributes]::ReparsePoint
    $dirFlag = [System.IO.FileAttributes]::Directory
    # Offline, RecallOnOpen, RecallOnDataAccess: file contents live in the cloud.
    $cloudMask = 0x1000 -bor 0x40000 -bor 0x400000

    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    foreach ($root in $Roots) {
        if ([string]::IsNullOrWhiteSpace($root)) { continue }
        if (Test-VHPath $root -Leaf) {
            $ext = Get-VHExtension $root
            $leaf = Split-Path -Leaf $root
            if ($leaf.StartsWith($script:XredCachePrefix, [System.StringComparison]::OrdinalIgnoreCase)) { Invoke-CacheFileCheck -CachePath $root }
            elseif ($ext -eq '.xlsm') { Invoke-WorkbookFileCheck -LiteralPath $root }
            elseif ($ext -eq '.zip' -or $ext -eq '.rar' -or $ext -eq '.7z') { Invoke-ArchiveFileCheck -LiteralPath $root }
            elseif ($leaf -ieq $script:XredWorkbookDropper) { Invoke-DropperFileCheck -LiteralPath $root }
            else { Invoke-ProgramFileCheck -LiteralPath $root }
            continue
        }
        if (Test-VHPath $root -Container) { $stack.Push($root) }
        else { Write-VHLog "Scan location not found: $root" -Level ERROR }
    }

    $lastProgress = [DateTime]::MinValue
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        $script:Scan.Folders++
        $now = [DateTime]::UtcNow
        if (($now - $lastProgress).TotalMilliseconds -gt 700) {
            $lastProgress = $now
            if (-not $script:Quiet) {
                Write-Progress -Activity 'Scanning files' -Status ("{0} folders, {1} programs and {2} archives checked, {3} infected" -f $script:Scan.Folders, $script:Scan.Programs, $script:Scan.Archives, ($script:Scan.Infected + $script:Scan.ArchiveCarriers)) -CurrentOperation $dir
            }
        }
        $infos = $null
        try { $infos = (New-Object System.IO.DirectoryInfo($dir)).GetFileSystemInfos() }
        catch { $script:Scan.DeniedFolders++; continue }

        $caches = New-Object System.Collections.Generic.List[string]
        foreach ($fi in $infos) {
            $attr = $fi.Attributes
            if (($attr -band $dirFlag) -ne 0) {
                if (($attr -band $reparse) -ne 0) { continue }
                if ($skipNames -contains $fi.Name) { continue }
                if ($skip.Contains($fi.FullName.TrimEnd('\', '/'))) { continue }
                $stack.Push($fi.FullName)
                continue
            }
            $name = $fi.Name
            $ext = $fi.Extension.ToLowerInvariant()
            $isProgram = ($ext -eq '.exe' -or ($IncludeDll -and $ext -eq '.dll'))
            $isWorkbook = ($ext -eq '.xlsm')
            $isDropper = ($name -ieq $script:XredWorkbookDropper)
            # Later volumes of a multi-part rar repeat the first one's listing.
            $isArchive = ($IncludeArchives -and ($ext -eq '.zip' -or $ext -eq '.rar' -or $ext -eq '.7z') -and
                          ($name -notmatch '(?i)\.part0*([2-9]|[1-9]\d+)\.rar$'))
            if (-not ($isProgram -or $isWorkbook -or $isDropper -or $isArchive)) { continue }
            if (($attr -band $reparse) -ne 0) { continue }
            if (([int]$attr -band $cloudMask) -ne 0) { $script:Scan.CloudOnly++; continue }
            try {
                if ($isProgram) {
                    if ($name.StartsWith($script:XredCachePrefix, [System.StringComparison]::OrdinalIgnoreCase)) { $caches.Add($fi.FullName) }
                    else { Invoke-ProgramFileCheck -LiteralPath $fi.FullName }
                }
                elseif ($isWorkbook) { Invoke-WorkbookFileCheck -LiteralPath $fi.FullName }
                elseif ($isArchive) { Invoke-ArchiveFileCheck -LiteralPath $fi.FullName }
                else { Invoke-DropperFileCheck -LiteralPath $fi.FullName }
            }
            catch { Write-VHLog "Unexpected error on '$($fi.FullName)': $($_.Exception.Message)" -Level ERROR }
        }
        # Hidden originals are handled after the programs beside them.
        foreach ($c in $caches) {
            try { Invoke-CacheFileCheck -CachePath $c }
            catch { Write-VHLog "Unexpected error on '$c': $($_.Exception.Message)" -Level ERROR }
        }
    }
    if (-not $script:Quiet) { Write-Progress -Activity 'Scanning files' -Completed }
}

# ============================================================================
# System checks
# ============================================================================

function Invoke-Check {
    # Runs one check under a heading; a failure in one check never stops the run.
    param([string]$Title, [scriptblock]$Body)
    Write-VHLog $Title -Level HEAD
    $before = $script:Findings.Count
    try { $null = & $Body }
    catch { Write-VHLog "This check could not finish: $($_.Exception.Message)" -Level ERROR }
    if ($script:Findings.Count -eq $before) { Write-VHLog 'Nothing found.' -Level OK }
}

function Test-DomainJoined {
    if (-not $script:OnWindows -or $script:RegHook) { return $false }
    try { return [bool](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).PartOfDomain }
    catch { return $false }
}

function Resolve-Shortcut {
    # "target arguments" of a .lnk file, or $null.
    param([string]$LiteralPath)
    if (-not $script:OnWindows) { return $null }
    try {
        if (-not $script:ComShell) { $script:ComShell = New-Object -ComObject WScript.Shell }
        $sc = $script:ComShell.CreateShortcut($LiteralPath)
        if (-not $sc.TargetPath) { return $null }
        $target = $sc.TargetPath
        if ($target -match '\s') { $target = '"' + $target + '"' }
        return ("{0} {1}" -f $target, $sc.Arguments).Trim()
    }
    catch { return $null }
}

# --- Running malware --------------------------------------------------------

function Stop-MalwareProcesses {
    $killable = @('XredInfected', 'XredInfectedDamaged', 'XredBody', 'NeshtaBody')
    $rounds = if (Test-FixMode) { 4 } else { 1 }
    $reported = @{}
    for ($round = 1; $round -le $rounds; $round++) {
        $acted = 0
        foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
            $image = $null
            try { $image = $p.Path } catch { $image = $null }
            if (-not $image) { continue }
            $v = Get-CachedVerdict $image
            if (-not (Test-MalwareVerdict $v.Verdict)) { continue }
            $id = "$($p.Id)|$image"
            if (-not $reported.ContainsKey($id)) {
                $reported[$id] = $true
                Add-Finding -Severity MALWARE -Category 'Malware is running' -Item "$($p.ProcessName) (PID $($p.Id))" -Detail "$image is $($v.Verdict)"
            }
            if ($killable -notcontains $v.Verdict) { continue }
            $acted++
            if (-not (Test-FixMode)) { Write-VHLog "Would end process $($p.ProcessName) (PID $($p.Id))." -Level WOULD; continue }
            try {
                Stop-Process -Id $p.Id -Force -ErrorAction Stop
                Write-VHLog "Ended process $($p.ProcessName) (PID $($p.Id))." -Level FIXED
            }
            catch { Write-VHLog "Could not end process $($p.ProcessName) (PID $($p.Id)): $($_.Exception.Message)" -Level ERROR }
        }
        if ($acted -eq 0 -or -not (Test-FixMode)) { break }
        if ($round -eq $rounds) { Write-VHLog 'Malware processes keep coming back. Restart the PC and run this tool again.' -Level ERROR; break }
        Start-Sleep -Milliseconds 800
    }
}

# --- Xred install folders, Neshta body ---------------------------------------

function Invoke-KnownLocationCheck {
    # The two directory parameters exist so the tests can point this at a
    # scratch folder; a normal run uses the real Windows locations.
    param([string]$WindowsDir, [string]$ProgramDataDir)
    $win = if ($WindowsDir) { $WindowsDir } else { Get-WindowsDirectory }
    $programData = if ($ProgramDataDir) { $ProgramDataDir } elseif ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }
    $folders = @(
        (Join-VHPath $programData 'Synaptics'),
        (Join-VHPath $win 'System32\Synaptics'),
        (Join-VHPath $win 'SysWOW64\Synaptics')
    )
    foreach ($folder in $folders) {
        if (-not (Test-VHPath $folder -Container)) { continue }
        # A genuine Synaptics driver may own a folder of the same name, so the
        # folder is only treated as the worm's when a file in it proves it.
        $proof = $null
        foreach ($f in @(Get-ChildItem -LiteralPath $folder -Recurse -Force -File -ErrorAction SilentlyContinue)) {
            if ($script:RunnableExtensions -notcontains $f.Extension.ToLowerInvariant()) { continue }
            $v = Get-CachedVerdict $f.FullName
            if ($v.Verdict -like 'Xred*' -and $v.Verdict -ne 'XredDecoy' -and $v.Verdict -ne 'XredSuspect') { $proof = $f.FullName; break }
            if ($v.Verdict -eq 'AntivirusBlocked') {
                $script:AvBlocked++
                Add-Finding -Severity BLOCKER -Category 'Blocked by antivirus' -Item $f.FullName -Detail 'file in a folder the Xred worm uses could not be read'
            }
        }
        if ($proof) {
            Add-Finding -Severity MALWARE -Category 'Xred install folder' -Item $folder -Detail "contains the worm ($proof)"
            Move-FolderToQuarantine -LiteralPath $folder -Reason 'Xred install folder'
        }
        else { Write-VHLog "Folder '$folder' exists but holds no Xred file; left alone (a genuine Synaptics driver can use this name)." -Level INFO }
    }

    $neshta = Join-VHPath $win 'svchost.com'
    if (Test-VHPath $neshta -Leaf) {
        $v = Get-CachedVerdict $neshta
        if ($v.Verdict -like 'Neshta*') {
            Add-Finding -Severity MALWARE -Category 'Neshta virus' -Item $neshta -Detail 'the Neshta virus body; it hooks every .exe you start'
            $null = Move-ToQuarantine -LiteralPath $neshta -Reason 'Neshta virus body'
        }
        else { Add-Finding -Severity REVIEW -Category 'Unexpected file' -Item $neshta -Detail "Windows has no file called svchost.com ($($v.Verdict))" }
    }
}

# --- Autostart entries ------------------------------------------------------

function Invoke-RunKeyCheck {
    $keys = New-Object System.Collections.Generic.List[string]
    foreach ($k in @(
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')) { $keys.Add($k) }
    $users = @(Get-UserHiveRoot)
    foreach ($root in $users) {
        $keys.Add("$root\Software\Microsoft\Windows\CurrentVersion\Run")
        $keys.Add("$root\Software\Microsoft\Windows\CurrentVersion\RunOnce")
        $keys.Add("$root\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run")
    }
    foreach ($key in $keys) {
        foreach ($name in (Get-RegValueName $key)) {
            $data = [string](Get-RegValue $key $name)
            if ([string]::IsNullOrWhiteSpace($data)) { continue }
            $a = Get-AutostartAssessment $data
            $item = "$key -> $name = $data"
            if ($a.Level -eq 'Malware') {
                Add-Finding -Severity MALWARE -Category 'Startup entry' -Item $item -Detail ($a.Reasons -join '; ')
                $null = Remove-RegValueTracked $key $name
            }
            elseif ($name -eq $script:XredRunValue -and $a.Level -eq 'Dead') {
                Add-Finding -Severity MALWARE -Category 'Startup entry' -Item $item -Detail 'leftover entry created by the Xred worm'
                $null = Remove-RegValueTracked $key $name
            }
            elseif ($a.Level -eq 'Suspicious') { Add-Finding -Severity REVIEW -Category 'Startup entry' -Item $item -Detail ($a.Reasons -join '; ') }
            elseif ($a.Level -eq 'Dead') { Write-VHLog "Dead startup entry (its program is gone): $item" -Level INFO }
        }
    }
    foreach ($root in $users) {
        # Windows keeps a notification record per Run entry; drop the worm's.
        $notify = "$root\Software\Microsoft\Windows\CurrentVersion\RunNotification"
        if ((Get-RegValueName $notify) -contains $script:XredRunNotifyValue) {
            Add-Finding -Severity MALWARE -Category 'Startup entry' -Item "$notify -> $($script:XredRunNotifyValue)" -Detail 'leftover record for the Xred worm''s startup entry'
            $null = Remove-RegValueTracked $notify $script:XredRunNotifyValue
        }
        # The old "Load" / "Run" values most cleaners forget.
        $windowsKey = "$root\Software\Microsoft\Windows NT\CurrentVersion\Windows"
        foreach ($name in @('Load', 'Run')) {
            $data = [string](Get-RegValue $windowsKey $name)
            if ([string]::IsNullOrWhiteSpace($data)) { continue }
            $a = Get-AutostartAssessment $data
            $item = "$windowsKey -> $name = $data"
            if ($a.Level -eq 'Malware') {
                Add-Finding -Severity MALWARE -Category 'Startup entry' -Item $item -Detail ($a.Reasons -join '; ')
                $null = Remove-RegValueTracked $windowsKey $name
            }
            else { Add-Finding -Severity REVIEW -Category 'Startup entry' -Item $item -Detail 'this old-style startup value is rarely used by legitimate software' }
        }
    }
}

function Invoke-StartupFolderCheck {
    $dirs = New-Object System.Collections.Generic.List[string]
    try { $dirs.Add([Environment]::GetFolderPath('CommonStartup')) } catch { $null = $_ }
    foreach ($userDir in @(Get-UserProfileDirectory)) {
        $dirs.Add((Join-VHPath $userDir 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'))
    }
    foreach ($dir in $dirs) {
        if (-not $dir -or -not (Test-VHPath $dir -Container)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -Force -File -ErrorAction SilentlyContinue)) {
            if ($f.Name -ieq 'desktop.ini') { continue }
            $ext = $f.Extension.ToLowerInvariant()
            $cmd = '"' + $f.FullName + '"'
            if ($ext -eq '.lnk') {
                $resolved = Resolve-Shortcut $f.FullName
                if (-not $resolved) { continue }
                $cmd = $resolved
            }
            $a = Get-AutostartAssessment $cmd
            $item = "$($f.FullName) -> $cmd"
            if ($a.Level -eq 'Malware') {
                Add-Finding -Severity MALWARE -Category 'Startup folder item' -Item $item -Detail ($a.Reasons -join '; ')
                $null = Move-ToQuarantine -LiteralPath $f.FullName -Reason 'startup item that launches malware'
            }
            elseif ($a.Level -eq 'Suspicious') { Add-Finding -Severity REVIEW -Category 'Startup folder item' -Item $item -Detail ($a.Reasons -join '; ') }
            elseif ($script:ScriptExtensions -contains $ext) { Add-Finding -Severity REVIEW -Category 'Startup folder item' -Item $f.FullName -Detail 'a script that runs at every sign-in' }
        }
    }
}

function Invoke-ScheduledTaskCheck {
    if (-not $script:OnWindows) { return }
    $tasks = $null
    try { $tasks = @(Get-ScheduledTask -ErrorAction Stop) }
    catch { Write-VHLog 'Scheduled tasks could not be listed on this system.' -Level INFO; return }
    foreach ($t in $tasks) {
        foreach ($action in @($t.Actions)) {
            if (-not $action -or -not $action.PSObject.Properties['Execute'] -or -not $action.Execute) { continue }
            $exe = [string]$action.Execute
            if ($exe -match '\s' -and $exe -notmatch '^"') { $exe = '"' + $exe + '"' }
            $cmd = ("{0} {1}" -f $exe, $action.Arguments).Trim()
            $a = Get-AutostartAssessment $cmd
            $full = "$($t.TaskPath)$($t.TaskName)"
            if ($a.Level -eq 'Malware') {
                Add-Finding -Severity MALWARE -Category 'Scheduled task' -Item "$full -> $cmd" -Detail ($a.Reasons -join '; ')
                if (-not (Test-FixMode)) { Write-VHLog "Would delete scheduled task $full" -Level WOULD }
                else {
                    try {
                        $null = New-Item -ItemType Directory -Path $script:Session.RegistryDir -Force
                        $xmlFile = Join-VHPath $script:Session.RegistryDir ('task_{0}.xml' -f ($t.TaskName -replace '[^\w.-]', '_'))
                        Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop | Set-Content -LiteralPath $xmlFile -Encoding Unicode
                        $null = Add-ManifestEntry @{ Type = 'Note'; Note = "Deleted scheduled task $full; its definition is saved in $xmlFile (re-create with: schtasks /create /xml)" }
                        Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false -ErrorAction Stop
                        Write-VHLog "Deleted scheduled task $full" -Level FIXED
                    }
                    catch { Write-VHLog "Could not delete scheduled task ${full}: $($_.Exception.Message)" -Level ERROR }
                }
                break
            }
            elseif ($a.Level -eq 'Suspicious') {
                Add-Finding -Severity REVIEW -Category 'Scheduled task' -Item "$full -> $cmd" -Detail ($a.Reasons -join '; ')
                break
            }
        }
    }
}

function Invoke-ServiceCheck {
    if (-not $script:OnWindows) { return }
    $services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)
    foreach ($s in $services) {
        if ([string]::IsNullOrWhiteSpace($s.PathName)) { continue }
        $a = Get-AutostartAssessment $s.PathName
        $item = "$($s.Name) -> $($s.PathName)"
        if ($a.Level -eq 'Malware') {
            Add-Finding -Severity MALWARE -Category 'Service' -Item $item -Detail ($a.Reasons -join '; ')
            if (-not (Test-FixMode)) { Write-VHLog "Would stop and delete service $($s.Name)" -Level WOULD; continue }
            Backup-RegKey "HKLM\SYSTEM\CurrentControlSet\Services\$($s.Name)"
            try { Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue } catch { $null = $_ }
            $out = & sc.exe delete $s.Name 2>&1
            if ($LASTEXITCODE -eq 0) { Write-VHLog "Deleted service $($s.Name)" -Level FIXED }
            else { Write-VHLog "Could not delete service $($s.Name): $out" -Level ERROR }
        }
        elseif ($a.Level -eq 'Suspicious') { Add-Finding -Severity REVIEW -Category 'Service' -Item $item -Detail ($a.Reasons -join '; ') }
    }
}

function Invoke-WmiPersistenceCheck {
    if (-not $script:OnWindows) { return }
    $ns = 'root/subscription'
    $consumers = @()
    foreach ($class in @('CommandLineEventConsumer', 'ActiveScriptEventConsumer')) {
        try { $consumers += @(Get-CimInstance -Namespace $ns -ClassName $class -ErrorAction Stop) } catch { $null = $_ }
    }
    if ($consumers.Count -eq 0) { return }
    $bindings = @(Get-CimInstance -Namespace $ns -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue)
    foreach ($c in $consumers) {
        $cmd = ''
        if ($c.CimClass.CimClassName -eq 'CommandLineEventConsumer') { $cmd = ("{0} {1}" -f $c.ExecutablePath, $c.CommandLineTemplate).Trim() }
        else { $cmd = ("{0} {1}" -f $c.ScriptFileName, $c.ScriptText).Trim() }
        $a = Get-AutostartAssessment $cmd
        $short = if ($cmd.Length -gt 200) { $cmd.Substring(0, 200) + '...' } else { $cmd }
        if ($a.Level -eq 'Malware') {
            Add-Finding -Severity MALWARE -Category 'WMI event consumer' -Item "$($c.Name) -> $short" -Detail ($a.Reasons -join '; ')
            if (-not (Test-FixMode)) { Write-VHLog "Would remove WMI consumer '$($c.Name)' and its bindings" -Level WOULD; continue }
            foreach ($b in $bindings) {
                $bound = $null
                try { $bound = $b.Consumer.Name } catch { $bound = $null }
                if ($bound -ne $c.Name) { continue }
                try {
                    Remove-CimInstance -InputObject $b -ErrorAction Stop
                    if ($b.Filter) { Remove-CimInstance -InputObject $b.Filter -ErrorAction SilentlyContinue }
                }
                catch { Write-VHLog "Could not remove a WMI binding for '$($c.Name)': $($_.Exception.Message)" -Level ERROR }
            }
            try { Remove-CimInstance -InputObject $c -ErrorAction Stop; Write-VHLog "Removed WMI consumer '$($c.Name)'" -Level FIXED }
            catch { Write-VHLog "Could not remove WMI consumer '$($c.Name)': $($_.Exception.Message)" -Level ERROR }
        }
        elseif ($a.Level -eq 'Suspicious') { Add-Finding -Severity REVIEW -Category 'WMI event consumer' -Item "$($c.Name) -> $short" -Detail ($a.Reasons -join '; ') }
        else { Write-VHLog "WMI event consumer present (normal for some management software): $($c.Name)" -Level INFO }
    }
}

function Get-WorstAssessment {
    # Rates a comma-separated list of programs (Winlogon values) by its worst part.
    param([string]$Value)
    $worst = @{ Level = 'Ok'; Reasons = @() }
    $rank = @{ Ok = 0; Dead = 1; Suspicious = 2; Malware = 3 }
    foreach ($part in ($Value -split ',')) {
        if ([string]::IsNullOrWhiteSpace($part)) { continue }
        $a = Get-AutostartAssessment $part.Trim()
        if ($rank[$a.Level] -gt $rank[$worst.Level]) { $worst = $a }
    }
    return $worst
}

function Invoke-WinlogonCheck {
    $win = Get-WindowsDirectory
    $key = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'

    $shell = [string](Get-RegValue $key 'Shell')
    if (-not [string]::IsNullOrWhiteSpace($shell) -and $shell.Trim() -ine 'explorer.exe') {
        $a = Get-WorstAssessment $shell
        if ($a.Level -eq 'Malware' -or $a.Level -eq 'Dead') {
            Add-Finding -Severity MALWARE -Category 'Windows shell replaced' -Item "$key -> Shell = $shell" -Detail ($a.Reasons -join '; ')
            $null = Set-RegValueTracked $key 'Shell' 'explorer.exe'
        }
        else { Add-Finding -Severity REVIEW -Category 'Windows shell is not the default' -Item "$key -> Shell = $shell" -Detail 'the default is explorer.exe' }
    }

    $userinit = [string](Get-RegValue $key 'Userinit')
    if (-not [string]::IsNullOrWhiteSpace($userinit)) {
        $default = "$win\system32\userinit.exe"
        $normal = (Expand-EnvironmentText $userinit).Trim().TrimEnd(',').Trim()
        if ($normal -ine $default -and $normal -ine 'userinit.exe') {
            $a = Get-WorstAssessment $userinit
            if ($a.Level -eq 'Malware' -or $a.Level -eq 'Dead') {
                Add-Finding -Severity MALWARE -Category 'Sign-in program list changed' -Item "$key -> Userinit = $userinit" -Detail ($a.Reasons -join '; ')
                $null = Set-RegValueTracked $key 'Userinit' "$default,"
            }
            else { Add-Finding -Severity REVIEW -Category 'Sign-in program list changed' -Item "$key -> Userinit = $userinit" -Detail "the default is $default," }
        }
    }

    foreach ($root in @(Get-UserHiveRoot)) {
        $userKey = "$root\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
        $userShell = [string](Get-RegValue $userKey 'Shell')
        if ([string]::IsNullOrWhiteSpace($userShell)) { continue }
        $a = Get-WorstAssessment $userShell
        if ($a.Level -eq 'Malware' -or $a.Level -eq 'Dead') {
            Add-Finding -Severity MALWARE -Category 'Windows shell replaced' -Item "$userKey -> Shell = $userShell" -Detail ($a.Reasons -join '; ')
            $null = Remove-RegValueTracked $userKey 'Shell'
        }
        else { Add-Finding -Severity REVIEW -Category 'Windows shell is not the default' -Item "$userKey -> Shell = $userShell" -Detail 'a per-user shell replacement' }
    }

    foreach ($k in @('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
        $dlls = [string](Get-RegValue $k 'AppInit_DLLs')
        if ([string]::IsNullOrWhiteSpace($dlls)) { continue }
        $load = Get-RegValue $k 'LoadAppInit_DLLs'
        $enabled = $false
        try { $enabled = ([int]$load -ne 0) } catch { $enabled = $false }
        if (-not $enabled) { continue }
        $a = Get-WorstAssessment ($dlls -replace '\s+', ',')
        if ($a.Level -eq 'Malware') {
            Add-Finding -Severity MALWARE -Category 'DLL injected into every program (AppInit_DLLs)' -Item "$k -> AppInit_DLLs = $dlls" -Detail ($a.Reasons -join '; ')
            $null = Set-RegValueTracked $k 'AppInit_DLLs' ''
        }
        else { Add-Finding -Severity REVIEW -Category 'DLL injected into every program (AppInit_DLLs)' -Item "$k -> AppInit_DLLs = $dlls" -Detail 'loaded into most programs at start; rarely legitimate today' }
    }
}

# --- Things that stop programs from starting ---------------------------------

function Invoke-AssociationCheck {
    $classes = 'HKLM\SOFTWARE\Classes'
    $expected = @(
        @{ Ext = '.exe'; ProgId = 'exefile'; Command = '"%1" %*' },
        @{ Ext = '.com'; ProgId = 'comfile'; Command = '"%1" %*' },
        @{ Ext = '.bat'; ProgId = 'batfile'; Command = '"%1" %*' },
        @{ Ext = '.cmd'; ProgId = 'cmdfile'; Command = '"%1" %*' }
    )
    foreach ($e in $expected) {
        $extKey = "$classes\$($e.Ext)"
        $progId = [string](Get-RegValue $extKey '')
        if ($progId -ine $e.ProgId) {
            Add-Finding -Severity BLOCKER -Category 'File type association broken' -Item "$extKey = '$progId'" -Detail "$($e.Ext) files must be type '$($e.ProgId)'; until this is fixed they will not start normally"
            $null = Set-RegValueTracked $extKey '' $e.ProgId
        }
        $cmdKey = "$classes\$($e.ProgId)\shell\open\command"
        $cmd = [string](Get-RegValue $cmdKey '')
        if ($cmd.Trim() -ne $e.Command) {
            $why = "every $($e.Ext) file is started through this command; the Windows default is $($e.Command)"
            if ($cmd -match '(?i)svchost\.com') { $why = "the Neshta virus routes every $($e.Ext) file through svchost.com; if that file has been removed, no program will start. Default: $($e.Command)" }
            Add-Finding -Severity BLOCKER -Category 'Program start command hijacked' -Item "$cmdKey = '$cmd'" -Detail $why
            $null = Set-RegValueTracked $cmdKey '' $e.Command
        }
        if ($e.Ext -eq '.exe') {
            $isolated = Get-RegValue $cmdKey 'IsolatedCommand'
            if ($null -ne $isolated -and ([string]$isolated).Trim() -ne $e.Command) {
                Add-Finding -Severity BLOCKER -Category 'Program start command hijacked' -Item "$cmdKey -> IsolatedCommand = '$isolated'" -Detail "the Windows default is $($e.Command)"
                $null = Set-RegValueTracked $cmdKey 'IsolatedCommand' $e.Command
            }
            $runasKey = "$classes\exefile\shell\runas\command"
            $runas = Get-RegValue $runasKey ''
            if ($null -ne $runas -and ([string]$runas).Trim() -ne $e.Command) {
                Add-Finding -Severity BLOCKER -Category 'Program start command hijacked' -Item "$runasKey = '$runas'" -Detail "used by 'Run as administrator'; the Windows default is $($e.Command)"
                $null = Set-RegValueTracked $runasKey '' $e.Command
            }
        }
    }

    foreach ($root in @(Get-UserHiveRoot)) {
        $userClasses = "$root\Software\Classes"
        foreach ($e in $expected) {
            # Per-user overrides win over the system-wide setting, so a wrong
            # one here breaks program starts for that user only.
            $extKey = "$userClasses\$($e.Ext)"
            if (Test-RegKey $extKey) {
                $progId = [string](Get-RegValue $extKey '')
                if ($progId -and $progId -ine $e.ProgId) {
                    Add-Finding -Severity BLOCKER -Category 'File type association broken' -Item "$extKey = '$progId'" -Detail "per-user override of $($e.Ext); Windows does not create this key"
                    $null = Remove-RegKeyTracked $extKey
                }
            }
            $cmdKey = "$userClasses\$($e.ProgId)\shell\open\command"
            if (Test-RegKey $cmdKey) {
                $cmd = [string](Get-RegValue $cmdKey '')
                if ($cmd -and $cmd.Trim() -ne $e.Command) {
                    Add-Finding -Severity BLOCKER -Category 'Program start command hijacked' -Item "$cmdKey = '$cmd'" -Detail "per-user override of how $($e.Ext) files start; Windows does not create this key"
                    $null = Remove-RegKeyTracked "$userClasses\$($e.ProgId)"
                }
            }
            $choiceKey = "$root\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\$($e.Ext)\UserChoice"
            if (Test-RegKey $choiceKey) {
                $chosen = [string](Get-RegValue $choiceKey 'ProgId')
                if ($chosen -ine $e.ProgId) {
                    Add-Finding -Severity BLOCKER -Category 'File type association broken' -Item "$choiceKey -> ProgId = '$chosen'" -Detail "$($e.Ext) files have been told to open with another program"
                    $null = Remove-RegKeyTracked $choiceKey
                }
            }
        }
    }
}

function Invoke-IfeoCheck {
    $bases = @(
        'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
        'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    )
    foreach ($base in $bases) {
        foreach ($sub in (Get-RegSubKeyName $base)) {
            $key = "$base\$sub"
            $dbg = [string](Get-RegValue $key 'Debugger')
            if ([string]::IsNullOrWhiteSpace($dbg)) { continue }
            $exe = Get-ExeFromCommand $dbg
            $resolved = Resolve-ProgramPath $exe
            $leaf = ''
            if ($exe) { $leaf = (($exe -split '[\\/]')[-1]).ToLowerInvariant() }
            $item = "$sub -> Debugger = $dbg"
            $a = Get-AutostartAssessment $dbg
            if ($a.Level -eq 'Malware') {
                Add-Finding -Severity MALWARE -Category 'Program start hijacked (IFEO)' -Item $item -Detail ($a.Reasons -join '; ')
                $null = Remove-RegValueTracked $key 'Debugger'
            }
            elseif (-not $resolved -or -not (Test-VHPath $resolved -Leaf)) {
                Add-Finding -Severity BLOCKER -Category 'Program blocked from starting (IFEO)' -Item $item -Detail "'$sub' is redirected to a program that does not exist, so it can never start"
                $null = Remove-RegValueTracked $key 'Debugger'
            }
            elseif ($script:KnownDebuggers -contains $leaf) {
                Write-VHLog "IFEO debugger (a known developer / system tool): $item" -Level INFO
            }
            else { Add-Finding -Severity REVIEW -Category 'Program start redirected (IFEO)' -Item $item -Detail "whenever '$sub' is started, this other program runs instead" }
        }
    }
}

function Invoke-PolicyLockCheck {
    $explorer = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    $specs = @(
        @{ Key = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DisableTaskMgr'; What = 'Task Manager is disabled'; List = '' },
        @{ Key = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DisableRegistryTools'; What = 'Registry Editor is disabled'; List = '' },
        @{ Key = 'Software\Policies\Microsoft\Windows\System'; Name = 'DisableCMD'; What = 'Command Prompt is disabled'; List = '' },
        @{ Key = $explorer; Name = 'NoRun'; What = 'the Run dialog is disabled'; List = '' },
        @{ Key = $explorer; Name = 'NoFolderOptions'; What = 'Folder Options are hidden'; List = '' },
        @{ Key = $explorer; Name = 'DisallowRun'; What = 'these programs are blocked from starting'; List = 'DisallowRun' },
        @{ Key = $explorer; Name = 'RestrictRun'; What = 'ONLY these programs are allowed to start'; List = 'RestrictRun' }
    )
    $domain = Test-DomainJoined
    $roots = @('HKLM') + @(Get-UserHiveRoot)
    foreach ($root in $roots) {
        foreach ($s in $specs) {
            $key = "$root\$($s.Key)"
            $raw = Get-RegValue $key $s.Name
            if ($null -eq $raw) { continue }
            $on = $false
            try { $on = ([int]$raw -ne 0) } catch { $on = $false }
            if (-not $on) { continue }
            $detail = $s.What
            if ($s.List) {
                $listKey = "$key\$($s.List)"
                $entries = @()
                foreach ($n in (Get-RegValueName $listKey)) { $entries += [string](Get-RegValue $listKey $n) }
                $detail = "$($s.What): $($entries -join ', ')"
            }
            Add-Finding -Severity BLOCKER -Category 'Policy lock' -Item "$key -> $($s.Name) = $raw" -Detail $detail
            if ($domain) { Write-VHLog 'This PC is joined to a domain, so the policy may be intentional; left alone.' -Level INFO }
            else { $null = Remove-RegValueTracked $key $s.Name }
        }
    }

    # Software Restriction Policies: path rules set to "Disallowed".
    $srp = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers'
    $paths = "$srp\0\Paths"
    $shown = 0
    foreach ($guid in (Get-RegSubKeyName $paths)) {
        $rule = [string](Get-RegValue "$paths\$guid" 'ItemData')
        if ([string]::IsNullOrWhiteSpace($rule)) { continue }
        if ($shown -lt 40) { Add-Finding -Severity REVIEW -Category 'Software restriction rule blocks a path' -Item $rule -Detail "programs matching this path are not allowed to run ($paths\$guid)" }
        $shown++
    }
    if ($shown -gt 40) { Write-VHLog "... and $($shown - 40) more software restriction rules." -Level INFO }
}

# --- Security settings ------------------------------------------------------

function Invoke-DefenderSettingCheck {
    $policy = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender'
    $checks = @(
        @{ Key = $policy; Name = 'DisableAntiSpyware'; What = 'Microsoft Defender is switched off by policy' },
        @{ Key = "$policy\Real-Time Protection"; Name = 'DisableRealtimeMonitoring'; What = 'Defender real-time protection is switched off by policy' },
        @{ Key = "$policy\Real-Time Protection"; Name = 'DisableBehaviorMonitoring'; What = 'Defender behavior monitoring is switched off by policy' },
        @{ Key = "$policy\Real-Time Protection"; Name = 'DisableOnAccessProtection'; What = 'Defender on-access protection is switched off by policy' },
        @{ Key = "$policy\Real-Time Protection"; Name = 'DisableScanOnRealtimeEnable'; What = 'Defender process scanning is switched off by policy' }
    )
    foreach ($c in $checks) {
        $raw = Get-RegValue $c.Key $c.Name
        $on = $false
        try { $on = ($null -ne $raw -and [int]$raw -ne 0) } catch { $on = $false }
        if ($on) { Add-Finding -Severity REVIEW -Category 'Antivirus setting' -Item "$($c.Key) -> $($c.Name) = $raw" -Detail "$($c.What). If you did not do this yourself, delete the value" }
    }

    $exclusions = 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions'
    foreach ($kind in @('Paths', 'Extensions', 'Processes')) {
        foreach ($entry in (Get-RegValueName "$exclusions\$kind")) {
            if ([string]::IsNullOrWhiteSpace($entry)) { continue }
            $broad = $false
            $e = $entry.ToLowerInvariant().TrimEnd('\')
            if ($kind -eq 'Paths') {
                $broad = ($e -match '^[a-z]:$' -or $e -match '^[a-z]:\\(users|programdata|windows|windows\\temp)$' -or
                          $e -match '\\appdata(\\local|\\roaming|\\local\\temp)?$' -or $e -match '\\(temp|downloads|desktop)$')
            }
            elseif ($kind -eq 'Extensions') { $broad = (@('exe', '.exe', 'dll', '.dll', 'scr', '.scr', 'bat', '.bat', 'cmd', '.cmd', 'ps1', '.ps1', 'vbs', '.vbs', 'js', '.js') -contains $e) }
            else { $broad = ($e -match '(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|svchost|explorer)(\.exe)?$') }
            if ($broad) { Add-Finding -Severity REVIEW -Category 'Antivirus exclusion' -Item "$kind`: $entry" -Detail 'a very broad Defender exclusion; malware adds these to hide. Remove it unless you added it' }
            else { Write-VHLog "Defender exclusion ($kind): $entry" -Level INFO }
        }
    }
}

function Invoke-DefenderHistoryCheck {
    # Lists program files Microsoft Defender has removed or blocked: a common,
    # easily missed reason a program "just stopped opening".
    if (-not $script:OnWindows) { return }
    if (-not (Get-Command -Name Get-MpThreatDetection -ErrorAction SilentlyContinue)) {
        Write-VHLog 'Microsoft Defender history is not available on this system.' -Level INFO
        return
    }
    $names = @{}
    try { foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $names[[string]$t.ThreatID] = [string]$t.ThreatName } } catch { $null = $_ }
    $seen = @{}
    try {
        foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop)) {
            $threat = $names[[string]$d.ThreatID]
            if (-not $threat) { $threat = "threat $($d.ThreatID)" }
            foreach ($res in @($d.Resources)) {
                if ([string]$res -notmatch '^file:_(.+)$') { continue }
                $file = $Matches[1]
                $ext = Get-VHExtension $file
                if ((@('.exe', '.xlsm', '.dll', '.com', '.scr') -notcontains $ext)) { continue }
                $id = $file.ToLowerInvariant()
                if (-not $seen.ContainsKey($id)) { $seen[$id] = $threat }
            }
        }
    }
    catch { Write-VHLog "Defender history could not be read: $($_.Exception.Message)" -Level INFO; return }

    $missing = @($seen.Keys | Where-Object { -not (Test-VHPath $_) } | Sort-Object)
    if ($missing.Count -eq 0) { return }
    Add-Finding -Severity BLOCKER -Category 'Removed by Microsoft Defender' -Item "$($missing.Count) program file(s)" -Detail 'Defender detected these and they are no longer on disk (list follows). Infected-by-Xred programs can be recovered: restore them from Windows Security > Protection history, then run this tool with -Fix'
    $shown = 0
    foreach ($m in $missing) {
        if ($shown -ge 60) { Write-VHLog "... and $($missing.Count - 60) more (see Protection history)." -Level INFO; break }
        Write-VHLog "    $m   [$($seen[$m])]" -Level INFO
        $shown++
    }
}

function Invoke-HostsCheck {
    param([string]$HostsPath)
    if (-not $HostsPath) { $HostsPath = Join-VHPath (Get-WindowsDirectory) 'System32\drivers\etc\hosts' }
    if (-not (Test-VHPath $HostsPath -Leaf)) { return }
    $lines = [System.IO.File]::ReadAllLines($HostsPath)
    $keep = New-Object System.Collections.Generic.List[string]
    $bad = 0
    foreach ($line in $lines) {
        if (Test-HostsLineIsMalicious $line) {
            $bad++
            Add-Finding -Severity WEAKENED -Category 'hosts file blocks a security site' -Item $line.Trim() -Detail 'stops antivirus or Windows Update from reaching its servers'
        }
        else { $keep.Add($line) }
    }
    if ($bad -eq 0) { return }
    if (-not (Test-FixMode)) { Write-VHLog "Would remove $bad line(s) from $HostsPath (after saving a copy)." -Level WOULD; return }
    try {
        $backup = Join-VHPath $script:Session.Dir 'hosts.backup'
        Copy-Item -LiteralPath $HostsPath -Destination $backup -Force -ErrorAction Stop
        $null = Add-ManifestEntry @{ Type = 'FileBackup'; OriginalPath = $HostsPath; Stored = 'hosts.backup' }
        [System.IO.File]::WriteAllLines($HostsPath, $keep.ToArray(), (New-Object System.Text.UTF8Encoding($false)))
        Write-VHLog "Removed $bad blocking line(s) from the hosts file." -Level FIXED
    }
    catch { Write-VHLog "Could not rewrite the hosts file: $($_.Exception.Message)" -Level ERROR }
}

function Invoke-ProxyCheck {
    foreach ($root in @(Get-UserHiveRoot)) {
        $key = "$root\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        $enabled = $false
        try { $enabled = ([int](Get-RegValue $key 'ProxyEnable') -ne 0) } catch { $enabled = $false }
        $server = [string](Get-RegValue $key 'ProxyServer')
        if ($enabled -and $server) {
            $detail = 'all web traffic for this user is sent through this proxy'
            if ($server -match '(?i)(127\.0\.0\.1|localhost|\[::1\])') { $detail = 'web traffic is routed through a program on this PC; malware does this to read or change what you browse' }
            Add-Finding -Severity REVIEW -Category 'Proxy setting' -Item "$key -> ProxyServer = $server" -Detail $detail
        }
        $pac = [string](Get-RegValue $key 'AutoConfigURL')
        if ($pac) { Add-Finding -Severity REVIEW -Category 'Proxy setting' -Item "$key -> AutoConfigURL = $pac" -Detail 'a script decides where this user''s web traffic goes' }
    }
}

function Invoke-OfficeCheck {
    $versions = @('11.0', '12.0', '14.0', '15.0', '16.0')
    $apps = @('Excel', 'Word', 'PowerPoint')
    foreach ($root in @(Get-UserHiveRoot)) {
        foreach ($ver in $versions) {
            foreach ($app in $apps) {
                $key = "$root\Software\Microsoft\Office\$ver\$app\Security"
                $vbom = Get-RegValue $key 'AccessVBOM'
                $isOne = $false
                try { $isOne = ($null -ne $vbom -and [int]$vbom -eq 1) } catch { $isOne = $false }
                if ($isOne) {
                    Add-Finding -Severity WEAKENED -Category 'Office macro security lowered' -Item "$key -> AccessVBOM = 1" -Detail 'lets code rewrite the macros inside your documents (how Xred infects workbooks)'
                    $null = Set-RegValueTracked $key 'AccessVBOM' 0 'DWord'
                }
                $warn = Get-RegValue $key 'VBAWarnings'
                $isOne = $false
                try { $isOne = ($null -ne $warn -and [int]$warn -eq 1) } catch { $isOne = $false }
                if ($isOne) {
                    Add-Finding -Severity WEAKENED -Category 'Office macro security lowered' -Item "$key -> VBAWarnings = 1" -Detail 'every macro runs without asking; resetting to "disable with notification" (2)'
                    $null = Set-RegValueTracked $key 'VBAWarnings' 2 'DWord'
                }
            }
        }
    }
    foreach ($userDir in @(Get-UserProfileDirectory)) {
        $xlstart = Join-VHPath $userDir 'AppData\Roaming\Microsoft\Excel\XLSTART'
        if (-not (Test-VHPath $xlstart -Container)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $xlstart -Force -File -ErrorAction SilentlyContinue)) {
            $ext = $f.Extension.ToLowerInvariant()
            if (($script:RunnableExtensions -contains $ext) -or ($script:ScriptExtensions -contains $ext)) {
                Add-Finding -Severity REVIEW -Category 'Program in Excel''s startup folder' -Item $f.FullName -Detail 'XLSTART should only hold workbooks and add-ins'
            }
            else { Write-VHLog "Excel opens this at every start (XLSTART): $($f.FullName)" -Level INFO }
        }
    }
}

# --- Removable drives -------------------------------------------------------

function Invoke-RemovableDriveCheck {
    param([string[]]$Roots)
    foreach ($root in $Roots) {
        if (-not $root -or -not (Test-VHPath $root -Container)) { continue }
        Write-VHLog "Checking drive root $root" -Level INFO

        $inf = Join-VHPath $root 'autorun.inf'
        if (Test-VHPath $inf -Leaf) {
            $text = ''
            try { $text = [System.IO.File]::ReadAllText($inf) } catch { $text = '' }
            $reason = $null
            foreach ($m in [regex]::Matches($text, '(?im)^\s*(?:open|shellexecute|shell\\[^=\r\n]*\\command)\s*=\s*(.+?)\s*$')) {
                $exe = Get-ExeFromCommand $m.Groups[1].Value
                if (-not $exe) { continue }
                $leaf = ($exe -split '[\\/]')[-1]
                if ($leaf -ieq 'Synaptics.exe') { $reason = 'starts Synaptics.exe - the Xred worm''s USB launcher'; break }
                $target = $exe
                if ($exe -notmatch '^(?:[A-Za-z]:\\|\\\\)') { $target = Join-VHPath $root $exe }
                if (Test-VHPath $target -Leaf) {
                    $v = Get-CachedVerdict $target
                    if (Test-MalwareVerdict $v.Verdict) { $reason = "starts $leaf, which is $($v.Verdict)"; break }
                }
            }
            if ($reason) {
                Add-Finding -Severity MALWARE -Category 'USB autorun launcher' -Item $inf -Detail $reason
                $null = Move-ToQuarantine -LiteralPath $inf -Reason 'autorun.inf that launches malware'
            }
            else { Write-VHLog "autorun.inf present and left alone (it does not start anything known to be malware): $inf" -Level INFO }
        }

        $rootItems = @(Get-ChildItem -LiteralPath $root -Force -ErrorAction SilentlyContinue)
        foreach ($f in $rootItems) {
            if ($f.PSIsContainer) { continue }
            $ext = $f.Extension.ToLowerInvariant()
            $hidden = (($f.Attributes -band [System.IO.FileAttributes]::Hidden) -ne 0)
            if ($ext -eq '.lnk') {
                $cmd = Resolve-Shortcut $f.FullName
                if (-not $cmd) { continue }
                $sibling = Join-VHPath $root $f.BaseName
                $decoy = $false
                if (Test-VHPath $sibling) {
                    $sib = Get-Item -LiteralPath $sibling -Force -ErrorAction SilentlyContinue
                    if ($sib -and (($sib.Attributes -band [System.IO.FileAttributes]::Hidden) -ne 0)) { $decoy = $true }
                }
                $viaHost = ($cmd -match '(?i)(^|\\|")(wscript|cscript|cmd|mshta|powershell|rundll32)(\.exe)?"?\s+\S')
                $a = Get-AutostartAssessment $cmd
                if ($a.Level -eq 'Malware' -or ($viaHost -and $decoy)) {
                    $why = if ($a.Level -eq 'Malware') { $a.Reasons -join '; ' } else { 'pretends to be the hidden item of the same name and runs a script instead' }
                    Add-Finding -Severity MALWARE -Category 'USB shortcut-worm decoy' -Item "$($f.FullName) -> $cmd" -Detail $why
                    if (Move-ToQuarantine -LiteralPath $f.FullName -Reason 'USB shortcut-worm decoy') {
                        if ($decoy) {
                            try {
                                $sib = Get-Item -LiteralPath $sibling -Force
                                $sib.Attributes = $sib.Attributes -band (-bnot ([System.IO.FileAttributes]::Hidden -bor [System.IO.FileAttributes]::System))
                                Write-VHLog "Made visible again: $sibling" -Level FIXED
                            }
                            catch { Write-VHLog "Could not un-hide '$sibling': $($_.Exception.Message)" -Level ERROR }
                        }
                    }
                }
                elseif ($viaHost -or $decoy) {
                    Add-Finding -Severity REVIEW -Category 'Suspicious shortcut on removable drive' -Item "$($f.FullName) -> $cmd" -Detail 'shortcuts in a drive root that run scripts, or sit next to a hidden item of the same name, are how USB worms spread'
                }
            }
            elseif ($hidden -and ($script:ScriptExtensions -contains $ext)) {
                Add-Finding -Severity REVIEW -Category 'Hidden script on removable drive' -Item $f.FullName -Detail 'delete it unless you put it there'
            }
        }
    }
}

# ============================================================================
# -Diagnose: why will this one program not start?
# ============================================================================

function Get-ProgramDiagnosis {
    # Returns a list of plain-language lines about one program file. Lines that
    # start with "PROBLEM" are things that stop it from running.
    param([Parameter(Mandatory = $true)] [string]$LiteralPath)
    $lines = New-Object System.Collections.Generic.List[string]
    if (-not (Test-VHPath $LiteralPath -Leaf)) {
        $lines.Add('PROBLEM: the file does not exist. If it vanished recently, look in your antivirus quarantine / Protection history.')
        $dir = Split-Path -Parent $LiteralPath
        $leaf = Split-Path -Leaf $LiteralPath
        if ($dir -and $leaf) {
            $cache = Join-VHPath $dir ($script:XredCachePrefix + $leaf)
            if (Test-VHPath $cache -Leaf) { $lines.Add("  A hidden original exists next to it: $cache  (run this tool with -Fix to put it back)") }
        }
        return $lines.ToArray()
    }
    $info = New-Object System.IO.FileInfo($LiteralPath)
    $lines.Add("Size: $(Format-Size $info.Length)")
    $v = Get-FileVerdict -LiteralPath $LiteralPath
    switch ($v.Verdict) {
        'Clean'               { $lines.Add('Structure: a valid Windows program.') }
        'XredInfected'        { $lines.Add("PROBLEM: infected by the Xred (Synaptics) worm - $($v.Detail). Antivirus will block it. Run this tool with -Fix to restore the original.") }
        'XredInfectedDamaged' { $lines.Add("PROBLEM: Xred wrapper whose original is unusable - $($v.Detail).") }
        'XredBody'            { $lines.Add('PROBLEM: this file IS the Xred worm, not a program of yours.') }
        'NeshtaInfected'      { $lines.Add('PROBLEM: infected by the Neshta virus. Antivirus will block it; it needs an antivirus disinfection.') }
        'NeshtaBody'          { $lines.Add('PROBLEM: this file IS the Neshta virus.') }
        'RamnitInfected'      { $lines.Add('PROBLEM: infected by the Ramnit virus. Antivirus will block it.') }
        'Truncated'           { $lines.Add("PROBLEM: the file is damaged - $($v.Detail). Reinstall or re-download it.") }
        'NotPE'               { $lines.Add("PROBLEM: this is not a runnable Windows program - $($v.Detail).") }
        'AntivirusBlocked'    { $lines.Add('PROBLEM: your antivirus detects this file and blocks every attempt to open it.') }
        'Unreadable'          { $lines.Add("PROBLEM: the file cannot be opened - $($v.Detail)") }
        default               { $lines.Add("Note: $($v.Verdict) - $($v.Detail)") }
    }
    $twin = Join-VHPath (Split-Path -Parent $LiteralPath) ($script:XredCachePrefix + (Split-Path -Leaf $LiteralPath))
    if (Test-VHPath $twin -Leaf) {
        $proof = Get-WrapperProof -ProgramPath $LiteralPath -TwinPath $twin
        $twinSize = Format-Size (New-Object System.IO.FileInfo($twin)).Length
        if ($proof.Proven) { $lines.Add("PROBLEM: this file $($proof.Text). It is an infected wrapper; the hidden file beside it is your real program. Run this tool with -Fix on this folder.") }
        elseif ($v.Verdict -eq 'XredInfected') { $lines.Add("Note: its hidden original is beside it ($(Split-Path -Leaf $twin), $twinSize).") }
        else { $lines.Add("Note: a hidden file with the same name is beside it ($(Split-Path -Leaf $twin), $twinSize) and this file $($proof.Text). That was not enough to prove this file is a wrapper. If the hidden one is the copy that works, run -Fix -PreferHiddenOriginal on this folder.") }
        $lines.Add("Hidden file SHA-256: $(Get-FileSha256 $twin)")
    }
    if ($v.PE -and $v.PE.IsPE) {
        $arch = switch ($v.PE.Machine) { 0x14C { '32-bit (x86)' } 0x8664 { '64-bit (x64)' } 0xAA64 { 'ARM64' } 0x1C4 { 'ARM (32-bit)' } default { 'unknown CPU type 0x{0:X}' -f $v.PE.Machine } }
        $lines.Add("Built for: $arch")
        if ($script:OnWindows) {
            $osArch = [string]$env:PROCESSOR_ARCHITEW6432
            if (-not $osArch) { $osArch = [string]$env:PROCESSOR_ARCHITECTURE }
            if ($v.PE.Machine -eq 0x8664 -and $osArch -eq 'x86') { $lines.Add('PROBLEM: this is a 64-bit program and this Windows is 32-bit.') }
            if ($v.PE.Machine -eq 0xAA64 -and $osArch -ne 'ARM64') { $lines.Add('PROBLEM: this program is built for ARM64 processors and this PC is not ARM64.') }
        }
        if ($v.PE.IsDll) { $lines.Add('Note: this is a DLL (a library), not something you start directly.') }
    }
    if ($script:OnWindows) {
        $lines.Add("Signature: $(Get-SignatureSummary $LiteralPath)")
        try {
            $zone = Get-Item -LiteralPath $LiteralPath -Stream 'Zone.Identifier' -ErrorAction Stop
            if ($zone) { $lines.Add('Note: marked as downloaded from the internet. Windows SmartScreen may refuse it; right-click > Properties > Unblock.') }
        }
        catch { $null = $_ }
        $leaf = Split-Path -Leaf $LiteralPath
        foreach ($base in @('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
            $dbg = [string](Get-RegValue "$base\$leaf" 'Debugger')
            if ($dbg) { $lines.Add("PROBLEM: Windows is told to start '$dbg' instead of any program named $leaf ($base\$leaf -> Debugger).") }
        }
        foreach ($root in (@('HKLM') + @(Get-UserHiveRoot))) {
            foreach ($list in @('DisallowRun', 'RestrictRun')) {
                $key = "$root\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
                $flag = Get-RegValue $key $list
                $on = $false
                try { $on = ($null -ne $flag -and [int]$flag -ne 0) } catch { $on = $false }
                if (-not $on) { continue }
                $entries = @()
                foreach ($n in (Get-RegValueName "$key\$list")) { $entries += [string](Get-RegValue "$key\$list" $n) }
                $listed = ($entries | Where-Object { $_ -ieq $leaf }).Count -gt 0
                if ($list -eq 'DisallowRun' -and $listed) { $lines.Add("PROBLEM: a policy blocks $leaf from starting ($key\DisallowRun).") }
                if ($list -eq 'RestrictRun' -and -not $listed) { $lines.Add("PROBLEM: a policy allows only listed programs to start and $leaf is not on the list ($key\RestrictRun).") }
            }
        }
    }
    $lines.Add('--- fingerprint (send these lines if this file is not being recognised) ---')
    foreach ($f in @(Get-ProgramFingerprint -LiteralPath $LiteralPath)) { $lines.Add($f) }
    $problems = @($lines | Where-Object { $_ -like 'PROBLEM*' }).Count
    if ($problems -eq 0) {
        $lines.Add('Nothing here stops this program from starting. If it still will not open: check Windows Security > Protection history, try it from a Command Prompt to see the error, and check Event Viewer > Windows Logs > Application for a crash entry (a missing runtime or DLL is the usual cause).')
    }
    return $lines.ToArray()
}

function Invoke-Diagnose {
    param([string[]]$Paths)
    foreach ($p in $Paths) {
        $targets = @()
        if (Test-VHPath $p -Container) {
            $targets = @(Get-ChildItem -LiteralPath $p -Filter '*.exe' -File -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
            if ($targets.Count -eq 0) { Write-VHLog "No .exe files directly inside: $p" -Level INFO }
        }
        else { $targets = @($p) }
        foreach ($t in $targets) {
            Write-VHLog $t -Level HEAD
            foreach ($line in @(Get-ProgramDiagnosis -LiteralPath $t)) {
                if ($line -like 'PROBLEM*') { Write-VHLog $line -Level BLOCKER }
                else { Write-VHLog $line -Level INFO }
            }
        }
    }
}

# ============================================================================
# Run control
# ============================================================================

function Get-ScanRoot {
    # Which folders the file scan walks.
    param([string[]]$Requested, [bool]$QuickScan)
    if ($Requested -and $Requested.Count -gt 0) { return @($Requested) }
    $roots = New-Object System.Collections.Generic.List[string]
    $drives = @()
    try { $drives = @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady }) } catch { $drives = @() }
    if ($QuickScan) {
        $usersRoot = (Get-SystemDriveRoot) + 'Users'
        if (Test-VHPath $usersRoot -Container) { $roots.Add($usersRoot) }
        foreach ($d in $drives) { if ($d.DriveType -eq [System.IO.DriveType]::Removable) { $roots.Add($d.RootDirectory.FullName) } }
    }
    else {
        foreach ($d in $drives) {
            if ($d.DriveType -eq [System.IO.DriveType]::Fixed -or $d.DriveType -eq [System.IO.DriveType]::Removable) { $roots.Add($d.RootDirectory.FullName) }
        }
    }
    return $roots.ToArray()
}

function Get-RemovableRoot {
    $roots = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
            if ($d.IsReady -and $d.DriveType -eq [System.IO.DriveType]::Removable) { $roots.Add($d.RootDirectory.FullName) }
        }
    }
    catch { $null = $_ }
    return $roots.ToArray()
}

function New-RestoreCheckpoint {
    if (-not $script:OnWindows) { return }
    Write-VHLog 'Creating a System Restore point...' -Level INFO
    # Windows silently skips a restore point made within 24 hours of the last
    # one; lift that limit for this single call, then put the setting back.
    $srKey = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    $freq = 'SystemRestorePointCreationFrequency'
    $previous = Get-RegValue $srKey $freq
    $changed = $false
    try {
        $k = Open-RegKeyInternal $srKey $true
        if ($k) {
            try { $k.SetValue($freq, 0, [Microsoft.Win32.RegistryValueKind]::DWord); $changed = $true } finally { $k.Dispose() }
        }
    }
    catch { $changed = $false }
    try {
        Checkpoint-Computer -Description 'Before Virus Hunter repairs' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
        Write-VHLog 'System Restore point created.' -Level OK
    }
    catch { Write-VHLog "No restore point was created (System Restore may be off): $($_.Exception.Message)" -Level INFO }
    finally {
        if ($changed) {
            try {
                $k = Open-RegKeyInternal $srKey $true
                if ($k) {
                    try {
                        if ($null -ne $previous) { $k.SetValue($freq, [int]$previous, [Microsoft.Win32.RegistryValueKind]::DWord) }
                        else { $k.DeleteValue($freq, $false) }
                    }
                    finally { $k.Dispose() }
                }
            }
            catch { $null = $_ }
        }
    }
}

function Write-Summary {
    $s = $script:Stats
    Write-VHLog 'Summary' -Level HEAD
    if ($script:Scan.Programs -gt 0 -or $script:Scan.Folders -gt 0) {
        Write-VHLog ("Scanned {0} folders: {1} programs, {2} macro workbooks, {3} archives." -f $script:Scan.Folders, $script:Scan.Programs, $script:Scan.Workbooks, $script:Scan.Archives) -Level INFO
        if ($script:Scan.ArchiveCarriers -gt 0) { Write-VHLog "$($script:Scan.ArchiveCarriers) archive(s) carry the infection. They are never changed by this tool: extract, repair the folder with -Fix, re-pack, and delete the old archive." -Level INFO }
        if ($script:Scan.ArchivesNoTool -gt 0) { Write-VHLog "$($script:Scan.ArchivesNoTool) .rar / .7z archive(s) were NOT checked: install 7-Zip (or WinRAR) and scan again to check them." -Level INFO }
        if ($script:Scan.ArchivesUnreadable -gt 0) { Write-VHLog "$($script:Scan.ArchivesUnreadable) archive(s) could not be listed (damaged, password-protected or an unsupported format)." -Level INFO }
        if ($script:Scan.DeniedFolders -gt 0) { Write-VHLog "$($script:Scan.DeniedFolders) folder(s) could not be opened (no permission)." -Level INFO }
        if ($script:Scan.Unreadable -gt 0) { Write-VHLog "$($script:Scan.Unreadable) program file(s) could not be opened (in use or no permission)." -Level INFO }
        if ($script:Scan.CloudOnly -gt 0) { Write-VHLog "$($script:Scan.CloudOnly) cloud-only file(s) skipped (not downloaded to this PC)." -Level INFO }
        if ($script:Scan.Legacy -gt 0) { Write-VHLog "$($script:Scan.Legacy) old 16-bit / DOS program(s) skipped (not damaged, just not inspected)." -Level INFO }
    }
    Write-VHLog ("Confirmed malware: {0}   Start blockers: {1}   Weakened settings: {2}   Damaged programs: {3}   To review: {4}   Errors: {5}" -f `
            $s.MALWARE, $s.BLOCKER, $s.WEAKENED, $s.DAMAGED, $s.REVIEW, $s.ERROR) -Level INFO
    if (Test-FixMode) {
        Write-VHLog ("Repaired: {0} program(s) restored from infected wrappers, {1} restored from hidden originals, {2} workbook(s) cleaned." -f `
                $script:Scan.Repaired, $script:Scan.RestoredFromCache, $script:Scan.WorkbooksRepaired) -Level INFO
        if ($script:Session.Entries.Count -gt 0) {
            Write-VHLog "Everything removed is in quarantine. To put it all back:  .\VirusHunter.ps1 -Undo `"$($script:Session.Dir)`"" -Level INFO
        }
        Write-VHLog 'Restart the PC, then run a full antivirus scan.' -Level INFO
    }
    elseif (($s.MALWARE + $s.BLOCKER + $s.WEAKENED) -gt 0) {
        Write-VHLog 'Nothing was changed. Run again with -Fix (as Administrator) to repair what can be repaired.' -Level INFO
    }
    if ($s.DAMAGED -gt 0) {
        Write-VHLog 'Damaged programs cannot be repaired by any tool: reinstall or re-download them.' -Level INFO
    }
    if ($script:AvBlocked -gt 0) {
        Write-VHLog "$($script:AvBlocked) file(s) could not be read because your antivirus blocks them. They are very likely infected. To recover the programs inside Xred-infected files, the tool has to read them: turn real-time protection off for the few minutes -Fix runs (or restore the files from Protection history first), then turn it back on and run a full scan." -Level INFO
    }
    if ($s.MALWARE -eq 0 -and $s.BLOCKER -eq 0 -and $s.WEAKENED -eq 0 -and $s.DAMAGED -eq 0 -and $s.REVIEW -eq 0 -and $s.ERROR -eq 0) {
        Write-VHLog 'Nothing suspicious was found.' -Level OK
    }
}

function Get-ExitCode {
    $s = $script:Stats
    if ($s.ERROR -gt 0) { return 3 }
    if (($s.MALWARE + $s.BLOCKER + $s.WEAKENED + $s.DAMAGED) -gt 0) { return 2 }
    return 0
}

function Invoke-VirusHunter {
    <#
        The whole run. Parameters mirror the script's own; tests call this
        directly with -ScanRoots pointing at a temporary folder.
    #>
    param(
        [bool]$FixMode = $false,
        [string[]]$ScanRoots,
        [bool]$QuickScan = $false,
        [bool]$ScanDll = $false,
        [bool]$NoArchives = $false,
        [bool]$PreferHidden = $false,
        [bool]$NoFileScan = $false,
        [bool]$NoSystemChecks = $false,
        [bool]$NoCheckpoint = $false,
        [Parameter(Mandatory = $true)] [string]$SessionRoot
    )
    Reset-VirusHunterState
    Reset-ScanCounters
    $script:ArchiveToolSearched = $false
    $script:PreferHidden = $PreferHidden
    $null = Initialize-Session -Root $SessionRoot -FixMode $FixMode

    if (-not $script:Quiet) {
        Write-Host ''
        Write-Host '============================================================' -ForegroundColor White
        Write-Host "  Virus Hunter $($script:VHVersion)" -ForegroundColor White
        Write-Host ("  Mode: {0}" -f $(if ($FixMode) { 'FIX - repairs will be applied' } else { 'SCAN ONLY - nothing will be changed' })) -ForegroundColor White
        Write-Host '============================================================' -ForegroundColor White
    }
    if (-not (Test-IsAdmin)) {
        Write-VHLog 'Not running as Administrator: some folders, processes and system settings cannot be inspected.' -Level INFO
    }
    if ($FixMode -and -not $NoCheckpoint -and -not $NoSystemChecks) { New-RestoreCheckpoint }

    if (-not $NoSystemChecks) {
        Invoke-Check 'Running malware'                         { Stop-MalwareProcesses }
        Invoke-Check 'Known malware locations'                 { Invoke-KnownLocationCheck }
        Invoke-Check 'Startup folders'                         { Invoke-StartupFolderCheck }
        Invoke-Check 'Scheduled tasks'                         { Invoke-ScheduledTaskCheck }
        Invoke-Check 'Services'                                { Invoke-ServiceCheck }
        Invoke-Check 'WMI event consumers'                     { Invoke-WmiPersistenceCheck }
        if (Test-RegistryReadable) {
            Invoke-Check 'Startup entries (registry)'              { Invoke-RunKeyCheck }
            Invoke-Check 'Windows sign-in settings'                { Invoke-WinlogonCheck }
            Invoke-Check 'How program files are started'           { Invoke-AssociationCheck }
            Invoke-Check 'Programs redirected or blocked (IFEO)'   { Invoke-IfeoCheck }
            Invoke-Check 'Policy locks'                            { Invoke-PolicyLockCheck }
            Invoke-Check 'Antivirus settings'                      { Invoke-DefenderSettingCheck }
            Invoke-Check 'Proxy settings'                          { Invoke-ProxyCheck }
            Invoke-Check 'Office macro security'                   { Invoke-OfficeCheck }
        }
        else {
            Write-VHLog 'Registry checks' -Level HEAD
            Write-VHLog 'The Windows registry could not be read, so the registry checks were skipped.' -Level ERROR
        }
        Invoke-Check 'Files removed by Microsoft Defender'     { Invoke-DefenderHistoryCheck }
        Invoke-Check 'hosts file'                              { Invoke-HostsCheck }
        Invoke-Check 'Removable drives'                        { Invoke-RemovableDriveCheck -Roots @(Get-RemovableRoot) }
    }

    if (-not $NoFileScan) {
        $roots = @(Get-ScanRoot -Requested $ScanRoots -QuickScan $QuickScan)
        $skip = @($script:Session.Root)
        if (-not ($ScanRoots -and $ScanRoots.Count -gt 0)) { $skip += (Get-WindowsDirectory) }
        Write-VHLog 'Programs and workbooks on disk' -Level HEAD
        if ($roots.Count -eq 0) { Write-VHLog 'No drives or folders to scan.' -Level INFO }
        else {
            Write-VHLog "Scanning: $($roots -join ', ')" -Level INFO
            $before = $script:Findings.Count
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            if (-not $NoArchives -and -not (Find-ArchiveTool)) {
                Write-VHLog 'Neither 7-Zip nor WinRAR was found, so only .zip archives can be checked (.rar and .7z will be counted but not opened).' -Level INFO
            }
            try { Invoke-FileScan -Roots $roots -SkipDirectories $skip -IncludeDll $ScanDll -IncludeArchives (-not $NoArchives) }
            catch { Write-VHLog "The file scan stopped early: $($_.Exception.Message)" -Level ERROR }
            $watch.Stop()
            Write-VHLog ("File scan took {0:N0} seconds." -f $watch.Elapsed.TotalSeconds) -Level INFO
            if ($script:Findings.Count -eq $before) { Write-VHLog 'Nothing found.' -Level OK }
        }
    }

    Write-Summary
    Save-SessionFiles
    if (-not $script:Quiet) {
        Write-Host ''
        if (Test-VHPath $script:Session.LogPath -Leaf) {
            Write-Host "Folder: $($script:Session.Dir)" -ForegroundColor Green
            Write-Host "Log:    $($script:Session.LogPath)" -ForegroundColor Green
            Write-Host "Report: $($script:Session.HtmlPath)" -ForegroundColor Green
            Write-Host ''
            Write-Host 'To read the report in your browser, paste this line and press Enter:' -ForegroundColor Green
            Write-Host "  Invoke-Item `"$($script:Session.HtmlPath)`"" -ForegroundColor White
        }
        else { Write-Host "The log could NOT be written to $($script:Session.Dir)" -ForegroundColor Red }
    }
    return (Get-ExitCode)
}

function Expand-PathArgument {
    # "powershell -File script.ps1 -Path C:\,D:\" hands the script ONE string
    # "C:\,D:\" instead of two. Split such a value when it is not itself a
    # path, and turn a bare drive letter ("D:") into its root ("D:\").
    param([string[]]$Values)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($v in $Values) {
        if ([string]::IsNullOrWhiteSpace($v)) { continue }
        $parts = @($v)
        if ($v.Contains(',') -and -not (Test-VHPath $v)) { $parts = @($v -split ',') }
        foreach ($part in $parts) {
            $t = $part.Trim().Trim('"').Trim()
            if ($t -match '^[A-Za-z]:$') { $t = $t + '\' }
            if ($t) { $out.Add($t) }
        }
    }
    return $out.ToArray()
}

function Get-DefaultWorkDir {
    if ($script:OnWindows) { return ((Get-SystemDriveRoot) + 'VirusHunter') }
    return (Join-VHPath ([System.IO.Path]::GetTempPath()) 'VirusHunter')
}

function Resolve-WorkDir {
    # Returns a folder we can actually write to, as a full absolute path.
    param([string]$Preferred)
    $candidates = @($Preferred)
    if ($env:LOCALAPPDATA) { $candidates += (Join-VHPath $env:LOCALAPPDATA 'VirusHunter') }
    $candidates += (Join-VHPath ([System.IO.Path]::GetTempPath()) 'VirusHunter')
    foreach ($c in $candidates) {
        if (-not $c) { continue }
        try {
            # A relative -WorkDir is taken relative to the folder PowerShell is
            # in; everything after this point uses the absolute form.
            $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($c)
            $null = [System.IO.Directory]::CreateDirectory($full)
            $probe = Join-VHPath $full ('.write-test-' + [Guid]::NewGuid().ToString('N'))
            [System.IO.File]::WriteAllText($probe, 'x')
            [System.IO.File]::Delete($probe)
            return $full
        }
        catch { continue }
    }
    throw 'No writable folder for logs could be found.'
}

# Run only when executed directly. Dot-sourcing (". .\VirusHunter.ps1") loads
# the functions without doing anything - the Pester tests rely on this.
if ($MyInvocation.InvocationName -ne '.') {
    Reset-VirusHunterState
    if (-not $WorkDir) { $WorkDir = Get-DefaultWorkDir }

    if ($PSCmdlet.ParameterSetName -eq 'Undo') {
        if (-not (Test-IsAdmin)) {
            Write-Host 'Run PowerShell as Administrator to use -Undo.' -ForegroundColor Red
            exit 1
        }
        Invoke-Undo -SessionDir $Undo
        if ($script:Stats.ERROR -gt 0) { exit 3 }
        exit 0
    }

    if ($PSCmdlet.ParameterSetName -eq 'Diagnose') {
        Invoke-Diagnose -Paths @(Expand-PathArgument $Diagnose)
        exit 0
    }

    if ($Fix -and -not (Test-IsAdmin)) {
        Write-Host ''
        Write-Host '  -Fix needs Administrator rights.' -ForegroundColor Red
        Write-Host '  Right-click PowerShell, choose "Run as administrator", and run the command again.' -ForegroundColor Red
        Write-Host '  (Without -Fix the scan can run as a normal user.)' -ForegroundColor Red
        exit 1
    }
    $sessionRoot = Resolve-WorkDir -Preferred $WorkDir
    $scanPaths = @(Expand-PathArgument $Path)
    $result = @(Invoke-VirusHunter -FixMode ([bool]$Fix) -ScanRoots $scanPaths -QuickScan ([bool]$Quick) -ScanDll ([bool]$IncludeDll) -NoArchives ([bool]$SkipArchives) -PreferHidden ([bool]$PreferHiddenOriginal) `
            -NoFileScan ([bool]$SkipFileScan) -NoSystemChecks ([bool]$SkipSystemChecks) -NoCheckpoint ([bool]$NoRestorePoint) -SessionRoot $sessionRoot)
    $exitCode = [int]$result[-1]
    exit $exitCode
}

