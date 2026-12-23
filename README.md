# Virus Hunter

[![validate](https://github.com/evilgenius79/Virus-Hunter-/actions/workflows/validate.yml/badge.svg)](https://github.com/evilgenius79/Virus-Hunter-/actions/workflows/validate.yml)

A PowerShell repair tool for the **"Synaptics.exe" worm (Xred)** and for the
other common reasons programs stop opening after an infection.

Xred disguises itself as the Synaptics touchpad driver. It **wraps your
programs**: each infected `.exe` is replaced by a copy of the worm that carries
your real program inside it. Antivirus then blocks or deletes those files, so
the programs "just don't open" any more. Virus Hunter takes the original
program back out of the infected file and puts it where it was.

**It only scans and reports unless you add `-Fix`.** Everything `-Fix` removes
goes into a quarantine folder, and every registry key it edits is exported
first, so a run can be rolled back with `-Undo`.

## Quick start

1. Download `VirusHunter.ps1` to your Desktop.
2. Click Start, type **PowerShell**, right-click *Windows PowerShell* and choose
   **Run as administrator**.
3. Go to the Desktop:
   ```powershell
   cd "$env:USERPROFILE\Desktop"
   ```
4. **Scan first** (changes nothing):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\VirusHunter.ps1
   ```
   Lines marked `WOULD` are what a repair run would do.
5. **Repair**:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\VirusHunter.ps1 -Fix
   ```
6. Restart the PC, then run a full antivirus scan.

Each run makes its own folder, `C:\VirusHunter\<date_time>\`, and prints a line
you can paste to open the report. Inside it:

| File | What it is |
|---|---|
| `report.html` | The report to read. Opens in your browser, findings grouped by kind. |
| `VirusHunter.log` | Everything that was printed on screen, as plain text. |
| `report.json` | The same findings for other programs to read. |
| `manifest.json`, `quarantine\`, `registry\` | Only after `-Fix`: what `-Undo` needs. Do not delete. |

### Other things it can do

```powershell
# Why won't this one program start?
powershell -ExecutionPolicy Bypass -File .\VirusHunter.ps1 -Diagnose "D:\Tools\thing.exe"

# Scan only one drive or folder (a USB hard drive, a network share...)
powershell -ExecutionPolicy Bypass -File .\VirusHunter.ps1 -Path D:

# Several: one quoted, comma-separated list
powershell -ExecutionPolicy Bypass -File .\VirusHunter.ps1 -Path "D:,E:\Installers"

# Put back everything a repair run changed
powershell -ExecutionPolicy Bypass -File .\VirusHunter.ps1 -Undo "C:\VirusHunter\20260101_120000"
```

## If your antivirus gets in the way

An infected program still contains your real program, but antivirus treats the
whole file as the worm. Two things follow:

- **Files it already removed** are listed under *Files removed by Microsoft
  Defender*. Restore the ones you need from *Windows Security > Virus & threat
  protection > Protection history*, then run `-Fix`.
- **Files it blocks during the scan** show up as *Blocked by antivirus*. The
  tool cannot repair a file it is not allowed to read. Turn real-time
  protection off for the few minutes `-Fix` runs, turn it back on, and run a
  full scan afterwards.

## What it looks for

| Finding | What `-Fix` does |
|---|---|
| **Xred-infected program** (has the original inside) | Extracts the original, puts it in place, quarantines the infected file |
| **Infected program (wrapper around its hidden original)** - a variant without the usual markers, proven by containing all (or at least 90%) of its `._cache_` twin | Quarantines the wrapper and renames the hidden original back |
| **Program missing, hidden original found** (`._cache_<name>.exe` left behind after antivirus deleted the wrapper) | Renames the hidden original back |
| **Blocked program has a hidden good copy** (antivirus will not let the infected file be read, but its `._cache_` original is beside it) | Removes the blocked file and renames the hidden original back |
| **The worm itself** - `Synaptics.exe`, `~$cache1`, its folders, its startup entries, its running processes | Ends the process, quarantines the files, removes the entries |
| **Xred-infected workbook** (`.xlsm`) | Saves a macro-free `.xlsx` (sheets un-hidden), quarantines the `.xlsm` |
| **Archive carries the Xred infection** (a `.zip` / `.rar` / `.7z` packed from an infected folder: it holds a program next to its hidden `._cache_` original) | Reported only - archives are never changed. Extract, run `-Fix` on the folder before opening anything, re-pack, delete the old archive |
| **Neshta / Ramnit infected files** | Reported only - use an antivirus that disinfects them. The Neshta body `svchost.com` is quarantined |
| **Broken `.exe` / `.bat` / `.cmd` / `.com` start command** (for example Neshta's `svchost.com` hook) | Resets to the Windows default, removes per-user overrides |
| **Programs blocked by a dead "debugger" entry** (Image File Execution Options) | Removes the entry |
| **Policy locks** - Task Manager, Registry Editor, CMD, Run, `DisallowRun` / `RestrictRun` | Removes the lock (left alone on a domain-joined PC) |
| **hosts lines that block antivirus or Windows Update** | Removes those lines (a copy of the file is kept) |
| **Office macro security lowered** (`AccessVBOM`, `VBAWarnings`) | Resets to the safe values |
| **USB drives** - `autorun.inf` that starts malware, shortcut-worm decoys | Quarantines them, un-hides the real folder |
| **Damaged programs** - empty, zero-filled, cut short, not a program at all | Reported only (reinstall them) |
| **Suspicious but unproven** - odd startup entries, scheduled tasks, services, WMI consumers, a replaced Windows shell, `AppInit_DLLs`, Defender policies and broad exclusions, software-restriction rules, proxy settings | **Never changed.** Listed as `REVIEW` for you to decide |

A file or registry entry is only treated as malware when its **contents** prove
it (the worm's own resource markers, or a startup entry that launches such a
file). Names alone are not enough, so a genuine Synaptics touchpad, audio or
fingerprint driver is left alone.

## Parameters

| Parameter | Description |
|---|---|
| *(none)* | Scan everything and report. Changes nothing. |
| `-Fix` | Apply repairs. Needs Administrator. |
| `-Path <folders>` | Scan these folders or drives instead of every drive. Several: `-Path "D:,E:\Installers"`. |
| `-Quick` | Scan only `C:\Users` and removable drives. |
| `-IncludeDll` | Also inspect `.dll` files (slower; only helps the Ramnit check). |
| `-SkipArchives` | Do not look inside `.zip` / `.rar` / `.7z` archives. |
| `-PreferHiddenOriginal` | For a program whose hidden `._cache_` twin differs from it and which could not be proven to be a wrapper: replace it with the twin anyway. Use when you know the named program is the bad one. Never applied to a validly signed program. |
| `-SkipFileScan` | System checks only. |
| `-SkipSystemChecks` | File scan only. |
| `-NoRestorePoint` | With `-Fix`: do not create a System Restore point first. |
| `-Diagnose <files>` | Explain what stops the given program(s) from starting, and print a fingerprint of how each file is built (sections, resources, version text, checksum). Read-only. |
| `-Undo <session folder>` | Put back the quarantined files and registry keys of an earlier `-Fix` run. |
| `-WorkDir <folder>` | Where logs and the quarantine go (default `C:\VirusHunter`). |

By default the scan covers every fixed and removable drive except the Windows
folder. It does not follow junctions, and it skips cloud-only (OneDrive
placeholder) files so nothing is downloaded.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Nothing found. |
| `1` | `-Fix` or `-Undo` was used without Administrator rights. |
| `2` | Malware, a start blocker, a weakened setting or a damaged program was found (and repaired, with `-Fix`). See the log. |
| `3` | One or more errors occurred - read the log before trusting the result. |

## Known limitations

- **Archives are checked by the names inside them, not by content.** An archive
  is reported when it holds a program together with its hidden `._cache_`
  original - proof it was packed from an infected folder. An infected program
  that was never run before packing has no such twin and is not seen until the
  archive is extracted and the folder scanned. Reading `.rar` and `.7z` needs
  7-Zip or WinRAR installed (`.zip` needs nothing); password-protected and
  damaged archives are counted as not checked.
- **A focused repair tool, not an antivirus.** It recognises Xred by content and
  Neshta / Ramnit by their well-known markers. Anything else is out of scope.
- **Only the wrapper is removed.** The program that comes back is whatever Xred
  wrapped. If you first got infected by running a trojanized download, that
  download is "restored" too. The log shows whether each restored program is
  signed; scan unsigned ones before trusting them.
- **Workbooks may have lost data when they were infected.** The macro is removed
  and every sheet is made visible again (including any you had hidden on
  purpose), but data the worm destroyed cannot be brought back.
- **Neshta and Ramnit infections are not repaired.**
- **`-Undo` puts the infected files back** - that is what undoing a repair
  means. It keeps the repaired copy beside it as `<name>.vh-replaced`.
- Quarantined files are encrypted so they cannot be run by accident. The key is
  in the session's `manifest.json`; this is a safety measure, not secrecy.

## What changed from version 1 (`Remove-SynapticsTrojan.ps1`)

- **Scan-only is now the default.** `-DryRun` is gone; add `-Fix` to repair.
- **Infected programs are repaired from the file itself**, on every drive.
  Version 1 only repaired a program when a `._cache_` copy sat beside it (the
  worm makes that copy when the infected program is run) and only looked in
  the user profile, so it missed most infected programs.
- **Detection is by content, not by the name "Synaptics".** Version 1 could
  remove a real driver's service or startup entry when it was not signed by
  Synaptics itself.
- **Quarantine and `-Undo`** replace outright deletion.
- **New checks** for the reasons programs will not start (file associations,
  IFEO, policy locks, damaged files, antivirus removals) and a `-Diagnose` mode.
- It no longer un-hides every hidden file in your profile or changes Explorer's
  "show hidden files" settings.

## Development and testing

`tests/` holds a Pester suite. It builds small harmless stand-ins for infected
files (empty program shells carrying only the resource *names* the scanner
looks for) and runs the registry checks against an in-memory registry, so
running the tests changes nothing on the machine.

```powershell
Install-Module Pester -Scope CurrentUser -MinimumVersion 5.5
Invoke-Pester -Path .\tests -Output Detailed
```

Every push runs the suite on a Windows runner under both Windows PowerShell 5.1
and PowerShell 7, plus PSScriptAnalyzer. A few tests need a real Windows (the
live registry, signed system files) and are skipped on other systems.
Dot-sourcing the script (`. .\VirusHunter.ps1`) loads its functions without
running anything.

## References

- eSentire TRU, *XRed Backdoor: The Hidden Threat in Trojanized Programs* -
  install path, Run key, mutex, USB and workbook behaviour.
- [SineStriker/synaptics-recover](https://github.com/SineStriker/synaptics-recover) -
  an open-source C++ recovery tool. The `EXEVSNX` / `EXERESX` resource markers
  and the workbook clean-up steps used here were checked against it.
- BlackBerry, Virus Bulletin and Dr.Web write-ups of Neshta; Trend Micro and
  CERT Polska write-ups of Ramnit.

## Disclaimer

For cleaning up computers you own or are authorised to administer. Scan first,
and keep backups of important data.
