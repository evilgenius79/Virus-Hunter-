# Helpers for the Virus Hunter tests: builds small, harmless stand-ins for
# infected files and an in-memory registry. Nothing here is real malware - the
# "infected" programs are empty shells that only carry the resource NAMES the
# scanner looks for.

function Add-Padding {
    param([System.IO.MemoryStream]$Stream, [int]$Alignment)
    while (($Stream.Length % $Alignment) -ne 0) { $Stream.WriteByte(0) }
}

function New-TestResourceSection {
    # Builds a Windows resource tree. $RcData is an ordered dictionary of
    # NAME -> bytes (type 10, RCDATA); $VersionBytes (optional) becomes the
    # single type-16 (VERSION) resource. Returns the section bytes.
    param(
        [System.Collections.Specialized.OrderedDictionary]$RcData,
        [byte[]]$VersionBytes,
        [long]$SectionRva
    )
    $types = New-Object System.Collections.ArrayList
    if ($RcData -and $RcData.Count -gt 0) {
        $items = New-Object System.Collections.ArrayList
        $names = [string[]]@($RcData.Keys)
        [Array]::Sort($names, [System.StringComparer]::Ordinal)
        foreach ($name in $names) {
            $null = $items.Add(@{ Name = ([string]$name).ToUpperInvariant(); Id = 0; Data = [byte[]]$RcData[$name] })
        }
        $null = $types.Add(@{ Id = 10; Items = $items })
    }
    if ($VersionBytes) {
        $items = New-Object System.Collections.ArrayList
        $null = $items.Add(@{ Name = $null; Id = 1; Data = $VersionBytes })
        $null = $types.Add(@{ Id = 16; Items = $items })
    }

    # Pass 1: lay everything out.
    $off = 16 + (8 * $types.Count)
    foreach ($t in $types) { $t.DirOff = $off; $off += 16 + (8 * $t.Items.Count) }
    foreach ($t in $types) { foreach ($i in $t.Items) { $i.LangOff = $off; $off += 24 } }
    foreach ($t in $types) { foreach ($i in $t.Items) { $i.EntryOff = $off; $off += 16 } }
    foreach ($t in $types) { foreach ($i in $t.Items) { if ($i.Name) { $i.NameOff = $off; $off += 2 + (2 * $i.Name.Length) } } }
    if (($off % 4) -ne 0) { $off += 4 - ($off % 4) }
    foreach ($t in $types) {
        foreach ($i in $t.Items) {
            $i.DataOff = $off
            $off += $i.Data.Length
            if (($off % 4) -ne 0) { $off += 4 - ($off % 4) }
        }
    }

    # Pass 2: write it.
    $ms = New-Object System.IO.MemoryStream
    $w = New-Object System.IO.BinaryWriter($ms)
    $high = [long]2147483648
    $writeDir = {
        param([int]$named, [int]$ids)
        $w.Write([uint32]0); $w.Write([uint32]0); $w.Write([uint16]0); $w.Write([uint16]0)
        $w.Write([uint16]$named); $w.Write([uint16]$ids)
    }
    & $writeDir 0 $types.Count
    foreach ($t in $types) { $w.Write([uint32]$t.Id); $w.Write([uint32]($high + $t.DirOff)) }
    foreach ($t in $types) {
        $named = @($t.Items | Where-Object { $_.Name }).Count
        & $writeDir $named ($t.Items.Count - $named)
        foreach ($i in $t.Items) {
            if ($i.Name) { $w.Write([uint32]($high + $i.NameOff)) } else { $w.Write([uint32]$i.Id) }
            $w.Write([uint32]($high + $i.LangOff))
        }
    }
    foreach ($t in $types) { foreach ($i in $t.Items) { & $writeDir 0 1; $w.Write([uint32]0x409); $w.Write([uint32]$i.EntryOff) } }
    foreach ($t in $types) {
        foreach ($i in $t.Items) {
            $w.Write([uint32]($SectionRva + $i.DataOff)); $w.Write([uint32]$i.Data.Length); $w.Write([uint32]0); $w.Write([uint32]0)
        }
    }
    foreach ($t in $types) {
        foreach ($i in $t.Items) {
            if ($i.Name) { $w.Write([uint16]$i.Name.Length); $w.Write([System.Text.Encoding]::Unicode.GetBytes($i.Name)) }
        }
    }
    $w.Flush()
    Add-Padding $ms 4
    foreach ($t in $types) {
        foreach ($i in $t.Items) {
            if ($ms.Length -ne $i.DataOff) { throw "resource layout mismatch at $($i.Name): $($ms.Length) vs $($i.DataOff)" }
            $ms.Write($i.Data, 0, $i.Data.Length)
            Add-Padding $ms 4
        }
    }
    $bytes = $ms.ToArray()
    $w.Dispose()
    return , $bytes
}

function New-TestPE {
    <#
        Writes a minimal but structurally valid Windows program.
          -RcData        ordered dictionary NAME -> bytes of RCDATA resources
          -VersionText   text placed (UTF-16) in a VERSION resource
          -ExtraSections extra section names (e.g. 'DATA','BSS','.rmnet')
          -Prefix        bytes written at the very start of the code section
          -Overlay       bytes appended after the last section
          -Is64          build a 64-bit (PE32+) header
    #>
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [System.Collections.Specialized.OrderedDictionary]$RcData,
        [string]$VersionText,
        [string[]]$ExtraSections = @(),
        [byte[]]$CodeBytes,
        [byte[]]$Overlay,
        [switch]$Is64
    )
    $fileAlign = 0x200
    $sectAlign = 0x1000
    $headersSize = 0x400

    $sections = New-Object System.Collections.ArrayList
    $code = New-Object byte[] 0x200
    if ($CodeBytes) {
        $size = [int]([Math]::Ceiling($CodeBytes.Length / $fileAlign) * $fileAlign)
        $code = New-Object byte[] $size
        [Array]::Copy($CodeBytes, $code, $CodeBytes.Length)
    }
    $null = $sections.Add(@{ Name = '.text'; Data = $code })
    foreach ($n in $ExtraSections) { $null = $sections.Add(@{ Name = $n; Data = (New-Object byte[] 0x200) }) }

    # Assign addresses; the resource section needs its RVA before it is built.
    $rva = $sectAlign
    $raw = $headersSize
    foreach ($s in $sections) {
        $s.Rva = $rva; $s.Raw = $raw
        $raw += $s.Data.Length
        $rva += [int]([Math]::Ceiling([Math]::Max($s.Data.Length, 1) / $sectAlign) * $sectAlign)
    }
    $resourceRva = 0; $resourceSize = 0
    $versionBytes = $null
    if ($VersionText) { $versionBytes = [System.Text.Encoding]::Unicode.GetBytes($VersionText) }
    if (($RcData -and $RcData.Count -gt 0) -or $versionBytes) {
        $rsrc = New-TestResourceSection -RcData $RcData -VersionBytes $versionBytes -SectionRva $rva
        $resourceRva = $rva; $resourceSize = $rsrc.Length
        $padded = New-Object byte[] ([int]([Math]::Ceiling($rsrc.Length / $fileAlign) * $fileAlign))
        [Array]::Copy($rsrc, $padded, $rsrc.Length)
        $null = $sections.Add(@{ Name = '.rsrc'; Data = $padded; Rva = $rva; Raw = $raw; VirtualSize = $rsrc.Length })
    }

    $ms = New-Object System.IO.MemoryStream
    $w = New-Object System.IO.BinaryWriter($ms)
    # DOS header
    $w.Write([byte]0x4D); $w.Write([byte]0x5A)
    $w.Write((New-Object byte[] 58))
    $w.Write([int32]0x80)
    $w.Write((New-Object byte[] (0x80 - 64)))
    # PE signature + COFF header
    $w.Write([byte]0x50); $w.Write([byte]0x45); $w.Write([byte]0); $w.Write([byte]0)
    if ($Is64) { $w.Write([uint16]0x8664) } else { $w.Write([uint16]0x14C) }
    $w.Write([uint16]$sections.Count)
    $w.Write([uint32]0x5F000000)
    $w.Write([uint32]0); $w.Write([uint32]0)
    $optSize = if ($Is64) { 240 } else { 224 }
    $w.Write([uint16]$optSize)
    $w.Write([uint16]0x0102)
    # Optional header
    $opt = New-Object byte[] $optSize
    $magic = if ($Is64) { 0x20B } else { 0x10B }
    [Array]::Copy([System.BitConverter]::GetBytes([uint16]$magic), 0, $opt, 0, 2)
    [Array]::Copy([System.BitConverter]::GetBytes([uint32]$sectAlign), 0, $opt, 32, 4)
    [Array]::Copy([System.BitConverter]::GetBytes([uint32]$fileAlign), 0, $opt, 36, 4)
    [Array]::Copy([System.BitConverter]::GetBytes([uint32]$headersSize), 0, $opt, 60, 4)
    $numOff = if ($Is64) { 108 } else { 92 }
    $ddOff = if ($Is64) { 112 } else { 96 }
    [Array]::Copy([System.BitConverter]::GetBytes([uint32]16), 0, $opt, $numOff, 4)
    [Array]::Copy([System.BitConverter]::GetBytes([uint32]$resourceRva), 0, $opt, $ddOff + 16, 4)
    [Array]::Copy([System.BitConverter]::GetBytes([uint32]$resourceSize), 0, $opt, $ddOff + 20, 4)
    $w.Write($opt)
    # Section table
    foreach ($s in $sections) {
        $nameBytes = New-Object byte[] 8
        $ascii = [System.Text.Encoding]::ASCII.GetBytes($s.Name)
        [Array]::Copy($ascii, $nameBytes, [Math]::Min(8, $ascii.Length))
        $w.Write($nameBytes)
        $vsize = if ($s.ContainsKey('VirtualSize')) { $s.VirtualSize } else { $s.Data.Length }
        $w.Write([uint32]$vsize); $w.Write([uint32]$s.Rva); $w.Write([uint32]$s.Data.Length); $w.Write([uint32]$s.Raw)
        $w.Write((New-Object byte[] 12)); $w.Write([uint32]0x40000040)
    }
    $w.Flush()
    while ($ms.Length -lt $headersSize) { $ms.WriteByte(0) }
    foreach ($s in $sections) { $ms.Write($s.Data, 0, $s.Data.Length) }
    if ($Overlay) { $ms.Write($Overlay, 0, $Overlay.Length) }
    [System.IO.File]::WriteAllBytes($Path, $ms.ToArray())
    $w.Dispose()
}

function New-TestOriginalProgram {
    # A "user program": a valid program with recognisable random overlay data.
    param([string]$Path, [int]$Seed = 1, [int]$OverlaySize = 5000)
    $rand = New-Object System.Random($Seed)
    $overlay = New-Object byte[] $OverlaySize
    $rand.NextBytes($overlay)
    New-TestPE -Path $Path -Overlay $overlay
}

function New-TestXredWrapper {
    # An "infected" program: carries EXEVSNX + XLSM markers and the original
    # program's bytes in EXERESX, exactly where the scanner expects them.
    param([string]$Path, [string]$OriginalPath, [switch]$Is64)
    $rc = New-Object System.Collections.Specialized.OrderedDictionary
    $rc['EXEVSNX'] = [System.Text.Encoding]::ASCII.GetBytes('106')
    $rc['EXERESX'] = [System.IO.File]::ReadAllBytes($OriginalPath)
    $rc['XLSM'] = [System.Text.Encoding]::ASCII.GetBytes('workbook-template-placeholder')
    $rc['AFORM'] = [byte[]](1, 2, 3)
    $rc['ZFORM'] = [byte[]](4, 5, 6)
    New-TestPE -Path $Path -RcData $rc -VersionText 'ProductName Synaptics Pointing Device Driver' -Is64:$Is64
}

function New-TestXredBody {
    # The "worm itself": markers but no embedded original.
    param([string]$Path)
    $rc = New-Object System.Collections.Specialized.OrderedDictionary
    $rc['EXEVSNX'] = [System.Text.Encoding]::ASCII.GetBytes('106')
    $rc['XLSM'] = [System.Text.Encoding]::ASCII.GetBytes('workbook-template-placeholder')
    New-TestPE -Path $Path -RcData $rc -VersionText 'ProductName Synaptics Pointing Device Driver'
}

function New-TestNeshtaFile {
    # A file that starts with a Neshta-sized block containing its marker text.
    # -BodyOnly makes it exactly 41,472 bytes (the virus with no host attached).
    param([string]$Path, [int]$HostBytes = 3000, [switch]$BodyOnly)
    # headers (0x400) + code + two extra sections (0x200 each)
    $codeSize = if ($BodyOnly) { 41472 - 0x400 - 0x400 } else { 41472 - 0x400 }
    $body = New-Object byte[] $codeSize
    $marker = [System.Text.Encoding]::ASCII.GetBytes('Delphi-the best. xxxx off all the rest. Neshta 1.0 Made in Belarus.')
    [Array]::Copy($marker, 0, $body, 1000, $marker.Length)
    $overlay = $null
    if (-not $BodyOnly -and $HostBytes -gt 0) { $overlay = New-Object byte[] $HostBytes; (New-Object System.Random(7)).NextBytes($overlay) }
    New-TestPE -Path $Path -CodeBytes $body -ExtraSections @('DATA', 'BSS') -Overlay $overlay
}

function Add-TestZipEntry {
    param($Zip, [string]$Name, [string]$Text, [byte[]]$Bytes)
    $entry = $Zip.CreateEntry($Name)
    $stream = $entry.Open()
    if ($null -eq $Bytes) { $Bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text) }
    $stream.Write($Bytes, 0, $Bytes.Length)
    $stream.Dispose()
}

function New-TestWorkbook {
    # A small but well-formed macro workbook. -Infected plants the Xred download
    # address inside vbaProject.bin and hides the data sheet, as the worm does.
    param([string]$Path, [switch]$Infected, [switch]$NoMacro)
    Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Create)
    $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
    $main = if ($NoMacro) { 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml' } else { 'application/vnd.ms-excel.sheet.macroEnabled.main+xml' }
    $vbaType = if ($NoMacro) { '' } else { '<Override PartName="/xl/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>' }
    Add-TestZipEntry $zip '[Content_Types].xml' ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + "`n" +
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        "<Override PartName=`"/xl/workbook.xml`" ContentType=`"$main`"/>" +
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
        '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
        $vbaType + '</Types>')
    Add-TestZipEntry $zip '_rels/.rels' ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + "`n" +
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
    $state = if ($Infected) { ' state="hidden"' } else { '' }
    Add-TestZipEntry $zip 'xl/workbook.xml' ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + "`n" +
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
        "<sheets><sheet name=`"Data`" sheetId=`"1`"$state r:id=`"rId1`"/><sheet name=`"Notice`" sheetId=`"2`" r:id=`"rId2`"/></sheets></workbook>")
    $vbaRel = if ($NoMacro) { '' } else { '<Relationship Id="rId3" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>' }
    Add-TestZipEntry $zip 'xl/_rels/workbook.xml.rels' ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + "`n" +
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>' +
        $vbaRel + '</Relationships>')
    $sheet = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + "`n" +
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><v>{0}</v></c></row></sheetData></worksheet>'
    Add-TestZipEntry $zip 'xl/worksheets/sheet1.xml' ($sheet -f '4242')
    Add-TestZipEntry $zip 'xl/worksheets/sheet2.xml' ($sheet -f '7')
    if (-not $NoMacro) {
        $vba = New-Object byte[] 2048
        (New-Object System.Random(3)).NextBytes($vba)
        if ($Infected) {
            $url = [System.Text.Encoding]::ASCII.GetBytes('https://www.dropbox.com/s/zhp1b06imehwylq/Synaptics.rar?dl=1')
            [Array]::Copy($url, 0, $vba, 700, $url.Length)
        }
        Add-TestZipEntry $zip 'xl/vbaProject.bin' -Bytes $vba
    }
    $zip.Dispose()
    $fs.Dispose()
}

function Get-TestZipText {
    # Returns @{ entryName = text } for every entry of a zip file.
    param([string]$Path)
    $result = @{}
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        foreach ($e in $zip.Entries) {
            $reader = New-Object System.IO.StreamReader($e.Open())
            $result[$e.FullName] = $reader.ReadToEnd()
            $reader.Dispose()
        }
    }
    finally { $zip.Dispose() }
    return $result
}

function New-FakeRegistry {
    # An in-memory registry with the handful of operations the script's
    # registry functions need. Use Set-FakeRegValue to fill it.
    $store = @{}
    $backups = New-Object System.Collections.Generic.List[string]
    $ensure = {
        param([string]$Key)
        $parts = $Key.TrimEnd('\') -split '\\'
        $path = ''
        foreach ($p in $parts) {
            $path = if ($path) { "$path\$p" } else { $p }
            $id = $path.ToLowerInvariant()
            if (-not $store.ContainsKey($id)) { $store[$id] = @{ Path = $path; Values = @{} } }
        }
    }.GetNewClosure()
    $hook = @{ Store = $store; Backups = $backups }
    $hook.Exists = { param($Key) return $store.ContainsKey(([string]$Key).TrimEnd('\').ToLowerInvariant()) }.GetNewClosure()
    $hook.Get = {
        param($Key, $Name)
        $e = $store[([string]$Key).TrimEnd('\').ToLowerInvariant()]
        if (-not $e) { return $null }
        $v = $e.Values[([string]$Name).ToLowerInvariant()]
        if ($v) { return $v.Value }
        return $null
    }.GetNewClosure()
    $hook.ValueNames = {
        param($Key)
        $e = $store[([string]$Key).TrimEnd('\').ToLowerInvariant()]
        if (-not $e) { return @() }
        return @($e.Values.Values | ForEach-Object { $_.Name })
    }.GetNewClosure()
    $hook.SubKeys = {
        param($Key)
        $prefix = ([string]$Key).TrimEnd('\').ToLowerInvariant() + '\'
        $names = New-Object System.Collections.Generic.List[string]
        foreach ($id in @($store.Keys)) {
            if (-not $id.StartsWith($prefix)) { continue }
            $rest = $store[$id].Path.Substring($prefix.Length)
            $first = ($rest -split '\\')[0]
            if (-not $names.Contains($first)) { $names.Add($first) }
        }
        return $names.ToArray()
    }.GetNewClosure()
    $hook.Set = {
        param($Key, $Name, $Value)
        & $ensure ([string]$Key)
        $store[([string]$Key).TrimEnd('\').ToLowerInvariant()].Values[([string]$Name).ToLowerInvariant()] = @{ Name = [string]$Name; Value = $Value }
    }.GetNewClosure()
    $hook.RemoveValue = {
        param($Key, $Name)
        $e = $store[([string]$Key).TrimEnd('\').ToLowerInvariant()]
        if ($e) { $e.Values.Remove(([string]$Name).ToLowerInvariant()) }
    }.GetNewClosure()
    $hook.RemoveKey = {
        param($Key)
        $id = ([string]$Key).TrimEnd('\').ToLowerInvariant()
        foreach ($k in @($store.Keys)) { if ($k -eq $id -or $k.StartsWith($id + '\')) { $store.Remove($k) } }
    }.GetNewClosure()
    $hook.Backup = { param($Key) $backups.Add([string]$Key) }.GetNewClosure()
    return $hook
}

function Set-FakeRegValue {
    param($Hook, [string]$Key, [string]$Name, $Value)
    & $Hook.Set $Key $Name $Value
}

function Add-HealthyAssociations {
    # The Windows defaults for how program files are started.
    param($Hook)
    $c = 'HKLM\SOFTWARE\Classes'
    foreach ($pair in @(@('.exe', 'exefile'), @('.com', 'comfile'), @('.bat', 'batfile'), @('.cmd', 'cmdfile'))) {
        Set-FakeRegValue $Hook "$c\$($pair[0])" '' $pair[1]
        Set-FakeRegValue $Hook "$c\$($pair[1])\shell\open\command" '' '"%1" %*'
    }
    Set-FakeRegValue $Hook "$c\exefile\shell\open\command" 'IsolatedCommand' '"%1" %*'
    Set-FakeRegValue $Hook "$c\exefile\shell\runas\command" '' '"%1" %*'
}
