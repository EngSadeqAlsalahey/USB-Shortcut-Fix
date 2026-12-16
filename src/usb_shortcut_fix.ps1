Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$script:ToolVersion = '1.1'
$script:SystemProtectedDirs = @(
    'System Volume Information',
    '$RECYCLE.BIN',
    'RECYCLER',
    '$AVG',
    'Config.Msi',
    'Recovery'
)
$script:KnownWormDirs = @(
    'Kaspersky PURE v3.0'
)
$script:KnownWormExes = @(
    'winlogin.exe',
    'gwinlogin.exe',
    'taskmngr.exe',
    'spoolsvc.exe',
    'svhost.exe',
    'explorers.exe'
)
$script:LolBins = @(
    'cmd.exe',
    'powershell.exe',
    'pwsh.exe',
    'wscript.exe',
    'cscript.exe',
    'mshta.exe',
    'rundll32.exe',
    'regsvr32.exe',
    'certutil.exe',
    'bitsadmin.exe'
)
$script:DangerExtensions = @(
    '.exe', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh',
    '.bat', '.cmd', '.scr', '.pif', '.hta', '.ps1', '.com'
)

function Initialize-LogDirectory {
    $baseDir = $env:SCRIPT_DIR
    if ([string]::IsNullOrWhiteSpace($baseDir)) {
        $baseDir = (Get-Location).Path
    }
    $primaryLogDir = Join-Path $baseDir 'USB_Shortcut_Fix_Logs'
    $testFile = Join-Path $primaryLogDir ('.write_test_' + [guid]::NewGuid().ToString('N') + '.tmp')

    try {
        if (-not (Test-Path -LiteralPath $primaryLogDir)) {
            New-Item -ItemType Directory -Path $primaryLogDir -Force -ErrorAction Stop | Out-Null
        }
        [IO.File]::WriteAllText($testFile, 'ok', [Text.Encoding]::ASCII)
        Remove-Item -LiteralPath $testFile -Force -ErrorAction SilentlyContinue
        return [PSCustomObject]@{
            Path       = $primaryLogDir
            IsFallback = $false
        }
    } catch {
        $desktop = [Environment]::GetFolderPath('Desktop')
        if ([string]::IsNullOrWhiteSpace($desktop)) {
            $desktop = Join-Path $env:USERPROFILE 'Desktop'
        }
        $fallbackDir = Join-Path $desktop 'USB_Shortcut_Fix_Logs'
        if (-not (Test-Path -LiteralPath $fallbackDir)) {
            New-Item -ItemType Directory -Path $fallbackDir -Force -ErrorAction SilentlyContinue | Out-Null
        }
        return [PSCustomObject]@{
            Path       = $fallbackDir
            IsFallback = $true
        }
    }
}

function Show-Banner {
    param([PSCustomObject]$LogInfo)
    Clear-Host
    Write-Host '========================================================================' -ForegroundColor Cyan
    Write-Host '                 USB Shortcut Fix (Portable CLI v1.1)                   ' -ForegroundColor Cyan
    Write-Host '               Offline Forensic Shortcut & Vault Recovery               ' -ForegroundColor Gray
    Write-Host '                       Dev by: Sadeq AL-Salahey                         ' -ForegroundColor Yellow
    Write-Host '========================================================================' -ForegroundColor Cyan
    if ($null -ne $LogInfo) {
        if ($LogInfo.IsFallback) {
            Write-Host '[WARN] Script directory is write-protected. Logs redirected to:' -ForegroundColor Yellow
            Write-Host "       $($LogInfo.Path)" -ForegroundColor Yellow
        } else {
            Write-Host "[INFO] Logs Directory: $($LogInfo.Path)" -ForegroundColor DarkGray
        }
    }
    Write-Host ''
}

function Format-FileSize {
    param([nullable[long]]$Bytes)
    if ($null -eq $Bytes -or $Bytes -le 0) { return '0 B' }
    if ($Bytes -ge 1TB) { return ('{0:N2} TB' -f ($Bytes / 1TB)) }
    if ($Bytes -ge 1GB) { return ('{0:N2} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N2} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N1} KB' -f ($Bytes / 1KB)) }
    return "$Bytes B"
}

function Test-InvisibleName {
    param([string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return $false }
    $invisibleCodes = @(
        0x00A0, 0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5,
        0x180E, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006,
        0x2007, 0x2008, 0x2009, 0x200A, 0x200B, 0x200C, 0x200D, 0x200E,
        0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x202F, 0x205F,
        0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x206A, 0x206B, 0x206C,
        0x206D, 0x206E, 0x206F, 0x2800, 0x3000, 0x3164, 0xFEFF, 0xFFA0
    )
    foreach ($ch in $Name.ToCharArray()) {
        $code = [int]$ch
        $cat = [Globalization.CharUnicodeInfo]::GetUnicodeCategory($ch)
        $isInv = [char]::IsWhiteSpace($ch) -or
                 [char]::IsControl($ch) -or
                 ($cat -eq [Globalization.UnicodeCategory]::Format) -or
                 ($invisibleCodes -contains $code)
        if (-not $isInv) {
            return $false
        }
    }
    return $true
}

function ConvertTo-SafeAsciiText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    if (Test-InvisibleName -Name $Text) {
        $codes = ($Text.ToCharArray() | ForEach-Object { 'U+{0:X4}' -f [int]$_ }) -join ','
        return "<Invisible:$codes>"
    }
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Text.ToCharArray()) {
        $code = [int]$ch
        if ($code -ge 32 -and $code -le 126) {
            [void]$sb.Append($ch)
        } else {
            [void]$sb.Append(('<U+{0:X4}>' -f $code))
        }
    }
    return $sb.ToString()
}

function Save-LogReport {
    param(
        [string]$LogDir,
        [string]$Prefix,
        [string[]]$Lines
    )
    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    $fileName = '{0}_{1}.txt' -f $Prefix, $ts
    $fullPath = Join-Path $LogDir $fileName

    $header = @(
        '========================================================================',
        'USB SHORTCUT FIX - FORENSIC REPORT',
        ('Generated : {0}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')),
        ('Host      : {0} | User: {1}' -f $env:COMPUTERNAME, $env:USERNAME),
        '========================================================================',
        ''
    )
    $allLines = $header + $Lines
    [IO.File]::WriteAllLines($fullPath, $allLines, [Text.Encoding]::ASCII)
    return $fullPath
}

function Wait-EnterKey {
    Write-Host ''
    [void](Read-Host 'Press Enter to return to drive selection')
}

function Get-ConnectedDrivesInfo {
    $osDrive = ($env:SystemDrive).TrimEnd('\').ToUpper()
    $usbLetters = @{}

    try {
        $usbDisks = Get-Disk -ErrorAction SilentlyContinue | Where-Object { $_.BusType -eq 'USB' }
        foreach ($d in $usbDisks) {
            $parts = Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue
            foreach ($p in $parts) {
                if ($p.DriveLetter) {
                    $dl = ('{0}:' -f $p.DriveLetter).ToUpper()
                    $usbLetters[$dl] = $true
                }
            }
        }
    } catch {}

    $logicalDisks = @(Get-CimInstance -ClassName Win32_LogicalDisk -ErrorAction SilentlyContinue |
        Where-Object { $_.DriveType -in @(2, 3) } |
        Sort-Object DeviceID)

    $result = @()
    foreach ($ld in $logicalDisks) {
        $devId = $ld.DeviceID.ToUpper()
        $labelRaw = if ($ld.VolumeName) { [string]$ld.VolumeName } else { '' }
        $fs = if ($ld.FileSystem) { [string]$ld.FileSystem } else { 'RAW' }
        $sizeBytes = if ($null -ne $ld.Size) { [long]$ld.Size } else { 0L }

        $isUsbBus = $usbLetters.ContainsKey($devId)
        $isBootPart = $false

        if ($labelRaw -match '^(UEFI_NTFS|EFI|ESP|SYSTEM_DRV|BOOT)$') {
            $isBootPart = $true
        } elseif ($fs -match '^FAT' -and $sizeBytes -gt 0 -and $sizeBytes -le 67108864) {
            if (Test-Path -LiteralPath ($devId + '\EFI')) {
                $isBootPart = $true
            }
        }

        $driveCategory = if ($devId -eq $osDrive) {
            'OS Drive'
        } elseif ($isBootPart) {
            'Boot Partition'
        } elseif ($ld.DriveType -eq 2 -or $isUsbBus) {
            'USB Removable'
        } else {
            'Internal Drive'
        }

        $safeLabel = if ([string]::IsNullOrWhiteSpace($labelRaw)) { '(No Label)' } else { ConvertTo-SafeAsciiText $labelRaw }
        if ($safeLabel.Length -gt 22) {
            $safeLabel = $safeLabel.Substring(0, 19) + '...'
        }

        $result += [PSCustomObject]@{
            Drive       = $devId
            RootPath    = ($devId + '\')
            RawLabel    = $labelRaw
            Label       = $safeLabel
            SizeBytes   = $sizeBytes
            SizeDisplay = Format-FileSize $sizeBytes
            FS          = $fs
            DriveType   = $ld.DriveType
            Category    = $driveCategory
        }
    }
    return $result
}

function Show-DrivesTable {
    param([PSCustomObject[]]$Drives)
    Write-Host 'Connected Storage Drives:' -ForegroundColor White
    Write-Host '------------------------------------------------------------------------'
    Write-Host ('{0,-7} | {1,-22} | {2,11} | {3,-7} | {4,-16}' -f 'Drive', 'Label', 'Size', 'FS', 'Type')
    Write-Host '------------------------------------------------------------------------'
    if (-not $Drives -or $Drives.Count -eq 0) {
        Write-Host 'No drives detected.' -ForegroundColor Yellow
    } else {
        foreach ($d in $Drives) {
            $color = switch ($d.Category) {
                'USB Removable'  { 'Green' }
                'OS Drive'       { 'Cyan' }
                'Boot Partition' { 'DarkYellow' }
                default          { 'Gray' }
            }
            $line = '{0,-7} | {1,-22} | {2,11} | {3,-7} | {4,-16}' -f $d.Drive, $d.Label, $d.SizeDisplay, $d.FS, $d.Category
            Write-Host $line -ForegroundColor $color
        }
    }
    Write-Host '------------------------------------------------------------------------'
    Write-Host ''
}

function Read-NullTerminatedAscii {
    param([byte[]]$Bytes, [int]$Offset, [int]$MaxLen = 520)
    if ($Offset -lt 0 -or $Offset -ge $Bytes.Length) { return '' }
    $end = $Offset
    $limit = [Math]::Min($Bytes.Length, $Offset + $MaxLen)
    while ($end -lt $limit -and $Bytes[$end] -ne 0) { $end++ }
    if ($end -le $Offset) { return '' }
    return [Text.Encoding]::Default.GetString($Bytes, $Offset, $end - $Offset)
}

function Read-NullTerminatedUnicode {
    param([byte[]]$Bytes, [int]$Offset, [int]$MaxBytes = 1040)
    if ($Offset -lt 0 -or ($Offset + 1) -ge $Bytes.Length) { return '' }
    $end = $Offset
    $limit = [Math]::Min($Bytes.Length - 1, $Offset + $MaxBytes)
    while ($end -lt $limit -and -not ($Bytes[$end] -eq 0 -and $Bytes[$end + 1] -eq 0)) {
        $end += 2
    }
    if ($end -le $Offset) { return '' }
    return [Text.Encoding]::Unicode.GetString($Bytes, $Offset, $end - $Offset)
}

function Parse-LnkStatic {
    param([string]$LnkPath)
    $res = [ordered]@{
        IsValid          = $false
        LocalBasePath    = ''
        CommonPathSuffix = ''
        RelativePath     = ''
        WorkingDir       = ''
        Arguments        = ''
        IconLocation     = ''
        EnvTarget        = ''
        ResolvedTarget   = ''
        Error            = ''
    }

    try {
        $bytes = [IO.File]::ReadAllBytes($LnkPath)
    } catch {
        $res.Error = $_.Exception.Message
        return [PSCustomObject]$res
    }

    if ($bytes.Length -lt 76) {
        $res.Error = 'File too small for MS-SHLLINK header'
        return [PSCustomObject]$res
    }

    $hdrSize = [BitConverter]::ToUInt32($bytes, 0)
    $expectedClsid = [byte[]]@(0x01,0x14,0x02,0x00,0x00,0x00,0x00,0x00,0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46)
    $clsidMatch = $true
    for ($i = 0; $i -lt 16; $i++) {
        if ($bytes[4 + $i] -ne $expectedClsid[$i]) { $clsidMatch = $false; break }
    }
    if ($hdrSize -ne 0x4C -or -not $clsidMatch) {
        $res.Error = 'Invalid LNK signature'
        return [PSCustomObject]$res
    }

    $res.IsValid = $true
    $linkFlags = [BitConverter]::ToUInt32($bytes, 20)

    $hasIdList   = ($linkFlags -band 0x01) -ne 0
    $hasLinkInfo = ($linkFlags -band 0x02) -ne 0
    $hasName     = ($linkFlags -band 0x04) -ne 0
    $hasRelPath  = ($linkFlags -band 0x08) -ne 0
    $hasWorkDir  = ($linkFlags -band 0x10) -ne 0
    $hasArgs     = ($linkFlags -band 0x20) -ne 0
    $hasIconLoc  = ($linkFlags -band 0x40) -ne 0
    $isUnicode   = ($linkFlags -band 0x80) -ne 0

    $pos = 76
    if ($hasIdList -and ($pos + 2 -le $bytes.Length)) {
        $idListSize = [BitConverter]::ToUInt16($bytes, $pos)
        $pos += 2 + $idListSize
    }

    if ($hasLinkInfo -and ($pos + 4 -le $bytes.Length)) {
        $liSize = [int][BitConverter]::ToUInt32($bytes, $pos)
        if ($liSize -ge 28 -and ($pos + $liSize -le $bytes.Length)) {
            $liHdrSize    = [BitConverter]::ToUInt32($bytes, $pos + 4)
            $liFlags      = [BitConverter]::ToUInt32($bytes, $pos + 8)
            $localBaseOff = [int][BitConverter]::ToUInt32($bytes, $pos + 16)
            $commonOff    = [int][BitConverter]::ToUInt32($bytes, $pos + 24)

            if (($liFlags -band 0x01) -ne 0) {
                if ($liHdrSize -ge 0x24 -and ($pos + 32 -le $bytes.Length)) {
                    $uniLocalOff = [int][BitConverter]::ToUInt32($bytes, $pos + 28)
                    if ($uniLocalOff -gt 0 -and ($pos + $uniLocalOff -lt $pos + $liSize)) {
                        $res.LocalBasePath = Read-NullTerminatedUnicode -Bytes $bytes -Offset ($pos + $uniLocalOff)
                    }
                }
                if ([string]::IsNullOrEmpty($res.LocalBasePath) -and $localBaseOff -gt 0 -and ($pos + $localBaseOff -lt $pos + $liSize)) {
                    $res.LocalBasePath = Read-NullTerminatedAscii -Bytes $bytes -Offset ($pos + $localBaseOff)
                }
            }
            if ($commonOff -gt 0 -and ($pos + $commonOff -lt $pos + $liSize)) {
                $res.CommonPathSuffix = Read-NullTerminatedAscii -Bytes $bytes -Offset ($pos + $commonOff)
            }
        }
        $pos += $liSize
    }

    foreach ($pair in @(
        @{ Flag = $hasName;    Key = 'Description' },
        @{ Flag = $hasRelPath; Key = 'RelativePath' },
        @{ Flag = $hasWorkDir; Key = 'WorkingDir' },
        @{ Flag = $hasArgs;    Key = 'Arguments' },
        @{ Flag = $hasIconLoc; Key = 'IconLocation' }
    )) {
        if ($pair.Flag -and ($pos + 2 -le $bytes.Length)) {
            $cnt = [int][BitConverter]::ToUInt16($bytes, $pos)
            $pos += 2
            if ($isUnicode) {
                $bLen = $cnt * 2
                if ($pos + $bLen -le $bytes.Length) {
                    $val = [Text.Encoding]::Unicode.GetString($bytes, $pos, $bLen)
                    if ($pair.Key -ne 'Description') { $res[$pair.Key] = $val }
                }
                $pos += $bLen
            } else {
                if ($pos + $cnt -le $bytes.Length) {
                    $val = [Text.Encoding]::Default.GetString($bytes, $pos, $cnt)
                    if ($pair.Key -ne 'Description') { $res[$pair.Key] = $val }
                }
                $pos += $cnt
            }
        }
    }

    while ($pos + 8 -le $bytes.Length) {
        $blkSize = [int][BitConverter]::ToUInt32($bytes, $pos)
        if ($blkSize -lt 4 -or ($pos + $blkSize -gt $bytes.Length)) { break }
        $blkSig = [BitConverter]::ToUInt32($bytes, $pos + 4)
        if ($blkSig -eq 0xA0000001 -and $blkSize -ge 788) {
            $uniEnv = Read-NullTerminatedUnicode -Bytes $bytes -Offset ($pos + 268) -MaxBytes 520
            if (-not [string]::IsNullOrWhiteSpace($uniEnv)) {
                $res.EnvTarget = $uniEnv
            } else {
                $res.EnvTarget = Read-NullTerminatedAscii -Bytes $bytes -Offset ($pos + 8) -MaxLen 260
            }
        }
        $pos += $blkSize
    }

    $fullLocal = ($res.LocalBasePath + $res.CommonPathSuffix).Trim()
    if (-not [string]::IsNullOrWhiteSpace($fullLocal)) {
        $res.ResolvedTarget = $fullLocal
    } elseif (-not [string]::IsNullOrWhiteSpace($res.EnvTarget)) {
        $res.ResolvedTarget = $res.EnvTarget
    } else {
        $res.ResolvedTarget = $res.RelativePath
    }

    return [PSCustomObject]$res
}

function Test-MaliciousRootShortcut {
    param(
        [IO.FileInfo]$LnkFile,
        [PSCustomObject]$ParsedLnk,
        [string]$DriveRoot
    )
    if (-not $ParsedLnk.IsValid) {
        return [PSCustomObject]@{ IsMalicious = $false; Reason = 'Unreadable/Invalid LNK' }
    }

    $target = [string]$ParsedLnk.ResolvedTarget
    $rel    = [string]$ParsedLnk.RelativePath
    $args   = [string]$ParsedLnk.Arguments
    $combined = "$target $rel $args"

    foreach ($lb in $script:LolBins) {
        $escaped = [regex]::Escape($lb)
        $stem = [regex]::Escape(([IO.Path]::GetFileNameWithoutExtension($lb)))
        if ($combined -match "(?i)(^|[\\/\s`"''])$escaped($|[\s`"''])" -or
            $combined -match "(?i)(^|[\\/])($stem)\s+[/-]") {
            return [PSCustomObject]@{
                IsMalicious = $true
                Reason      = "Invokes script host / LOLBin ($lb)"
            }
        }
    }

    $hasDangerExt = $false
    $matchedExt = ''
    foreach ($ext in $script:DangerExtensions) {
        $escExt = [regex]::Escape($ext)
        if ($target -match "(?i)$escExt$" -or $rel -match "(?i)$escExt$" -or $args -match "(?i)$escExt([\s`"'']|$)") {
            $hasDangerExt = $true
            $matchedExt = $ext
            break
        }
    }

    if ($hasDangerExt) {
        foreach ($wx in $script:KnownWormExes) {
            if ($combined -match ('(?i)' + [regex]::Escape($wx))) {
                return [PSCustomObject]@{
                    IsMalicious = $true
                    Reason      = "Points to known USB worm payload ($wx)"
                }
            }
        }

        foreach ($wd in $script:KnownWormDirs) {
            if ($combined -match ('(?i)' + [regex]::Escape($wd))) {
                return [PSCustomObject]@{
                    IsMalicious = $true
                    Reason      = "Points to executable inside worm container ($wd)"
                }
            }
        }

        if ($combined -match '(?i)(RECYCLER|\$RECYCLE\.BIN|System Volume Information)') {
            return [PSCustomObject]@{
                IsMalicious = $true
                Reason      = "Points to payload inside protected/recycle folder ($matchedExt)"
            }
        }

        $drivePrefix = $DriveRoot.Substring(0, 2)
        $pointsToDrive = ($rel -ne '') -or ($target.StartsWith($drivePrefix, [StringComparison]::OrdinalIgnoreCase))
        if ($pointsToDrive) {
            $candidatePath = $null
            if ($rel -ne '') {
                try {
                    $candidatePath = [IO.Path]::GetFullPath((Join-Path $DriveRoot $rel))
                } catch {}
            }
            if (-not $candidatePath -and $target.StartsWith($drivePrefix, [StringComparison]::OrdinalIgnoreCase)) {
                $candidatePath = $target
            }

            if ($matchedExt -in @('.vbs','.vbe','.js','.jse','.wsf','.wsh','.bat','.cmd','.scr','.pif','.hta','.ps1')) {
                return [PSCustomObject]@{
                    IsMalicious = $true
                    Reason      = "Root shortcut launches script/screensaver payload on drive ($matchedExt)"
                }
            }

            if ($candidatePath -and (Test-Path -LiteralPath $candidatePath)) {
                try {
                    $tItem = Get-Item -Force -LiteralPath $candidatePath -ErrorAction Stop
                    $parentDir = $tItem.Directory
                    $isHiddenTarget = (($tItem.Attributes -band ([IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System)) -ne 0)
                    $isHiddenParent = $false
                    while ($null -ne $parentDir -and $parentDir.FullName.TrimEnd('\') -ne $DriveRoot.TrimEnd('\')) {
                        if (($parentDir.Attributes -band ([IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System)) -ne 0) {
                            $isHiddenParent = $true
                            break
                        }
                        if (Test-InvisibleName -Name $parentDir.Name) {
                            $isHiddenParent = $true
                            break
                        }
                        $parentDir = $parentDir.Parent
                    }
                    if ($isHiddenTarget -or $isHiddenParent) {
                        return [PSCustomObject]@{
                            IsMalicious = $true
                            Reason      = "Points to hidden executable on drive ($matchedExt)"
                        }
                    }
                } catch {}
            }

            if ($LnkFile.BaseName -match '\(\d+\s*[GMK]B\)$') {
                return [PSCustomObject]@{
                    IsMalicious = $true
                    Reason      = "Decoy drive-capacity shortcut pointing to executable ($matchedExt)"
                }
            }
        }
    }

    return [PSCustomObject]@{ IsMalicious = $false; Reason = 'Benign shortcut' }
}

function Get-ConfirmedWormDirectories {
    return @(
        (Join-Path $env:APPDATA 'Kaspersky PURE v3.0'),
        (Join-Path $env:LOCALAPPDATA 'Kaspersky PURE v3.0'),
        (Join-Path $env:ProgramData 'Kaspersky PURE v3.0'),
        'C:\Kaspersky PURE v3.0'
    )
}

function Test-PathInConfirmedWormDirectory {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $expanded = [Environment]::ExpandEnvironmentVariables($Path).Trim(' ', '"')
    return ($expanded -match '(?i)(^|[\\/])Kaspersky PURE v3\.0([\\/]|$)')
}

function Test-ProtectedExecutablePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    return ($Path -match '(?i)^C:\\Windows\\(System32|SysWOW64)(\\|$)' -or
            $Path -match '(?i)^C:\\Program Files( \(x86\))?(\\|$)')
}

function Test-ConfirmedStartupShortcut {
    param([IO.FileInfo]$Shortcut)
    $parsed = Parse-LnkStatic -LnkPath $Shortcut.FullName
    if (-not $parsed.IsValid) { return $null }
    $references = @($parsed.LocalBasePath, $parsed.RelativePath, $parsed.Arguments)
    foreach ($reference in $references) {
        if (Test-PathInConfirmedWormDirectory -Path $reference) { return $parsed }
        if (-not [string]::IsNullOrWhiteSpace($reference) -and $reference -match '^\.\.[\\/]') {
            try {
                $resolved = [IO.Path]::GetFullPath((Join-Path $Shortcut.DirectoryName $reference))
                if (Test-PathInConfirmedWormDirectory -Path $resolved) { return $parsed }
            } catch {}
        }
    }
    return $null
}

function Test-IsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-HostConfirmedWormArtifacts {
    $artifacts = New-Object System.Collections.Generic.List[object]
    foreach ($path in Get-ConfirmedWormDirectories) {
        if (Test-Path -LiteralPath $path) {
            $artifacts.Add([PSCustomObject]@{ Type = 'Folder'; Path = $path; Name = ''; Value = ''; PID = 0 })
        }
    }

    foreach ($proc in @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)) {
        $path = [string]$proc.ExecutablePath
        if ((Test-PathInConfirmedWormDirectory -Path $path) -and -not (Test-ProtectedExecutablePath -Path $path)) {
            $artifacts.Add([PSCustomObject]@{ Type = 'Process'; Path = $path; Name = [string]$proc.Name; Value = ''; PID = [int]$proc.ProcessId })
        }
    }

    $startupDirs = @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) | Select-Object -Unique
    foreach ($dir in $startupDirs) {
        if (-not [string]::IsNullOrWhiteSpace($dir) -and (Test-Path -LiteralPath $dir)) {
            foreach ($lnk in @(Get-ChildItem -LiteralPath $dir -Force -File -Filter '*.lnk' -ErrorAction SilentlyContinue)) {
                $parsed = Test-ConfirmedStartupShortcut -Shortcut $lnk
                if ($null -ne $parsed) {
                    $details = 'LocalBasePath={0}; RelativePath={1}; Arguments={2}' -f $parsed.LocalBasePath, $parsed.RelativePath, $parsed.Arguments
                    $artifacts.Add([PSCustomObject]@{ Type = 'StartupShortcut'; Path = $lnk.FullName; Name = $lnk.Name; Value = $details; PID = 0 })
                }
            }
        }
    }

    $regPaths = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($key in $regPaths) {
        if (Test-Path -LiteralPath $key) {
            $item = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
            foreach ($property in @($item.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
                $value = [string]$property.Value
                if (Test-PathInConfirmedWormDirectory -Path $value) {
                    $artifacts.Add([PSCustomObject]@{ Type = 'Registry'; Path = $key; Name = $property.Name; Value = $value; PID = 0 })
                }
            }
        }
    }
    return @($artifacts)
}

function Show-ConfirmedHostArtifacts {
    param([object[]]$Artifacts)
    foreach ($artifact in $Artifacts) {
        $detail = switch ($artifact.Type) {
            'Process' { "PID $($artifact.PID) | $($artifact.Name) | $($artifact.Path)" }
            'Registry' { "$($artifact.Path) | $($artifact.Name) = $($artifact.Value)" }
            'StartupShortcut' { "$($artifact.Path) | $($artifact.Value)" }
            default { $artifact.Path }
        }
        Write-Host "  [CONFIRMED] $($artifact.Type): $(ConvertTo-SafeAsciiText $detail)" -ForegroundColor Red
    }
}

function Invoke-HostPreFlightCheck {
    $artifacts = @(Get-HostConfirmedWormArtifacts)
    return [PSCustomObject]@{ Artifacts = $artifacts; IsInfected = ($artifacts.Count -gt 0) }
}

function Save-HostCleanupReport {
    param([string]$LogDir, [string[]]$Lines)
    $file = Join-Path $LogDir ('Host_Cleanup_{0}.txt' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
    [IO.File]::WriteAllLines($file, @('HOST SURGICAL CLEANUP REPORT', ('Generated: ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')), '') + $Lines, [Text.Encoding]::ASCII)
    return $file
}

function Invoke-HostSurgicalCleanup {
    param([PSCustomObject]$PreFlight, [string]$LogDir)
    $log = New-Object System.Collections.Generic.List[string]
    $artifacts = @($PreFlight.Artifacts)
    $needsAdmin = @($artifacts | Where-Object { $_.Path -match '^(?i)(C:\\ProgramData\\|C:\\|HKLM:)' }).Count -gt 0
    $isAdmin = Test-IsAdministrator
    if ($needsAdmin -and -not $isAdmin) {
        Write-Host '[WARN] Run as Administrator for full host cleanup' -ForegroundColor Yellow
        $log.Add('[WARN] Run as Administrator for full host cleanup')
    }
    foreach ($artifact in @($artifacts | Where-Object Type -eq 'Process')) {
        try { Stop-Process -Id $artifact.PID -Force -ErrorAction Stop; $log.Add("[OK] Stopped confirmed process: $($artifact.Path)") }
        catch { $log.Add("[WARN] Could not stop confirmed process: $($artifact.Path) :: $($_.Exception.Message)") }
    }
    Start-Sleep -Seconds 1
    foreach ($artifact in @($artifacts | Where-Object Type -eq 'Process')) {
        if (Get-Process -Id $artifact.PID -ErrorAction SilentlyContinue) { $log.Add("[WARN] Confirmed process remains: $($artifact.Path)") }
        else { $log.Add("[OK] Confirmed process did not return: $($artifact.Path)") }
    }
    foreach ($artifact in @($artifacts | Where-Object Type -eq 'StartupShortcut')) {
        try { Remove-Item -LiteralPath $artifact.Path -Force -ErrorAction Stop; $log.Add("[OK] Removed confirmed Startup shortcut: $($artifact.Path)") }
        catch { $log.Add("[WARN] Could not remove Startup shortcut: $($artifact.Path) :: $($_.Exception.Message)") }
    }
    foreach ($artifact in @($artifacts | Where-Object Type -eq 'Registry')) {
        if ($artifact.Path -match '^HKLM:' -and -not $isAdmin) { $log.Add("[WARN] Skipped HKLM value without elevation: $($artifact.Name)"); continue }
        try { Remove-ItemProperty -LiteralPath $artifact.Path -Name $artifact.Name -Force -ErrorAction Stop; $log.Add("[OK] Removed confirmed registry value: $($artifact.Path)::$($artifact.Name)") }
        catch { $log.Add("[WARN] Could not remove registry value: $($artifact.Path)::$($artifact.Name) :: $($_.Exception.Message)") }
    }
    foreach ($folder in @(Get-ConfirmedWormDirectories)) {
        if (-not (Test-Path -LiteralPath $folder)) { continue }
        if (($folder -match '^(?i)(C:\\ProgramData\\|C:\\Kaspersky)') -and -not $isAdmin) { $log.Add("[WARN] Skipped protected folder without elevation: $folder"); continue }
        try {
            & attrib.exe -r -s -h "$folder\*" /s /d 2>$null
            Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction Stop
            if (Test-Path -LiteralPath $folder) { $log.Add("[WARN] Worm folder remains: $folder") } else { $log.Add("[OK] Removed confirmed worm folder: $folder") }
        } catch { $log.Add("[WARN] Could not remove worm folder: $folder :: $($_.Exception.Message)") }
    }
    $remaining = @(Get-HostConfirmedWormArtifacts)
    if ($remaining.Count -eq 0) { $log.Add('[OK] Post-cleanup verification: no confirmed worm artifacts remain.') }
    else { $log.Add("[WARN] Post-cleanup verification: $($remaining.Count) confirmed artifact(s) remain.") }
    $report = Save-HostCleanupReport -LogDir $LogDir -Lines $log.ToArray()
    Write-Host "[INFO] Host cleanup report saved to: $report" -ForegroundColor Cyan
    return [PSCustomObject]@{ Success = ($remaining.Count -eq 0); Remaining = $remaining; ReportPath = $report }
}

function Invoke-WindowsPersistenceAudit {
    param([string]$LogDir)

    Write-Host ''
    Write-Host '========================================================================' -ForegroundColor Cyan
    Write-Host '             WINDOWS PERSISTENCE AUDIT (READ-ONLY MODE)                 ' -ForegroundColor Cyan
    Write-Host '========================================================================' -ForegroundColor Cyan

    $report = New-Object System.Collections.Generic.List[string]
    $report.Add('MODE: Windows Persistence Audit (Read-Only)')
    $report.Add(('System Drive: {0}' -f $env:SystemDrive))
    $report.Add('')

    $alertsCount = 0

    Write-Host '[1/6] Checking known worm installation paths...' -ForegroundColor White
    $report.Add('--- [1] KNOWN INFECTION PATHS ---')
    $knownPaths = @(
        (Join-Path $env:APPDATA 'Kaspersky PURE v3.0'),
        (Join-Path $env:LOCALAPPDATA 'Kaspersky PURE v3.0')
    )
    foreach ($kp in $knownPaths) {
        if (Test-Path -LiteralPath $kp) {
            $alertsCount++
            $msg = "[WARN] Active infection folder exists: $(ConvertTo-SafeAsciiText $kp)"
            Write-Host "  $msg" -ForegroundColor Red
            $report.Add("  $msg")
            Get-ChildItem -Force -LiteralPath $kp -ErrorAction SilentlyContinue | ForEach-Object {
                $sub = "         - $(ConvertTo-SafeAsciiText $_.Name) ($($_.Length) bytes)"
                Write-Host $sub -ForegroundColor Yellow
                $report.Add($sub)
            }
        } else {
            $msg = "[OK] Not present: $(ConvertTo-SafeAsciiText $kp)"
            Write-Host "  $msg" -ForegroundColor Green
            $report.Add("  $msg")
        }
    }
    $report.Add('')

    Write-Host '[2/6] Auditing active processes (AppData / Temp / Worm names)...' -ForegroundColor White
    $report.Add('--- [2] RUNNING PROCESSES AUDIT ---')
    $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $flaggedProcs = @()
    foreach ($p in $procs) {
        $pName = [string]$p.Name
        $pPath = [string]$p.ExecutablePath
        $pCmd  = [string]$p.CommandLine
        $isWormName = $false
        foreach ($wx in $script:KnownWormExes) {
            if ($pName.Equals($wx, [StringComparison]::OrdinalIgnoreCase) -or
                $pCmd -match ('(?i)' + [regex]::Escape($wx))) {
                $isWormName = $true
                break
            }
        }
        $isSusHost = ($pName -match '^(?i)(wscript|cscript|mshta)\.exe$')
        $isTempOrRoaming = ($pPath -match '(?i)\\AppData\\Local\\Temp\\|\\Users\\Public\\|\\AppData\\Roaming\\Kaspersky PURE')

        if ($isWormName -or $isSusHost -or $isTempOrRoaming) {
            $flaggedProcs += [PSCustomObject]@{
                PID    = $p.ProcessId
                Name   = $pName
                Path   = $pPath
                Reason = if ($isWormName) { 'Known Worm Name' } elseif ($isSusHost) { 'Script Host Active' } else { 'Temp/Public Path' }
            }
        }
    }
    if ($flaggedProcs.Count -eq 0) {
        Write-Host '  [OK] No suspicious worm or script-host processes detected.' -ForegroundColor Green
        $report.Add('  [OK] No suspicious worm or script-host processes detected.')
    } else {
        foreach ($fp in $flaggedProcs) {
            $alertsCount++
            $line = "  [WARN] PID $($fp.PID) | $($fp.Name) [$($fp.Reason)] -> $(ConvertTo-SafeAsciiText $fp.Path)"
            Write-Host $line -ForegroundColor Yellow
            $report.Add($line)
        }
    }
    $report.Add('')

    Write-Host '[3/6] Auditing Startup folders (User & All Users)...' -ForegroundColor White
    $report.Add('--- [3] STARTUP FOLDERS ---')
    $startupDirs = @(
        [Environment]::GetFolderPath('Startup'),
        [Environment]::GetFolderPath('CommonStartup')
    )
    foreach ($sd in $startupDirs) {
        if ([string]::IsNullOrWhiteSpace($sd)) { continue }
        $report.Add("  Folder: $(ConvertTo-SafeAsciiText $sd)")
        if (Test-Path -LiteralPath $sd) {
            $sItems = @(Get-ChildItem -Force -LiteralPath $sd -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -ne 'desktop.ini' })
            if ($sItems.Count -eq 0) {
                Write-Host "  [OK] Clean (empty): $(ConvertTo-SafeAsciiText $sd)" -ForegroundColor Green
                $report.Add('    [OK] Empty')
            } else {
                foreach ($si in $sItems) {
                    $targetInfo = ''
                    $isSus = $false
                    if ($si.Extension -ieq '.lnk') {
                        $pl = Parse-LnkStatic -LnkPath $si.FullName
                        $targetInfo = " -> $(ConvertTo-SafeAsciiText $pl.ResolvedTarget) $(ConvertTo-SafeAsciiText $pl.Arguments)"
                        if ("$($pl.ResolvedTarget) $($pl.Arguments)" -match '(?i)(AppData|Temp|Kaspersky PURE|wscript|cscript|mshta|powershell|cmd\.exe|winlogin|taskmngr|spoolsvc|svhost)') {
                            $isSus = $true
                        }
                    } elseif ($si.Extension -in $script:DangerExtensions) {
                        $isSus = $true
                    }
                    $tag = if ($isSus) { $alertsCount++; '[WARN]' } else { '[INFO]' }
                    $col = if ($isSus) { 'Yellow' } else { 'Gray' }
                    $msg = "    $tag $(ConvertTo-SafeAsciiText $si.Name)$targetInfo"
                    Write-Host $msg -ForegroundColor $col
                    $report.Add($msg)
                }
            }
        }
    }
    $report.Add('')

    Write-Host '[4/6] Auditing Registry (Run, RunOnce, Winlogon)...' -ForegroundColor White
    $report.Add('--- [4] REGISTRY PERSISTENCE KEYS ---')
    $regPaths = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
        'HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    )
    foreach ($rp in $regPaths) {
        $report.Add("  Key: $rp")
        if (Test-Path -LiteralPath $rp) {
            $obj = Get-ItemProperty -LiteralPath $rp -ErrorAction SilentlyContinue
            if ($null -ne $obj) {
                $props = @($obj.PSObject.Properties | Where-Object {
                    $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$'
                })
                if ($rp -match 'Winlogon$') {
                    $props = @($props | Where-Object { $_.Name -in @('Shell', 'Userinit', 'Taskman') })
                }
                if ($props.Count -eq 0) {
                    $report.Add('    [OK] Empty')
                } else {
                    foreach ($pr in $props) {
                        $valStr = [string]$pr.Value
                        $isSusReg = $false
                        if ($rp -match 'Winlogon$') {
                            if ($pr.Name -eq 'Shell' -and $valStr.Trim() -ne 'explorer.exe') { $isSusReg = $true }
                            if ($pr.Name -eq 'Userinit' -and $valStr -notmatch '^(?i)C:\\Windows\\system32\\userinit\.exe,?\s*$') { $isSusReg = $true }
                        } elseif ($valStr -match '(?i)(Kaspersky PURE|wscript|cscript|mshta|powershell|\\Temp\\|\\Users\\Public\\|winlogin|taskmngr|spoolsvc|svhost)') {
                            $isSusReg = $true
                        }
                        $tag = if ($isSusReg) { $alertsCount++; '[WARN]' } else { '[INFO]' }
                        $col = if ($isSusReg) { 'Yellow' } else { 'Gray' }
                        $line = "    $tag $(ConvertTo-SafeAsciiText $pr.Name) = $(ConvertTo-SafeAsciiText $valStr)"
                        if ($isSusReg) { Write-Host $line -ForegroundColor $col }
                        $report.Add($line)
                    }
                }
            }
        }
    }
    Write-Host '  [OK] Registry Run/RunOnce/Winlogon check completed.' -ForegroundColor Green
    $report.Add('')

    Write-Host '[5/6] Auditing non-Microsoft Scheduled Tasks...' -ForegroundColor White
    $report.Add('--- [5] SCHEDULED TASKS (NON-MICROSOFT) ---')
    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notmatch '^\\Microsoft\\' })
    $susTaskCount = 0
    foreach ($t in $tasks) {
        $actText = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; '
        $isSusTask = ($actText -match '(?i)(AppData\\Local\\Temp|Kaspersky PURE|wscript|cscript|mshta|powershell|winlogin|taskmngr|spoolsvc|svhost)')
        $tag = if ($isSusTask) { $alertsCount++; $susTaskCount++; '[WARN]' } else { '[INFO]' }
        $line = "  $tag [$($t.State)] $(ConvertTo-SafeAsciiText ($t.TaskPath + $t.TaskName)) -> $(ConvertTo-SafeAsciiText $actText)"
        if ($isSusTask) { Write-Host $line -ForegroundColor Yellow }
        $report.Add($line)
    }
    if ($susTaskCount -eq 0) {
        Write-Host "  [OK] Checked $($tasks.Count) non-Microsoft task(s); none flagged as worm persistence." -ForegroundColor Green
    }
    $report.Add('')

    Write-Host '[6/6] Auditing WMI Event Subscriptions...' -ForegroundColor White
    $report.Add('--- [6] WMI EVENT SUBSCRIPTIONS ---')
    $wmiSus = 0
    foreach ($cls in @('CommandLineEventConsumer', 'ActiveScriptEventConsumer')) {
        $consumers = @(Get-CimInstance -Namespace 'root\subscription' -ClassName $cls -ErrorAction SilentlyContinue)
        if ($consumers.Count -gt 0) {
            foreach ($c in $consumers) {
                $wmiSus++
                $alertsCount++
                $line = "  [WARN] WMI $cls found: Name=$(ConvertTo-SafeAsciiText ([string]$c.Name))"
                Write-Host $line -ForegroundColor Yellow
                $report.Add($line)
            }
        } else {
            $report.Add("  [OK] $cls : None")
        }
    }
    if ($wmiSus -eq 0) {
        Write-Host '  [OK] No malicious WMI CommandLine/ActiveScript consumers found.' -ForegroundColor Green
    }
    $report.Add('')
    $report.Add("SUMMARY: Total Warnings Requiring Review = $alertsCount")

    $savedPath = Save-LogReport -LogDir $LogDir -Prefix 'Persistence_Audit_OS' -Lines $report.ToArray()
    Write-Host ''
    if ($alertsCount -eq 0) {
        Write-Host '[OK] Persistence audit completed: 0 active worm indicators found.' -ForegroundColor Green
    } else {
        Write-Host "[WARN] Persistence audit completed with $alertsCount item(s) to review." -ForegroundColor Yellow
    }
    Write-Host "[INFO] Report saved to: $savedPath" -ForegroundColor Cyan
}

function Invoke-ReadOnlyDriveScan {
    param([PSCustomObject]$DriveInfo)

    $root = $DriveInfo.RootPath
    Write-Host ''
    Write-Host '========================================================================' -ForegroundColor Cyan
    Write-Host "  READ-ONLY FORENSIC SCAN ON $($DriveInfo.Drive) ($($DriveInfo.Label))  " -ForegroundColor Cyan
    Write-Host '========================================================================' -ForegroundColor Cyan

    $maliciousLnks   = New-Object System.Collections.Generic.List[object]
    $benignLnks      = New-Object System.Collections.Generic.List[object]
    $wormContainers  = New-Object System.Collections.Generic.List[object]
    $invisibleDirs   = New-Object System.Collections.Generic.List[object]
    $autorunFiles    = New-Object System.Collections.Generic.List[object]
    $hiddenUserItems = New-Object System.Collections.Generic.List[object]

    $rootItems = @(Get-ChildItem -Force -LiteralPath $root -ErrorAction SilentlyContinue)

    foreach ($item in $rootItems) {
        $name = $item.Name

        if ($script:SystemProtectedDirs -contains $name -or $name -match '^FOUND\.\d+$') {
            continue
        }

        if (-not $item.PSIsContainer -and $item.Extension -ieq '.lnk') {
            $parsed = Parse-LnkStatic -LnkPath $item.FullName
            $verdict = Test-MaliciousRootShortcut -LnkFile $item -ParsedLnk $parsed -DriveRoot $root
            $lnkObj = [PSCustomObject]@{
                FullName = $item.FullName
                Name     = $item.Name
                SafeName = ConvertTo-SafeAsciiText $item.Name
                Target   = ConvertTo-SafeAsciiText $parsed.ResolvedTarget
                Args     = ConvertTo-SafeAsciiText $parsed.Arguments
                Reason   = $verdict.Reason
            }
            if ($verdict.IsMalicious) {
                $maliciousLnks.Add($lnkObj)
            } else {
                $benignLnks.Add($lnkObj)
            }
            continue
        }

        if (-not $item.PSIsContainer -and $name -ieq 'autorun.inf') {
            $preview = ''
            try {
                $rawLines = @(Get-Content -LiteralPath $item.FullName -TotalCount 5 -ErrorAction SilentlyContinue)
                $preview = ConvertTo-SafeAsciiText (($rawLines -join ' ; ').Trim())
            } catch {}
            $autorunFiles.Add([PSCustomObject]@{
                FullName = $item.FullName
                SafeName = ConvertTo-SafeAsciiText $name
                Preview  = $preview
            })
            continue
        }

        if ($item.PSIsContainer) {
            $isWormDir = $false
            foreach ($wd in $script:KnownWormDirs) {
                if ($name.Equals($wd, [StringComparison]::OrdinalIgnoreCase)) {
                    $isWormDir = $true
                    break
                }
            }
            $vaultSub  = Join-Path $item.FullName 'Vault'
            $systemSub = Join-Path $item.FullName 'System'
            if (-not $isWormDir -and (Test-Path -LiteralPath $vaultSub) -and (Test-Path -LiteralPath $systemSub)) {
                foreach ($wx in $script:KnownWormExes) {
                    if (Test-Path -LiteralPath (Join-Path $systemSub $wx)) {
                        $isWormDir = $true
                        break
                    }
                }
            }

            if ($isWormDir) {
                $vCount = if (Test-Path -LiteralPath $vaultSub) { @(Get-ChildItem -Force -LiteralPath $vaultSub -ErrorAction SilentlyContinue).Count } else { 0 }
                $sCount = if (Test-Path -LiteralPath $systemSub) { @(Get-ChildItem -Force -LiteralPath $systemSub -ErrorAction SilentlyContinue).Count } else { 0 }
                $wormContainers.Add([PSCustomObject]@{
                    FullName    = $item.FullName
                    Name        = $name
                    SafeName    = ConvertTo-SafeAsciiText $name
                    VaultPath   = $vaultSub
                    HasVault    = (Test-Path -LiteralPath $vaultSub)
                    VaultCount  = $vCount
                    SystemPath  = $systemSub
                    SystemCount = $sCount
                })
                continue
            }

            if (Test-InvisibleName -Name $name) {
                $childCount = @(Get-ChildItem -Force -LiteralPath $item.FullName -ErrorAction SilentlyContinue).Count
                $invisibleDirs.Add([PSCustomObject]@{
                    FullName   = $item.FullName
                    Name       = $name
                    SafeName   = ConvertTo-SafeAsciiText $name
                    ChildCount = $childCount
                    Location   = 'Root'
                })
                continue
            }
        }

        $isHS = (($item.Attributes -band ([IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System)) -ne 0)
        if ($isHS) {
            $hiddenUserItems.Add([PSCustomObject]@{
                FullName = $item.FullName
                SafeName = ConvertTo-SafeAsciiText $name
                ItemType = if ($item.PSIsContainer) { 'Folder' } else { 'File' }
                Attrs    = [string]$item.Attributes
            })
        }
    }

    foreach ($wc in $wormContainers) {
        if ($wc.HasVault) {
            $vItems = @(Get-ChildItem -Force -LiteralPath $wc.VaultPath -ErrorAction SilentlyContinue)
            foreach ($vi in $vItems) {
                if ($vi.PSIsContainer -and (Test-InvisibleName -Name $vi.Name)) {
                    $cCount = @(Get-ChildItem -Force -LiteralPath $vi.FullName -ErrorAction SilentlyContinue).Count
                    $invisibleDirs.Add([PSCustomObject]@{
                        FullName   = $vi.FullName
                        Name       = $vi.Name
                        SafeName   = ConvertTo-SafeAsciiText $vi.Name
                        ChildCount = $cCount
                        Location   = 'Inside Vault'
                    })
                }
            }
        }
    }

    Write-Host '[SCAN SUMMARY]' -ForegroundColor White
    Write-Host '------------------------------------------------------------------------'
    Write-Host ("  Malicious Root Shortcuts (.lnk) : {0}" -f $maliciousLnks.Count) -ForegroundColor ($(if ($maliciousLnks.Count -gt 0) { 'Red' } else { 'Green' }))
    foreach ($ml in $maliciousLnks) {
        Write-Host ("    [WARN] {0} -> {1} ({2})" -f $ml.SafeName, $ml.Target, $ml.Reason) -ForegroundColor Yellow
    }

    Write-Host ("  Benign Root Shortcuts (.lnk)    : {0}" -f $benignLnks.Count) -ForegroundColor Gray

    Write-Host ("  Malware / Vault Containers      : {0}" -f $wormContainers.Count) -ForegroundColor ($(if ($wormContainers.Count -gt 0) { 'Red' } else { 'Green' }))
    foreach ($wc in $wormContainers) {
        Write-Host ("    [WARN] {0} (Vault items: {1} | Malware System items: {2})" -f $wc.SafeName, $wc.VaultCount, $wc.SystemCount) -ForegroundColor Yellow
    }

    Write-Host ("  Invisible-Name Folders          : {0}" -f $invisibleDirs.Count) -ForegroundColor ($(if ($invisibleDirs.Count -gt 0) { 'Yellow' } else { 'Green' }))
    foreach ($id in $invisibleDirs) {
        Write-Host ("    [WARN] {0} [{1}] ({2} item(s))" -f $id.SafeName, $id.Location, $id.ChildCount) -ForegroundColor Yellow
    }

    Write-Host ("  Autorun.inf Files               : {0}" -f $autorunFiles.Count) -ForegroundColor ($(if ($autorunFiles.Count -gt 0) { 'Red' } else { 'Green' }))
    foreach ($af in $autorunFiles) {
        Write-Host ("    [WARN] {0} -> {1}" -f $af.SafeName, $af.Preview) -ForegroundColor Yellow
    }

    Write-Host ("  Hidden/System User Items (+H/+S): {0}" -f $hiddenUserItems.Count) -ForegroundColor ($(if ($hiddenUserItems.Count -gt 0) { 'Yellow' } else { 'Green' }))
    $previewLimit = [Math]::Min(10, $hiddenUserItems.Count)
    for ($i = 0; $i -lt $previewLimit; $i++) {
        $hi = $hiddenUserItems[$i]
        Write-Host ("    [INFO] [{0}] {1} ({2})" -f $hi.ItemType, $hi.SafeName, $hi.Attrs) -ForegroundColor Gray
    }
    if ($hiddenUserItems.Count -gt 10) {
        Write-Host ("    ... and {0} more hidden item(s)." -f ($hiddenUserItems.Count - 10)) -ForegroundColor Gray
    }
    Write-Host '------------------------------------------------------------------------'

    $totalIssues = $maliciousLnks.Count + $wormContainers.Count + $invisibleDirs.Count + $autorunFiles.Count + $hiddenUserItems.Count

    return [PSCustomObject]@{
        DriveInfo       = $DriveInfo
        MaliciousLnks   = $maliciousLnks
        BenignLnks      = $benignLnks
        WormContainers  = $wormContainers
        InvisibleDirs   = $invisibleDirs
        AutorunFiles    = $autorunFiles
        HiddenUserItems = $hiddenUserItems
        TotalIssues     = $totalIssues
    }
}

function Get-UniqueDestinationPath {
    param(
        [string]$Directory,
        [string]$BaseName,
        [string]$Extension = '',
        [bool]$StartWithoutNumber = $true
    )
    if ($StartWithoutNumber) {
        $candidate = Join-Path $Directory ($BaseName + $Extension)
        if (-not (Test-Path -LiteralPath $candidate)) {
            return $candidate
        }
    }
    $idx = if ($StartWithoutNumber) { 2 } else { 1 }
    while ($true) {
        $candidate = Join-Path $Directory ('{0}_{1}{2}' -f $BaseName, $idx, $Extension)
        if (-not (Test-Path -LiteralPath $candidate)) {
            return $candidate
        }
        $idx++
    }
}

function Clear-ItemHiddenSystemReadOnly {
    param([IO.FileSystemInfo]$Item)
    $mask = (-bnot ([IO.FileAttributes]::ReadOnly -bor [IO.FileAttributes]::System -bor [IO.FileAttributes]::Hidden))
    try {
        $newAttr = $Item.Attributes -band $mask
        if ($newAttr -eq 0 -and -not $Item.PSIsContainer) {
            $newAttr = [IO.FileAttributes]::Normal
        }
        $Item.Attributes = $newAttr
    } catch {}
}

function Remove-MalwareContainerSafely {
    param(
        [string]$ContainerPath,
        [System.Collections.Generic.List[string]]$LogLines
    )
    if (-not (Test-Path -LiteralPath $ContainerPath)) { return }

    $vaultPath = Join-Path $ContainerPath 'Vault'
    if (Test-Path -LiteralPath $vaultPath) {
        $remCount = @(Get-ChildItem -Force -LiteralPath $vaultPath -ErrorAction SilentlyContinue).Count
        if ($remCount -ne 0) {
            $msg = "[WARN] Safety abort: Vault is NOT empty ($remCount item(s) remain) in $(ConvertTo-SafeAsciiText $ContainerPath). Container was NOT deleted."
            Write-Host "  $msg" -ForegroundColor Red
            $LogLines.Add("  $msg")
            return
        }
    }

    Get-ChildItem -Force -Recurse -LiteralPath $ContainerPath -ErrorAction SilentlyContinue | ForEach-Object {
        Clear-ItemHiddenSystemReadOnly -Item $_
    }
    try {
        $cItem = Get-Item -Force -LiteralPath $ContainerPath -ErrorAction SilentlyContinue
        if ($null -ne $cItem) { Clear-ItemHiddenSystemReadOnly -Item $cItem }
    } catch {}

    Get-ChildItem -Force -Recurse -File -LiteralPath $ContainerPath -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop
            $msg = "[OK] Deleted malware file: $(ConvertTo-SafeAsciiText $_.FullName)"
            Write-Host "  $msg" -ForegroundColor Green
            $LogLines.Add("  $msg")
        } catch {
            $msg = "[WARN] Could not delete $(ConvertTo-SafeAsciiText $_.FullName) (locked/blocked by OS or AV): $($_.Exception.Message)"
            Write-Host "  $msg" -ForegroundColor Yellow
            $LogLines.Add("  $msg")
        }
    }

    Get-ChildItem -Force -Recurse -Directory -LiteralPath $ContainerPath -ErrorAction SilentlyContinue |
        Sort-Object { $_.FullName.Length } -Descending | ForEach-Object {
            if (@(Get-ChildItem -Force -LiteralPath $_.FullName -ErrorAction SilentlyContinue).Count -eq 0) {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
            }
        }

    if (@(Get-ChildItem -Force -LiteralPath $ContainerPath -ErrorAction SilentlyContinue).Count -eq 0) {
        Remove-Item -LiteralPath $ContainerPath -Force -ErrorAction SilentlyContinue
        $msg = "[OK] Removed malware folder: $(ConvertTo-SafeAsciiText $ContainerPath)"
        Write-Host "  $msg" -ForegroundColor Green
        $LogLines.Add("  $msg")
    } else {
        $msg = "[WARN] Malware folder still has locked file(s): $(ConvertTo-SafeAsciiText $ContainerPath)"
        Write-Host "  $msg" -ForegroundColor Yellow
        $LogLines.Add("  $msg")
    }
}

function Invoke-DriveRecoveryAndCleanup {
    param(
        [PSCustomObject]$ScanResult,
        [string]$LogDir
    )

    $driveInfo = $ScanResult.DriveInfo
    $root = $driveInfo.RootPath
    $osDrive = ($env:SystemDrive).TrimEnd('\').ToUpper()

    if ($driveInfo.Drive -eq $osDrive) {
        Write-Host '[ERR] Safety block: Refusing to run USB cleanup on OS drive.' -ForegroundColor Red
        return
    }

    if ($driveInfo.Category -eq 'Internal Drive') {
        Write-Host ''
        Write-Host "[WARN] $($driveInfo.Drive) is classified as an INTERNAL DRIVE (non-USB)." -ForegroundColor Yellow
        $confirmInternal = (Read-Host 'Type YES in capital letters to confirm recovery/cleanup on this drive').Trim()
        if ($confirmInternal -cne 'YES') {
            Write-Host '[INFO] Cleanup cancelled by user.' -ForegroundColor Gray
            return
        }
    }

    $log = New-Object System.Collections.Generic.List[string]
    $log.Add(('TARGET DRIVE : {0} ({1}) | FS: {2} | Type: {3}' -f $driveInfo.Drive, $driveInfo.Label, $driveInfo.FS, $driveInfo.Category))
    $log.Add(('SCAN ISSUES  : {0}' -f $ScanResult.TotalIssues))
    $log.Add('')
    $log.Add('--- RECOVERY & CLEANUP ACTIONS ---')

    Write-Host ''
    Write-Host 'Starting safe recovery and cleanup...' -ForegroundColor Cyan

    $recoveredFoldersToInspect = New-Object System.Collections.Generic.List[string]

    foreach ($wc in $ScanResult.WormContainers) {
        if ($wc.HasVault -and (Test-Path -LiteralPath $wc.VaultPath)) {
            $vaultItems = @(Get-ChildItem -Force -LiteralPath $wc.VaultPath -ErrorAction SilentlyContinue)
            foreach ($vi in $vaultItems) {
                $destPath = $null
                if ($vi.PSIsContainer -and (Test-InvisibleName -Name $vi.Name)) {
                    $destPath = Get-UniqueDestinationPath -Directory $root -BaseName 'Recovered_Hidden_Folder'
                } else {
                    $candidate = Join-Path $root $vi.Name
                    if (-not (Test-Path -LiteralPath $candidate)) {
                        $destPath = $candidate
                    } else {
                        if ($vi.PSIsContainer) {
                            $destPath = Get-UniqueDestinationPath -Directory $root -BaseName ($vi.Name + '_Recovered') -StartWithoutNumber $false
                        } else {
                            $bName = [IO.Path]::GetFileNameWithoutExtension($vi.Name)
                            $ext   = [IO.Path]::GetExtension($vi.Name)
                            $destPath = Get-UniqueDestinationPath -Directory $root -BaseName ($bName + '_Recovered') -Extension $ext -StartWithoutNumber $false
                        }
                    }
                }

                try {
                    Move-Item -LiteralPath $vi.FullName -Destination $destPath -ErrorAction Stop
                    $destLeaf = Split-Path -Path $destPath -Leaf
                    $msg = "[OK] Restored from Vault: $(ConvertTo-SafeAsciiText $vi.Name) -> $(ConvertTo-SafeAsciiText $destLeaf)"
                    Write-Host "  $msg" -ForegroundColor Green
                    $log.Add("  $msg")
                    if (Test-Path -LiteralPath $destPath -PathType Container) {
                        if ($destLeaf -like 'Recovered_Hidden_Folder*') {
                            $recoveredFoldersToInspect.Add($destPath)
                        }
                    }
                } catch {
                    $msg = "[WARN] Failed moving $(ConvertTo-SafeAsciiText $vi.FullName): $($_.Exception.Message)"
                    Write-Host "  $msg" -ForegroundColor Red
                    $log.Add("  $msg")
                }
            }
        }
    }

    $currentRootDirs = @(Get-ChildItem -Force -Directory -LiteralPath $root -ErrorAction SilentlyContinue)
    foreach ($rd in $currentRootDirs) {
        if (Test-InvisibleName -Name $rd.Name) {
            $newInvisibleDest = Get-UniqueDestinationPath -Directory $root -BaseName 'Recovered_Hidden_Folder'
            try {
                Move-Item -LiteralPath $rd.FullName -Destination $newInvisibleDest -ErrorAction Stop
                $newLeaf = Split-Path -Path $newInvisibleDest -Leaf
                $msg = "[OK] Renamed invisible folder $(ConvertTo-SafeAsciiText $rd.Name) -> $newLeaf"
                Write-Host "  $msg" -ForegroundColor Green
                $log.Add("  $msg")
                $recoveredFoldersToInspect.Add($newInvisibleDest)
            } catch {
                $msg = "[WARN] Failed renaming invisible folder: $($_.Exception.Message)"
                Write-Host "  $msg" -ForegroundColor Yellow
                $log.Add("  $msg")
            }
        }
    }

    foreach ($rf in $recoveredFoldersToInspect) {
        foreach ($wd in $script:KnownWormDirs) {
            $nestedWorm = Join-Path $rf $wd
            if (Test-Path -LiteralPath $nestedWorm) {
                $nestedVault = Join-Path $nestedWorm 'Vault'
                if (Test-Path -LiteralPath $nestedVault) {
                    $nestedDest = Get-UniqueDestinationPath -Directory $rf -BaseName 'Recovered_Nested_Vault'
                    New-Item -ItemType Directory -Path $nestedDest -Force -ErrorAction SilentlyContinue | Out-Null
                    foreach ($nvi in @(Get-ChildItem -Force -LiteralPath $nestedVault -ErrorAction SilentlyContinue)) {
                        $tPath = Join-Path $nestedDest $nvi.Name
                        if (Test-Path -LiteralPath $tPath) {
                            $tPath = Get-UniqueDestinationPath -Directory $nestedDest -BaseName ($nvi.Name + '_Recovered') -StartWithoutNumber $false
                        }
                        try {
                            Move-Item -LiteralPath $nvi.FullName -Destination $tPath -ErrorAction Stop
                            $msg = "[OK] Restored nested Vault item: $(ConvertTo-SafeAsciiText $nvi.Name) -> $(ConvertTo-SafeAsciiText $nestedDest)"
                            Write-Host "  $msg" -ForegroundColor Green
                            $log.Add("  $msg")
                        } catch {}
                    }
                }
                Remove-MalwareContainerSafely -ContainerPath $nestedWorm -LogLines $log
            }
        }
    }

    Write-Host '  [INFO] Clearing Hidden/System/ReadOnly attributes on user files...' -ForegroundColor White
    $wormNamesLower = @($script:KnownWormDirs | ForEach-Object { $_.ToLowerInvariant() })
    $userItems = @(Get-ChildItem -Force -LiteralPath $root -ErrorAction SilentlyContinue | Where-Object {
        ($script:SystemProtectedDirs -notcontains $_.Name) -and
        ($_.Name -notmatch '^FOUND\.\d+$') -and
        ($wormNamesLower -notcontains $_.Name.ToLowerInvariant()) -and
        ($_.Name -ine 'autorun.inf')
    })

    $unhiddenCount = 0
    foreach ($ui in $userItems) {
        $isMalLnk = $false
        foreach ($ml in $ScanResult.MaliciousLnks) {
            if ($ui.FullName.Equals($ml.FullName, [StringComparison]::OrdinalIgnoreCase)) {
                $isMalLnk = $true
                break
            }
        }
        if ($isMalLnk) { continue }

        Clear-ItemHiddenSystemReadOnly -Item $ui
        $unhiddenCount++
        if ($ui.PSIsContainer) {
            Get-ChildItem -Force -Recurse -LiteralPath $ui.FullName -ErrorAction SilentlyContinue | ForEach-Object {
                Clear-ItemHiddenSystemReadOnly -Item $_
            }
        }
    }
    $msgAttr = "[OK] Cleared -R -S -H attributes across $unhiddenCount top-level user item(s) and their contents."
    Write-Host "  $msgAttr" -ForegroundColor Green
    $log.Add("  $msgAttr")

    foreach ($ml in $ScanResult.MaliciousLnks) {
        if (Test-Path -LiteralPath $ml.FullName) {
            try {
                $fItem = Get-Item -Force -LiteralPath $ml.FullName -ErrorAction SilentlyContinue
                if ($null -ne $fItem) { Clear-ItemHiddenSystemReadOnly -Item $fItem }
                Remove-Item -LiteralPath $ml.FullName -Force -ErrorAction Stop
                $msg = "[OK] Deleted malicious shortcut: $($ml.SafeName) (Target: $($ml.Target))"
                Write-Host "  $msg" -ForegroundColor Green
                $log.Add("  $msg")
            } catch {
                $msg = "[WARN] Failed deleting shortcut $($ml.SafeName): $($_.Exception.Message)"
                Write-Host "  $msg" -ForegroundColor Yellow
                $log.Add("  $msg")
            }
        }
    }

    foreach ($af in $ScanResult.AutorunFiles) {
        if (Test-Path -LiteralPath $af.FullName) {
            try {
                $aItem = Get-Item -Force -LiteralPath $af.FullName -ErrorAction SilentlyContinue
                if ($null -ne $aItem) { Clear-ItemHiddenSystemReadOnly -Item $aItem }
                Remove-Item -LiteralPath $af.FullName -Force -ErrorAction Stop
                $msg = "[OK] Deleted autorun file: $($af.SafeName)"
                Write-Host "  $msg" -ForegroundColor Green
                $log.Add("  $msg")
            } catch {
                $msg = "[WARN] Failed deleting $($af.SafeName): $($_.Exception.Message)"
                Write-Host "  $msg" -ForegroundColor Yellow
                $log.Add("  $msg")
            }
        }
    }

    foreach ($wc in $ScanResult.WormContainers) {
        Remove-MalwareContainerSafely -ContainerPath $wc.FullName -LogLines $log
    }

    Write-Host ''
    $fixExp = (Read-Host 'Restore Windows Explorer hidden files & extensions settings? [Y/N]').Trim()
    if ($fixExp -match '^(?i)Y(ES)?$') {
        $advKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
        try {
            Set-ItemProperty -Path $advKey -Name 'Hidden' -Value 1 -Type DWord -ErrorAction Stop
            Set-ItemProperty -Path $advKey -Name 'HideFileExt' -Value 0 -Type DWord -ErrorAction Stop
            $msg = '[OK] Restored Windows Explorer settings (Hidden = 1, HideFileExt = 0).'
            Write-Host "  $msg" -ForegroundColor Green
            $log.Add("  $msg")
        } catch {
            $msg = "[WARN] Could not update Explorer registry settings: $($_.Exception.Message)"
            Write-Host "  $msg" -ForegroundColor Yellow
            $log.Add("  $msg")
        }
    } else {
        $log.Add('  [INFO] Windows Explorer registry settings left unchanged by user.')
    }

    $log.Add('')
    $log.Add('--- FINAL ROOT INVENTORY ---')
    foreach ($fi in @(Get-ChildItem -Force -LiteralPath $root -ErrorAction SilentlyContinue)) {
        $kind = if ($fi.PSIsContainer) { 'DIR ' } else { 'FILE' }
        $log.Add(('  [{0}] {1} ({2})' -f $kind, (ConvertTo-SafeAsciiText $fi.Name), [string]$fi.Attributes))
    }

    $driveTag = $driveInfo.Drive.TrimEnd(':')
    $savedReport = Save-LogReport -LogDir $LogDir -Prefix "USB_Fix_Drive_$driveTag" -Lines $log.ToArray()
    Write-Host ''
    Write-Host '[OK] Recovery and cleanup completed.' -ForegroundColor Green
    Write-Host "[INFO] Report saved to: $savedReport" -ForegroundColor Cyan
}

function Start-RescueMainLoop {
    $logInfo = Initialize-LogDirectory

    while ($true) {
        Show-Banner -LogInfo $logInfo
        $drives = @(Get-ConnectedDrivesInfo)
        Show-DrivesTable -Drives $drives

        $choice = (Read-Host 'Enter drive letter (e.g., E or C) | [R] Refresh | [0] Exit').Trim()
        if ([string]::IsNullOrWhiteSpace($choice)) { continue }

        if ($choice -eq '0') {
            Write-Host ''
            Write-Host '[INFO] Exiting USB Shortcut Fix.' -ForegroundColor Cyan
            break
        }
        if ($choice -match '^(?i)R$') {
            continue
        }

        $cleanLetter = $choice.TrimEnd('\').TrimEnd(':').ToUpper()
        if ($cleanLetter -notmatch '^[A-Z]$') {
            Write-Host ''
            Write-Host "[WARN] Invalid input '$choice'. Please enter a single drive letter, R, or 0." -ForegroundColor Yellow
            Start-Sleep -Seconds 2
            continue
        }

        $targetId = "${cleanLetter}:"
        $selectedDrive = $drives | Where-Object { $_.Drive -eq $targetId } | Select-Object -First 1
        if ($null -eq $selectedDrive) {
            Write-Host ''
            Write-Host "[WARN] Drive $targetId was not found among connected drives." -ForegroundColor Yellow
            Start-Sleep -Seconds 2
            continue
        }

        if ($selectedDrive.Category -eq 'OS Drive') {
            Write-Host ''
            Write-Host "[WARN] $targetId is the Operating System Drive ($env:SystemDrive)." -ForegroundColor Yellow
            Write-Host '[INFO] USB file cleanup/deletion is strictly blocked on the OS Drive.' -ForegroundColor Gray
            $ans = (Read-Host 'Run Windows Persistence Audit - Read-Only on this PC? [Y/N]').Trim()
            if ($ans -match '^(?i)Y(ES)?$') {
                Invoke-WindowsPersistenceAudit -LogDir $logInfo.Path
                $hostCheck = Invoke-HostPreFlightCheck
                if ($hostCheck.IsInfected) {
                    Write-Host ''
                    Write-Host 'Confirmed USB worm artifacts found on Host PC. Run surgical cleanup now? [Y/N]' -ForegroundColor Yellow
                    Show-ConfirmedHostArtifacts -Artifacts $hostCheck.Artifacts
                    $hostAnswer = (Read-Host 'Run surgical cleanup now? [Y/N]').Trim()
                    if ($hostAnswer -match '^(?i)Y(ES)?$') {
                        [void](Invoke-HostSurgicalCleanup -PreFlight $hostCheck -LogDir $logInfo.Path)
                    }
                }
            }
            Wait-EnterKey
            continue
        }

        if ($selectedDrive.Category -eq 'Boot Partition') {
            Write-Host ''
            Write-Host "[WARN] $targetId ($($selectedDrive.Label)) is a protected Boot Partition." -ForegroundColor Yellow
            Write-Host '[INFO] Modifications are blocked on boot partitions to prevent boot damage.' -ForegroundColor Gray
            Wait-EnterKey
            continue
        }

        $hostCheck = Invoke-HostPreFlightCheck
        if (-not $hostCheck.IsInfected) {
            Write-Host '[OK] Host PC pre-flight check passed (no active USB worm detected).' -ForegroundColor Green
        } else {
            Write-Host ''
            Write-Host '[CRITICAL] Active USB worm detected on this PC! Cleaning the USB drive first will cause immediate re-infection.' -ForegroundColor Red
            Show-ConfirmedHostArtifacts -Artifacts $hostCheck.Artifacts
            $disinfect = (Read-Host 'Disinfect Host PC first before scanning USB drive? [Y/N]').Trim()
            if ($disinfect -match '^(?i)Y(ES)?$') {
                $cleanupResult = Invoke-HostSurgicalCleanup -PreFlight $hostCheck -LogDir $logInfo.Path
                if (-not $cleanupResult.Success) {
                    Write-Host '[WARN] Confirmed host artifacts remain. USB may be re-infected.' -ForegroundColor Yellow
                    $continueAfterHostFailure = (Read-Host 'Continue with USB scan anyway? [Y/N]').Trim()
                    if ($continueAfterHostFailure -notmatch '^(?i)Y(ES)?$') { Wait-EnterKey; continue }
                }
            } else {
                Write-Host '[WARN] The USB drive may be re-infected immediately by this PC.' -ForegroundColor Yellow
                $continueWithoutHost = (Read-Host 'Continue with USB scan anyway? [Y/N]').Trim()
                if ($continueWithoutHost -notmatch '^(?i)Y(ES)?$') { Wait-EnterKey; continue }
            }
        }

        $scanResult = Invoke-ReadOnlyDriveScan -DriveInfo $selectedDrive

        if ($scanResult.TotalIssues -eq 0) {
            Write-Host ''
            Write-Host "[OK] No malware containers, malicious shortcuts, autorun.inf, or hidden user items detected on $targetId." -ForegroundColor Green
            $cleanLines = @(
                ('TARGET DRIVE : {0} ({1}) | FS: {2} | Type: {3}' -f $selectedDrive.Drive, $selectedDrive.Label, $selectedDrive.FS, $selectedDrive.Category),
                'SCAN RESULT  : CLEAN (0 malicious or hidden indicators detected)',
                ('Benign Root Shortcuts Checked: {0}' -f $scanResult.BenignLnks.Count)
            )
            $savedClean = Save-LogReport -LogDir $logInfo.Path -Prefix ('USB_Scan_Clean_' + $cleanLetter) -Lines $cleanLines
            Write-Host "[INFO] Clean scan report saved to: $savedClean" -ForegroundColor Cyan

            Write-Host ''
            $fixOnly = (Read-Host 'Restore Windows Explorer hidden files & extensions settings anyway? [Y/N]').Trim()
            if ($fixOnly -match '^(?i)Y(ES)?$') {
                try {
                    $advKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
                    Set-ItemProperty -Path $advKey -Name 'Hidden' -Value 1 -Type DWord -ErrorAction Stop
                    Set-ItemProperty -Path $advKey -Name 'HideFileExt' -Value 0 -Type DWord -ErrorAction Stop
                    Write-Host '[OK] Restored Windows Explorer settings (Hidden = 1, HideFileExt = 0).' -ForegroundColor Green
                } catch {
                    Write-Host "[WARN] Could not update Explorer settings: $($_.Exception.Message)" -ForegroundColor Yellow
                }
            }
            Wait-EnterKey
            continue
        }

        Write-Host ''
        $proceed = (Read-Host 'Proceed with recovery and cleanup? [Y/N]').Trim()
        if ($proceed -match '^(?i)Y(ES)?$') {
            Invoke-DriveRecoveryAndCleanup -ScanResult $scanResult -LogDir $logInfo.Path
        } else {
            Write-Host '[INFO] Cleanup skipped (Read-Only mode preserved).' -ForegroundColor Gray
            $roLines = @(
                ('TARGET DRIVE : {0} ({1}) | FS: {2} | Type: {3}' -f $selectedDrive.Drive, $selectedDrive.Label, $selectedDrive.FS, $selectedDrive.Category),
                ('SCAN RESULT  : {0} issue(s) found (User declined cleanup - Read-Only)' -f $scanResult.TotalIssues),
                ('  Malicious Shortcuts : {0}' -f $scanResult.MaliciousLnks.Count),
                ('  Malware Containers  : {0}' -f $scanResult.WormContainers.Count),
                ('  Invisible Folders   : {0}' -f $scanResult.InvisibleDirs.Count),
                ('  Autorun.inf Files   : {0}' -f $scanResult.AutorunFiles.Count),
                ('  Hidden User Items   : {0}' -f $scanResult.HiddenUserItems.Count)
            )
            $savedRo = Save-LogReport -LogDir $logInfo.Path -Prefix ('USB_Scan_ReadOnly_' + $cleanLetter) -Lines $roLines
            Write-Host "[INFO] Read-only scan report saved to: $savedRo" -ForegroundColor Cyan
        }

        Wait-EnterKey
    }
}

Start-RescueMainLoop
