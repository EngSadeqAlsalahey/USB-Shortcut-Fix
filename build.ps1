Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$launcherPath = Join-Path $projectRoot 'src\launcher.bat'
$psSourcePath = Join-Path $projectRoot 'src\usb_shortcut_fix.ps1'
$distDir      = Join-Path $projectRoot 'dist'
$outBatPath   = Join-Path $distDir 'USB_Shortcut_Fix.bat'

if (-not (Test-Path -LiteralPath $launcherPath)) {
    throw "Missing launcher template: $launcherPath"
}
if (-not (Test-Path -LiteralPath $psSourcePath)) {
    throw "Missing PowerShell source: $psSourcePath"
}

$launcherText = ([IO.File]::ReadAllText($launcherPath, [Text.Encoding]::UTF8) -replace "`r`n", "`n").TrimEnd("`r", "`n")
$psSourceText = ([IO.File]::ReadAllText($psSourcePath, [Text.Encoding]::UTF8) -replace "`r`n", "`n").Trim("`r", "`n")

$marker = '#===POWERSHELL_START==='
$combinedLf = $launcherText + "`n" + $marker + "`n`n" + $psSourceText + "`n"
$combinedCrLf = $combinedLf -replace "`n", "`r`n"

$nonAsciiChars = @($combinedCrLf.ToCharArray() | Where-Object { [int]$_ -gt 127 })
if ($nonAsciiChars.Count -gt 0) {
    throw "Build failed: Source contains $($nonAsciiChars.Count) non-ASCII character(s). Pure 7-bit ASCII is required."
}

if (-not (Test-Path -LiteralPath $distDir)) {
    New-Item -ItemType Directory -Path $distDir -Force | Out-Null
}

$asciiBytes = [Text.Encoding]::ASCII.GetBytes($combinedCrLf)
[IO.File]::WriteAllBytes($outBatPath, $asciiBytes)

$verifyBytes = [IO.File]::ReadAllBytes($outBatPath)
$hasBom = ($verifyBytes.Length -ge 3 -and $verifyBytes[0] -eq 0xEF -and $verifyBytes[1] -eq 0xBB -and $verifyBytes[2] -eq 0xBF)
$nonAsciiByteCount = @($verifyBytes | Where-Object { $_ -gt 127 }).Count

if ($hasBom -or $nonAsciiByteCount -gt 0) {
    throw "Encoding verification failed (BOM=$hasBom, NonASCII=$nonAsciiByteCount)."
}

$verifyRaw = [IO.File]::ReadAllText($outBatPath, [Text.Encoding]::UTF8)
$sep = '#===POWERSHELL' + '_START==='
$idx = $verifyRaw.IndexOf($sep)
if ($idx -lt 0) {
    throw 'Hybrid payload separator not found in built artifact.'
}
$extractedPs = $verifyRaw.Substring($idx + $sep.Length)

$tokens = $null
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($extractedPs, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) {
    foreach ($err in $parseErrors) {
        Write-Host "[ERR] Line $($err.Extent.StartLineNumber): $($err.Message)" -ForegroundColor Red
    }
    throw "AST syntax check failed with $($parseErrors.Count) error(s)."
}

[void][scriptblock]::Create($extractedPs)

Write-Host '[OK] Built single-file portable release successfully:' -ForegroundColor Green
Write-Host "     Output       : $outBatPath"
Write-Host "     Size         : $($verifyBytes.Length) bytes"
Write-Host "     UTF-8 BOM    : $hasBom"
Write-Host "     Non-ASCII    : $nonAsciiByteCount bytes"
Write-Host "     AST Errors   : $($parseErrors.Count)"
