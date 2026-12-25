# Checksum-verifying PowerShell installer for WirePulse on Windows.
# Usage: pwsh -File packaging/install.ps1 [-Version 1.3.0] [-InstallDir "$env:LOCALAPPDATA\WirePulse\bin"]
param(
    [string]$Version = "1.3.0",
    [string]$Repo = "tempextAI/wirepulse",
    [string]$InstallDir = "$env:LOCALAPPDATA\WirePulse\bin"
)

$ErrorActionPreference = "Stop"
$Target = "x86_64-pc-windows-gnu"
$Archive = "wirepulse-v$Version-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/v$Version"
$Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("wirepulse-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Tmp | Out-Null

try {
    $ArchivePath = Join-Path $Tmp $Archive
    $SumsPath = Join-Path $Tmp "SHA256SUMS.txt"
    Write-Host "Downloading $Archive and SHA256SUMS.txt..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

    $Line = Select-String -Path $SumsPath -Pattern ([regex]::Escape($Archive)) | Select-Object -First 1
    if (-not $Line) {
        throw "Checksum entry not found for $Archive in SHA256SUMS.txt"
    }
    $Expected = ($Line.Line.Trim() -split "\s+")[0].ToLowerInvariant()
    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA-256 mismatch for $Archive: expected $Expected, got $Actual"
    }
    Write-Host "SHA-256 verified: $Actual"

    $ExtractDir = Join-Path $Tmp "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path (Join-Path $ExtractDir "wirepulse-v$Version-$Target\wirepulse.exe") -Destination (Join-Path $InstallDir "wirepulse.exe") -Force
    Write-Host "Installed $(Join-Path $InstallDir 'wirepulse.exe')"
    & (Join-Path $InstallDir "wirepulse.exe") --doctor --offline
} finally {
    Remove-Item -Path $Tmp -Recurse -Force -ErrorAction SilentlyContinue
}
