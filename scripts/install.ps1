# One-click installer for SessionForge (aghub) on Windows (amd64).
# Usage (PowerShell):
#   irm https://raw.githubusercontent.com/Lhzero/sessionforge/main/scripts/install.ps1 | iex
$ErrorActionPreference = "Stop"

$Repo = if ($env:AGHUB_REPO) { $env:AGHUB_REPO } else { "Lhzero/sessionforge" }
$Version = if ($env:AGHUB_VERSION) { $env:AGHUB_VERSION } else { "latest" }
$InstallDir = if ($env:AGHUB_INSTALL_DIR) { $env:AGHUB_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "aghub\bin" }

$Asset = "aghub-windows-amd64.exe"
$BaseUrl = if ($Version -eq "latest") {
    "https://github.com/$Repo/releases/latest/download"
} else {
    "https://github.com/$Repo/releases/download/$Version"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("aghub-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $BinTmp = Join-Path $TmpDir $Asset
    $SumsTmp = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "Downloading $Asset from $BaseUrl..."
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Asset" -OutFile $BinTmp
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsTmp

    Write-Host "Verifying SHA-256 checksum..."
    $MatchLine = Get-Content $SumsTmp | Where-Object { $_ -match "\s+$([regex]::Escape($Asset))$" } | Select-Object -First 1
    if (-not $MatchLine) {
        throw "Checksum entry for $Asset not found in SHA256SUMS.txt"
    }
    $Expected = ($MatchLine -split "\s+")[0].ToLowerInvariant()
    $Actual = (Get-FileHash -Path $BinTmp -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Expected -ne $Actual) {
        throw "SECURITY ALERT: SHA-256 checksum mismatch! expected=$Expected actual=$Actual"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $Dest = Join-Path $InstallDir "aghub.exe"
    Copy-Item -Path $BinTmp -Destination $Dest -Force

    # Add InstallDir to User PATH if not already present
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    $Parts = $UserPath -split ";" | Where-Object { $_ -ne "" }
    if ($Parts -notcontains $InstallDir) {
        $NewPath = if ($UserPath.TrimEnd(";") -eq "") { $InstallDir } else { "$($UserPath.TrimEnd(';'));$InstallDir" }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$InstallDir;$env:Path"
        Write-Host "Added $InstallDir to your User PATH."
    }

    Write-Host ""
    Write-Host "Installed aghub -> $Dest" -ForegroundColor Green
    & $Dest --version
    Write-Host ""
    Write-Host "Next steps:"
    Write-Host "  1. aghub device init --id win-laptop --remote ssh://<vault-host>/~/sessionforge-vault --tendency `"Windows laptop: writing, slides, remote ops`""
    Write-Host "  2. aghub device pubkey   (copy JSON and run 'aghub device enroll --pubkey-json ...' on your primary device)"
    Write-Host "  3. aghub pull --all && aghub status"
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
