# taut 3.0 installer for Windows (PowerShell 5.1 & PowerShell 7+).
# Usage:
#   irm https://raw.githubusercontent.com/ultran1te/taut/main/install.ps1 | iex
# Optional environment variables:
#   $env:TAUT_VERSION = 'v3.0.0'          (default: latest)
#   $env:TAUT_INSTALL_DIR = 'C:\bin'      (default: $env:LOCALAPPDATA\taut\bin)
#   $env:TAUT_REPO = 'ultran1te/taut'     (default: ultran1te/taut)

& {
    $ErrorActionPreference = 'Stop'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $Repo = if ($env:TAUT_REPO) { $env:TAUT_REPO } else { 'ultran1te/taut' }
    $Version = if ($env:TAUT_VERSION) { $env:TAUT_VERSION } else { 'latest' }
    $InstallDir = if ($env:TAUT_INSTALL_DIR) { $env:TAUT_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'taut\bin' }

    if ($Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
        throw "Invalid TAUT_REPO '$Repo'."
    }
    if ($Version -notmatch '^(latest|v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?)$') {
        throw "Invalid TAUT_VERSION '$Version' (expected 'latest' or 'vX.Y.Z')."
    }

    $Arch = $env:PROCESSOR_ARCHITECTURE
    try {
        $Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        # Fallback to $env:PROCESSOR_ARCHITECTURE on older .NET / PowerShell 5.1.
    }

    switch ($Arch.ToUpperInvariant()) {
        'X64'   { $Target = 'x86_64-pc-windows-msvc' }
        'AMD64' { $Target = 'x86_64-pc-windows-msvc' }
        default {
            throw "Unsupported Windows architecture '$Arch'. Build from source: cargo install --git https://github.com/$Repo"
        }
    }

    $Archive = "taut-$Target.zip"
    if ($Version -eq 'latest') {
        $BaseUrl = "https://github.com/$Repo/releases/latest/download"
    } else {
        $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
    }

    $TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("taut-install-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

    try {
        $ArchivePath = Join-Path $TmpDir $Archive
        $SumsPath = Join-Path $TmpDir 'SHA256SUMS.txt'

        Write-Host "Downloading $Archive ($Version)..."
        Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
        Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

        # Mandatory SHA-256 verification against SHA256SUMS.txt
        $ExpectedHash = $null
        foreach ($Line in (Get-Content -Path $SumsPath)) {
            if ($Line -match '^\s*([0-9a-fA-F]{64})\s+\*?(\S+)\s*$') {
                if ($Matches[2] -eq $Archive) {
                    $ExpectedHash = $Matches[1].ToLowerInvariant()
                    break
                }
            }
        }
        if (-not $ExpectedHash) {
            throw "Missing or invalid SHA-256 checksum for '$Archive' in SHA256SUMS.txt."
        }

        $ActualHash = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualHash -ne $ExpectedHash) {
            throw "SHA-256 checksum mismatch for '$Archive'. Expected: $ExpectedHash Actual: $ActualHash"
        }
        Write-Host "Verified SHA-256: $ActualHash"

        $UnpackDir = Join-Path $TmpDir 'unpack'
        Expand-Archive -Path $ArchivePath -DestinationPath $UnpackDir -Force

        $BinSrc = Join-Path $UnpackDir 'taut.exe'
        if (-not (Test-Path -LiteralPath $BinSrc -PathType Leaf)) {
            throw "Extracted archive did not contain 'taut.exe'."
        }
        $SrcItem = Get-Item -LiteralPath $BinSrc
        if ($SrcItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing to install symlinked binary from archive."
        }

        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        $DestExe = Join-Path $InstallDir 'taut.exe'
        if (Test-Path -LiteralPath $DestExe) {
            $ExistingItem = Get-Item -LiteralPath $DestExe
            if ($ExistingItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing to overwrite symlink at '$DestExe'."
            }
        }
        Copy-Item -LiteralPath $BinSrc -Destination $DestExe -Force

        # Add $InstallDir to User PATH idempotently if missing.
        $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $Segments = @()
        if ($UserPath) {
            $Segments = $UserPath -split ';' | Where-Object { $_ -ne '' }
        }
        $NormalizedTarget = $InstallDir.TrimEnd('\')
        $AlreadyInPath = $false
        foreach ($Seg in $Segments) {
            if ($Seg.TrimEnd('\').Equals($NormalizedTarget, [StringComparison]::OrdinalIgnoreCase)) {
                $AlreadyInPath = $true
                break
            }
        }
        if (-not $AlreadyInPath) {
            $NewUserPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
            [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
            Write-Host "Added '$InstallDir' to your User PATH (restart your terminal to pick it up)."
        }

        $VersionOut = & $DestExe --version
        Write-Host "Installed: $VersionOut -> $DestExe"
    } finally {
        if (Test-Path -LiteralPath $TmpDir) {
            Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
