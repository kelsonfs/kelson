$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = if ($env:KELSON_REPO) { $env:KELSON_REPO } else { "kelsonfs/kelson" }
$Version = if ($env:KELSON_VERSION) { $env:KELSON_VERSION } else { "latest" }
$InstallDir = if ($env:KELSON_INSTALL_DIR) { $env:KELSON_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "kelson\bin" }

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("kelson-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    if ($env:KELSON_FROM_ARCHIVE) {
        if (-not $env:KELSON_CHECKSUMS) {
            throw "KELSON_CHECKSUMS is required when KELSON_FROM_ARCHIVE is set"
        }
        $ArchivePath = $env:KELSON_FROM_ARCHIVE
        $ArchiveName = [System.IO.Path]::GetFileName($ArchivePath)
        $ChecksumsPath = $env:KELSON_CHECKSUMS
    } else {
        if ($Version -eq "latest") {
            $Tag = $null
            try {
                $Req = [System.Net.HttpWebRequest]::Create("https://github.com/$Repo/releases/latest")
                $Req.AllowAutoRedirect = $false
                $Req.Method = "HEAD"
                $Resp = $Req.GetResponse()
                $Location = $Resp.Headers["Location"]
                $Resp.Close()
                if ($Location -match "/releases/tag/([^/?#]+)") {
                    $Tag = $matches[1]
                }
            } catch [System.Net.WebException] {
                if ($_.Exception.Response) {
                    $Location = $_.Exception.Response.Headers["Location"]
                    $_.Exception.Response.Close()
                    if ($Location -match "/releases/tag/([^/?#]+)") {
                        $Tag = $matches[1]
                    }
                }
            } catch {
                $Tag = $null
            }
            if (-not $Tag) {
                $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
                $Tag = $Release.tag_name
            }
        } else {
            $Tag = $Version
            if ($Tag -match "^[0-9]") {
                $Tag = "v$Tag"
            }
        }
        if (-not $Tag) {
            throw "Failed to resolve release tag for $Repo"
        }
        if ($Tag -notmatch "^v?[0-9A-Za-z._-]+$" -or $Tag.Contains("..")) {
            throw "Invalid release tag: $Tag"
        }

        $VerNoV = $Tag.TrimStart("v")
        $Target = "x86_64-pc-windows-msvc"
        $ArchiveName = "kelson-$VerNoV-$Target.zip"
        $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"

        $ArchivePath = Join-Path $TmpDir $ArchiveName
        $ChecksumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

        Write-Host "Downloading $ArchiveName ($Tag)..."
        Invoke-WebRequest -Uri "$BaseUrl/$ArchiveName" -OutFile $ArchivePath
        Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $ChecksumsPath
    }

    $Escaped = [regex]::Escape($ArchiveName)
    $Pattern = "^\s*([0-9a-fA-F]{64})\s+\*?$Escaped\s*$"
    $Matched = Get-Content $ChecksumsPath | ForEach-Object {
        if ($_ -match $Pattern) { $matches[1].ToLowerInvariant() }
    } | Select-Object -First 1
    if (-not $Matched) {
        throw "No valid checksum entry found for $ArchiveName"
    }

    $ActualHash = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $Matched) {
        throw "SHA-256 mismatch for $ArchiveName (expected $Matched, got $ActualHash)"
    }

    $ExtractDir = Join-Path $TmpDir "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    $Bin = Get-ChildItem -Path $ExtractDir -Filter "kelson.exe" -Recurse | Select-Object -First 1
    if (-not $Bin) {
        throw "Archive did not contain kelson.exe"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $Dest = Join-Path $InstallDir "kelson.exe"
    $Stage = Join-Path $InstallDir (".kelson.exe.tmp." + $PID)
    Copy-Item -Path $Bin.FullName -Destination $Stage -Force
    Move-Item -Path $Stage -Destination $Dest -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    $Parts = $UserPath -split ";" | Where-Object { $_ -ne "" }
    if ($Parts -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host "Added $InstallDir to User PATH (restart your shell to pick it up)."
    }

    & $Dest --version
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
