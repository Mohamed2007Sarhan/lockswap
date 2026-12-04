# lockswap installer for Windows (PowerShell 5.1+).
#   irm https://raw.githubusercontent.com/Mohamed2007Sarhan/lockswap/main/scripts/install.ps1 | iex
# Downloads the release zip, checks it against SHA256SUMS, installs to %LOCALAPPDATA%\lockswap and adds it to the user PATH.
$ErrorActionPreference = 'Stop'
$repo = 'Mohamed2007Sarhan/lockswap'
$version = if ($env:LOCKSWAP_VERSION) { $env:LOCKSWAP_VERSION } else { 'latest' }
$dir = if ($env:INSTALL_DIR) { $env:INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'lockswap' }

if ($version -eq 'latest') {
  $version = (Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest").tag_name
}
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$name = "lockswap_${version}_windows_$arch"
$base = "https://github.com/$repo/releases/download/$version"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  Write-Host "Downloading lockswap $version for windows/$arch"
  Invoke-WebRequest "$base/$name.zip" -OutFile "$tmp\$name.zip"
  Invoke-WebRequest "$base/SHA256SUMS" -OutFile "$tmp\SHA256SUMS"
  $line = Get-Content "$tmp\SHA256SUMS" | Where-Object { $_ -match " $([regex]::Escape($name)).zip$" } | Select-Object -First 1
  if (-not $line) { throw "$name.zip is not listed in SHA256SUMS" }
  $want = ($line -split '\s+')[0].ToLower()
  $got = (Get-FileHash "$tmp\$name.zip" -Algorithm SHA256).Hash.ToLower()
  if ($want -ne $got) { throw "Checksum mismatch (expected $want, got $got). Nothing was installed." }
  Write-Host 'Checksum OK'
  Expand-Archive "$tmp\$name.zip" -DestinationPath $tmp
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Copy-Item "$tmp\$name\lockswap.exe" "$dir\lockswap.exe" -Force
  # Zone.Identifier is not set on files written by PowerShell downloads, so SmartScreen does not prompt.
  $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (($userPath -split ';') -notcontains $dir) {
    [Environment]::SetEnvironmentVariable('Path', "$userPath;$dir", 'User')
    Write-Host "Added $dir to your user PATH. Open a new terminal."
  }
  Write-Host "Installed $dir\lockswap.exe"
  & "$dir\lockswap.exe" version
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
