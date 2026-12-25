# Builds the OpenConnect helper (helpers\openconnect) and its library,
# libopenconnect-5.dll, into the staging directory target\openconnect-stage.
# build-installer.ps1 puts the helper into the MSI when that directory exists.
#
# Unverified: that libtool links libopenconnect-5.dll, and all that follows. On
# Windows the pinned tools run, vcpkg builds the libraries, and openconnect compiles.
#
# Needs git, Python 3 as `python`, and about 6 GB; no Visual Studio. Everything
# else is fetched by the SHA-256 below, or taken from the download directory
# (target\openconnect-downloads, or MASTERVPN_OPENCONNECT_DOWNLOADS, which CI
# caches) if a file there has the right hash:
#   - openconnect's release, pinned in helpers\openconnect\source.env.
#   - WinLibs' GCC with mingw-w64 (UCRT, POSIX threads). openconnect's own CI
#     builds for Windows with GCC and GNU ld; WinLibs publishes that pair as one
#     versioned archive. The runner image has only MSYS2, whose compiler changes
#     with the image and whose old versions nothing pins.
#   - MSYS2's base system and four of its packages, as the POSIX shell that
#     configure needs. No compiler or library comes from MSYS2.
# OpenSSL, libxml2 and zlib come from vcpkg at the commit that build-openvpn.ps1
# pins; vcpkg checks what it fetches itself.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'

$Triplet = 'x64-mingw-mastervpn'
$WinLibs = @{
    Name   = 'winlibs-x86_64-posix-seh-gcc-16.2.0-mingw-w64ucrt-14.0.0-r3.zip'
    Url    = 'https://github.com/brechtsanders/winlibs_mingw/releases/download/16.2.0posix-23.1.3-14.0.0-ucrt-r3/winlibs-x86_64-posix-seh-gcc-16.2.0-mingw-w64ucrt-14.0.0-r3.zip'
    Sha256 = '3c69305081e4a647144339a936244fcf7d3d9e558319e1ad7be2cd2886d4b6a1'
}
$Msys = @{
    Name   = 'msys2-base-x86_64-20261216.sfx.exe'
    Url    = 'https://github.com/msys2/msys2-installer/releases/download/2026-12-16/msys2-base-x86_64-20261216.sfx.exe'
    Sha256 = 'a05733f07e50a41649316ed7d850f50ecaf1750b2a1bfba3fd31f9d9dfe41024'
}
$MsysPackages = @(
    @{ Name = 'make-4.4.1-3-x86_64.pkg.tar.zst'; Sha256 = 'af0bdba17f06fe037f0194069adaa31a8fe45f1a11381501896aea1fae37bd5d' }
    @{ Name = 'patch-2.8.1-1-x86_64.pkg.tar.zst'; Sha256 = 'f2cf4b5ad0c87efd42f5c458ec9c1aba573980af4879a485590e153edc4eacf6' }
    @{ Name = 'pkgconf-2.5.1-1-x86_64.pkg.tar.zst'; Sha256 = '38efd4928ac0cb06e9bd558baa533fc923c0592115bf9bd44970250f3ae2cb7e' }
    @{ Name = 'diffutils-3.12-1-x86_64.pkg.tar.zst'; Sha256 = '7902c8ce3d4dd69a0f5e98dc9d5c83c17b23314ba486169db57ef6e2835ce3b6' }
)
# The notices of the runtime that GCC links into both files; WinLibs has none.
$RuntimeNotices = @(
    @{ Name   = 'mingw-w64-14.0.0-runtime.txt'
       Url    = 'https://raw.githubusercontent.com/mingw-w64/mingw-w64/v14.0.0/COPYING.MinGW-w64-runtime/COPYING.MinGW-w64-runtime.txt'
       Sha256 = '1db8da07b436c68833c0673ffee3d9fcb2526047f3820b81661865dfedc79a1f' }
    @{ Name   = 'mingw-w64-14.0.0-winpthreads.txt'
       Url    = 'https://raw.githubusercontent.com/mingw-w64/mingw-w64/v14.0.0/mingw-w64-libraries/winpthreads/COPYING'
       Sha256 = '63263614cdd29f2f93cba85e992f041b31f9fc7b4033692f31269489a8a1b177' }
)

$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$payload = Join-Path $root 'packaging\openconnect_payload.py'
$stage = Join-Path $root 'target\openconnect-stage'
$work = Join-Path $root 'target\openconnect-windows'
$downloads = $env:MASTERVPN_OPENCONNECT_DOWNLOADS
if (-not $downloads) { $downloads = Join-Path $root 'target\openconnect-downloads' }
New-Item -ItemType Directory -Force $work, $downloads | Out-Null
# No earlier result may stand in for a build that fails.
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }

function Assert-Exit([string] $what) {
    if ($LASTEXITCODE -ne 0) { throw "$what failed ($LASTEXITCODE)." }
}

# The path of a pinned file, downloaded unless the right one is already there.
function Get-Pinned($file) {
    $path = Join-Path $downloads $file.Name
    if ((Test-Path $path) -and (Get-FileHash $path -Algorithm SHA256).Hash -eq $file.Sha256) { return $path }
    # A server that drops one connection is asked again; the hash below judges what came.
    foreach ($attempt in 1..3) {
        try {
            Invoke-WebRequest -UseBasicParsing -UserAgent 'curl' -Uri $file.Url -OutFile $path
            break
        } catch {
            if ($attempt -eq 3) { throw }
            Start-Sleep -Seconds (10 * $attempt)
        }
    }
    $hash = (Get-FileHash $path -Algorithm SHA256).Hash
    if ($hash -ne $file.Sha256) {
        Remove-Item -Force $path
        throw "$($file.Name) does not match the pinned SHA-256 (got $hash)."
    }
    return $path
}

# Unpacks a tool into a directory named after its hash, once. A directory without
# the marker is what an interrupted run left.
function Expand-Tool([string] $name, [string] $key, [scriptblock] $unpack) {
    $directory = Join-Path $work "$name-$($key.Substring(0, 12))"
    $marker = Join-Path $directory '.complete'
    if (-not (Test-Path $marker)) {
        if (Test-Path $directory) { Remove-Item -Recurse -Force $directory }
        New-Item -ItemType Directory $directory | Out-Null
        & $unpack $directory | Out-Host
        New-Item -ItemType File $marker | Out-Null
    }
    return $directory
}

# 1. The pinned files and the tools in them.
$pins = @{}
Get-Content (Join-Path $root 'helpers\openconnect\source.env') | Where-Object { $_ -match '^(\w+)=(.*)$' } |
    ForEach-Object { $pins[$Matches[1]] = $Matches[2] }
$source = Get-Pinned @{ Name = "openconnect-$($pins.OPENCONNECT_VERSION).tar.gz"; Url = $pins.OPENCONNECT_URL; Sha256 = $pins.OPENCONNECT_SHA256 }
$compilerArchive = Get-Pinned $WinLibs
$shellArchive = Get-Pinned $Msys
$shellPackages = @($MsysPackages | ForEach-Object {
    Get-Pinned @{ Name = $_.Name; Url = "https://repo.msys2.org/msys/x86_64/$($_.Name)"; Sha256 = $_.Sha256 }
})
$notices = @($RuntimeNotices | ForEach-Object { Get-Pinned $_ })

$compiler = Expand-Tool 'winlibs' $WinLibs.Sha256 {
    param($directory)
    & "$env:SystemRoot\System32\tar.exe" -xf $compilerArchive -C $directory
    Assert-Exit 'Unpacking the compiler'
}
$compilerBin = Join-Path $compiler 'mingw64\bin'
# The packages' pins are part of the key, so that a new one unpacks again.
$shellPins = (@($Msys.Sha256) + @($MsysPackages | ForEach-Object { $_.Sha256 })) -join ' '
$shellHash = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($shellPins))
$shellKey = [BitConverter]::ToString($shellHash).Replace('-', '').ToLowerInvariant()
$shell = Expand-Tool 'msys2' $shellKey {
    param($directory)
    $unpacked = Start-Process -FilePath $shellArchive -ArgumentList '-y', "`"-o$directory`"" -Wait -PassThru -NoNewWindow
    if ($unpacked.ExitCode -ne 0) { throw "Unpacking MSYS2 failed ($($unpacked.ExitCode))." }
    foreach ($package in $shellPackages) {
        & "$directory\msys64\usr\bin\bsdtar.exe" -xf $package -C "$directory\msys64" usr
        Assert-Exit "Unpacking $package"
    }
}
$shellBin = Join-Path $shell 'msys64\usr\bin'

# 2. The libraries. Only the pinned compiler is on PATH for them; vcpkg is its own
#    host triplet here, so it looks for no Visual Studio.
$vcpkg = (& (Join-Path $PSScriptRoot 'build-openvpn.ps1') -VcpkgOnly | Select-Object -Last 1)
$path = $env:PATH
try {
    $env:PATH = "$compilerBin;$path"
    & (Join-Path $vcpkg 'vcpkg.exe') install --classic --triplet $Triplet --host-triplet $Triplet `
        "--overlay-triplets=$(Join-Path $PSScriptRoot 'triplets')" openssl 'libxml2[core]' zlib | Out-Host
    Assert-Exit 'vcpkg install'
} finally { $env:PATH = $path }
$libraries = Join-Path $vcpkg "installed\$Triplet"

# 3. libopenconnect and the helper. MSYS2's own tools come first and nothing else
#    of this computer is on PATH but System32, whose cmd.exe libtool calls.
$build = Join-Path $work 'build'
if (Test-Path $build) { Remove-Item -Recurse -Force $build }
$system = $env:MSYSTEM
try {
    $env:PATH = "$shellBin;$compilerBin;$env:SystemRoot\System32"
    $env:MSYSTEM = 'UCRT64'
    & (Join-Path $shellBin 'bash.exe') --noprofile --norc `
        (Join-Path $PSScriptRoot 'build-openconnect.sh').Replace('\', '/') `
        $libraries.Replace('\', '/') $source.Replace('\', '/') $build.Replace('\', '/') | Out-Host
    Assert-Exit 'Building libopenconnect and the helper'
} finally {
    $env:PATH = $path
    $env:MSYSTEM = $system
}

# 4. The staging directory. `record` checks both files' imports and hardening
#    flags and writes SOURCE.txt and the manifest, which build-installer.ps1 checks.
New-Item -ItemType Directory $stage | Out-Null
Copy-Item (Join-Path $build 'out\*') $stage
foreach ($library in 'openssl', 'libxml2', 'zlib') {
    Copy-Item (Join-Path $libraries "share\$library\copyright") (Join-Path $stage "LICENSE-$library.txt")
}
$text = [byte[]] ($notices | ForEach-Object { [IO.File]::ReadAllBytes($_) })
[IO.File]::WriteAllBytes((Join-Path $stage 'LICENSE-mingw-w64.txt'), $text)
python $payload record windows $stage | Out-Host
if ($LASTEXITCODE -ne 0) {
    Remove-Item -Recurse -Force $stage
    throw 'The build does not pass its checks.'
}
$stage
