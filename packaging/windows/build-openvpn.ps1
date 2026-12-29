# Builds mastervpn_openvpn.dll, the OpenVPN 3 Core adapter in experiments\openvpn,
# with MSVC, a static C runtime and static OpenSSL/LZ4 from a pinned vcpkg, then
# runs its portable ABI test. Prints the DLL's path as the last line.
#
#   -BuildDir   CMake build directory (default target\openvpn-windows)
#   -Test       also run ctest (the ABI test)
#   -VcpkgOnly  only prepare vcpkg at the pinned commit and print its directory
#               (build-openconnect.ps1 takes its libraries from the same pin)
#
# VCPKG_ROOT may name a vcpkg checkout at the pinned commit; otherwise the
# script clones it into target\vcpkg. The triplet's packages are built from
# source with the pinned port versions, or taken from vcpkg's binary cache
# (VCPKG_DEFAULT_BINARY_CACHE; CI keeps one) when their ABI hash matches.
param(
    [string] $BuildDir = '',
    [switch] $Test,
    [switch] $VcpkgOnly
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# vcpkg of 2026-12-02 (OpenSSL 3.5.10, LZ4 1.11.1, Asio 1.38.2).
# Its OpenSSL is of a long-term support line.
$VcpkgCommit = 'd7174ea7ca8398c3aa270ce7d8e48470913fd71b'
$Triplet = 'x64-windows-static'

$root = (Resolve-Path "$PSScriptRoot\..\..").Path
if (-not $BuildDir) { $BuildDir = Join-Path $root 'target\openvpn-windows' }

$vcpkg = $env:VCPKG_ROOT
if (-not $vcpkg) { $vcpkg = Join-Path $root 'target\vcpkg' }
# Only a repository of its own: the Rust cache can restore target\vcpkg
# without a working .git, and git would then act on this checkout instead,
# asking MasterVPN's own remote for the vcpkg commit.
$top = $null
if (Test-Path $vcpkg) {
    $top = git -C $vcpkg rev-parse --show-toplevel 2>$null
    if ($LASTEXITCODE -ne 0) { $top = $null }
}
$own = $top -and ((Resolve-Path $top).Path -eq (Resolve-Path $vcpkg).Path)
if (-not $own) {
    if ($env:VCPKG_ROOT) { throw "VCPKG_ROOT ($vcpkg) is not a git clone." }
    if (Test-Path $vcpkg) { Remove-Item -Recurse -Force $vcpkg }
    git clone --quiet https://github.com/microsoft/vcpkg.git $vcpkg
    if ($LASTEXITCODE -ne 0) { throw 'Cloning vcpkg failed.' }
}
git -C $vcpkg fetch --quiet origin $VcpkgCommit
if ($LASTEXITCODE -ne 0) { throw "Fetching vcpkg $VcpkgCommit failed." }
git -C $vcpkg checkout --quiet --detach $VcpkgCommit
if ($LASTEXITCODE -ne 0) { throw "Checking out vcpkg $VcpkgCommit failed." }
$head = (git -C $vcpkg rev-parse HEAD).Trim()
if ($head -ne $VcpkgCommit) { throw "vcpkg is at $head, not the pinned $VcpkgCommit." }
$exe = Join-Path $vcpkg 'vcpkg.exe'
if (-not (Test-Path $exe)) {
    & (Join-Path $vcpkg 'bootstrap-vcpkg.bat') -disableMetrics
    if ($LASTEXITCODE -ne 0) { throw 'Bootstrapping vcpkg failed.' }
}
if ($VcpkgOnly) { return $vcpkg }
& $exe install --classic --triplet $Triplet openssl lz4 asio
if ($LASTEXITCODE -ne 0) { throw 'vcpkg install failed.' }

# The Visual Studio generator finds MSVC without a developer prompt.
cmake -S (Join-Path $root 'experiments\openvpn') -B $BuildDir -A x64 `
    "-DCMAKE_TOOLCHAIN_FILE=$vcpkg\scripts\buildsystems\vcpkg.cmake" `
    "-DVCPKG_TARGET_TRIPLET=$Triplet" -DMVP_OVPN_RUST_TEST=OFF
if ($LASTEXITCODE -ne 0) { throw 'cmake configure failed.' }
cmake --build $BuildDir --config Release --parallel
if ($LASTEXITCODE -ne 0) { throw 'cmake build failed.' }
if ($Test) {
    ctest --test-dir $BuildDir -C Release --output-on-failure
    if ($LASTEXITCODE -ne 0) { throw 'ctest failed.' }
}

$dll = Join-Path $BuildDir 'Release\mastervpn_openvpn.dll'
if (-not (Test-Path $dll)) { throw "$dll was not built." }
$dll
