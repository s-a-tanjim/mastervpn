# Builds the Windows x64 MSI: the desktop app (Tauri), the networking service,
# the pinned WireGuardNT and Wintun driver libraries and the OpenVPN engine, into
#   target\release-artifacts\mastervpn-<version>-windows-x64.msi
# (the name scripts\install.ps1 looks for).
#
# Signing is optional so CI can build a test installer. Set both to sign our
# binaries and the MSI (never the upstream wireguard.dll or wintun.dll):
#   MASTERVPN_SIGN_CERT_SHA1   Thumbprint of the code-signing certificate in the
#                              build machine's store or HSM.
#   MASTERVPN_TIMESTAMP_URL    RFC 3161 timestamp server of the certificate vendor.
# Without them the MSI is built UNSIGNED and the script writes UNSIGNED.txt beside it.
#
# WireGuardNT is pinned below. Set MASTERVPN_WIREGUARD_NT_ZIP to use a local copy
# of the same archive instead of downloading it; the hash and the upstream
# Authenticode signature are checked either way. MASTERVPN_WINTUN_ZIP does the
# same for Wintun.
#
# The OpenVPN engine (mastervpn_openvpn.dll) is built by build-openvpn.ps1, or
# taken from MASTERVPN_OPENVPN_DLL when CI built it in an earlier step. Either way
# it must report the ABI version of crates\core\src\openvpn\abi.rs, or the service
# would refuse to load it. The script loads it to ask, so run it in a 64-bit PowerShell.
#
# The OpenConnect helper is optional: when build-openconnect.ps1 has left
# target\openconnect-stage, the MSI carries it as a service of its own
# (openconnect-fragment.wxs).
#
# Needs Python 3 as `python`, which checks the hardening of our binaries.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$WireGuardNtVersion = '1.1'
$WireGuardNtSha256 = 'dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace'
$WireGuardNtUrl = "https://download.wireguard.com/wireguard-nt/wireguard-nt-$WireGuardNtVersion.zip"
$WintunVersion = '0.14.1'
$WintunSha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$WintunUrl = "https://www.wintun.net/builds/wintun-$WintunVersion.zip"

$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$stage = Join-Path $root 'target\windows-stage'
$out = Join-Path $root 'target\release-artifacts'
Remove-Item -Recurse -Force $stage, $out -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $stage, $out | Out-Null

$sign = [bool]$env:MASTERVPN_SIGN_CERT_SHA1
if ($sign -and -not $env:MASTERVPN_TIMESTAMP_URL) {
    throw 'Set MASTERVPN_TIMESTAMP_URL together with MASTERVPN_SIGN_CERT_SHA1.'
}
if (-not $sign) {
    Write-Warning 'No signing certificate configured: building an UNSIGNED installer for testing only.'
}

function Sign-File([string] $path) {
    if (-not $sign) { return }
    & signtool sign /fd sha256 /td sha256 /tr $env:MASTERVPN_TIMESTAMP_URL `
        /sha1 $env:MASTERVPN_SIGN_CERT_SHA1 $path
    if ($LASTEXITCODE -ne 0) { throw "signtool failed for $path" }
}

# A clean Windows has no Visual C++ Redistributable, so our binaries must link
# the C runtime statically (.cargo/config.toml). An import of these DLLs means
# the exe cannot start there.
function Assert-StaticCrt([string] $path) {
    $text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($path))
    if ($text -match '(?i)(vcruntime140(_1)?|msvcp140)\.dll') {
        throw "$path imports $($Matches[0]); it would not start without the Visual C++ Redistributable."
    }
}

function Assert-Hardened([string] $path) {
    python (Join-Path $root 'packaging\binary_hardening.py') $path | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "$path lacks hardening." }
}

# The service refuses an OpenVPN engine of another ABI version when it runs, and
# the product would have no OpenVPN. The library is unloaded again, so that the
# next build can replace the file.
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class MasterVpnEngineLibrary
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr LoadLibraryW(string path);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr GetProcAddress(IntPtr module, string name);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool FreeLibrary(IntPtr module);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate uint AbiVersion();

    public static uint ReadAbiVersion(string path)
    {
        IntPtr module = LoadLibraryW(path);
        if (module == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            IntPtr function = GetProcAddress(module, "mvp_ovpn_abi_version");
            if (function == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            return ((AbiVersion)Marshal.GetDelegateForFunctionPointer(function, typeof(AbiVersion)))();
        }
        finally { FreeLibrary(module); }
    }
}
'@

function Assert-EngineAbi([string] $path) {
    $source = Join-Path $root 'crates\core\src\openvpn\abi.rs'
    if ((Get-Content $source -Raw) -notmatch '(?m)^pub const ABI_VERSION: u32 = (\d+);') {
        throw "$source names no ABI_VERSION."
    }
    $expected = [uint32] $Matches[1]
    try {
        $found = [MasterVpnEngineLibrary]::ReadAbiVersion((Resolve-Path -LiteralPath $path).ProviderPath)
    } catch {
        throw "The ABI version of the OpenVPN engine $path cannot be read: $($_.Exception.Message)"
    }
    if ($found -ne $expected) {
        throw "The OpenVPN engine $path has ABI version $found, but the service expects $expected. Build it again with build-openvpn.ps1."
    }
}

# Verify a pinned upstream archive, then the WireGuard LLC signature of the
# DLL inside it, and stage that DLL unchanged.
function Stage-UpstreamDll([string] $name, [string] $local, [string] $url, [string] $sha256, [string] $inner) {
    $zip = $local
    if (-not $zip) {
        $zip = Join-Path $stage "$name.zip"
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip
    }
    $hash = (Get-FileHash $zip -Algorithm SHA256).Hash
    if ($hash -ne $sha256.ToUpperInvariant()) {
        throw "$name archive does not match the pinned SHA-256 (got $hash)."
    }
    $extract = Join-Path $stage $name
    Expand-Archive -Force $zip $extract
    $dll = Join-Path $extract $inner
    $signature = Get-AuthenticodeSignature $dll
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'WireGuard LLC') {
        throw "$dll is not validly signed by WireGuard LLC (status $($signature.Status))."
    }
    Copy-Item $dll $stage
}

# 1. WireGuardNT and Wintun.
Stage-UpstreamDll 'wireguard-nt' $env:MASTERVPN_WIREGUARD_NT_ZIP $WireGuardNtUrl $WireGuardNtSha256 `
    'wireguard-nt\bin\amd64\wireguard.dll'
Stage-UpstreamDll 'wintun' $env:MASTERVPN_WINTUN_ZIP $WintunUrl $WintunSha256 'wintun\bin\amd64\wintun.dll'

# 1b. OpenVPN engine.
$openvpn = $env:MASTERVPN_OPENVPN_DLL
if (-not $openvpn) {
    $openvpn = (& (Join-Path $PSScriptRoot 'build-openvpn.ps1') | Select-Object -Last 1)
}
Assert-StaticCrt $openvpn
Assert-Hardened $openvpn
Assert-EngineAbi $openvpn
Copy-Item $openvpn (Join-Path $stage 'mastervpn_openvpn.dll')
Sign-File (Join-Path $stage 'mastervpn_openvpn.dll')

# 2. Controller service.
Push-Location $root
try {
    cargo build --release --locked -p mastervpn-service
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed for mastervpn-service.' }
} finally { Pop-Location }
Assert-StaticCrt (Join-Path $root 'target\release\mastervpn-service.exe')
Assert-Hardened (Join-Path $root 'target\release\mastervpn-service.exe')
Copy-Item (Join-Path $root 'target\release\mastervpn-service.exe') $stage
Sign-File (Join-Path $stage 'mastervpn-service.exe')

# 2b. Optional: the OpenConnect helper, checked against what its build recorded.
#     The configuration adds its fragment to the MSI.
$tauriOptions = @()
$openconnect = Join-Path $root 'target\openconnect-stage'
if (Test-Path $openconnect) {
    python (Join-Path $root 'packaging\openconnect_payload.py') verify windows $openconnect
    if ($LASTEXITCODE -ne 0) { throw 'target\openconnect-stage cannot be packaged: build it again or delete it.' }
    Copy-Item -Recurse $openconnect (Join-Path $stage 'openconnect')
    Sign-File (Join-Path $stage 'openconnect\openconnect-helper.exe')
    Sign-File (Join-Path $stage 'openconnect\libopenconnect-5.dll')
    $tauriOptions = @('--config', (Join-Path $PSScriptRoot 'openconnect.conf.json'))
}

# 3. Desktop app + MSI through Tauri, which includes service-fragment.wxs
#    (bundle.windows.wix in tauri.conf.json). The fragment reads the staged files
#    from target\windows-stage, relative to itself.
Push-Location $root
try {
    npm ci
    if ($LASTEXITCODE -ne 0) { throw 'npm ci failed.' }
    npm run tauri --workspace '@mastervpn/desktop' -- build --bundles msi @tauriOptions
    if ($LASTEXITCODE -ne 0) { throw 'tauri build failed.' }
} finally { Pop-Location }
Assert-StaticCrt (Join-Path $root 'target\release\mastervpn-desktop.exe')
Assert-Hardened (Join-Path $root 'target\release\mastervpn-desktop.exe')
# Tauri downloads this program, which the MSI runs where Windows has no WebView2, without a check.
$webview = Join-Path $root 'target\release\wix\x64\MicrosoftEdgeWebview2Setup.exe'
$signature = Get-AuthenticodeSignature $webview
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw "$webview is not validly signed by Microsoft (status $($signature.Status))."
}

# 4. Name, sign and record the MSI.
$version = (Get-Content (Join-Path $root 'apps\desktop\src-tauri\tauri.conf.json') -Raw | ConvertFrom-Json).version
$built = @(Get-ChildItem (Join-Path $root 'target\release\bundle\msi\*.msi'))
if ($built.Count -ne 1) { throw "Expected one MSI, found $($built.Count)." }
$msi = Join-Path $out "mastervpn-$version-windows-x64.msi"
Copy-Item $built[0].FullName $msi
Sign-File $msi
if (-not $sign) {
    Set-Content (Join-Path $out 'UNSIGNED.txt') 'Built without a code-signing certificate. For testing only.'
}
Write-Host "Built $msi"
