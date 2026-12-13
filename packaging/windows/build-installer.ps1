# UNVERIFIED: never run. Outline of the Windows release build. See docs/windows.md.
#
# Required environment (placeholders; never commit real values):
#   MASTERVPN_SIGN_CERT_SHA1      Thumbprint of the EV/OV code-signing certificate
#                                 in the build machine's certificate store or HSM.
#   MASTERVPN_TIMESTAMP_URL       RFC 3161 timestamp server of the certificate vendor.
#   MASTERVPN_WIREGUARD_NT_ZIP    Path to the official wireguard-nt-<version>.zip.
#   MASTERVPN_WIREGUARD_NT_SHA256 Expected SHA-256 of that zip, recorded with the pin.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

foreach ($name in 'MASTERVPN_SIGN_CERT_SHA1', 'MASTERVPN_TIMESTAMP_URL',
                  'MASTERVPN_WIREGUARD_NT_ZIP', 'MASTERVPN_WIREGUARD_NT_SHA256') {
    if (-not (Get-Item "env:$name" -ErrorAction SilentlyContinue)) {
        throw "Set $name (see the header of this script)."
    }
}

$root = Resolve-Path "$PSScriptRoot\..\.."
$stage = Join-Path $root 'target\windows-stage'
New-Item -ItemType Directory -Force $stage | Out-Null

function Sign-File([string] $path) {
    & signtool sign /fd sha256 /td sha256 /tr $env:MASTERVPN_TIMESTAMP_URL `
        /sha1 $env:MASTERVPN_SIGN_CERT_SHA1 $path
    if ($LASTEXITCODE -ne 0) { throw "signtool failed for $path" }
}

# 1. WireGuardNT: verify the pinned archive, then the upstream signature.
$hash = (Get-FileHash $env:MASTERVPN_WIREGUARD_NT_ZIP -Algorithm SHA256).Hash
if ($hash -ne $env:MASTERVPN_WIREGUARD_NT_SHA256.ToUpperInvariant()) {
    throw 'wireguard-nt archive does not match the pinned SHA-256.'
}
$extract = Join-Path $stage 'wireguard-nt'
Expand-Archive -Force $env:MASTERVPN_WIREGUARD_NT_ZIP $extract
$dll = Join-Path $extract 'wireguard-nt\bin\amd64\wireguard.dll'
$signature = Get-AuthenticodeSignature $dll
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'WireGuard LLC') {
    throw 'wireguard.dll is not validly signed by WireGuard LLC.'
}
Copy-Item $dll $stage

# 2. Controller service.
Push-Location $root
cargo build --release --locked -p mastervpn-service
Pop-Location
Copy-Item (Join-Path $root 'target\release\mastervpn-service.exe') $stage
Sign-File (Join-Path $stage 'mastervpn-service.exe')

# 3. Desktop app + MSI through Tauri, which includes service-fragment.wxs.
#    Tauri signs its own binaries when bundle.windows.signCommand (or
#    certificateThumbprint) is configured; set it to the same certificate.
$env:MASTERVPN_STAGE_DIR = $stage   # read by service-fragment.wxs as $(env.MASTERVPN_STAGE_DIR)
Push-Location (Join-Path $root 'apps\desktop')
npm run tauri build -- --bundles msi
Pop-Location

# 4. Sign the MSI last.
Get-ChildItem (Join-Path $root 'target\release\bundle\msi\*.msi') | ForEach-Object {
    Sign-File $_.FullName
}
