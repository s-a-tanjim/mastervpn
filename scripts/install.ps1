# Install or update Pyxis from the latest GitHub release on x64 Windows.
#
# One command:
#   & ([scriptblock]::Create((Invoke-RestMethod 'https://github.com/s-a-tanjim/pyxis/releases/latest/download/install.ps1')))
#
# Expects an asset named pyxis-<version>-windows-x64.msi, listed in SHA256SUMS.
$ErrorActionPreference = 'Stop'
# Thumbprint of the MSI's Authenticode signing certificate; empty while it is
# unsigned. When set, the MSI must carry a valid signature from it.
$SignerThumbprint = ''
$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($env:OS -ne 'Windows_NT' -or $arch -ne 'AMD64') {
    throw 'The Pyxis MSI requires x64 Windows.'
}

$downloads = if ($env:PYXIS_DOWNLOADS) { $env:PYXIS_DOWNLOADS } else { 'https://github.com/s-a-tanjim/pyxis/releases/latest/download' }
if (-not $downloads.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'PYXIS_DOWNLOADS must be an https:// URL.'
}
$work = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid()))
try {
    $sums = Join-Path $work.FullName 'SHA256SUMS'
    Invoke-WebRequest -UseBasicParsing -Uri "$downloads/SHA256SUMS" -OutFile $sums
    $pattern = '^(?<hash>[0-9a-fA-F]{64})  (?<name>pyxis-(?<version>\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)-windows-x64\.msi)$'
    $entry = @(Select-String -LiteralPath $sums -Pattern $pattern)
    if ($entry.Count -ne 1) { throw 'The latest Pyxis release has no Windows x64 installer yet.' }
    $groups = $entry[0].Matches[0].Groups
    $name = $groups['name'].Value
    $version = $groups['version'].Value

    # The MSI registers an uninstall entry named Pyxis, in the 64-bit view.
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $current = Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -eq 'Pyxis' } | Select-Object -First 1
    if ($current -and $current.DisplayVersion -match '^\d+\.\d+\.\d+') {
        $installed = $current.DisplayVersion
        $installedCore = [version]($installed -replace '^(\d+\.\d+\.\d+).*', '$1')
        $releaseCore = [version](($version -split '[-+]', 2)[0])
        if ($installed -ceq $version) {
            Write-Host "Pyxis $version is already up to date."
            return
        }
        if ($installedCore -gt $releaseCore) {
            Write-Host "Installed Pyxis $installed is newer than release $version."
            return
        }
        Write-Host "Updating Pyxis from $installed to $version."
    }

    $msi = Join-Path $work.FullName $name
    Invoke-WebRequest -UseBasicParsing -Uri "$downloads/$name" -OutFile $msi
    # Held open, readable but not writable by others, from the hash check until
    # Windows Installer has finished with it.
    $stream = [IO.File]::Open($msi, 'Open', 'Read', 'Read')
    try {
        if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ne $groups['hash'].Value.ToUpperInvariant()) {
            throw "SHA-256 mismatch for $name"
        }
        if ($SignerThumbprint) {
            $signature = Get-AuthenticodeSignature -LiteralPath $msi
            if ($signature.Status -ne 'Valid' -or
                $signature.SignerCertificate.Thumbprint -ne ($SignerThumbprint -replace '\s', '')) {
                throw "$name is not signed by Pyxis."
            }
        }

        # Installing the service needs administrator rights; Windows asks for them.
        # The log lives outside $work so it survives a failed install.
        $log = Join-Path ([IO.Path]::GetTempPath()) "pyxis-install-$([guid]::NewGuid()).log"
        $installer = Join-Path $env:SystemRoot 'System32\msiexec.exe'
        $process = Start-Process $installer -Verb RunAs -ArgumentList "/i `"$msi`" /passive /norestart /l*v `"$log`"" -Wait -PassThru
    } finally {
        $stream.Dispose()
    }
    if ($process.ExitCode -eq 3010) {
        Write-Host 'Pyxis installed. Windows requests a restart.'
    } elseif ($process.ExitCode -ne 0) {
        throw "Windows Installer exited with code $($process.ExitCode). Log: $log"
    } else {
        Write-Host "Installed Pyxis $version."
    }
} finally {
    Remove-Item -LiteralPath $work.FullName -Recurse -Force
}
