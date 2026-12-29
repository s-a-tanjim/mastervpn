# Security checklist: build and release

How to judge an item is in the [index](../security-checklist.md#cross-checking).

## Build and release (REL)

Look in `.github/workflows`, `scripts/`, `packaging/` and `experiments/openvpn`.

- **REL-1** No job that runs npm, cargo or third-party build code can read a signing key. Workflows pin actions by commit, declare least `permissions`, and give pull-request code no secret.
- **REL-2** Each platform's artifacts are signed (APT repository and `SHA256SUMS`; Authenticode; Developer ID, hardened runtime, notarization) or labelled unsigned. The install scripts' signer checks (fingerprint, team ID, thumbprint) and the macOS client requirement are set.
- **REL-3** Install scripts and any updater use HTTPS only, verify a signature or checksum before running anything, hold the file between check and install, and refuse downgrades. `install.sh` has root copy the package into a directory only root can change, check that copy against the hash read before, and install it, all in one `sudo`; every look-up in `SHA256SUMS` uses the one text whose signature was checked.
- **REL-4** Bundled third-party code (WireGuardNT, Wintun, OpenVPN Core, strongSwan, openconnect, OpenSSL, vcpkg) is pinned by version and hash, with upstream signatures checked and an entry in [dependencies.md](../dependencies.md), and is a release its upstream still supports, without a known vulnerability that reaches our use. Release jobs restore no cache of built libraries. Every patch to OpenVPN Core, the key-renewal one included, is listed under [Overlays](../linux-controller.md#openvpn-engine) and applies only to the upstream file with the recorded hash. Each patched header carries a marker the compiler checks, so no build, incremental ones included, succeeds with an unpatched or outdated copy.
- **REL-5** Builds use the committed lockfiles (`--locked`, `npm ci`). `cargo audit` of the three Cargo lockfiles and `npm audit --omit=dev` are clean, or each finding is reviewed in [dependencies.md](../dependencies.md#known-advisories); CI fails on one that is not.
- **REL-6** Every `unsafe` block and FFI call states its invariant, bounds lengths and owns handle lifetimes (join before free). Native code is built with the platform's hardening flags. An existing CI job fails unless each shipped binary and library shows it: PIE, full RELRO, a stack protector and no executable stack on Linux, ASLR and DEP on Windows, with Control Flow Guard for all but the OpenConnect helper, whose compiler (GCC) has none, the hardened runtime on macOS where it is signed. Release builds of the controller keep integer overflow checks. The crates that parse a server's bytes (`crates/pptp`, `crates/sstp`) forbid `unsafe`. Tests and fuzzers of native code run under the address, leak and undefined-behaviour sanitizers.
- **REL-7** No real key, credential, capture or address is in the repository, fixtures or CI logs. A key in a fixture was generated for the tests and is used nowhere else. Tests use documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).
- **REL-8** A vulnerability-reporting contact is published (`SECURITY.md`).
