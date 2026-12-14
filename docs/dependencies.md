# Dependency inventories

[`scripts/dependency_inventory.py`](../scripts/dependency_inventory.py) generates separate CycloneDX 1.5 inventories for the controller, native desktop, frontend and OpenVPN experiment. It uses Python 3.11 or later and the existing Cargo/npm tools; it adds no application dependency. Generation is offline and does not run dependency build scripts. Dependencies must already be cached by the normal development setup/build.

These are **pre-build input inventories** with an explicitly incomplete composition. They describe dependency resolution and declared license metadata. They do not identify the exact code retained in a binary, establish license compatibility, contain all required notices, scan vulnerabilities or approve distribution. The project license remains undecided.

## Generate and inspect

Run from an unchanged checkout after preparing the development dependencies:

```sh
python3 scripts/test_dependency_inventory.py
python3 scripts/dependency_inventory.py controller target/dependency-inventories/controller.cdx.json
python3 scripts/dependency_inventory.py desktop target/dependency-inventories/desktop.cdx.json
python3 scripts/dependency_inventory.py frontend target/dependency-inventories/frontend.cdx.json
python3 scripts/dependency_inventory.py openvpn target/dependency-inventories/openvpn.cdx.json
```

For the experiment, prepare its separate locked Cargo dependencies as described in [OpenVPN embedding](openvpn-embedding.md). The inventory command itself does not build or load its native library.

Outputs must be new paths. Existing files, dangling symlinks and competing writers are refused; use a new directory for another run. The generator sorts components and edges and removes npm's variable UUID/timestamp so identical inputs and tool versions can produce byte-identical files. Output paths and generation times are not evidence of a build. The recorded hashes cover lockfiles, applicable manifests, the generator and the native pin/overlay declarations; they are not a hash of the entire checkout.

Rust inventories default to the host triple reported by `rustc -vV`. An explicit `--target x86_64-unknown-linux-gnu` filters the dependency resolution for that target. It does not compile or qualify the target. The generator records the selected triple and Cargo version. npm records its own tool metadata; its lockfile inventory is not a platform-specific bundle analysis.

## What is included

| Inventory          | Root and dependency source                                                                     | Important boundary                                                                       |
| ------------------ | ---------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Controller         | `mastervpn-service`, workspace Cargo metadata and lockfile                                     | Normal/build dependency closure for the selected target.                                 |
| Desktop            | `mastervpn-desktop`, workspace Cargo metadata and lockfile                                     | Native Rust side only; combine with frontend evidence when reviewing the desktop.        |
| Frontend           | npm's lockfile-only SBOM for the root workspace                                                | Includes development and optional packages reported by npm, not only shipped JavaScript. |
| OpenVPN experiment | `mastervpn-openvpn-abi-test`, its separate Cargo lockfile, and the pinned OpenVPN Core archive | Native system libraries and transitive source bundled inside Core are not enumerated.    |

The Rust graph follows normal and build edges and omits dev-only edges. Distinct versions have distinct component identities; all referenced components must exist. Cargo metadata uses workspace resolution, which can include features unified with other packages. No nondefault feature flags are selected. This graph is therefore broader than a linker's retained code and is not an exact inventory of the Linux lab executable. Build dependencies and procedural macros may never ship.

Registry component hashes refer to the crate archives recorded in `Cargo.lock`, not installed files. Local packages use repository-relative manifest identities without inventing published crates.io coordinates. Unknown registry/git sources and missing locked checksums fail generation instead of silently dropping evidence. Local absolute checkout/cache paths are not emitted by the Cargo exporter.

Declared SPDX expressions are preserved. Legacy Cargo declarations such as `MIT/Apache-2.0` remain named license records with a review marker; the generator does not choose how to interpret the slash. A declared license file can be recorded by its relative path and hash. Missing declarations remain visibly missing; no project license is inferred from dependencies. Review package sources and collect the actual license/notice texts separately.

## OpenVPN source evidence

[`source-license.json`](../experiments/openvpn/source-license.json) records Core 3.11.8 at revision `4f3bdef73245d4ee9e8216c5d65baccc9568f6ef`, the source archive SHA-256, the declared `AGPL-3.0-only OR MPL-2.0` choice and the hash of its `LICENSE.md`. The pinned [upstream license file](https://github.com/OpenVPN/openvpn3/blob/4f3bdef73245d4ee9e8216c5d65baccc9568f6ef/LICENSE.md) also contains an additional OpenSSL linking permission for AGPLv3; the inventory preserves that qualification as a note rather than selecting a license.

Generation checks the revision/archive hash against the experiment's CMake download pin and records the local overlay declaration hash. Changing the download pin without updating the reviewed evidence fails. The source-license record is curated evidence: generation does not fetch the archive, inspect a CMake build directory or verify an arbitrary `OPENVPN3_SOURCE_DIR` override. When updating Core, verify the new archive and license file, review the overlays and dependency notices, then update the record together. The archive hash describes upstream source before the local overlays.

OpenSSL, LZ4, Asio, nested/vendored sources, system libraries, compiler runtimes, platform SDKs and drivers still need separate evidence for each build/package. A native component with no collected dependency edges is not a claim that it has no dependencies; the BOM's composition is incomplete.

## Bundled data

The routing map's built-in groups ([`domain-groups.json`](../apps/desktop/src/domain-groups.json)) are generated by `npm run groups` ([`scripts/domain-groups.mjs`](../scripts/domain-groups.mjs)) from [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) at commit `51adeaf86cb21c3a32963d9f4a42e2e3d29f7f9c`, under the MIT license. Its notice ships beside the data in [`domain-groups.LICENSE`](../apps/desktop/src/domain-groups.LICENSE). The data is not a package, so the npm inventory does not list it. See [Routing groups](routing-groups.md).

## Current evidence and release work

On 2026-11-19, local Linux generation with Rust/Cargo 1.99.1 and npm 11.19.1 produced the following counts, including each root component:

| Inventory          | Components | Without a license declaration | Legacy Cargo declarations to review |
| ------------------ | ---------: | ----------------------------: | ----------------------------------: |
| Controller         |        127 |                             3 |                                   1 |
| Desktop            |        371 |                             3 |                                  14 |
| Frontend           |         95 |                             2 |                                   0 |
| OpenVPN experiment |        128 |                             4 |                                   1 |

The missing declarations are first-party packages. These inventories overlap; adding their counts would double-count shared dependencies. Dependency changes and tool versions can change the counts. The verified local outputs are in `target/dependency-inventories/2026-11-19/`; earlier exploratory outputs in the parent directory are preserved.

Thirteen offline tests cover graph closure, multiple versions, build/dev edges, license evidence, checksums, missing sources, path handling, deterministic output, input changes, malformed graphs, no-overwrite behavior, npm invocation and native pin drift. Real generation verifies all four graphs; a second generation is compared byte-for-byte. The cached pinned Core `LICENSE.md` matches its recorded SHA-256. This checks our graph and evidence invariants, not full validation against the official CycloneDX schema or an independent SBOM consumer.

Linux CI now runs the tests and generates controller/desktop/frontend inventories after the normal build checks. The OpenVPN job generates its separate inventory after preparing the experiment. Those CI changes have not run remotely here. Inventories stay in `target/dependency-inventories`; this workflow does not publish them.

Before distribution, validate with the official schema and intended consumer, bind inventories to the exact source revision/toolchain and final artifact digests, reconcile linked and packaged contents, collect license/notice texts, choose the project license and finish the Rust/native vulnerability review. The unsigned read-only controller development package has not been rebuilt or relabeled as having a complete SBOM by this change. M5's release gate remains open.

Format/tool references: [Cargo metadata](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html), [npm SBOM](https://docs.npmjs.com/cli/v11/commands/npm-sbom/), [CycloneDX lifecycle phases](https://cyclonedx.org/guides/sbom/lifecycle_phases), and the [CycloneDX 1.5 schema](https://github.com/CycloneDX/specification/blob/1.5/schema/bom-1.5.schema.json).

## macOS controller dependencies

Declared for `cfg(target_os = "macos")` in `crates/service/Cargo.toml`. The inventories above were generated on Linux and do not include them; regenerate on macOS (`--target aarch64-apple-darwin` or `x86_64-apple-darwin`) to list the closure.

| Crate | Version | Declared license | Use |
| --- | --- | --- | --- |
| `gotatun` | `=0.11.0` (exact) | MPL-2.0 | Userspace WireGuard on a utun device |
| `system-configuration` | 0.8 | MIT OR Apache-2.0 | SCDynamicStore: DNS entry, console session list |
| `core-foundation` | 0.10 | MIT OR Apache-2.0 | Property-list values and audit-token data for the above |
| `security-framework` | 3 | MIT OR Apache-2.0 | Caller code-signature check |

MPL-2.0 is file-level copyleft; its obligations for a distributed binary are not yet reviewed, and the project license remains undecided.
