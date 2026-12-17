# Auditing tools for Rust crates

Part of [[Crate analysis research|Crate-Analysis-Research]]. Collected on
2026-12-17. "Offline" means the tool runs without network access once its
data is mirrored.

## Advisories, policy and review records

| Tool | What it gives | Status, licence, offline |
|---|---|---|
| [cargo-audit / RustSec](https://rustsec.org) | Known vulnerabilities and malicious-crate notices. Also published in OSV. | Active. Apache/MIT. Offline once the advisory-db repository is mirrored. |
| cargo-deny (Embark Studios) | Advisories, bans, licences and allowed sources, as policy in a config file. | Active **[unverified]**. Apache/MIT. Offline with a local advisory DB. |
| [cargo-vet](https://mozilla.github.io/cargo-vet/) (Mozilla) | Records audits and delta audits. Imports trusted audit sets from Mozilla, Google, the Bytecode Alliance and the Zcash Foundation. A natural format for storing review decisions. | Active. Apache/MIT. Offline except when importing audits. |
| [cargo-crev](https://docs.rs/crate/cargo-crev/0.26.4) | Cryptographically signed web-of-trust reviews. | v0.26.4, "work in progress but usable". Low adoption. MPL/Apache/MIT. |
| [OSSF malicious-packages](https://github.com/ossf/malicious-packages) | `MAL-` OSV records, crates.io included. | Very active. Apache-2.0 data. Clone it for offline use. |

## Static analysis

| Tool | What it gives | Status, licence, offline |
|---|---|---|
| cargo-geiger | Counts `unsafe` per crate. A quality signal, not a malware signal. | Current version **[unverified]**. Apache/MIT. Offline. |
| cargo-supply-chain | Lists the publishers and owners of each dependency. | Low activity **[unverified]**. Needs the crates.io API or a database dump. |
| [cackle / cargo-acl](https://github.com/cackle-rs/cackle) | Builds the crate and maps each crate's network, filesystem, process and `unsafe` use from symbols in the compiled code. Can sandbox build scripts and tests with bubblewrap. Linux only. | v0.9.0. 2026 activity **[unverified]**. Apache/MIT. Offline. |
| [cargo-scan](https://github.com/PLSysSec/cargo-scan) (UC San Diego) | Static effect analysis (FFI, filesystem, network, process, `unsafe`) traced across crate boundaries. Interactive auditing, works with cargo-vet. Its paper reports that 69 % of flagged effects can be marked safe. Paper: arXiv 2602.06466. | Research tool, interfaces unstable, active in 2026. Check the licence in the repository. Offline. |
| cargo-capsec, cargo-caps | Capability audits; capsec emits SARIF, caps reads linker symbols. | Early versions (0.2 and 0.0.2). Maturity **[unverified]**. |
| [lockbud](https://github.com/CodeSentryAI/lockbud) (fork) | Deadlocks, use-after-free and other memory bugs. Pinned to a nightly toolchain. | The fork is active (May 2026). A bug finder, not a malware detector. |
| Rudra, MIRAI | Unsafe-code and undefined-behavior bug finders. | Probably dormant **[unverified]**. Low value for malware. |
| Semgrep | Rust rules can encode the incident patterns. | Rust support quality in 2026 **[unverified]**. LGPL engine. Offline. |
| [GuardDog](https://github.com/DataDog/guarddog) (Datadog) | `guarddog crates scan` and `verify Cargo.lock`. Version 3 moved its source heuristics to YARA. Also metadata heuristics. | Active. Apache-2.0. Offline. Its Rust rule set may be thinner than for npm or PyPI **[unverified]**. |
| [YARA-X](https://github.com/VirusTotal/yara-x) (VirusTotal) | A YARA engine written in Rust and usable as a crate. Runs your own rules over source and compiled artifacts. | Stable since v1.0 (June 2025), very active. BSD-3. Offline. |
| [capa](https://github.com/mandiant/capa) (Mandiant) | Capability detection on ELF files. Has no signatures for the Rust standard library, so it is noisy on Rust binaries; filter by demangled crate path. | Active. Apache-2.0. Offline. |

## Provenance and reproducibility

| Tool | What it gives | Status, licence |
|---|---|---|
| [cargo-goggles](https://github.com/M4SS-Code/cargo-goggles) | Compares a `.crate` tarball with the git commit named in its `.cargo_vcs_info.json` (`sha1`, `path_in_vcs`). | Small, active (November 2026). Apache-2.0. |
| [ingredients](https://docs.rs/crate/ingredients) | The same comparison, and also diffs two published versions. | Small. |
| cargo-witness | The same idea. | Maturity **[unverified]**. |
| [Google OSS Rebuild](https://github.com/google/oss-rebuild) | Rebuilds packages reproducibly, crates.io included, and publishes SLSA provenance attestations you can consume instead of recomputing. Covers popular crates only. | Active. Apache-2.0. Can be self-hosted. |
| [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable) | Embeds the dependency tree in compiled binaries so they can be audited later. | Active. Apache-2.0. |
| Trusted Publishing (RFC 3691) | OIDC publishing from GitHub Actions, live on crates.io since July 2025. A positive signal; a change back to token publishing is a red flag. | Live. Sigstore signing and attestations for crates are **not** shipped yet (pre-RFC). |

Comparing a tarball with git is noisy for old crates without
`.cargo_vcs_info.json`, for crates published from a dirty worktree, and
because of `Cargo.toml` normalization.

## Commercial services

Socket.dev (found `faster_log`, `evm-units` and the `polymarket` crates),
JFrog Xray, Checkmarx and Snyk run malicious-package feeds that cover
crates. Phylum's acquisition by Veracode is **[unverified]**. All are
online services and cannot run offline.
