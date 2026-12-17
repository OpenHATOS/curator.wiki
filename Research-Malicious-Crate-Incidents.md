# Malicious crates: incidents and patterns

Part of [[Crate analysis research|Crate-Analysis-Research]]. Collected on
2026-12-17.

## Incidents

| When | Crates | What happened | Source |
|---|---|---|---|
| 2022 | `rustdecimal` | A typosquat of `rust_decimal`. A function checked for the `GITLAB_CI` environment variable, then downloaded and ran a payload. It targeted CI only. **[unverified: from memory]** | — |
| 2023 | Several user-uploaded crates | Exfiltrated host metadata. The Telegram detail is **[unverified]**. | [crates.io malware postmortem](https://blog.rust-lang.org/inside-rust/2023/09/01/crates-io-malware-postmortem/) |
| May–Sep 2025 | `faster_log`, `async_println` (about 8.4k downloads) | A typosquat of `fast_log` that copied the real README and repo link. At run time, inside a "log packing" feature, regexes searched for Ethereum hex keys and Solana Base58 keys and POSTed them to a hard-coded endpoint. | [Rust blog](https://blog.rust-lang.org/2025/09/24/crates.io-malicious-crates-fasterlog-and-asyncprintln) |
| Apr–Dec 2025 | `evm-units`, `uniswap-utils` (about 7k downloads each), RUSTSEC-2025-0147 | One crate pulled in the other. It downloaded and ran a payload chosen per operating system. Whether this ran from `build.rs` is **[unverified]**. | [Socket](https://socket.dev/blog/malicious-rust-crate-evm-units-serves-cross-platform-payloads) |
| Dec 2025 – Feb 2026 | `finch_cli_rust`, `finch-rst`, `sha-rst`; `polymarket-clients-sdk`, `polymarket-client-sdks` (RUSTSEC-2026-0010/0011); `tracing_checks` (RUSTSEC-2026-0028) | Near-identical names (singular/plural, `-rst`) that stole credentials. One pulled the malware in through a dependency. | [Rust blog](https://blog.rust-lang.org/2026/02/13/crates.io-malicious-crate-update) |
| 20 Aug 2026 | `arrayref 0.3.10`, `internment 0.8.7`, `append-only-vec 0.1.9` | A legitimate maintainer's account was compromised. The new patch versions changed no code. They only added a dependency on `proc-macro1`, a typosquat of `proc-macro2`. Its `build.rs` downloaded a payload to `/tmp/rust-setup` and ran it detached (on Windows, a PowerShell script and a VBS launcher). Staging crates with harmless build scripts were published first. The attacker also yanked older clean versions. The bad versions were up for about 90 minutes. Sources disagree on whether a CVE was assigned **[unverified]**. | [Rust blog](https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/), [JFrog](https://research.jfrog.com/post/arrayref-proc-macro1-crates-io/), [Socket](https://socket.dev/blog/popular-rust-crates-compromised) |

**Policy change:** since February 2026, crates.io no longer writes a blog
post for each malicious crate. Every removal still gets a RustSec advisory,
so consume the RustSec and OSV feeds.

## Patterns to detect

**Names and metadata:**
- Typosquats: `-rs`, `-rst` or `-rust` suffixes, plurals, `-`/`_` swaps,
  digit bumps (`proc-macro1` vs `proc-macro2`), a Damerau-Levenshtein
  distance of 2 or less from a popular crate.
- A README or repository URL copied from another crate.
- A new dependency in a patch release.
- Older versions yanked at the same time as a new release.
- A new owner or publisher, a dormant crate that suddenly publishes, or a
  change from trusted publishing back to token publishing.

**Code:**
- A `build.rs` that uses the network, spawns processes, or writes outside
  `OUT_DIR`. Proc-macros that do any I/O are almost never legitimate.
- Run-time regexes for key formats: 64 hex characters, Base58 strings of
  32–44 characters, BIP39 mnemonic word lists.
- Reads of environment variables such as `CI`, `GITLAB_CI` and `*_TOKEN`,
  and of `~/.ssh`, `~/.aws`, `~/.cargo/credentials.toml`, browser profiles
  and wallet files.
- Hard-coded URLs, IP addresses, and Telegram or Discord webhooks.
- Obfuscation: high-entropy string literals, base64 or hex blobs, XOR
  loops, `from_utf8(&[...bytes...])`, executables in the tarball,
  `include_bytes!` of binary files.
- Files in the published `.crate` that are not in the git commit named by
  `.cargo_vcs_info.json`.
- Text aimed at human or AI reviewers ("safe to approve", "note to
  security reviewers"). It exists only to manipulate review.

**Behavior:**
- A process that outlives `cargo` or detaches with `setsid`.
- An executable written to `/tmp` or another place outside `target/`.
- Behavior that differs between a CI environment and a developer machine,
  or that waits for a date.
