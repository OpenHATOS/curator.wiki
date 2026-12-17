# Sandboxing, behavioral tracing and binary analysis

Part of [[Crate analysis research|Crate-Analysis-Research]]. Collected on
2026-12-17.

## Sandboxing builds

`build.rs` and proc-macros run arbitrary code at compile time, so the build
itself must be sandboxed.

| Option | Notes | Licence |
|---|---|---|
| [Firecracker](https://github.com/firecracker-microvm/firecracker) | One microVM per build. Boots in about 125 ms. Snapshot and restore give a fresh VM from a warm image. virtio-vsock, minimal devices. Officially supports only Intel Skylake or newer (and AMD/ARM). | Apache-2.0 |
| [Cloud Hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor) | A VMM written in Rust, with snapshot and restore, vsock and virtiofs. More devices than Firecracker. | Apache-2.0 / BSD |
| QEMU (`q35` or `-M microvm`) | The easiest option on an existing KVM host. Snapshots, vsock through `vhost-vsock`. A larger attack surface; use `-sandbox on`, an unprivileged user and no unneeded devices. | GPL-2.0 |
| [gVisor](https://github.com/google/gvisor) | A user-space kernel, used by OSSF package-analysis. Weaker than a VM, but useful as an inner layer. | Apache-2.0 |
| [Kata Containers](https://github.com/kata-containers/kata-containers) | An OCI container interface backed by a VM. | Apache-2.0 |
| [nsjail](https://github.com/google/nsjail), bubblewrap | Per-step namespaces and seccomp inside the VM, so `cargo build` and `cargo test` can get different policies. | Apache-2.0 / LGPL |

**Practices:**
- **Fetch and build separately.** Run `cargo fetch` or `cargo vendor`
  against your own registry mirror and verify the checksums, then build
  with `--offline --locked` in a guest with no route out.
- **Sinkhole the network.** Use fake DNS (a dnsmasq wildcard or INetSim)
  and a catch-all TCP/HTTP listener. Log every attempt rather than dropping
  it silently: the attempt is the signal.
- **Return results over vsock**, not the network. Keep the root filesystem
  read-only, give the build a throwaway disk, and destroy the VM after each
  job.

**VM evasion.** Malware checks for:
- DMI/SMBIOS strings (`QEMU`, `Firecracker`);
- the CPUID hypervisor bit;
- the `52:54:00` MAC prefix;
- `/sys/class/dmi`;
- few CPUs or little RAM;
- a short uptime or an empty home directory;
- a missing `~/.cargo/registry`;
- the `CI` and `GITHUB_ACTIONS` environment variables;
- and it may wait for a date.

Countermeasures: realistic SMBIOS strings and MAC addresses, 4 or more
vCPUs, a lived-in home directory, and two runs per crate (CI and developer
laptop) with the clock moved forward, then compare the behavior of the two
runs. No Rust-specific evasion catalogue was found **[unverified]**; this
list is general sandbox knowledge.

## Behavioral tracing

| Tool | Notes | Licence |
|---|---|---|
| [Tetragon](https://github.com/cilium/tetragon) (Cilium) | eBPF with in-kernel filtering through TracingPolicy, for example kprobes on `security_file_open` and `tcp_connect`. JSON events. A good fit inside the guest. | Apache-2.0 |
| [Tracee](https://github.com/aquasecurity/tracee) (Aqua) | eBPF events plus behavioral signatures. | Apache-2.0 |
| [Falco](https://github.com/falcosecurity/falco) (CNCF) | Rule-based detection, heavier and alert-oriented. | Apache-2.0 |
| strace, auditd | Simple and complete. ptrace is detectable (`TracerPid` in `/proc/self/status`), so prefer eBPF. | — |
| fanotify | File-access monitoring for honeytoken paths. | — |

**What to record:**
- process trees (`rustc`, `cc` and the linker are expected; `curl`, `sh`,
  `wget`, `python` or a new binary in `/tmp` are not);
- opens of `~/.ssh`, `~/.cargo/credentials.toml`, `~/.aws`, `~/.config/gh`,
  browser profiles, wallet files and `/etc/shadow`;
- reads of `/proc/*/environ`;
- DNS queries and `connect()` calls;
- writes outside `target/` and `OUT_DIR`;
- `setsid` and processes that outlive cargo.

**Honeytokens.** Plant fake credentials where malware looks (for example
[Canarytokens](https://canarytokens.org) AWS keys, a fake cargo token).
Make every value unique per job, so any read is a finding and any later
use of a leaked value can be traced to the job.

**[OSSF package-analysis](https://github.com/ossf/package-analysis)**
(Apache-2.0, active) supports crates.io. Its Rust sandbox has two phases:
- *install* adds the dependency to a `Cargo.toml` and runs `cargo build`;
- *import* adds `use <crate>::*;` and runs `cargo run`.

It runs in nested gVisor and captures strace, DNS and pcap data. It does
not run tests, examples or feature combinations, but it is a good reference
for the phases and the report format.
[packj](https://github.com/ossillate-inc/packj) (AGPL-3.0) has limited or
unclear Rust support **[unverified]**.

## Provenance and reproducible builds

- Compare the published `.crate` with the git commit in
  `.cargo_vcs_info.json`: check out the commit, run `cargo package`, and
  diff. Files that exist only in the tarball, especially `build.rs` or a
  binary, are high-severity. Discussion:
  [Rust internals](https://internals.rust-lang.org/t/verifying-that-crate-files-match-the-git-repository/20587).
- Build twice in different VMs with a fixed `SOURCE_DATE_EPOCH`,
  `--remap-path-prefix` and the same toolchain, then compare hashes. A
  mismatch points to nondeterminism or a build script that reads the host.

## Binary analysis of compiled crates

Most crates are libraries, so "confirm the expected patterns" in practice
means:
- the build-script binaries (`target/*/build/*/build-script-build`) and
  proc-macro `.so` files, which is where attacks run;
- a small harness binary that links the crate, built with the default
  features, `--all-features` and `--no-default-features`;
- the objects inside the crate's `.rlib` (an `ar` archive).

**Checks:**
1. **Import and symbol inventory** with the `object` or `goblin` crates and
   `rustc-demangle`. Flag `connect`, `getaddrinfo`, `execve`, `fork`,
   `ptrace`, `dlopen` or `mprotect` with `PROT_EXEC` in a crate that has no
   reason for them, and network, process or crypto symbols that the source
   and declared dependencies do not explain.
2. **Source-to-binary consistency.** Derive the expected crates and
   functions from the source and dependency graph, then compare them with
   the demangled symbols.
3. **Strings, entropy and embedded executables:** URLs, IP addresses,
   base64 blobs, and ELF or PE headers inside `.rlib` or `.rodata`.
4. **YARA-X** rules over source, tarballs and binaries.
5. **Decompilation for evidence:** Ghidra headless (`analyzeHeadless`,
   Apache-2.0; its Rust demangling in recent versions is **[unverified]**),
   rizin with rz-ghidra (LGPL-3.0) or radare2, to answer "which functions
   reach `connect`".
6. **Diffs across versions:** [BinDiff](https://github.com/google/bindiff)
   (Apache-2.0, needs a BinExport), Diaphora (AGPL-3.0, IDA-centric), or a
   cheaper symbol-level diff. Large new code in a patch release is a signal.
7. cargo-bloat (MIT) is stale (last push May 2024); use `object`-based
   size accounting instead.

## Fuzzing, sanitizers and Miri

These find bugs, not malice. Their behavioral value comes from tracing
what happens while they run.
- Run `cargo test` and the examples under the same tracing as the build.
  Tests often use the network legitimately, so compare with the previous
  version's behavior.
- [Miri](https://github.com/rust-lang/miri) detects undefined behavior in
  `unsafe` code but cannot run FFI or most system calls.
- Sanitizers (`-Zsanitizer=address/memory/thread`) need nightly.
- cargo-fuzz runs only where crates ship fuzz targets, and is expensive.
