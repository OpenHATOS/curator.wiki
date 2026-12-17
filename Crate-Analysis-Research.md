# Crate analysis research

Research for curator's crate analyzer, collected on 2026-12-17. The
analyzer runs each crate version in a throwaway KVM virtual machine and
gates curator on the verdict. The design is
`docs/superpowers/specs/2026-12-17-crate-analyzer-design.md` in the
repository.

Claims marked **[unverified]** come from memory or a single source.
Check them before you rely on them.

## Pages

- [[Malicious crates: incidents and patterns|Research-Malicious-Crate-Incidents]]:
  what attacks on crates.io looked like, and the patterns to detect.
- [[Auditing tools for Rust crates|Research-Crate-Auditing-Tools]]: static
  analysis, provenance, intel feeds and review tools, with maturity and
  licences.
- [[Sandboxing, behavioral tracing and binary analysis|Research-Sandboxing-and-Dynamic-Analysis]]:
  how to build and run untrusted crates safely, what to record, and how to
  inspect the compiled output.

## Main conclusions

1. **Diff against the last good version.** The most useful single signal
   is what changed since the previous trusted release: a new dependency in
   a patch release, a new or changed `build.rs`, a new proc-macro, new
   capabilities, new network destinations. cargo-vet's delta audits and
   every incident write-up point the same way.
2. **Most of the danger runs at compile time.** `build.rs` and
   proc-macros run arbitrary code during `cargo build`. Analyze the
   compiled build-script binaries and proc-macro `.so` files first.
3. **Analyze the whole dependency graph.** The August 2026 `arrayref`
   attack changed no code in the victim crates. It only added a
   typosquatted dependency, whose `build.rs` downloaded and ran a payload.
4. **Fetch and build in separate phases.** Vendor the dependencies with
   network access to the registry only, then build offline in a VM whose
   only network is a logging sinkhole. The connection attempt is the
   signal.
5. **Assume the malware checks for a VM.** Use realistic SMBIOS strings,
   MAC addresses and home directories, and run the crate twice: once as a
   CI runner and once as a developer laptop.
6. **No tool proves a crate is safe.** The analyzer produces evidence and a
   verdict. Uncertain results need a human, or an LLM limited to
   low-severity findings, because crate text can contain prompt injection.
7. **Mirror the intel feeds.** Since February 2026, crates.io no longer
   blogs about each malicious crate, but every removal still gets a
   RustSec advisory. The OSSF malicious-packages feed covers crates.io
   too.
