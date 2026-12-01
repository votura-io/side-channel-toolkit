# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [0.1.1] - 2026-12-01

### Added

- `wipe`: wiping secrets from memory. `wipe::wipe` overwrites bytes with zeros by volatile writes
  of eight bytes where aligned, then a compiler fence. `wipe::wipe_vec` does the same to a
  vector's whole allocation, spare capacity included, and `wipe::Scratch` is a byte buffer wiped
  that way on drop (both with the feature `alloc`). `wipe::Secret` wipes any `zeroize::Zeroize`
  value on drop. `wipe::wipe_stack` and `wipe::wipe_stack_after` overwrite the stack below the
  caller's frame.
- The features `zeroize` (on by default), for what wipes by itself (`wipe::ENABLED`), and
  `alloc` (implied by `std`).
- `zeroize` 1.9 as a dependency. The minimum supported Rust version stays 1.85.

## [0.1.0] - 2026-11-29

First release.

### Added

- `dit::DitGuard`: sets Arm's data-independent timing (`PSTATE.DIT`) where the processor has
  it, follows it with a speculation barrier (`SB`, or `DSB NSH` and `ISB`), and restores the
  previous value on drop, also when a panic unwinds. Guards nest and cannot leave their thread.
- `dit::WithDit`: a future that sets DIT around each of its polls, `Send` when the wrapped
  future is.
- `dit::pool` and `dit::pool_builder` (feature `rayon`): rayon thread pools whose threads run
  with DIT set.
- `dit::is_supported`, `dit::is_enabled` and `dit::with_dit`.
- `ctgrind::secret`, `ctgrind::public` and `ctgrind::declassify`: Valgrind's Memcheck client
  requests that mark memory as undefined or defined, on x86-64 and AArch64 with the feature
  `ctgrind`, and nothing in other builds. They take a mutable reference, so that the compiler
  reads the marked bytes again instead of a copy made before the request, and only
  `ctgrind::Plain` types, so that a vector or a reference, whose bytes are a pointer, cannot be
  marked by mistake.
- `ctgrind::running_on_valgrind` and `ctgrind::ENABLED`, so that a check can fail when it does
  not run under Valgrind with the requests.
- The example `ctgrind_selftest` and `scripts/ctgrind-selftest.sh`, which CI runs under
  Valgrind on x86-64 and arm64 Linux: Memcheck must report a branch and an address that depend
  on a secret, and a branch on a value marked after it was computed in a register, and nothing
  for code that does not depend on a secret or decides on a declassified value.
