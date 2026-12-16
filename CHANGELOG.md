# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.3] - 2026-12-17

### Security

- Update block-buffer to 0.12.1.

## [0.3.2] - 2026-12-08

### Changed

- Release builds use Rust 1.100.
- Update sha2 to 0.11.3.

## [0.3.1] - 2026-11-27

### Changed

- Release builds train profile-guided optimization on SPOE requests for AMD64, ARM64 and ARMv7.

- Development and releases moved to GitHub (`https://github.com/haproxy-haptic/haproxy-spoa-hub-plugin-fingerprinting`); GitLab is a read-only mirror.

## [0.3.0] - 2026-05-15

### Added

- **Prometheus metrics** via the `haproxy-spoa-hub` v0.6.0 plugin-API v2 vtable. Surfaced through the hub's `/metrics` endpoint under the `plugin_fingerprinting_` prefix.

  | metric                        | kind      | labels       |
  |-------------------------------|-----------|--------------|
  | `fingerprints_computed_total` | counter   | `kind`       |
  | `compute_duration_seconds`    | histogram | `kind`       |

  `kind` ∈ `{ja3, ja4}`. JA4 is only emitted when `params.ja4 = true`. Separate observations per algorithm so operators can see per-algorithm latency tails.

### Changed

- Plugin-API dep `^0.5` → `^0.6` to pick up `MetricRecorder` and the `metrics_static` macro arm. Vtable change is append-only — this plugin's v0.3.0 .so still loads on v0.5.x hubs (metrics silent there).

## [0.2.0] - 2026-05-04

### Changed

- **BREAKING**: Bumped `haproxy-spoa-hub-plugin-api` dependency to `0.5` (the hand-rolled `#[repr(C)]` vtable migration). This plugin's `.so` will only load on `haproxy-spoa-hub` v0.5.0 or newer. Older hubs reject the load with a "missing required symbol 'get_plugin_vtable'" error since the entry-symbol naming changed. Plugin source code is unchanged — the `define_plugin!` macro absorbed the FFI shape difference.
- Dropped the direct `abi_stable = "0.11"` dependency. Plugin-api re-exports the abi_stable types this crate uses (`RString`, `RVec`, `RHashMap`, etc.); no direct dep is required. Updated `tests/plugin_test.rs` import to pull `RHashMap` / `RString` / `RVec` from `haproxy_spoa_hub_plugin_api` instead of `abi_stable::std_types`.

## [0.1.1] - 2026-04-28

### Added

- Release artifacts (`${LIB_NAME}-<arch>-glibc<version>.so`) published to
  the GitLab Generic Package Registry under
  `packages/generic/fingerprinting/<tag>/` with stable URLs
- Per-file `<artifact>.sha256` sidecars and a combined `SHA256SUMS` for
  batch verification with `sha256sum -c SHA256SUMS`
- Cosign keyless signatures (`<artifact>.cosign.bundle`) for every release
  artifact, signed via the GitLab OIDC id token (Sigstore Fulcio + Rekor)
- `make verify-release VERSION=vX.Y.Z` target plus `scripts/verify-release.sh`
  for end-to-end consumer verification (downloads `SHA256SUMS`, checks all
  hashes, runs `cosign verify-blob` against the project's tag identity)
- Unsigned SLSA v0.2 provenance metadata emitted next to build artifacts
  via `RUNNER_GENERATE_ARTIFACTS_METADATA` (free SLSA-L1)

### Changed

- Release builds now use `cargo auditable build --release`, embedding a
  compressed `Cargo.lock`-equivalent in the `.so` file so SBOM tools can
  enumerate Rust dependencies without source access

## [0.1.0] - 2026-04-08

### Added

- JA3 and JA3N TLS fingerprinting from ClientHello data via SPOE
- JA4 TLS fingerprinting with structured `a_b_c` format (SHA256-truncated sections)
- Configurable `sort_extensions` parameter to choose between JA3 (unsorted) and JA3N (sorted) behavior
- Configurable `exclude_extensions` parameter supporting multiple extension IDs (default: `[41]` for pre_shared_key)
- Configurable `ja4` parameter to enable/disable JA4 output
- Session-scoped output variables: `hash`, `raw` (JA3/JA3N), `ja4`, `ja4_r` (JA4)
- JA4 section A metadata: protocol type, TLS version (from supported_versions), SNI presence, cipher/extension counts, ALPN indicator
- JA4 raw variant (`ja4_r`) with full sorted hex lists for debugging
- Unit tests validated against authoritative external sources: open-ch/ja3 and Wireshark (JA3), FoxIO JA4 repository (JA4)
- Criterion microbenchmarks (JA3N: ~1.6us, JA4: ~4.8us per fingerprint)
- Kind-based e2e benchmarks with fortio (HAProxy 3.3, mode spop)
- Docker Compose integration tests with HAProxy
- Example SPOE and hub configurations
- GitLab CI pipeline (fmt, clippy, test, bench, build)
- Release builds use LTO and single codegen unit for optimal performance

### Known Limitations

- JA4 ALPN field uses the server-negotiated protocol (`ssl_fc_alpn`) since HAProxy does not expose the client-offered ALPN list. This matches the approach used by other HAProxy JA4 implementations (FriendlyCaptcha, O-X-L).
