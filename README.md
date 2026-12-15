# پادراه | PADRAH

**اتصال هوشمند، کنترل کامل**

PADRAH is a privacy-focused, multi-platform networking client built around a shared Rust core and a Dioxus interface. The product starts in Easy Mode and exposes Advanced Mode only when the user needs it.

> Development status: early foundation. This repository contains a routing core and a Dioxus UI shell. It does not establish a VPN tunnel. Do not use this build as a VPN client.

## Product principles

- Easy Mode by default; Advanced Mode is optional.
- Smart Routing with explicit, deterministic precedence.
- Local-first privacy: no advertising, hidden analytics, or unnecessary telemetry.
- Honest connection state: no UI may claim a tunnel is active until the platform adapter confirms it and a health probe succeeds.
- Security and correctness before feature count.

## Technology

- Rust workspace for shared domain logic and orchestration.
- Dioxus 0.7 for the shared interface.
- Platform-owned VPN adapters: Android VpnService, Apple NetworkExtension, and desktop TUN drivers.
- Existing protocol engines are evaluated and integrated behind adapters; mature engines are not rewritten without evidence.

## Repository layout

- apps/padrah-ui: Dioxus presentation layer.
- crates/padrah-routing: deterministic domain/IP policy evaluation.
- docs/architecture: architecture decisions.
- docs/routing: Smart Routing semantics.
- docs/security: threat model and security requirements.

## Getting started

Install a stable Rust toolchain, the wasm32-unknown-unknown target, and the Dioxus CLI.

Run routing tests: cargo test -p padrah-routing

Check formatting: cargo fmt --all -- --check

Run the web UI from apps/padrah-ui: dx serve --web

Compile the web client: cargo check -p padrah-ui --no-default-features --features web --target wasm32-unknown-unknown

## Smart Routing defaults

The intended product profile is Direct for Iran, China, and Russia destinations, and Proxy for other destinations. This country-aware behavior is not implemented yet; it requires verified, versioned GeoIP data and explicit handling for ambiguous addresses. The current routing crate supports explicit domain and IP/CIDR rules only.

Direct routing bypasses the VPN tunnel. The ordinary network/ISP path can observe that traffic; users must be able to understand and override this behavior.

## Security

Read SECURITY.md and docs/security/THREAT-MODEL.md. The project does not claim to be vulnerability-free. CI, manual review, fuzzing, platform leak tests, and an independent assessment are release requirements.

## Licensing

The workspace declares GPL-3.0-only to maintain compatibility with the intended Nova-Android lineage. Before importing or adapting upstream code, preserve copyright notices and audit all component licenses. See the upstream Nova-Android license and third-party inventory at https://github.com/confeden/Nova-Android.

## Upstream audit

The initial read-only Nova-Android architecture and security review is documented in docs/repository-audit/NOVA-ANDROID-INITIAL-AUDIT.md. No upstream application code has been copied into this repository.

## Current roadmap

See docs/ROADMAP.md. A checklist item is not evidence of completion; implementation and test results must be recorded separately.
