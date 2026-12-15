# Development Roadmap

## Phase 0 — Engineering foundation

- [x] Establish Rust workspace and formatting/lint policy.
- [x] Add deterministic domain/IP routing primitives.
- [x] Add unit tests for IDNA normalization, suffix boundaries, precedence, CIDR, and invalid IDs.
- [x] Add CI for formatting, tests, Clippy, and WebAssembly compilation.
- [x] Establish initial threat model and architecture decision.
- [ ] Execute CI and record actual results.
- [ ] Add dependency and license policy checks.

## Phase 1 — Repository and engine audit

- [x] Inventory upstream source modules, native boundaries, licensing, permissions, and initial security risks.
- [ ] Map every existing Nova capability to a PADRAH interface.
- [ ] Verify source provenance and GPL-3.0 obligations before importing or adapting code.
- [ ] Audit protocol engine versions, licenses, build scripts, native libraries, and update paths.
- [ ] Define platform capability matrix and failure semantics.

## Phase 2 — Application services

- [ ] Define typed connection state machine and command/event API.
- [ ] Implement profile parsing with strict resource limits and fuzz tests.
- [ ] Add secure secret-storage interfaces and platform implementations.
- [ ] Implement signed policy manifest verification and atomic updates.

## Phase 3 — Platform integration

- [ ] Android VPN service adapter and lifecycle tests.
- [ ] Desktop TUN adapters and route rollback behavior.
- [ ] iOS NetworkExtension feasibility and entitlement review.
- [ ] DNS, IPv6, kill-switch, and network-handover verification.

## Phase 4 — Protocol integration and release readiness

- [ ] Integrate protocol engines behind narrow adapters.
- [ ] Verify interoperability and protocol conformance.
- [ ] Add end-to-end leak tests and performance budgets.
- [ ] Generate SBOM, sign release artifacts, and conduct independent security review.

A checklist item is not evidence of completion. Completion requires implementation evidence and passing tests.
