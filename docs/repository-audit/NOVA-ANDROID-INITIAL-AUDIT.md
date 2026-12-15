# Nova-Android: Initial Repository and Security Audit

- Audit date: 2026-12-15
- Upstream: https://github.com/confeden/Nova-Android
- Reviewed branch: main
- Review type: read-only structural and targeted source review
- Status: preliminary; not a penetration test or full line-by-line audit

## Executive assessment

Nova-Android is an established Android networking product, not a small VPN sample. The reviewed Git tree contained 1,882 paths and combines a large Kotlin application, multiple Go modules, native/JNI integration, and a vendored Xray-core tree. The main VPN service source alone is approximately 1.45 MB. A direct rewrite would discard years of protocol integration, platform lifecycle handling, and regression tests.

PADRAH should therefore preserve mature protocol engines behind narrow adapters while moving product policy, validated configuration, routing decisions, and orchestration into independently testable Rust modules. No Nova application source has been copied into this repository at this stage.

## Architecture inventory

| Area | Observed implementation | Migration implication |
| --- | --- | --- |
| Android application and VPN lifecycle | Kotlin, Android VpnService, large NovaVpnService orchestration | Keep Android-owned VPN lifecycle in a dedicated platform adapter |
| Shared network engine | nova-core Go module with local replacement modules | Treat as a separately versioned engine behind a stable process/FFI boundary |
| Proxy helper | nova-proxy Go module and native executable process management | Keep process supervision isolated; validate IPC and file permissions |
| Xray integration | nova-xray Go module, JNI C bridge, Xray-core source under tools/xray-core | Preserve engine until parity and interoperability tests prove a replacement |
| Protocols and transports | VLESS/Xray, AmneziaWG, WARP, MASQUE/CONNECT-IP, Tor pluggable transports, DNS tunnelling | Create a capability matrix before porting or removing any transport |
| Policy and app routing | Kotlin policy objects, Android package visibility, split tunnelling | Separate portable policy from Android PackageManager integration |
| Diagnostics | Kotlin log sanitizer and LogManager, plus Go engine logging | Trace every logging path across JNI/process boundaries |
| Tests | Numerous Kotlin unit tests and Go tests across core modules | Preserve and map existing regression tests to PADRAH acceptance tests |

Relevant upstream references:

- https://github.com/confeden/Nova-Android/blob/main/app/src/main/java/com/example/nova/NovaVpnService.kt
- https://github.com/confeden/Nova-Android/blob/main/app/src/main/java/com/example/nova/XrayBridge.kt
- https://github.com/confeden/Nova-Android/blob/main/nova-core/go.mod
- https://github.com/confeden/Nova-Android/blob/main/nova-proxy/go.mod
- https://github.com/confeden/Nova-Android/blob/main/nova-xray/go.mod
- https://github.com/confeden/Nova-Android/blob/main/THIRD-PARTY.md

## Preliminary findings

### F-01 — Shared WSS HMAC key is embedded in the Android client

**Priority: High — design review required**

The Android Gradle build injects NOVA_TG_CF_SECRET into BuildConfig, and CfWsToken uses it as an HMAC-SHA256 key for WebSocket subprotocol tokens. A value distributed inside an APK is recoverable by the APK recipient. Time windows and host binding limit replay scope, but do not make a shared client-embedded key secret.

Required action before PADRAH adopts this design:

- Do not treat a static key embedded in a client as proof that the client is trusted.
- Verify what the relay authorizes after the HMAC check and the impact of a forged token.
- Enforce server-side rate limits, strict host/route allowlists, abuse monitoring, and key rotation.
- Prefer short-lived server-issued credentials or a protocol whose security does not depend on keeping a shared secret inside every client.

References:
- https://github.com/confeden/Nova-Android/blob/main/app/build.gradle.kts
- https://github.com/confeden/Nova-Android/blob/main/app/src/main/java/com/example/nova/CfWsToken.kt

### F-02 — Cleartext traffic is globally enabled in the Android manifest

**Priority: Medium — scope and necessity must be verified**

The application manifest sets android:usesCleartextTraffic to true. The inspected Cloudflare health-probe list also contains HTTP URLs, although the primary trace URLs use HTTPS. No dedicated Android network security configuration was found in the reviewed tree.

This setting is app-wide; it is not restricted to the listed probe hosts. Before adopting any equivalent setting in PADRAH:

- Remove HTTP probes where HTTPS is available.
- Inventory every cleartext destination and the reason it exists.
- Use explicit host-level policy where Android supports it.
- Never send profiles, credentials, subscription URLs, or user traffic over cleartext HTTP.
- Add a test that fails if a production endpoint silently downgrades to HTTP.

References:
- https://github.com/confeden/Nova-Android/blob/main/app/src/main/AndroidManifest.xml
- https://github.com/confeden/Nova-Android/blob/main/app/src/main/java/com/example/nova/CloudflareTrace.kt

### F-03 — Broad Android permissions require a capability-by-capability justification

**Priority: Medium — privacy, platform-policy, and attack-surface review**

The manifest requests package visibility, package installation, battery-optimization exemption, special-use foreground service, boot completion, wake lock, and other networking/notification permissions. Some are plausibly required for split tunnelling, the in-app updater, or long-running VPN operation, but each increases platform exposure and user trust requirements.

PADRAH must request only permissions needed by an enabled feature, explain them in context, and keep optional updater or package-discovery capabilities separable from the basic VPN path.

Reference:
- https://github.com/confeden/Nova-Android/blob/main/app/src/main/AndroidManifest.xml

### F-04 — VPN orchestration is concentrated in a very large Android service

**Priority: Medium — maintainability and reviewability**

NovaVpnService.kt is approximately 1.45 MB and contains a large amount of VPN lifecycle, DNS, routing, recovery, and transport orchestration. This makes it difficult to reason about state ownership and increases the risk of regressions when changing unrelated features.

PADRAH must not reproduce this monolith. Split responsibilities into explicit components such as:

- platform VPN lifecycle and TUN ownership;
- connection/session state machine;
- routing-policy evaluation;
- DNS interception and resolver selection;
- protocol-engine supervision;
- diagnostics and privacy filtering.

Each component needs a typed interface, lifecycle contract, and focused tests.

### F-05 — Diagnostic sanitization is present, but cross-process coverage remains unverified

**Priority: Medium — privacy validation required**

The Kotlin LogManager routes its record path through DiagnosticLogSanitizer before writing to its file and Android system log. The Go tunnel code also contains direct log.Printf calls, including packet and DNS-related diagnostics. The exact native/process log forwarding path and whether every such record receives equivalent sanitization were not established in this preliminary review.

PADRAH must redact at the boundary where data enters the logging system, not only in the UI or export screen. Tests must cover Kotlin, Rust, native, and child-process logging paths.

References:
- https://github.com/confeden/Nova-Android/blob/main/app/src/main/java/com/example/nova/LogManager.kt
- https://github.com/confeden/Nova-Android/blob/main/app/src/main/java/com/example/nova/DiagnosticLogSanitizer.kt
- https://github.com/confeden/Nova-Android/blob/main/nova-core/engine/tunnel.go

### F-06 — Persisted DNS profile JSON has no visible byte limit at the read boundary

**Priority: Low/Medium — hardening required**

DnsProfileStore reads the internal file into a String before parsing it as JSON. The file is in app-private storage, so this is not equivalent to accepting arbitrary network input, but corrupted or unexpectedly large persisted data can still cause unnecessary memory use.

PADRAH import and persistence boundaries must enforce maximum byte size, maximum entry count, maximum field length, and strict schema/version validation before allocating large collections.

Reference:
- https://github.com/confeden/Nova-Android/blob/main/app/src/main/java/com/example/nova/DnsProfileStore.kt

### F-07 — Release secrets and relay identifiers have different trust properties

**Priority: High — classify credentials correctly**

The Gradle build reads the WSS key from environment/local properties and rejects ordinary release builds when it is absent. This is better than committing the source file, but embedding the resulting value in BuildConfig still makes it extractable from the distributed APK.

The Opera relay token is separately hard-coded in the build file, and the upstream comments explicitly describe it as extractable rather than a true secret. It must not be used as the sole authorization boundary.

Release signing material is loaded from a local keystore properties file. PADRAH must keep signing keys outside the repository and use protected CI secrets or a dedicated signing service.

Reference:
- https://github.com/confeden/Nova-Android/blob/main/app/build.gradle.kts

### F-08 — Go dependencies include local forks and vendored protocol engines

**Priority: Medium — supply-chain and provenance review**

nova-core/go.mod replaces several upstream modules with local repository paths, including connect-ip-go, usque, amneziawg-go, warp-plus, gvisor, anet, and Snowflake. This is not inherently unsafe, but dependency provenance cannot be inferred from the module version alone.

Before reuse, record the exact upstream origin, local diff, commit, license, security advisories, and update owner for every replacement. Do not blindly import the full vendored Xray tree.

Reference:
- https://github.com/confeden/Nova-Android/blob/main/nova-core/go.mod

## Positive controls observed

- Android backup is disabled in the application manifest.
- Release builds enable minification/resource shrinking unless an explicitly documented fast-build flag is set; upstream comments say fast builds are not publishable.
- The upstream repository includes a third-party license inventory.
- The Kotlin diagnostic record path sanitizes messages before writing them to its primary log sinks.
- The repository contains substantial Kotlin and Go test coverage; those tests are valuable migration assets.

These observations are not proof that the controls are complete or correctly configured in every build variant.

## Licensing constraints

The upstream project declares GPL-3.0. Its third-party inventory identifies Xray-core as MPL-2.0 and documents per-file obligations for modified MPL files. PADRAH currently declares GPL-3.0-only to preserve compatibility with the intended lineage. Any future source import must retain notices, preserve applicable file-level licensing, and be checked against the exact upstream commit and dependency licenses.

## Migration decision

1. Do not rewrite Xray, AmneziaWG, MASQUE, Tor transports, or DNS tunnel engines merely to make the implementation language uniform.
2. Keep the Android VpnService and native engine boundary behind a narrow, typed adapter while the shared Rust core matures.
3. Port policy and orchestration only after each behavior has a documented contract and regression test.
4. Require protocol parity, route/DNS leak tests, resource-limit tests, and lifecycle tests before replacing any existing engine.
5. Keep the current PADRAH scaffold independent until licensing and code-provenance decisions are reviewed.

## Remaining audit work

- [ ] Trace the complete Android connection lifecycle and every TUN route/address/DNS mutation.
- [ ] Verify all HTTP and TLS destinations, certificate validation, and downgrade behavior.
- [ ] Trace Go/native logs to logcat and exported diagnostic files.
- [ ] Review profile/subscription import size limits and parser failure behavior.
- [ ] Review updater signature verification, rollback prevention, and package installation flow.
- [ ] Audit native binaries, ABIs, JNI ownership, and process permissions.
- [ ] Resolve dependency provenance, license inventory, and vulnerability advisories.
- [ ] Run Android connect/reconnect/network-handover/DNS/IPv6 leak tests on real devices.

This document records findings from a targeted initial review. It does not certify Nova-Android or PADRAH as secure.
