# Initial Threat Model

Status: initial baseline; revisit before any network-capable release.

## Assets

- User-supplied VPN profiles, credentials, private keys, and subscription URLs.
- Routing policy and signed policy metadata.
- DNS queries, destination metadata, and connection state.
- Tunnel integrity, application updates, and platform permissions.

## Trust boundaries

1. Imported profiles and subscription responses are untrusted input.
2. Remote rule sets and update manifests are untrusted until signature and freshness checks succeed.
3. The UI process is not a privileged packet-processing boundary.
4. Platform VPN APIs and native protocol engines are separate components with explicit interfaces.
5. Logs, crash reports, and diagnostics are potential data-exfiltration channels.

## Principal threats

- Malformed configuration causing parser crashes, memory exhaustion, or unexpected routing.
- Domain suffix confusion and IP/CIDR boundary errors.
- DNS, IPv6, or route leaks during tunnel startup, failure, or network handover.
- Downgrade or substitution of remote rule sets and application updates.
- Secret exposure through logs, backups, crash reports, clipboard, or insecure storage.
- Privilege escalation or unsafe FFI between Rust and platform code.
- Stale or incorrect GeoIP/GeoSite data causing unintended direct routing.
- Supply-chain compromise through dependencies, build actions, or release artifacts.

## Required controls before production

- Bounded streaming parsers with explicit size, count, and time limits.
- Authenticated, signed, versioned rule and update metadata with rollback protection.
- Platform-backed secret storage.
- DNS and IPv6 leak tests across connect, reconnect, sleep/resume, and network handover.
- Fail-closed behavior where the user has explicitly enabled a kill switch.
- No secrets or raw profiles in logs; redact destination metadata by default.
- Dependency advisories, license review, SBOM generation, reproducible release provenance, and signed artifacts.
- Fuzzing of parsers and policy boundaries; independent security review before stable release.

This document is not a certification or penetration-test report. The current repository does not yet create a VPN tunnel.
