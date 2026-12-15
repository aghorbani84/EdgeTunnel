# Smart Routing Policy

## Current implementation boundary

The first routing crate evaluates explicit domain and IP rules only. It does not perform DNS resolution, GeoIP classification, packet interception, or tunnel selection. Those responsibilities belong in separate, testable adapters.

## Agreed product defaults

The intended profile is Direct for Iran, China, and Russia destinations, and Proxy for other destinations. This country-aware behavior is not implemented yet; it requires verified, versioned GeoIP data and explicit handling for ambiguous addresses. Never infer a destination country from a TLD alone. Shared hosting, CDNs, anycast, and VPN egress can make classification ambiguous.

## Rule precedence

1. Mandatory local security policy.
2. Explicit user rule.
3. User policy group.
4. Verified regional rule.
5. Verified category rule.
6. Default route.

Within a source, exact domain matches precede suffix matches; suffix matches are label-boundary aware; IP networks use their prefix length. Ties are resolved by stable rule ID ordering. Disabled rules are ignored.

## Operational requirements

- Rule sets need schema versions, provenance, creation time, expiry, and cryptographic signatures.
- Updates must be atomic and rollbackable; retain a last-known-good copy.
- Never execute code from a downloaded rule set.
- Unknown or expired data must not silently become trusted.
- DNS resolution and routing decisions must be consistent.
- Direct routing intentionally bypasses the VPN tunnel. The ordinary network/ISP path can observe that traffic.
