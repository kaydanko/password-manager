# Release public keys

This directory holds the two pinned public keys that verify signed release
manifests ([ADR-0021](../../../docs/adr/0021-hybrid-post-quantum-release-signatures.md)):

- `release-ed25519.pub.pem`
- `release-mldsa65.pub.pem`

Their fingerprints are listed in
[docs/SECURITY.md](../../../docs/SECURITY.md#release-signatures). Private keys
never belong here. See
[Sign a release](../../../docs/HOW_TO.md#sign-a-release) for how the keys are
made.
