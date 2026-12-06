# PMV1 vault format

[Documentation index](../README.md#documentation) |
[Security reference](SECURITY.md) |
[Architecture](ARCHITECTURE.md)

PMV1 is the exact authenticated binary container written by Password manager v0.1.
Multi-byte integers use network byte order, which is big-endian. Constants and
parsing live in `internal/storage/format.go`; sealing/opening live in
`internal/storage/vault.go`.

## Binary layout

| Offset | Size | Field | Required value or meaning |
| ---: | ---: | --- | --- |
| 0 | 4 | Magic | ASCII `PMV1` |
| 4 | 1 | Format version | `1` |
| 5 | 1 | KDF ID | `1`, Argon2id v1.3 / version `0x13` |
| 6 | 1 | Cipher ID | `1`, XChaCha20-Poly1305 |
| 7 | 1 | Flags | `0` |
| 8 | 4 | Argon2 memory KiB | Big-endian `uint32` |
| 12 | 4 | Argon2 iterations | Big-endian `uint32` |
| 16 | 1 | Argon2 parallelism | Lane count |
| 17 | 1 | Salt length | Bytes |
| 18 | 1 | Derived-key length | Must be `32` for PMV1 |
| 19 | 1 | Nonce length | Must be `24` |
| 20 | 4 | Ciphertext length | Big-endian `uint32`, includes 16-byte AEAD tag |
| 24 | `salt_length` | Salt | Argon2id salt |
| next | 24 | Nonce | XChaCha20-Poly1305 nonce |
| next | `ciphertext_length` | Ciphertext and tag | AEAD output |

The fixed header is 24 bytes. The authenticated-data span is every byte from
offset 0 through the end of the nonce:

```text
AAD = fixed_header || salt || nonce
container = AAD || ciphertext_and_tag
```

Consequently, the IDs, flags, KDF costs, lengths, salt, and nonce are
authenticated even though they are not encrypted.

## Algorithms and derivation

KDF ID 1 calls `argon2.IDKey` from `golang.org/x/crypto/argon2`. A compile-time
assertion requires the library's Argon2 version to equal `0x13`. Its inputs are
the master-password bytes, encoded salt, memory KiB, iterations, parallelism,
and a 32-byte output length.

Cipher ID 1 calls `chacha20poly1305.NewX` with that 32-byte key. It uses the
encoded 24-byte nonce and the exact AAD span above. `crypto/rand` supplies
salts and nonces.

A newly created session has a fresh salt. Repeated saves in one unlocked
session retain that salt and derived key but generate a fresh nonce for every
seal. Unlock reconstructs a session from the encoded salt. Changing the master
password creates a fresh-salt session and seals backup and primary
independently with fresh nonces.

## Validation order and limits

The parser first requires a 24-byte header, exact magic, and supported version.
A version greater than 1 is distinguishable as unsupported. Version 0, unknown
algorithm IDs, non-zero flags, invalid lengths, and invalid costs are malformed.

Accepted Argon2 fields are:

- memory: 19,456 through 262,144 KiB;
- iterations: 2 through 6;
- parallelism: 1 through 16;
- salt: 16 through 64 bytes;
- key: exactly 32 bytes for PMV1;
- memory times iterations: at most 786,432 KiB-iterations.

Ciphertext is at least 16 bytes and at most 64 MiB plus the 16-byte AEAD tag.
The complete file must equal:

```text
24 + salt_length + 24 + ciphertext_length
```

Exact equality rejects truncation and trailing bytes. `FileStore.Load` also
rejects an empty file and files larger than the maximum structurally valid
container before allocating the full input.

## Error contract

| Condition | Error |
| --- | --- |
| Format version greater than 1 | `storage.ErrUnsupportedVersion` |
| Bad magic, version 0, unknown ID, flags, bounds, length, truncation, or trailing bytes | `storage.ErrInvalidFormat` |
| Wrong password or authentication failure after a structurally valid parse | `storage.ErrAuthentication` |
| Plaintext larger than 64 MiB during sealing | `storage.ErrPlaintextTooLarge` |
| Cleared or missing key session | `storage.ErrSessionCleared` |

Authentication intentionally does not distinguish a wrong password from
valid-structure tampering.

After decryption, `application.VaultService` separately validates JSON. A
future JSON vault version is `application.ErrUnsupportedVaultVersion`;
malformed schema, missing required values, duplicate IDs, or invalid timestamp
ordering is `application.ErrInvalidVaultData`.

## Plaintext JSON v1

The authenticated plaintext is a Go JSON encoding of:

```json
{
  "version": 1,
  "credentials": [
    {
      "id": "128-bit random ID encoded as lowercase hex",
      "title": "required non-empty title",
      "username": "",
      "password": "required non-empty password",
      "url": "",
      "notes": "",
      "tags": [],
      "created_at": "RFC3339 timestamp",
      "updated_at": "RFC3339 timestamp"
    }
  ],
  "created_at": "RFC3339 timestamp",
  "updated_at": "RFC3339 timestamp"
}
```

Fyne auto-lock and clipboard preferences are not in this JSON.

## Primary and decoy containers

Duress access does not change PMV1 or plaintext JSON v1. `vault.pmv` and the
optional `vault.pmv.local` are two complete, independently salted and encrypted
PMV1 containers. Each has its own revision and previous-revision `.backup`;
neither container includes a password verifier, pointer to the other container,
or an active-vault marker.

## Golden compatibility fixture

`TestOpenPMV1GoldenFixture` contains a fixed container assembled by a
standalone program, not by the current `Seal` path. It uses minimum accepted
Argon2 work parameters, the password `pmv1-golden-master-password`, and opens
to `{"fixture":"PMV1","secret":"golden plaintext"}`.

Fixture bytes:

```text
504d56310101010000004c0000000002011020180000003e000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526276843ead280974038d16db8ae99be1712846ad6acf7a65f7672b1f6a02ca89966faccc617ad70303911848ec1bb3ee9f7b90a4df551f48623c256724c9c2c
```

Run the compatibility test with:

```sh
go test ./internal/storage -run '^TestOpenPMV1GoldenFixture$'
```

Any intentional format change requires a new format version, compatibility
tests, migration design, and updates to this document. Do not reinterpret
existing PMV1 bytes in place.
