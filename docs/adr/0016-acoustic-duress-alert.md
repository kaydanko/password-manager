# ADR-0016: Encrypt acoustic duress alerts to a paired listener

## Status

Accepted. The record encryption, pairing, and PMA1 wire format are
superseded by [ADR-0020](0020-pma2-hpke-psk-duress-alert.md): PMA2 seals each
record with HPKE in PSK mode to the listener's key and a shared pairing
secret. The triggers, the two-record event, and the delivery limits below
still apply.

## Context

A person who unlocks the secondary vault under pressure may want an already
paired listener to receive a compact compromise alert when that vault is
explicitly locked or the application closes. The alert must not contain or be
derived from the vault key, master password, vault filename, or credential
data. The sound itself is observable, and FSK is only modulation: it provides
neither encryption nor authentication.

An arbitrary nearby phone cannot interpret or act on the signal. A compatible
listener must already possess the matching private key and must be actively
recording and decoding the documented protocol.

## Decision

Prepare exactly two independent encrypted records during an actively unlocked
duress session, ordered `COMPROMISE` then `SOS`. Primary sessions and locked
services refuse preparation. Both records use the same timestamp, random
128-bit event ID, and caller-supplied validated 128-bit device ID, but each is
sealed independently with `golang.org/x/crypto/nacl/box.SealAnonymous` and
`crypto/rand` to the paired listener's 32-byte Curve25519 public key.

PMA1 version 1 freezes this 42-byte encrypted plaintext layout:

```text
offset  size  field
0       1     semantic version (1)
1       1     kind (1 = COMPROMISE, 2 = SOS)
2       8     UTC Unix timestamp in seconds (signed int64, big-endian)
10      16    random event ID
26      16    stable random device ID
```

The semantic version is duplicated inside the ciphertext so a receiver does
not trust only attacker-controlled wire metadata. Each anonymous box adds the
48-byte `box.AnonymousOverhead`, producing a 90-byte sealed value.

The exact 97-byte wire record is:

```text
offset  size  field
0       4     ASCII magic "PMA1"
4       1     wire version (1)
5       2     sealed length (uint16 big-endian; exactly 90 in version 1)
7       90    anonymous sealed box
```

The separate [acoustic protocol reference](../ACOUSTIC_ALERT_PROTOCOL.md)
freezes the CRC-16/X-25, flags, bit stuffing, 48 kHz/1,200-baud FSK profile,
16-flag preamble, 20 ms guard, and receiver acceptance contract. This project
implements the sender only; it does not include or qualify a receiver.

The sender-side decoder tests and any compatible receiver validate the magic,
both versions, exact lengths, known kind, and absence of trailing bytes before
accepting a record. The anonymous-box wrapper
accepts exact 32-byte keys and caps sealed values at 65,535 bytes before any
cryptographic allocation. Temporary plaintext record buffers are wiped after
sealing. Errors at the application boundary are stable and contain no key,
identifier, vault, credential, or low-level cryptographic material.

The listener should reject timestamps outside its documented acceptance
window and deduplicate on `(device ID, event ID, kind)`. The two kinds share an
event ID so they can be grouped, while their independently randomized boxes
must not be expected to have equal ciphertext. Replay handling is listener
policy; it is not sender authentication.

## Consequences

Only the holder of the paired private key can recover the record fields, and
ciphertext mutation or use of the wrong receiver key fails authentication.
Neither the sender private key nor a symmetric alert secret is stored by the
password manager. PMV1 and its encrypted vault JSON schema remain unchanged,
and the acoustic record creation path never reads the vault key or vault data.

Anonymous boxes authenticate ciphertext integrity to the receiver but do not
authenticate which device sent it. Anyone with the public key can create a
plausible alert, and a captured valid alert can be replayed until the receiver
deduplicates it.

The audible signal can disclose the alert attempt to a coercer. Delivery is
best effort and can fail because of mute, headphones or Bluetooth routing,
distance, noise, microphone filtering, listener permissions or sleep, process
force-kill, crash, power loss, or an operating-system shutdown deadline. No
claim is made that the signal detects a compromised device or automatically
notifies arbitrary nearby devices.

Inactivity auto-lock and focus-loss/background handling deliberately do not
emit. Only explicit duress-vault lock and close while the duress vault remains
unlocked are sender triggers.

[ADR-0017](0017-android-phone-shell-and-lifecycle.md) refines the Android close
path without making background itself a sender trigger: Home/app switch caches
only the opaque encrypted pair before the immediate lock, foreground return
wipes it, and a later stopped callback may attempt it once, best effort.

## Alternatives considered

**Encode plaintext fields directly in FSK.** Rejected because anyone nearby
could recover the device identifier and event metadata; modulation is not
encryption.

**Encrypt with the vault or session key.** Rejected because the listener does
not and must never possess a vault key, and the alert path must remain unable
to expose credential-encryption material.

**Store a shared symmetric alert key.** Rejected because it adds another
sender-side secret and complicates pairing, rotation, and compromise recovery.
Recipient public-key encryption requires the password manager to retain only
non-secret configuration.

**Sign every alert with a stable sender private key.** This would authenticate
the sender but creates a durable secret and a device-cloning/rotation problem.
Version 1 accepts anonymous senders and requires receivers to present that
limitation instead of implying device authentication.
