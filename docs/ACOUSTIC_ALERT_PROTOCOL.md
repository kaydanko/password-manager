# Acoustic duress alert protocol

[Documentation index](../README.md#documentation) |
[How to pair a listener](HOW_TO.md#pair-an-acoustic-duress-alert-listener) |
[Security reference](SECURITY.md#acoustic-duress-alert) |
[ADR-0016](adr/0016-acoustic-duress-alert.md) |
[ADR-0020](adr/0020-pma2-hpke-psk-duress-alert.md)

## Scope

PMA2 version 2 is the sender-to-listener protocol for Password manager's
optional acoustic duress alert. It carries encrypted data over audible
frequency-shift keying (FSK). FSK is modulation, not encryption, and the sound
does not discover, pair, or notify arbitrary nearby devices.

PMA2 replaced PMA1 version 1, which sealed each record to the listener's
public key alone. PMA2 seals it to the public key and a 256-bit pairing secret
together, so a recording of the sound stays unreadable to someone who later
breaks the public-key part (for example with a quantum computer) but does not
have the pairing secret. The frame, the FSK profile, and the 97-byte record
size did not change. No PMA1 receiver was published, so there is no
compatibility mode: a PMA1 pairing is removed and the person is asked to pair
again.

A compatible listener must already be installed on another device, hold the
matching X25519 private key and the pairing secret, have microphone
permission, remain awake, and actively capture and decode audio. This
repository implements only the sender. It contains no receiver and makes no
speaker-to-microphone hardware delivery guarantee.

Password manager has local primary and duress vaults, not an online account.
An alert is attempted only when an enabled pairing is fully valid and after
one of these lifecycle paths:

- the user explicitly chooses **Lock vault** while the duress vault is active;
- the application closes while the duress vault is still unlocked;
- Android delivers a stopped callback after backgrounding cached a pending
  encrypted pair and the Activity did not return to the foreground.

Primary-vault locks, failed or biometric unlocks, inactivity auto-lock, and
ordinary focus-loss/background handling play nothing. A cancelled dirty-vault
lock also plays nothing. On Android, Home/app switch prepares only the opaque
encrypted pair before the immediate security lock; foreground return wipes
that pair, while a later stopped callback may consume it once, best effort.
Force-stop or process kill may deliver no callback. On paths without that
Android pending cache, if a security lock clears the duress session before
close, the later close has no alert to send.

## Pairing contract

The listener generates:

- an X25519 key pair for DHKEM(X25519, HKDF-SHA256), RFC 9180 §7.1;
- a 32-byte pairing secret from a cryptographically secure random generator.
  RFC 9180 §9.5 requires at least 32 bytes of entropy for a PSK; a secret
  derived from a password or other low-entropy input does not qualify.

It shows the pairing code: the 32-byte public key followed by the 32-byte
pairing secret, 64 bytes in all, as Base64URL (86 characters unpadded or 88
padded). The private key must remain on the listener and must never be pasted
into Password manager. The pairing code is a secret: it should be read from
the listener's own screen and never sent through chat, email, or any other
channel that stores it.

Primary-vault pairing rejects a public key that is malformed or of low order
and a pairing secret that is all zeroes. A 43- or 44-character value, which is
the length of a PMA1 public key alone, is refused with a request to pair
again. Pairing then generates a random 16-byte device ID with `crypto/rand`
and stores these values in Fyne preferences:

- enabled flag;
- canonical unpadded Base64URL pairing code (public key and pairing secret);
- unpadded Base64URL device ID.

Fyne preferences are an ordinary unencrypted file in the user's profile, and
the pairing code in it is a secret. Anyone who reads that file, and anyone the
listener's owner shows the code to, can create alerts the listener accepts,
and can decrypt recorded alerts if they also break the public key. That is a
weaker position than the listener's private key, which never leaves the
listener, but it is no longer the non-secret configuration that PMA1 stored.
The device ID and flag are non-secret.

No receiver private key, vault key, master password, credential, or alert
plaintext is persisted. The pairing entry is masked, is never filled from
storage, is cleared after pairing, and is wiped with other screen secrets on
lock. Re-pairing replaces the code and generates a new device ID; disabling
and re-enabling retains the current pairing. Pairing controls are hidden in
the duress vault.

## Encrypted PMA2 records

One event contains exactly two independently encrypted records in this order:

1. `COMPROMISE` (`kind = 1`);
2. `SOS` (`kind = 2`).

They share a timestamp, random event ID, and stable pairing device ID. Each
record uses a fresh HPKE encapsulation, so the two ciphertexts are
independent.

### Plaintext: 42 bytes

```text
offset  size  field
0       1     semantic version; exactly 2
1       1     kind; 1 = COMPROMISE, 2 = SOS
2       8     UTC Unix timestamp in seconds; signed int64, big-endian
10      16    random event ID shared by both records
26      16    device ID generated at pairing
```

The plaintext contains no vault filename, vault/session key, master password,
or credential data. The inner version prevents a listener from trusting only
cleartext metadata.

### HPKE parameters

Each plaintext is sealed with HPKE (RFC 9180) single-shot `Seal` in PSK mode,
through `github.com/cloudflare/circl/hpke`:

| Parameter | Value |
| --- | --- |
| Mode | `mode_psk` (`0x01`) |
| KEM | DHKEM(X25519, HKDF-SHA256), `0x0020` |
| KDF | HKDF-SHA256, `0x0001` |
| AEAD | ChaCha20-Poly1305, `0x0003` |
| `pkR` | listener public key from the pairing code |
| `psk` | pairing secret from the pairing code |
| `psk_id` | ASCII `passwordmanager PMA2 pairing secret` |
| `info` | ASCII `passwordmanager PMA2 duress alert` |
| `aad` | the 7-byte wire header below |

The sealed value is the 32-byte encapsulated key `enc` followed by the AEAD
ciphertext and its 16-byte tag: 32 + 42 + 16 = 90 bytes. Because the wire
header is the associated data, a receiver whose `Open` succeeds also knows the
magic, version, and length were not altered.

In PSK mode the HPKE key schedule mixes the pairing secret into the key
derivation, so opening a record needs the listener's private key and the
pairing secret together. RFC 9180 §9.1 states that secrecy holds as long as
those two are not both compromised. Its §9.1.3 notes that this hybrid
property against a quantum adversary is plausible but not proven. A
successful `Open` also shows that the sender held the pairing secret; it does
not show which paired device sent the record.

### Wire record: 97 bytes

```text
offset  size  field
0       4     ASCII magic "PMA2"
4       1     wire version; exactly 2
5       2     sealed length; uint16 big-endian, exactly 90
7       90    HPKE enc || ciphertext || tag
```

Version 2 readers must require the exact 97-byte length and reject trailing
bytes, bad magic (including `PMA1`), unsupported wire or semantic versions,
any sealed length other than 90, unknown kinds, failed HPKE authentication, or
a plaintext length other than 42.

## Frame and FSK profile

The sender processes the ordered 97-byte records separately.

For each record it:

1. computes CRC-16/X-25 over all 97 record bytes using reflected polynomial
   `0x8408`, initial value `0xffff`, and a complemented result;
2. appends the FCS low byte first, then high byte;
3. emits every record/FCS octet least-significant bit first;
4. inserts a zero after every run of five consecutive one bits in the
   record/FCS data only;
5. surrounds the stuffed data with one opening and one closing `0x7e` flag.

The CRC check value for ASCII `123456789` is `0x906e`. CRC is only a
noisy-channel error check; it provides neither cryptographic integrity nor
sender authentication.

The raw playback stream is mono signed 16-bit little-endian PCM with no WAV
header:

| Property | PMA2 version 2 value |
| --- | ---: |
| Sample rate | 48,000 Hz |
| Baud | 1,200 bits/s |
| Samples per bit | 40 |
| Bit `1` / mark | 1,300 Hz |
| Bit `0` / space | 2,100 Hz |
| Tone amplitude | 18,000 in signed-int16 units |
| Preamble | 16 repeated `0x7e` flag octets |
| Inter-record guard | 20 ms / 960 zero-valued samples |

The exact sequence is:

```text
16 preamble flags
opening flag + stuffed(COMPROMISE || FCS) + closing flag
20 ms silence
opening flag + stuffed(SOS || FCS) + closing flag
```

Because the first frame has its own opening flag, it follows the 16 preamble
flags as another consecutive flag. Tone generation preserves oscillator phase
across adjacent modulated bits. The silent guard writes zero PCM samples and
does not advance the stored oscillator phase before the SOS frame. With the
most bit stuffing possible, the whole sequence lasts about 1.74 seconds,
inside the three-second playback bound.

## Receiver acceptance contract

A compatible receiver should:

1. capture or resample audio to the fixed profile and demodulate 1,300/2,100
   Hz symbols at 1,200 baud;
2. find `0x7e` boundaries, remove stuffed zeros, reconstruct LSB-first octets,
   and require a valid CRC-16/X-25 FCS;
3. require one exact 97-byte PMA2 record per frame, including magic, version,
   and 90-byte sealed-length checks;
4. split the sealed value into the 32-byte `enc` and the rest, set up an HPKE
   PSK-mode receiver with the parameters above, its private key, the pairing
   secret, `psk_id`, and `info`, and `Open` with the 7-byte header as `aad`;
5. require the exact 42-byte plaintext, inner version 2, and a known kind;
6. enforce a documented UTC timestamp acceptance window;
7. durably deduplicate `(device ID, event ID, kind)` so captured records do not
   repeatedly raise the same alert;
8. group the shared event ID, expect `COMPROMISE` before `SOS`, and treat
   missing, duplicated, reversed, or partially decoded records according to an
   explicit receiver policy;
9. present the source as "a holder of the pairing code", not as a verified
   device: anyone who has the code can create a record that opens.

Timestamp filtering and deduplication limit replay effects. A captured valid
record still opens until the receiver rejects it as old or already seen. A
receiver that needs authenticated device identity requires a future protocol
version with a separate sender-key and rotation design.

## Delivery limitations

Playback is synchronous, bounded to three seconds, and attempted only after
the sender has locked and cleared vault/UI/clipboard secrets. Preparation,
audio initialization, playback, or timeout errors stay silent in the coerced
session and never block cleanup indefinitely.

The audible signal may disclose the alert attempt to a coercer. Delivery can
fail because of mute or low volume, headphones or Bluetooth routing, distance,
ambient noise, speaker or microphone filtering, missing microphone permission,
listener sleep or suspension, process force-kill, crash, power loss, or an OS
shutdown deadline. The sender does not detect whether a device is compromised,
does not confirm reception, and does not make ordinary nearby phones react.
