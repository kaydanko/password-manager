# Acoustic duress alert protocol

[Documentation index](../README.md#documentation) |
[How to pair a listener](HOW_TO.md#pair-an-acoustic-duress-alert-listener) |
[Security reference](SECURITY.md#acoustic-duress-alert) |
[ADR-0016](adr/0016-acoustic-duress-alert.md)

## Scope

PMA1 version 1 is the sender-to-listener protocol for Password manager's
optional acoustic duress alert. It carries encrypted data over audible
frequency-shift keying (FSK). FSK is modulation, not encryption, and the sound
does not discover, pair, or notify arbitrary nearby devices.

A compatible listener must already be installed on another device, possess
the matching Curve25519 private key, have microphone permission, remain awake,
and actively capture and decode audio. This repository implements only the
sender. It contains no receiver and makes no speaker-to-microphone hardware
delivery guarantee.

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

The listener generates a NaCl-box-compatible Curve25519 key pair and exposes
its raw 32-byte public key as unpadded or padded Base64URL. The private key must
remain on the listener and must never be pasted into Password manager.

Primary-vault pairing validates the public key, generates a random 16-byte
device ID with `crypto/rand`, and stores only these values in Fyne preferences:

- enabled flag;
- canonical unpadded Base64URL listener public key;
- unpadded Base64URL device ID.

The public key, device ID, and flag are non-secret. No receiver private key,
symmetric alert key, vault key, master password, credential, or alert plaintext
is persisted. Re-pairing generates a new device ID; disabling and re-enabling
retains the current pairing. Pairing controls are hidden in the duress vault.

## Encrypted PMA1 records

One event contains exactly two independently encrypted records in this order:

1. `COMPROMISE` (`kind = 1`);
2. `SOS` (`kind = 2`).

They share a timestamp, random event ID, and stable pairing device ID. Each
record uses a fresh anonymous-box ephemeral key/randomness, so the two
ciphertexts are independent.

### Plaintext: 42 bytes

```text
offset  size  field
0       1     semantic version; exactly 1
1       1     kind; 1 = COMPROMISE, 2 = SOS
2       8     UTC Unix timestamp in seconds; signed int64, big-endian
10      16    random event ID shared by both records
26      16    device ID generated at pairing
```

The plaintext contains no vault filename, vault/session key, master password,
or credential data. The inner version prevents a listener from trusting only
attacker-controlled cleartext metadata.

Each plaintext is encrypted with
`golang.org/x/crypto/nacl/box.SealAnonymous` to the listener's 32-byte public
key. NaCl's 48-byte anonymous-box overhead produces an exact 90-byte sealed
value. This provides confidentiality and ciphertext integrity to the matching
private-key holder, but it does not authenticate the sender.

### Wire record: 97 bytes

```text
offset  size  field
0       4     ASCII magic "PMA1"
4       1     wire version; exactly 1
5       2     sealed length; uint16 big-endian, exactly 90
7       90    anonymous sealed box
```

Version 1 readers must require the exact 97-byte length and reject trailing
bytes, bad magic, unsupported wire or semantic versions, any sealed length
other than 90, unknown kinds, failed anonymous-box authentication, or a
plaintext length other than 42.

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

| Property | PMA1 version 1 value |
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
does not advance the stored oscillator phase before the SOS frame.

## Receiver acceptance contract

A compatible receiver should:

1. capture or resample audio to the fixed profile and demodulate 1,300/2,100
   Hz symbols at 1,200 baud;
2. find `0x7e` boundaries, remove stuffed zeros, reconstruct LSB-first octets,
   and require a valid CRC-16/X-25 FCS;
3. require one exact 97-byte PMA1 record per frame, including magic, version,
   and 90-byte sealed-length checks;
4. open the anonymous box with its paired public/private key pair, then require
   the exact 42-byte plaintext, inner version 1, and a known kind;
5. enforce a documented UTC timestamp acceptance window;
6. durably deduplicate `(device ID, event ID, kind)` so captured records do not
   repeatedly raise the same alert;
7. group the shared event ID, expect `COMPROMISE` before `SOS`, and treat
   missing, duplicated, reversed, or partially decoded records according to an
   explicit receiver policy;
8. present the source as unauthenticated. Possession of the listener public key
   is enough to forge a plausible alert.

Timestamp filtering and deduplication limit replay effects; neither turns the
anonymous box into sender authentication. A receiver that needs authenticated
device identity requires a future protocol version with a separate sender-key
and rotation design.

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
