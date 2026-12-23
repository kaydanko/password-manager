# ADR-0023: Mix supplementary entropy into generated passwords

## Status

Accepted

## Context

Generated passwords came straight from `crypto/rand`, which reads the
operating system's generator (`getrandom`, `arc4random_buf`,
`ProcessPrng`). That generator is the best single source available, and it
is also a single point of failure. The Debian OpenSSL bug of 2008 and the
Android `SecureRandom` bug of 2013 both shipped a platform generator that
produced guessable output for months before anyone noticed. A cloned
virtual machine or a device restored from a snapshot can also start two
processes from the same generator state.

A password manager can hedge against that cheaply, because it runs for
minutes next to several independent noise sources: scheduler and cache
timing, kernel statistics, sensors, and the user's own hand on the mouse.

The risk of doing this badly is larger than the risk it addresses.
Home-made generators that replace the system source, or combine sources
with XOR, have failed more often than platform generators have.
[AI_RULES](../AI_RULES.md) rule 1 forbids inventing a cryptographic
construction, and rule 2 forbids timestamps and counters as secret material.

## Decision

`internal/entropy` holds a 512-bit pool, and the production generator takes
a fresh seed from it for every password.

The system generator stays the base. The pool's first state is 64 bytes
from `crypto/rand`, and every seed extraction reads 64 more. Other sources
are only mixed in on top of that, and no code path produces a password
without a successful `crypto/rand` read.

Every operation is a standard construction from the Go standard library or
`golang.org/x/crypto`:

- Mixing: `state = HMAC-SHA-512(key = state, label ‖ clocks ‖ name ‖ sample)`.
  The name and sample are length-prefixed. Sources are never combined
  with XOR.
- Extraction: `prk = HKDF-Extract(salt = state, ikm = label ‖ fresh ‖
  clocks ‖ counter)`, then `state ‖ seed = HKDF-Expand(prk, 128 bytes)`
  (RFC 5869 with SHA-512). The pool is re-keyed on every extraction, and
  the new state and the seed are separate halves of the output.
- Expansion: the generator keys ChaCha20 (RFC 8439) with the first 32 bytes
  of the seed and uses the next 12 as the nonce. The keystream feeds the
  existing 16-bit rejection sampler, so character selection and the
  Fisher-Yates shuffle stay unbiased. HKDF-Expand alone could not serve
  here: it stops at 16,320 bytes, and a 4096-character password can need
  more.

The security argument is the one HKDF was designed for. If the fresh
`crypto/rand` bytes are unpredictable, the seed is unpredictable whatever
the pool state and the other sources contain, including values an attacker
chose. If the system generator has failed, the seed is still as
unpredictable as the pool state and everything mixed into it.

Sources implement a two-method interface (`Name`, `Sample`) and report raw
binary readings, never rounded text:

| Source | Where | Readings |
| --- | --- | --- |
| Clocks | everywhere | monotonic and wall-clock nanoseconds, stamped on every mix and extraction |
| CPU jitter | everywhere | duration of 64 rounds of a memory-bound loop |
| Go runtime | everywhere | allocator and garbage-collector counters |
| Environment | everywhere, once | process IDs, host name, paths, environment variables |
| User interaction | wherever the UI runs | time of each action; pointer, tap, and scroll coordinates |
| Kernel statistics | Linux, Android | `/proc` memory, scheduler, interrupt, and disk counters |
| Temperature | Linux, Android | `/sys/class/thermal` and `hwmon` readings |
| Battery | Linux, Android | `/sys/class/power_supply` voltage, current, charge |
| Motion sensors | Android | accelerometer, gyroscope, magnetometer, barometer through the NDK |
| Kernel statistics | macOS | `sysctl` load, memory, swap, and object counters; `getrusage` |
| System statistics | Windows | memory, CPU time, handle, and I/O counters |

Platform providers live in `internal/platform/sysentropy` behind build
constraints. Each one probes its inputs at startup and is left out when the
platform, device, or sandbox does not offer them. A provider that later
fails or panics contributes nothing for that poll. No provider needs root,
administrator rights, or a permission prompt. Location is not used.

Collection never delays the user. A background collector polls the
providers every five seconds, and the Android sensors are switched on for
an 80 ms burst per poll and off in between. UI events go into a bounded
queue that drops readings when full. Generating a password costs one
`crypto/rand` read and three HMAC computations, and waits for no provider.

The UI reports when and where an interaction happened. It never reports
which key was pressed or what was typed.

`internal/generator` does not import the pool. It declares a `SeedSource`
interface, and the composition root wires the pool to it, so the layer rule
in [ADR-0004](0004-executable-architecture-fitness-functions.md) holds.
`generator.NewGenerator()` still reads `crypto/rand` directly and is the
fallback if the pool cannot be created.

## Consequences

A password now depends on the system generator and on a pool that has
absorbed independent noise since the process started. Predicting it
requires defeating both.

The claim is limited. Nobody has measured how much entropy each
supplementary source contributes, and the design does not depend on the
answer. Several sources are weak or public: the environment is visible to
any process of the same user, and clocks are guessable to within a small
window. Product text must not claim "hardware" or "true" randomness. The
defensible statement is that generated passwords use the system's
cryptographic generator with additional mixing.

Rules 1 and 2 in AI_RULES are reworded to allow exactly this: timestamps,
counters, and sensor readings may be mixed into the pool and may never
reach a secret by any other path.

Go cannot erase HMAC and ChaCha20 internal state, and the returned
password is an immutable string. The pool clears the buffers it owns
(seed, PRK, input material, sample buffers), which narrows exposure
without eliminating it, as
[THREAT_MODEL](../THREAT_MODEL.md#process-memory-and-go-strings) already
states for the rest of the application.

The Android sensor provider is cgo code against the NDK. It compiles with
the pinned NDK and is covered by the same build as the biometric bridge,
but it has no unit test, because sensors exist only on a device.

macOS and Windows have no temperature provider. Both platforms expose
temperature only through interfaces that need private APIs or
administrator rights.

Environment variables can contain secrets. They are hashed into the pool,
the buffer is cleared afterwards, and the HMAC is one-way, so the pool
state does not reveal them.

## Alternatives considered

**Keep `crypto/rand` alone.** It is simpler and, on a healthy platform,
sufficient. It lost because platform generators have failed in the field
and the hedge adds no way to weaken a healthy one.

**Replace the system generator with a sensor-driven one.** This would make
every password depend on entropy estimates nobody can verify. Rejected
outright.

**XOR sensor data into `crypto/rand` output.** XOR is safe only when the
inputs are independent, and a source that can observe or correlate with the
other cancels it. HMAC needs no such assumption.

**A NIST SP 800-90A DRBG.** The Go standard library uses one internally
but does not export it, and a hand-written copy would be new cryptographic
code. HKDF and ChaCha20 are exported, reviewed, and enough.

**Collect entropy when the user presses Generate.** That makes the button
wait for sensors. Background collection has the readings ready.

**Read Android sensors through a Java bridge.** The NDK sensor API needs
no Java class, no extra dex, and no JVM thread attachment, which keeps the
APK packaging script unchanged.
