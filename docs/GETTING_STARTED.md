# Getting started

[Documentation index](../README.md#documentation) |
[Common tasks](HOW_TO.md) |
[Security reference](SECURITY.md)

This tutorial builds Password manager, creates a local encrypted vault, and saves a
first credential.

## Prerequisites

Use Go 1.26.5 or newer. The module's minimum version lets Go's automatic
toolchain selection use the verified Go 1.26.5 floor. macOS needs the normal
Xcode command-line tools. On Debian or Ubuntu, install Fyne's native build
requirements:

```sh
sudo apt-get install gcc libasound2-dev libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev
```

Windows source builds need a CGO-capable MinGW-w64 compiler on `PATH`.

## Create your first vault and record

1. From the repository root, download modules and launch the app:

   ```sh
   go mod download
   go run ./cmd/password-manager
   ```

   The Password manager window is the first visible result.

2. Enter and confirm a master password of at least 12 characters, then choose
   **Create encrypted vault**. A password that matches common passwords,
   English words, or keyboard runs is refused, and the line under the field
   says so while you type. Creation immediately persists an empty
   encrypted `vault.pmv`; there is no account or recovery service.

3. Choose **Add**, enter at least a title and password, then choose
   **Save credential**. The record appears in the list after its encrypted
   save completes. Use **Generate password** if you want the built-in
   cryptographically secure generator to fill the password field.

You now have a searchable encrypted credential. Command/Ctrl+N adds another,
Command/Ctrl+F focuses search, and Command/Ctrl+L locks.

## What was created

The app uses Fyne's private storage root for
`com.syntrope.passwordmanager`. The Security & backup dialog displays
the exact local backup path. The primary filename is `vault.pmv`; after later
saves, `vault.pmv.backup` contains a previous encrypted revision.

Do not edit either file. To copy or restore it safely, close the app and follow
[Back up the encrypted vault](HOW_TO.md#back-up-the-encrypted-vault).

Copied usernames and passwords clear after the configured timeout only if the
clipboard still contains the value Password manager wrote. The vault locks after
the configured inactivity interval and whenever the app moves to the
background.

Next: review [common tasks](HOW_TO.md) and the
[threat model](THREAT_MODEL.md) before relying on Password manager for sensitive
data.
