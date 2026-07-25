# Password Manager

A cross-platform password manager whose reusable core is written in Go.

Current scope:

- platform-independent domain models;
- a cryptographically secure password generator;
- an authenticated, versioned PMV1 vault container using Argon2id v1.3 and
  XChaCha20-Poly1305;
- in-memory vault sealing and opening;
- no file persistence or UI yet.

## Development

```sh
go test ./...
go vet ./...
go build ./cmd/password-manager
```
