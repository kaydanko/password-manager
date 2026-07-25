# Password Manager

A cross-platform password manager whose reusable core is written in Go.

Current scope:

- platform-independent domain models;
- a cryptographically secure password generator;
- no UI, persistence, or vault encryption yet.

## Development

```sh
go test ./...
go vet ./...
go build ./cmd/password-manager
```

