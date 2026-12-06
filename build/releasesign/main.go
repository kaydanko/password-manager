// Command releasesign signs and verifies Password manager release manifests
// with two independent signatures, Ed25519 and ML-DSA-65 (FIPS 204). A
// manifest verifies only when both do, so a release stays authentic while
// either scheme holds, including after a quantum computer breaks Ed25519.
// See docs/adr/0021-hybrid-post-quantum-release-signatures.md.
//
// Usage:
//
//	releasesign keygen -dir DIR
//	releasesign sign -keys PRIVATE_DIR [-pub PUBLIC_DIR] FILE
//	releasesign verify [-pub PUBLIC_DIR] FILE
//	releasesign fingerprint [-pub PUBLIC_DIR]
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

// defaultPublicDir is where the pinned public keys live, relative to this
// module. The Makefile passes an explicit path.
const defaultPublicDir = "keys"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	command, rest := args[0], args[1:]
	flags := flag.NewFlagSet("releasesign "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)

	var err error
	switch command {
	case "keygen":
		dir := flags.String("dir", "", "new directory for the private and public keys")
		if flags.Parse(rest) != nil {
			return 2
		}
		if *dir == "" || flags.NArg() != 0 {
			usage(stderr)
			return 2
		}
		var keys publicKeys
		if keys, err = generateKeys(*dir); err == nil {
			fmt.Fprintf(stdout, "Wrote release keys to %s.\n", *dir)
			fmt.Fprintf(stdout, "Keep the two .key.pem files offline; commit only "+
				"the two .pub.pem files to build/releasesign/keys.\n")
			err = printFingerprints(stdout, keys)
		}
	case "sign":
		private := flags.String("keys", "", "directory holding the private keys")
		public := flags.String("pub", defaultPublicDir, "directory holding the pinned public keys")
		if flags.Parse(rest) != nil {
			return 2
		}
		if *private == "" || flags.NArg() != 1 {
			usage(stderr)
			return 2
		}
		if err = signFile(flags.Arg(0), *private, *public); err == nil {
			fmt.Fprintf(stdout, "Signed %s with Ed25519 and ML-DSA-65; both verify.\n", flags.Arg(0))
		}
	case "verify":
		public := flags.String("pub", defaultPublicDir, "directory holding the pinned public keys")
		if flags.Parse(rest) != nil {
			return 2
		}
		if flags.NArg() != 1 {
			usage(stderr)
			return 2
		}
		if err = verifyFile(flags.Arg(0), *public); err == nil {
			fmt.Fprintf(stdout, "OK: %s has valid Ed25519 and ML-DSA-65 signatures.\n", flags.Arg(0))
		}
	case "fingerprint":
		public := flags.String("pub", defaultPublicDir, "directory holding the pinned public keys")
		if flags.Parse(rest) != nil {
			return 2
		}
		if flags.NArg() != 0 {
			usage(stderr)
			return 2
		}
		var keys publicKeys
		if keys, err = loadPublicKeys(*public); err == nil {
			err = printFingerprints(stdout, keys)
		}
	default:
		usage(stderr)
		return 2
	}

	if err != nil {
		fmt.Fprintf(stderr, "releasesign %s: %v\n", command, err)
		return 1
	}
	return 0
}

func printFingerprints(out io.Writer, keys publicKeys) error {
	prints, err := keys.fingerprints()
	if err != nil {
		return err
	}
	for _, entry := range prints {
		fmt.Fprintf(out, "%-9s SHA-256 %s\n", entry.name, entry.digest)
	}
	return nil
}

func usage(out io.Writer) {
	fmt.Fprint(out, `usage:
  releasesign keygen -dir DIR
  releasesign sign -keys PRIVATE_DIR [-pub PUBLIC_DIR] FILE
  releasesign verify [-pub PUBLIC_DIR] FILE
  releasesign fingerprint [-pub PUBLIC_DIR]
`)
}
