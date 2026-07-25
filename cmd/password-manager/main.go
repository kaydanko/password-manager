// Command password-manager launches the Ember Vault desktop application.
package main

import (
	"fmt"
	"os"

	"passwordmanager/cmd/password-manager/internal/bootstrap"
)

func main() {
	if err := bootstrap.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "Ember Vault could not start:", err)
		os.Exit(1)
	}
}
