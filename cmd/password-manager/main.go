// Command password-manager launches the Password manager desktop application.
package main

import (
	"flag"
	"fmt"
	"os"

	"passwordmanager/cmd/password-manager/internal/bootstrap"
	"passwordmanager/internal/buildinfo"
)

func main() {
	// --version must answer without constructing a Fyne application, so it
	// works over SSH, in CI, and in a container with no display.
	showVersion := flag.Bool(
		"version",
		false,
		"print build identity and exit",
	)
	flag.Parse()

	if *showVersion {
		fmt.Println(buildinfo.Summary())
		fmt.Println("built:", buildinfo.BuildDate())
		return
	}

	if err := bootstrap.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "Password manager could not start:", err)
		os.Exit(1)
	}
}
