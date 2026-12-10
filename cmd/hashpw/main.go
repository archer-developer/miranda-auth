// Command hashpw prints a bcrypt hash of its argument, for pasting into
// config/*.yaml's users[].password_hash. Ported from Miranda's cmd/hashpw.
package main

import (
	"fmt"
	"os"

	"github.com/archer-developer/miranda-auth/internal/users"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: hashpw <password>")
		os.Exit(1)
	}

	hash, err := users.HashPassword(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "hashpw:", err)
		os.Exit(1)
	}
	fmt.Println(hash)
}
