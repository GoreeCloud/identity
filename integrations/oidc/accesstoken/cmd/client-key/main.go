// SPDX-License-Identifier: Apache-2.0

// Command client-key makes the key a service uses to sign in to Identity.
//
// It prints only the public half, contacts no server, and never replaces a file.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
)

const usage = `usage:
  client-key new --out FILE                   make a key and print its public half
  client-key public --key FILE [--next FILE]  print the public half of one or two keys`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "client-key:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	flags := flag.NewFlagSet("client-key", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path, current, next := new(string), new(string), new(string)
	switch args[0] {
	case "new":
		flags.StringVar(path, "out", "", "")
	case "public":
		flags.StringVar(current, "key", "", "")
		flags.StringVar(next, "next", "", "")
	default:
		return errors.New(usage)
	}
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *path == "" && *current == "" {
		return errors.New(usage)
	}
	var keys []*accesstoken.ClientKey
	if *path != "" {
		key, err := accesstoken.NewClientKey()
		if err != nil {
			return err
		}
		if key.Save(*path) != nil {
			return fmt.Errorf("cannot create %s; an existing file is never replaced", *path)
		}
		keys = append(keys, key)
	}
	for _, name := range []string{*current, *next} {
		if name == "" {
			continue
		}
		key, err := accesstoken.LoadClientKey(name)
		if err != nil {
			return fmt.Errorf("%s is not a P-256 key file that only its owner can read", name)
		}
		keys = append(keys, key)
	}
	set, err := accesstoken.PublicKeys(keys...)
	if err != nil {
		return errors.New("name two different keys")
	}
	_, err = fmt.Fprintln(out, string(set))
	return err
}
