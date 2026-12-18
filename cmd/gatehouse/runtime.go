package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/server"
	"github.com/Imposter/gatehouse/internal/store"
)

// clients, resources and roles: the runtime-defined ones (in the database) beside those
// of the config file. A definition is the config file's entry as JSON, from a file or
// standard input ("-").

func entityUsage(kind, cmd string) string {
	key := "NAME"
	switch kind {
	case config.KindClient:
		key = "CLIENT_ID"
	case config.KindResource:
		key = "URL"
	}
	u := fmt.Sprintf("usage: gatehouse %s list | show %s | create FILE | update %s FILE | delete %s", cmd, key, key, key)
	if kind == config.KindRole {
		u = "usage: gatehouse roles list | show NAME | create NAME FILE | update NAME FILE | delete NAME"
	} else {
		u += fmt.Sprintf(" | rotate-secret %s", key)
	}
	return u + "   (FILE: a JSON definition in the config file's shape, or - for standard input)"
}

func readDefinition(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	}
	return os.ReadFile(path)
}

func entitiesCmd(kind, cmd string) func([]string) error {
	return func(args []string) error {
		args = configFirst(args)
		usage := entityUsage(kind, cmd)
		if len(args) == 0 {
			return errors.New(usage)
		}
		sub, rest := args[0], args[1:]
		return withServer(rest, func(_ *store.Store, srv *server.Server, fs *flag.FlagSet) error {
			ctx := context.Background()
			need := func(n int) error {
				if fs.NArg() != n {
					return errors.New(usage)
				}
				return nil
			}
			printChange := func(c *server.EntityChange, what string) {
				fmt.Println(what)
				if c.Secret != "" {
					fmt.Printf("secret: %s\n", c.Secret)
					fmt.Fprintln(os.Stderr, "The secret is shown only now; only its hash is kept.")
				}
			}
			switch sub {
			case "list":
				list, err := srv.Entities(ctx, kind)
				if err != nil {
					return err
				}
				w := table()
				fmt.Fprintln(w, "NAME\tSOURCE\tSECRET\tPROBLEM")
				for _, e := range list {
					secret := "-"
					if e.HasSecret {
						secret = "yes"
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", e.Name, e.Source, secret, e.Problem)
				}
				return w.Flush()
			case "show":
				if err := need(1); err != nil {
					return err
				}
				e, err := srv.EntityByName(ctx, kind, fs.Arg(0))
				if err != nil {
					return err
				}
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(e)
			case "create", "update":
				n := 2
				if sub == "create" && kind != config.KindRole {
					n = 1
				}
				if err := need(n); err != nil {
					return err
				}
				name := ""
				if n == 2 {
					name = fs.Arg(0)
				}
				raw, err := readDefinition(fs.Arg(n - 1))
				if err != nil {
					return err
				}
				c, err := srv.PutEntity(ctx, kind, name, raw, sub == "create", "cli")
				if err != nil {
					return err
				}
				printChange(c, map[string]string{"create": "created", "update": "saved"}[sub])
				return nil
			case "rotate-secret":
				if kind == config.KindRole {
					break
				}
				if err := need(1); err != nil {
					return err
				}
				c, err := srv.RotateEntitySecret(ctx, kind, fs.Arg(0), "cli")
				if err != nil {
					return err
				}
				printChange(c, "rotated")
				return nil
			case "delete":
				if err := need(1); err != nil {
					return err
				}
				if err := srv.DeleteEntity(ctx, kind, fs.Arg(0), "cli"); err != nil {
					return err
				}
				fmt.Println("deleted")
				return nil
			}
			return errors.New(usage)
		}, nil, true)
	}
}
