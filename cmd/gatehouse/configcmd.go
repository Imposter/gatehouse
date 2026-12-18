package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Imposter/gatehouse/internal/config/edit"
)

const configUsage = `usage: gatehouse config get PATH
       gatehouse config set PATH VALUE [--string]   VALUE is YAML: true, 30s, [a, b], {k: v}
       gatehouse config set-secret PATH             reads the secret from standard input
       gatehouse config append PATH VALUE
       gatehouse config unset PATH
       gatehouse config adopt [--dry-run]           move the database's clients, resources and roles into the file

PATH names a place in the file: local.signup, clients[client_id=notes].name,
upstreams[0].scopes, roles["app.admin"].description.`

// configCmd reads and edits the config file in place: comments, layout and ${ENV}
// references stay as they are, and a change is saved only if the whole file still loads.
func configCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(configUsage)
	}
	sub := args[0]
	fs := flag.NewFlagSet("gatehouse config", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := configFlag(fs)
	asString := fs.Bool("string", false, "set VALUE as a string, not YAML")
	dryRun := fs.Bool("dry-run", false, "adopt: print the file as it would be, and change nothing")
	if err := parseArgs(fs, args[1:]); err != nil {
		return err
	}
	if sub == "adopt" {
		if fs.NArg() != 0 || *asString {
			return errors.New(configUsage)
		}
		return adopt(*path, *dryRun, stdout, stderr)
	}
	if *dryRun {
		return errors.New("--dry-run goes with adopt")
	}
	want := map[string]int{"get": 1, "set": 2, "set-secret": 1, "append": 2, "unset": 1}
	n, ok := want[sub]
	if !ok || fs.NArg() != n {
		return errors.New(configUsage)
	}
	if *asString && sub != "set" {
		return errors.New("--string goes with set")
	}
	at := fs.Arg(0)
	d, err := edit.Open(*path)
	if err != nil {
		return err
	}
	switch sub {
	case "get":
		var v yaml.Node
		if err := d.Get(at, &v); err != nil {
			return err
		}
		if v.Kind == yaml.ScalarNode {
			_, err = fmt.Fprintln(stdout, v.Value)
			return err
		}
		v.HeadComment, v.LineComment, v.FootComment = "", "", ""
		e := yaml.NewEncoder(stdout)
		e.SetIndent(2)
		if err := e.Encode(&v); err != nil {
			return err
		}
		return e.Close()
	case "set":
		if *asString {
			err = d.Set(at, fs.Arg(1))
		} else {
			err = d.SetYAML(at, fs.Arg(1))
		}
	case "set-secret":
		line, rerr := bufio.NewReader(stdin).ReadString('\n')
		if rerr != nil && !(errors.Is(rerr, io.EOF) && line != "") {
			return fmt.Errorf("reading the secret from standard input: %w", rerr)
		}
		err = d.SetSecret(at, strings.TrimRight(line, "\r\n"))
	case "append":
		var v yaml.Node
		if err := yaml.Unmarshal([]byte(fs.Arg(1)), &v); err != nil {
			return fmt.Errorf("VALUE: %w", err)
		}
		if len(v.Content) == 0 {
			return errors.New("VALUE is empty")
		}
		err = d.Append(at, v.Content[0])
	case "unset":
		err = d.Delete(at)
	}
	if err != nil {
		return err
	}
	if err := d.Save(edit.Options{}); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "saved %s; a running server applies it within seconds\n", *path)
	return nil
}
