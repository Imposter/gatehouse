package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/config/edit"
)

const configUsage = `usage: gatehouse config explain PATH                 what a field is: its type, default, limits and options
       gatehouse config schema                       print a JSON Schema of the file, for editors
       gatehouse config get PATH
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
	switch sub {
	case "explain":
		if fs.NArg() != 1 || *asString || *dryRun {
			return errors.New(configUsage)
		}
		return explainField(fs.Arg(0), stdout)
	case "schema":
		if fs.NArg() != 0 || *asString || *dryRun {
			return errors.New(configUsage)
		}
		b, err := json.MarshalIndent(config.ConfigJSONSchema(config.Schema(nil)), "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "%s\n", b)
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
		var invalid *edit.InvalidError
		if raw, berr := d.Bytes(); errors.As(err, &invalid) && berr == nil {
			return problemsError("the change wasn't saved: the file wouldn't load", config.ExplainError(raw, invalid.Err))
		}
		return err
	}
	fmt.Fprintf(stderr, "saved %s; a running server applies it within seconds\n", *path)
	return nil
}

// problemsError is an error listing a file's problems, one per line, each at its field.
func problemsError(head string, problems []config.Problem) error {
	if len(problems) == 0 {
		return errors.New(head)
	}
	var b strings.Builder
	b.WriteString(head + ":")
	for _, p := range problems {
		b.WriteString("\n  ")
		if p.Realm != "" {
			b.WriteString("realm " + p.Realm + ": ")
		}
		at := config.PathText(p.Path)
		msg := strings.TrimPrefix(p.Message, "realm "+p.Realm+": ")
		if at != "" && !strings.HasPrefix(msg, at) {
			b.WriteString(at + ": ")
		}
		b.WriteString(msg)
		if p.Line > 0 && !strings.Contains(msg, "line ") {
			fmt.Fprintf(&b, " (line %d)", p.Line)
		}
	}
	return errors.New(b.String())
}

// explainField prints what the field at path is, from the catalogue.
func explainField(path string, out io.Writer) error {
	f, key, err := config.FieldAt(config.Schema(nil), path)
	if err != nil {
		return err
	}
	w := func(format string, a ...any) { fmt.Fprintf(out, format, a...) }
	w("%s", key)
	if f.Doc != nil {
		w(": %s\n\n%s\n\n", f.Label, f.Help)
	} else {
		w("\n\n")
	}
	w("  type      %s\n", kindText(f))
	if f.Doc != nil {
		if f.Default != "" {
			w("  default   %s\n", f.Default)
		}
		switch {
		case f.Min != "" && f.Max != "":
			w("  limits    %s to %s\n", f.Min, f.Max)
		case f.Min != "":
			w("  limits    at least %s\n", f.Min)
		case f.Max != "":
			w("  limits    at most %s\n", f.Max)
		}
		if f.Unit != "" {
			w("  unit      %s\n", f.Unit)
		}
		if f.Example != "" {
			w("  example   %s\n", f.Example)
		}
		if f.Needs != "" {
			w("  needs     %s set up\n", f.Needs)
		}
		if f.File != "" {
			w("  from file %s (in place of the value)\n", f.File)
		}
		if f.Docs != "" {
			w("  docs      https://github.com/Imposter/gatehouse/blob/main/docs/%s\n", f.Docs)
		}
	}
	if f.Restart {
		w("  restart   a change waits for a restart\n")
	}
	if len(f.Options) > 0 {
		w("\nValues:\n")
		for _, o := range f.Options {
			w("  %-16s %s", o.Value, o.Label)
			if o.Help != "" {
				w(": %s", o.Help)
			}
			w("\n")
		}
	}
	sub := f.Fields
	if f.Kind == config.KindList && f.Item != nil {
		sub = f.Item.Fields
	} else if f.Kind == config.KindMap && f.Value != nil {
		sub = f.Value.Fields
	}
	if len(sub) > 0 {
		w("\nFields:\n")
		for _, c := range sub {
			label := ""
			if c.Doc != nil {
				label = c.Label
			}
			w("  %-28s %s\n", c.Name, label)
		}
	}
	return nil
}

func kindText(f config.Field) string {
	switch f.Kind {
	case config.KindList:
		return "list of " + kindText(*f.Item)
	case config.KindMap:
		return "mapping of names to " + kindText(*f.Value)
	case config.KindObject:
		return "section"
	case config.KindAny:
		return "any YAML"
	case config.KindInt:
		return "whole number"
	case config.KindFloat:
		return "number"
	case config.KindBool:
		return "true or false"
	case config.KindString:
		return "text"
	}
	return f.Kind
}
