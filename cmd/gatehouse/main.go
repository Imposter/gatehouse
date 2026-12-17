// Command gatehouse runs the Gatehouse identity server and administers it.
//
//	gatehouse serve            run the server
//	gatehouse check-config     load and validate the config, then exit
//	gatehouse keygen ALG FILE  write a new signing key (ES256, EdDSA, RS256, PS384, ...)
//	gatehouse secret           generate a client secret or admin token and print its hash
//	gatehouse users  list [QUERY] | disable ID | enable ID | invite EMAIL [NAME]
//	                 | reset-link ID | reset-mfa ID | delete ID
//	gatehouse grants list [--user ID] [--client ID] [--all] | revoke ID
//	gatehouse audit  [--event NAME] [--limit N] [--json]
//	gatehouse health                 exit 0 if the local server answers /healthz
//
// Every command reads --config (default $GATEHOUSE_CONFIG, else gatehouse.yaml). With several
// realms, users, grants and audit act on the realm --realm names.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/server"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/ui"
)

var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gatehouse:", err)
		os.Exit(1)
	}
}

// newServer builds the server of one realm, over the realm's part of the store.
func newServer(cfg *config.Config, st *store.Store, log *slog.Logger) (*server.Server, *keys.Set, error) {
	ks, err := keys.Load(cfg.Signing.KeysDir, cfg.Signing.Algs(), cfg.Signing.DefaultAlg(), cfg.Signing.Previous())
	if err != nil {
		return nil, nil, fmt.Errorf("realm %s: %w", cfg.RealmID(), err)
	}
	srv, err := server.New(cfg, st.Realm(cfg.RealmID()), ks, server.Options{UI: ui.FS(), Logger: log})
	if err != nil {
		return nil, nil, fmt.Errorf("realm %s: %w", cfg.RealmID(), err)
	}
	return srv, ks, nil
}

// handler is what serve runs: one realm's server, or a router over several.
type handler interface {
	http.Handler
	Prune(context.Context) error
	RunMail(context.Context)
	RunDeliveries(context.Context)
	Close() error
}

func newHandler(cfg *config.Config, st *store.Store, log *slog.Logger) (handler, error) {
	realms := cfg.Realms()
	if len(realms) == 1 {
		srv, ks, err := newServer(realms[0], st, log)
		if err == nil {
			log.Info("realm", "realm", realms[0].RealmID(), "issuer", realms[0].Issuer, "algorithms", ks.Algorithms(), "default_alg", ks.Default())
		}
		return srv, err
	}
	var servers []*server.Server
	for _, rc := range realms {
		srv, ks, err := newServer(rc, st, log.With("realm", rc.RealmID()))
		if err != nil {
			return nil, err
		}
		log.Info("realm", "realm", rc.RealmID(), "issuer", rc.Issuer, "algorithms", ks.Algorithms(), "default_alg", ks.Default())
		servers = append(servers, srv)
	}
	return server.NewRouter(servers...)
}

// pickRealm is the realm a command acts on: the one --realm names, else the only one.
func pickRealm(cfg *config.Config, id string) (*config.Config, error) {
	if id != "" {
		if r := cfg.Realm(id); r != nil {
			return r, nil
		}
		return nil, fmt.Errorf("no realm %q in the config", id)
	}
	if realms := cfg.Realms(); len(realms) == 1 {
		return realms[0], nil
	}
	ids := []string{}
	for _, r := range cfg.Realms() {
		ids = append(ids, r.RealmID())
	}
	return nil, fmt.Errorf("the config has several realms (%s): choose one with --realm", strings.Join(ids, ", "))
}

func usage() error {
	return errors.New("usage: gatehouse [serve|check-config|health|keygen|secret|users|grants|audit|version] [--config FILE] ...")
}

func run(args []string) error {
	args = configFirst(args)
	if len(args) == 0 {
		args = []string{"serve"}
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "serve":
		return serve(rest)
	case "check-config":
		cfg, err := loadConfig(rest)
		if err != nil {
			return err
		}
		shared := "in memory"
		if cfg.Redis.Enabled() {
			shared = "in redis"
		}
		if len(cfg.Realms()) == 1 {
			fmt.Printf("ok: issuer %s, %s database, rate limits %s, %d upstream(s), %d client(s), %d resource(s)\n", cfg.Issuer, cfg.DatabaseKind(), shared, len(cfg.Upstreams), len(cfg.Clients), len(cfg.Resources))
			return nil
		}
		fmt.Printf("ok: %d realms, %s database, rate limits %s\n", len(cfg.Realms()), cfg.DatabaseKind(), shared)
		for _, r := range cfg.Realms() {
			fmt.Printf("  %s: issuer %s, %d upstream(s), %d client(s), %d resource(s)\n", r.RealmID(), r.Issuer, len(r.Upstreams), len(r.Clients), len(r.Resources))
		}
		return nil
	case "keygen":
		if len(rest) != 2 || strings.HasPrefix(rest[0], "-") || strings.HasPrefix(rest[1], "-") {
			return fmt.Errorf("usage: gatehouse keygen ALG FILE   (ALG: %v)", keys.Supported)
		}
		alg, err := keys.ParseAlg(rest[0])
		if err != nil {
			return err
		}
		pem, err := keys.GeneratePEM(alg)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(rest[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.Write(pem)
		return err
	case "secret":
		secret := store.NewSecret()
		fmt.Printf("secret: %s\nhash:   %s\n", secret, config.HashSecret(secret))
		fmt.Fprintln(os.Stderr, "Give the secret to the client (or keep it as the admin token); put only the hash in the config.")
		return nil
	case "users":
		return users(rest)
	case "grants":
		return grants(rest)
	case "audit":
		return audit(rest)
	case "health":
		// For container health checks (the image has no shell or curl).
		cfg, err := loadConfig(rest)
		if err != nil {
			return err
		}
		_, port, _ := strings.Cut(cfg.Listen, ":")
		c := &http.Client{Timeout: 3 * time.Second}
		res, err := c.Get("http://127.0.0.1:" + port + server.HealthPath(cfg))
		if err != nil {
			return err
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("unhealthy: %s", res.Status)
		}
		return nil
	case "version", "--version":
		fmt.Println("gatehouse", version)
		return nil
	case "help", "-h", "--help":
		fmt.Println(usage())
		return nil
	}
	return usage()
}

func configFlag(fs *flag.FlagSet) *string {
	def := os.Getenv("GATEHOUSE_CONFIG")
	if def == "" {
		def = "gatehouse.yaml"
	}
	return fs.String("config", def, "config file")
}

// configFirst moves a --config given before the command to after it, where the command's
// own flags are parsed: "gatehouse --config FILE users list" works like
// "gatehouse users list --config FILE".
func configFirst(args []string) []string {
	var lead []string
	for len(args) > 0 {
		a := args[0]
		name, _, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "-") || name != "config" {
			break
		}
		if hasValue || len(args) < 2 {
			lead, args = append(lead, a), args[1:]
		} else {
			lead, args = append(lead, a, args[1]), args[2:]
		}
	}
	if len(lead) == 0 {
		return args
	}
	if len(args) == 0 {
		return append([]string{"serve"}, lead...)
	}
	return append(append([]string{args[0]}, lead...), args[1:]...)
}

// parseArgs parses flags wherever they appear among the arguments, not only before the
// first one, so "users invite EMAIL NAME --config FILE" applies --config instead of making it
// part of the name. A misspelled flag is an error wherever it is, so it never ends up in
// stored data. Everything after "--" is an argument, even if it starts with "-". An
// argument shaped like a Gatehouse ID (22 base64url characters) is an argument too, unless
// it names a defined flag: IDs made before Gatehouse stopped generating them could start
// with "-". Afterwards fs.Args() holds the arguments.
func parseArgs(fs *flag.FlagSet, args []string) error {
	var pos []string
	for len(args) > 0 {
		a := args[0]
		if a == "--" {
			pos = append(pos, args[1:]...)
			break
		}
		name, _, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
		f := fs.Lookup(name)
		if !strings.HasPrefix(a, "-") || a == "-" || (f == nil && looksLikeID(a)) {
			pos, args = append(pos, a), args[1:]
			continue
		}
		// A flag. It takes the next argument as its value unless it is a boolean or has
		// "=value"; an undefined one is left to fs.Parse to report.
		n := 1
		if f != nil && !hasValue && len(args) > 1 {
			if b, ok := f.Value.(interface{ IsBoolFlag() bool }); !ok || !b.IsBoolFlag() {
				n = 2
			}
		}
		if err := fs.Parse(args[:n]); err != nil {
			if f == nil {
				return fmt.Errorf("%w (to pass an argument that starts with \"-\", put it after \"--\")", err)
			}
			return err
		}
		args = args[n:]
	}
	return fs.Parse(append([]string{"--"}, pos...))
}

// looksLikeID reports whether a is shaped like store.NewID's output: 22 base64url characters.
func looksLikeID(a string) bool {
	if len(a) != 22 {
		return false
	}
	for _, c := range a {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func loadConfig(args []string) (*config.Config, error) {
	fs := flag.NewFlagSet("gatehouse", flag.ContinueOnError)
	path := configFlag(fs)
	if err := parseArgs(fs, args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return config.Load(*path)
}

func openStore(cfg *config.Config) (*store.Store, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	return store.Open(cfg.Database)
}

func serve(args []string) error {
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := loadConfig(args)
	if err != nil {
		return err
	}
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	srv, err := newHandler(cfg, st, log)
	if err != nil {
		return err
	}
	defer srv.Close()
	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			if err := srv.Prune(ctx); err != nil && ctx.Err() == nil {
				log.Warn("prune failed", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	// Queued mail is sent by every instance's worker. At shutdown it finishes the messages
	// it is sending; anything left is sent by another instance, or after the restart.
	mailDone := make(chan struct{})
	go func() { srv.RunMail(ctx); close(mailDone) }()
	// Queued back-channel notifications (logout tokens, CIBA pings) are delivered by every
	// instance's worker; at shutdown it finishes the ones it is delivering.
	deliveriesDone := make(chan struct{})
	go func() { srv.RunDeliveries(ctx); close(deliveriesDone) }()
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	log.Info("gatehouse listening", "addr", cfg.Listen, "realms", len(cfg.Realms()), "version", version)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = hs.Shutdown(shutdown)
	select {
	case <-mailDone:
	case <-shutdown.Done():
		log.Warn("stopped while sending email; it is sent again later")
	}
	select {
	case <-deliveriesDone:
	case <-shutdown.Done():
		log.Warn("stopped while delivering notifications; they are delivered again later")
	}
	return err
}

// ---- admin commands (they use the database directly; run them next to the server) ------

func withStore(args []string, fn func(*store.Store, *flag.FlagSet) error, setup func(*flag.FlagSet)) error {
	return withServer(args, func(st *store.Store, _ *server.Server, fs *flag.FlagSet) error { return fn(st, fs) }, setup, false)
}

func withServer(args []string, fn func(*store.Store, *server.Server, *flag.FlagSet) error, setup func(*flag.FlagSet), needServer bool) error {
	fs := flag.NewFlagSet("gatehouse", flag.ContinueOnError)
	path := configFlag(fs)
	realm := fs.String("realm", "", "the realm to act on (needed when the config has several)")
	if setup != nil {
		setup(fs)
	}
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if cfg, err = pickRealm(cfg, *realm); err != nil {
		return err
	}
	root, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer root.Close()
	st := root.Realm(cfg.RealmID())
	var srv *server.Server
	if needServer {
		if srv, _, err = newServer(cfg, root, slog.New(slog.DiscardHandler)); err != nil {
			return err
		}
		defer srv.Close()
	}
	return fn(st, srv, fs)
}

func table() *tabwriter.Writer { return tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0) }

func ts(unix int64) string {
	if unix == 0 {
		return "-"
	}
	return time.Unix(unix, 0).UTC().Format("2006-01-02 15:04")
}

func adminAudit(st *store.Store, event, userID string) {
	st.Audit(context.Background(), &store.AuditEvent{Event: event, UserID: userID, Detail: map[string]any{"by": "cli"}})
}

func users(args []string) error {
	args = configFirst(args)
	if len(args) == 0 {
		return errors.New("usage: gatehouse users list [QUERY] | disable ID | enable ID | invite EMAIL [NAME] | reset-link ID | reset-mfa ID | delete ID")
	}
	sub, rest := args[0], args[1:]
	return withServer(rest, func(st *store.Store, srv *server.Server, fs *flag.FlagSet) error {
		ctx := context.Background()
		switch sub {
		case "invite":
			if fs.NArg() < 1 {
				return errors.New("usage: gatehouse users invite EMAIL [NAME]")
			}
			u, link, emailed, err := srv.Invite(ctx, fs.Arg(0), strings.Join(fs.Args()[1:], " "))
			if err != nil {
				return err
			}
			fmt.Printf("created user %s\n", u.ID)
			if emailed {
				fmt.Println("an invitation is queued: the running server emails it")
			}
			fmt.Printf("set-password link (works once): %s\n", link)
			return nil
		case "reset-link":
			if fs.NArg() != 1 {
				return errors.New("usage: gatehouse users reset-link ID")
			}
			link, err := srv.ResetLink(ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			fmt.Printf("set-password link (works once): %s\n", link)
			return nil
		case "reset-mfa":
			if fs.NArg() != 1 {
				return errors.New("usage: gatehouse users reset-mfa ID")
			}
			if err := srv.ResetMFA(ctx, fs.Arg(0)); err != nil {
				return err
			}
			fmt.Println("second factors and passkeys removed")
			return nil
		case "delete":
			if fs.NArg() != 1 {
				return errors.New("usage: gatehouse users delete ID")
			}
			if err := st.DeleteUser(ctx, fs.Arg(0)); err != nil {
				return err
			}
			adminAudit(st, "account_deleted", fs.Arg(0))
			fmt.Println("deleted")
			return nil
		case "list":
			list, err := st.Users(ctx, strings.Join(fs.Args(), " "))
			if err != nil {
				return err
			}
			w := table()
			fmt.Fprintln(w, "ID\tEMAIL\tNAME\tUPSTREAM\tLAST LOGIN\tDISABLED")
			for _, u := range list {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%v\n", u.ID, u.Email, u.Name, u.Upstream, ts(u.LastLoginAt), u.Disabled)
			}
			return w.Flush()
		case "disable", "enable":
			if fs.NArg() != 1 {
				return fmt.Errorf("usage: gatehouse users %s ID", sub)
			}
			if err := st.SetUserDisabled(ctx, fs.Arg(0), sub == "disable"); err != nil {
				return err
			}
			adminAudit(st, "user_"+sub+"d", fs.Arg(0))
			fmt.Println(sub + "d")
			return nil
		}
		return errors.New("usage: gatehouse users list [QUERY] | disable ID | enable ID | invite EMAIL [NAME] | reset-link ID | reset-mfa ID | delete ID")
	}, nil, sub == "invite" || sub == "reset-link" || sub == "reset-mfa")
}

func grants(args []string) error {
	args = configFirst(args)
	if len(args) == 0 {
		return errors.New("usage: gatehouse grants list [--user ID] [--client ID] [--all] | revoke ID")
	}
	sub, rest := args[0], args[1:]
	var user, client *string
	var all *bool
	return withStore(rest, func(st *store.Store, fs *flag.FlagSet) error {
		ctx := context.Background()
		switch sub {
		case "list":
			list, err := st.Grants(ctx, store.GrantFilter{UserID: *user, ClientID: *client, All: *all})
			if err != nil {
				return err
			}
			w := table()
			fmt.Fprintln(w, "ID\tCLIENT\tUSER\tRESOURCE\tSCOPES\tLAST USED\tREVOKED")
			for _, g := range list {
				revoked := ""
				if g.RevokedAt != nil {
					revoked = g.RevokedReason
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", g.ID, g.ClientID, g.UserID, g.Resource, strings.Join(g.Scopes, " "), ts(g.LastUsedAt), revoked)
			}
			return w.Flush()
		case "revoke":
			if fs.NArg() != 1 {
				return errors.New("usage: gatehouse grants revoke ID")
			}
			ok, err := st.RevokeGrant(ctx, fs.Arg(0), "", "revoked_by_admin")
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("no active grant with that id")
			}
			st.Audit(ctx, &store.AuditEvent{Event: "grant_revoked", GrantID: fs.Arg(0), Detail: map[string]any{"by": "cli"}})
			fmt.Println("revoked")
			return nil
		}
		return errors.New("usage: gatehouse grants list [--user ID] [--client ID] [--all] | revoke ID")
	}, func(fs *flag.FlagSet) {
		user = fs.String("user", "", "only this user's grants")
		client = fs.String("client", "", "only this client's grants")
		all = fs.Bool("all", false, "include revoked and expired grants")
	})
}

func audit(args []string) error {
	var event *string
	var limit *int
	var asJSON *bool
	return withStore(args, func(st *store.Store, fs *flag.FlagSet) error {
		list, err := st.AuditEvents(context.Background(), *event, *limit)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			for _, e := range list {
				enc.Encode(e)
			}
			return nil
		}
		w := table()
		fmt.Fprintln(w, "TIME\tEVENT\tCLIENT\tUSER\tIP\tDETAIL")
		for _, e := range list {
			detail := ""
			if len(e.Detail) > 0 {
				b, _ := json.Marshal(e.Detail)
				detail = string(b)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", ts(e.TS), e.Event, e.ClientID, e.UserID, e.IP, detail)
		}
		return w.Flush()
	}, func(fs *flag.FlagSet) {
		event = fs.String("event", "", "only this event type")
		limit = fs.Int("limit", 100, "how many events")
		asJSON = fs.Bool("json", false, "one JSON object per line")
	})
}
