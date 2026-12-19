// Command gatehouse runs the Gatehouse identity server and administers it.
//
//	gatehouse serve            run the server
//	gatehouse check-config     load and validate the config, then exit
//	gatehouse config get PATH | set PATH VALUE [--string] | set-secret PATH | append PATH VALUE
//	                 | unset PATH | adopt [--dry-run]    edit the config file, keeping its comments
//	gatehouse keygen ALG FILE  write a new signing key (ES256, EdDSA, RS256, PS384, ...)
//	gatehouse secret           generate a client secret or admin token and print its hash
//	gatehouse users  list [QUERY] | disable ID | enable ID | invite EMAIL [NAME] | unlock ID
//	                 | reset-link ID | reset-mfa ID | delete ID | access ID
//	                 | grant-role ID ROLE [--client ID | --resource URL] | revoke-role ID ROLE [...]
//	                 | attributes ID | set-attribute ID NAME VALUE | unset-attribute ID NAME
//	                 | require ID [ACTION...]
//	gatehouse groups list | create NAME [--parent P] [--description D] | delete NAME
//	                 | set-parent NAME [PARENT] | members NAME | add NAME USER_ID | remove NAME USER_ID
//	gatehouse orgs   list | create SLUG NAME [--domains D,...] [--upstream ID] | show ORG
//	                 | update ORG [--name N] [--domains D,...] [--upstream ID] | delete ORG
//	                 | add-member ORG USER_ID [--role R] [--roles R,...] | remove-member ORG USER_ID
//	                 | invite ORG EMAIL [--role R] [--roles R,...] | revoke-invite ORG INVITATION_ID
//	gatehouse grants list [--user ID] [--client ID] [--all] | revoke ID
//	gatehouse audit  [--event NAME] [--limit N] [--json]
//	gatehouse webhooks list | deliveries ID [--status S] [--limit N] [--json] | redeliver ID DELIVERY
//	                 | test ID | secret
//	gatehouse mail test ADDRESS      send a test email now, through the realm's provider
//	gatehouse sms test NUMBER        send a test text message now (E.164, an allowed prefix)
//	gatehouse clients|resources list | show KEY | create FILE | update KEY FILE | delete KEY | rotate-secret KEY
//	gatehouse roles  list | show NAME | create NAME FILE | update NAME FILE | delete NAME
//	gatehouse health                 exit 0 if the local server answers /healthz
//
// Every command reads --config (default $GATEHOUSE_CONFIG, else gatehouse.yaml). With several
// realms, users, grants and audit act on the realm --realm names.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/metrics"
	"github.com/Imposter/gatehouse/internal/server"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/telemetry"
	"github.com/Imposter/gatehouse/internal/webhooks"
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
// configFile is the config file a server was loaded from, and how a change written to it
// is applied (nil: by the running server's watcher).
type configFile struct {
	path   string
	reload func() error
	// instance is the ID this process records itself as (serve's heartbeat), or "".
	instance string
}

func newServer(cfg *config.Config, st *store.Store, log *slog.Logger, m *metrics.Metrics, tp trace.TracerProvider, file configFile) (*server.Server, *keys.Set, error) {
	ks, err := keys.Load(cfg.Signing.KeysDir, cfg.Signing.Algs(), cfg.Signing.DefaultAlg(), cfg.Signing.Previous())
	if err != nil {
		return nil, nil, fmt.Errorf("realm %s: %w", cfg.RealmID(), err)
	}
	srv, err := server.New(cfg, st.Realm(cfg.RealmID()), ks, server.Options{UI: ui.FS(), Logger: log, Metrics: m, TracerProvider: tp, ConfigFile: file.path, Reload: file.reload, InstanceID: file.instance})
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
	ReadyHandler() http.Handler
	Close() error
}

// newHandler builds the servers for cfg's realms. unregister removes their metrics
// callbacks; Close the handler too once it is no longer used.
func newHandler(cfg *config.Config, st *store.Store, log *slog.Logger, m *metrics.Metrics, tp trace.TracerProvider, file configFile) (h handler, unregister func() error, err error) {
	realms := cfg.Realms()
	if len(realms) == 1 {
		srv, ks, err := newServer(realms[0], st, log, m, tp, file)
		if err != nil {
			return nil, nil, err
		}
		log.Info("realm", "realm", realms[0].RealmID(), "issuer", realms[0].Issuer, "algorithms", ks.Algorithms(), "default_alg", ks.Default())
		unregister, err := server.RegisterMetrics(m, srv)
		if err != nil {
			srv.Close()
			return nil, nil, err
		}
		return srv, unregister, nil
	}
	var servers []*server.Server
	closeAll := func() {
		for _, s := range servers {
			s.Close()
		}
	}
	for _, rc := range realms {
		srv, ks, err := newServer(rc, st, log.With("realm", rc.RealmID()), m, tp, file)
		if err != nil {
			closeAll()
			return nil, nil, err
		}
		log.Info("realm", "realm", rc.RealmID(), "issuer", rc.Issuer, "algorithms", ks.Algorithms(), "default_alg", ks.Default())
		servers = append(servers, srv)
	}
	unregister, err = server.RegisterMetrics(m, servers...)
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	rt, err := server.NewRouter(servers...)
	if err != nil {
		unregister()
		servers[0].Close() // NewRouter gave the realms the first one's Redis client
		return nil, nil, err
	}
	return rt, unregister, nil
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
	return errors.New("usage: gatehouse [serve|check-config|config|health|keygen|secret|users|groups|orgs|grants|audit|webhooks|clients|resources|roles|version] [--config FILE] ...")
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
		cfg, err := checkConfig(rest)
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
	case "config":
		return configCmd(rest, os.Stdin, os.Stdout, os.Stderr)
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
	case "groups":
		return groups(rest)
	case "orgs":
		return orgs(rest)
	case "grants":
		return grants(rest)
	case "audit":
		return audit(rest)
	case "webhooks":
		return webhooksCmd(rest)
	case "mail":
		return testSendCmd("mail", "ADDRESS", (*server.Server).SendTestMail)(rest)
	case "sms":
		return testSendCmd("sms", "NUMBER", (*server.Server).SendTestSMS)(rest)
	case "clients":
		return entitiesCmd(config.KindClient, "clients")(rest)
	case "resources":
		return entitiesCmd(config.KindResource, "resources")(rest)
	case "roles":
		return entitiesCmd(config.KindRole, "roles")(rest)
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

// checkConfig loads the config and, if it won't load, lists what is wrong
// with it field by field.
func checkConfig(args []string) (*config.Config, error) {
	fs := flag.NewFlagSet("gatehouse check-config", flag.ContinueOnError)
	path := configFlag(fs)
	if err := parseArgs(fs, args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	cfg, err := config.Load(*path)
	if err == nil {
		return cfg, nil
	}
	raw, rerr := os.ReadFile(*path)
	if rerr != nil {
		return nil, err
	}
	problems := config.Explain(raw, filepath.Dir(*path))
	if len(problems) == 0 {
		return nil, err
	}
	return nil, problemsError(*path+" won't load", problems)
}

func openStore(cfg *config.Config) (*store.Store, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	return store.Open(cfg.Database)
}

func serve(args []string) error {
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	fs := flag.NewFlagSet("gatehouse serve", flag.ContinueOnError)
	path := configFlag(fs)
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	cfg, hash, err := loadFile(*path)
	if err != nil {
		return err
	}
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	tel, err := telemetry.Setup(context.Background(), cfg, version)
	if err != nil {
		return err
	}
	defer func() {
		ctx, cancel := telemetry.ShutdownTimeout()
		defer cancel()
		if err := tel.Shutdown(ctx); err != nil {
			log.Warn("telemetry shutdown", "err", err)
		}
	}()
	if tel.Tracer != nil {
		// Database spans; the SQL text (placeholders only) only with traces.db_statements.
		if err := st.DB().Use(telemetry.GormTracing{Tracer: tel.Tracer, Statements: cfg.Telemetry.Traces.DBStatements}); err != nil {
			return err
		}
	}
	m, err := metrics.New(tel.Meters, version)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// A client, resource or role changed in the console is written to the config file and
	// applied at once.
	var srv *reloader
	instance := store.NewID()
	reload := func() error {
		changed, err := srv.Reload(false)
		if changed {
			log.Info("config reloaded", "file", *path, "after", "a change through the admin API")
		}
		return err
	}
	srv, err = newReloader(ctx, *path, cfg, hash, log, func(c *config.Config) (handler, func() error, error) {
		return newHandler(c, st, log, m, tel.Tracer, configFile{path: *path, reload: reload, instance: instance})
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           server.Instrument(srv, m, tel.Tracer),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	srv.run()
	// A change to the config file is applied within seconds; SIGHUP applies it at once,
	// and rereads the files secrets come from.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go srv.watch(ctx, 2*time.Second, hup)
	beating := make(chan struct{})
	go func() {
		defer close(beating)
		newHeartbeat(st, instance, srv.Applied, srv.Changed(), log).run(ctx)
	}()
	errc := make(chan error, 2)
	go func() { errc <- hs.ListenAndServe() }()
	log.Info("gatehouse listening", "addr", cfg.Listen, "realms", len(cfg.Realms()), "version", version)
	// Metrics, and the health and readiness checks, on a listener of their own (off the
	// public port; keep it private).
	var ms *http.Server
	if tel.Prometheus != nil {
		ms = &http.Server{Addr: cfg.Metrics.Listen, Handler: metricsMux(srv, tel.Prometheus), ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
		go func() { errc <- ms.ListenAndServe() }()
		log.Info("metrics listening", "addr", cfg.Metrics.Listen)
	}
	select {
	case err := <-errc:
		stop()
		select {
		case <-beating:
		case <-time.After(5 * time.Second):
		}
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = hs.Shutdown(shutdown)
	if ms != nil {
		ms.Shutdown(shutdown)
	}
	// The workers finish the messages they are sending; anything left is sent by another
	// instance, or after the restart.
	if !srv.wait(shutdown) {
		log.Warn("stopped while sending email or delivering notifications; they are sent again later")
	}
	select { // this instance is removed from the database
	case <-beating:
	case <-shutdown.Done():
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
	// What the CLI does is audited as the server's actions are, and goes on to the
	// realm's webhooks the same way (the server's workers deliver it).
	if r := webhooks.NewRouter(cfg); r != nil {
		st = st.WithEvents(r)
	}
	var srv *server.Server
	if needServer {
		if srv, _, err = newServer(cfg, root, slog.New(slog.DiscardHandler), nil, nil, configFile{path: *path}); err != nil {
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

const usersUsage = "usage: gatehouse users list [QUERY] | disable ID | enable ID | invite EMAIL [NAME] | reset-link ID | reset-mfa ID | unlock ID | delete ID" +
	" | access ID | grant-role ID ROLE [--client ID | --resource URL] | revoke-role ID ROLE [--client ID | --resource URL]" +
	" | attributes ID | set-attribute ID NAME VALUE | unset-attribute ID NAME | require ID [ACTION...]"

func users(args []string) error {
	args = configFirst(args)
	if len(args) == 0 {
		return errors.New(usersUsage)
	}
	sub, rest := args[0], args[1:]
	var client, resource *string
	return withServer(rest, func(st *store.Store, srv *server.Server, fs *flag.FlagSet) error {
		ctx := context.Background()
		switch sub {
		case "access":
			if fs.NArg() != 1 {
				return errors.New("usage: gatehouse users access ID")
			}
			a, err := srv.UserAuthz(ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			fmt.Printf("groups:   %s\n", strings.Join(a.Groups, " "))
			fmt.Printf("paths:    %s\n", strings.Join(a.Paths, " "))
			fmt.Printf("roles:    %s\n", strings.Join(a.Roles, " "))
			for _, as := range a.Assigned {
				target := "realm"
				if as.Target != "" {
					target = as.Target
				}
				fmt.Printf("assigned: %s (%s)\n", as.Role, target)
			}
			for _, c := range a.Clients {
				fmt.Printf("roles of %s%s: %s\n", c.ClientID, c.Resource, strings.Join(c.Roles, " "))
			}
			for _, o := range a.Orgs {
				fmt.Printf("organization %s: %s\n", o.Org.Slug, strings.Join(append([]string{o.Role}, o.Roles...), " "))
			}
			return nil
		case "grant-role", "revoke-role":
			if fs.NArg() != 2 {
				return fmt.Errorf("usage: gatehouse users %s ID ROLE [--client ID | --resource URL]", sub)
			}
			if sub == "grant-role" {
				if err := srv.AssignRole(ctx, fs.Arg(0), fs.Arg(1), *client, *resource, "cli"); err != nil {
					return err
				}
				fmt.Println("role assigned")
				return nil
			}
			if err := srv.UnassignRole(ctx, fs.Arg(0), fs.Arg(1), *client, *resource, "cli"); err != nil {
				return err
			}
			fmt.Println("role assignment removed")
			return nil
		case "attributes":
			if fs.NArg() != 1 {
				return errors.New("usage: gatehouse users attributes ID")
			}
			attrs, err := srv.UserAttributes(ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			names := make([]string, 0, len(attrs))
			for n := range attrs {
				names = append(names, n)
			}
			sort.Strings(names)
			w := table()
			fmt.Fprintln(w, "ATTRIBUTE\tVALUE")
			for _, n := range names {
				fmt.Fprintf(w, "%s\t%s\n", n, attrs[n])
			}
			return w.Flush()
		case "set-attribute", "unset-attribute":
			want := 3
			if sub == "unset-attribute" {
				want = 2
			}
			if fs.NArg() != want {
				return errors.New("usage: gatehouse users set-attribute ID NAME VALUE | unset-attribute ID NAME")
			}
			value := json.RawMessage("null")
			if sub == "set-attribute" {
				v, err := srv.AttributeArg(fs.Arg(1), fs.Arg(2))
				if err != nil {
					return err
				}
				value = v
			}
			if err := srv.SetUserAttributes(ctx, fs.Arg(0), server.Attributes{fs.Arg(1): value}, false, "cli"); err != nil {
				return err
			}
			fmt.Println("saved")
			return nil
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
		case "require":
			if fs.NArg() < 1 {
				return errors.New("usage: gatehouse users require ID [ACTION...]  (verify_email, update_password, configure_totp, configure_mfa, update_profile, accept_terms; none clears them)")
			}
			if err := srv.SetRequiredActions(ctx, fs.Arg(0), fs.Args()[1:], "cli"); err != nil {
				return err
			}
			if fs.NArg() == 1 {
				fmt.Println("required actions cleared")
			} else {
				fmt.Println("required at the next sign-in: " + strings.Join(fs.Args()[1:], " "))
			}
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
		case "unlock":
			if fs.NArg() != 1 {
				return errors.New("usage: gatehouse users unlock ID")
			}
			if err := st.UnlockAccount(ctx, fs.Arg(0)); err != nil {
				return err
			}
			adminAudit(st, "account_unlocked", fs.Arg(0))
			fmt.Println("unlocked")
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
		return errors.New(usersUsage)
	}, func(fs *flag.FlagSet) {
		client = fs.String("client", "", "a client's role (grant-role, revoke-role)")
		resource = fs.String("resource", "", "a resource's role (grant-role, revoke-role)")
	}, true)
}

const groupsUsage = "usage: gatehouse groups list | create NAME [--parent P] [--description D] | delete NAME | set-parent NAME [PARENT] | members NAME | add NAME USER_ID | remove NAME USER_ID"

func groups(args []string) error {
	args = configFirst(args)
	if len(args) == 0 {
		return errors.New(groupsUsage)
	}
	sub, rest := args[0], args[1:]
	var parent, description *string
	return withServer(rest, func(st *store.Store, srv *server.Server, fs *flag.FlagSet) error {
		ctx := context.Background()
		need := func(n int) error {
			if fs.NArg() != n {
				return errors.New(groupsUsage)
			}
			return nil
		}
		switch sub {
		case "list":
			list, err := srv.Groups(ctx)
			if err != nil {
				return err
			}
			w := table()
			fmt.Fprintln(w, "PATH\tSOURCE\tDESCRIPTION")
			for _, g := range list {
				fmt.Fprintf(w, "%s\t%s\t%s\n", g.Path, g.Source, g.Description)
			}
			return w.Flush()
		case "create":
			if err := need(1); err != nil {
				return err
			}
			if _, err := srv.CreateGroup(ctx, fs.Arg(0), *description, *parent, "cli"); err != nil {
				return err
			}
			fmt.Println("created")
			return nil
		case "delete":
			if err := need(1); err != nil {
				return err
			}
			if err := srv.DeleteGroup(ctx, fs.Arg(0), "cli"); err != nil {
				return err
			}
			fmt.Println("deleted")
			return nil
		case "set-parent":
			if fs.NArg() != 1 && fs.NArg() != 2 {
				return errors.New(groupsUsage)
			}
			p := fs.Arg(1)
			if _, err := srv.UpdateGroup(ctx, fs.Arg(0), store.GroupChange{Parent: &p}, "cli"); err != nil {
				return err
			}
			fmt.Println("saved")
			return nil
		case "members":
			if err := need(1); err != nil {
				return err
			}
			list, err := srv.GroupMembers(ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			w := table()
			fmt.Fprintln(w, "ID\tEMAIL\tNAME")
			for _, u := range list {
				fmt.Fprintf(w, "%s\t%s\t%s\n", u.ID, u.Email, u.Name)
			}
			return w.Flush()
		case "add", "remove":
			if err := need(2); err != nil {
				return err
			}
			if sub == "add" {
				if err := srv.AddGroupMember(ctx, fs.Arg(0), fs.Arg(1), "cli"); err != nil {
					return err
				}
				fmt.Println("added")
				return nil
			}
			if err := srv.RemoveGroupMember(ctx, fs.Arg(0), fs.Arg(1), "cli"); err != nil {
				return err
			}
			fmt.Println("removed")
			return nil
		}
		return errors.New(groupsUsage)
	}, func(fs *flag.FlagSet) {
		parent = fs.String("parent", "", "the group to nest the new group under")
		description = fs.String("description", "", "what the group is for")
	}, true)
}

const orgsUsage = "usage: gatehouse orgs list | create SLUG NAME [--domains D,...] [--upstream ID] | show ORG | update ORG [--name N] [--domains D,...] [--upstream ID] | delete ORG" +
	" | add-member ORG USER_ID [--role R] [--roles R,...] | remove-member ORG USER_ID | invite ORG EMAIL [--role R] [--roles R,...] | revoke-invite ORG INVITATION_ID"

// splitList splits a comma-separated flag value.
func splitList(v string) []string {
	out := []string{}
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func orgs(args []string) error {
	args = configFirst(args)
	if len(args) == 0 {
		return errors.New(orgsUsage)
	}
	sub, rest := args[0], args[1:]
	var name, domains, upstream, role, roles *string
	return withServer(rest, func(st *store.Store, srv *server.Server, fs *flag.FlagSet) error {
		ctx := context.Background()
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		need := func(n int) error {
			if fs.NArg() != n {
				return errors.New(orgsUsage)
			}
			return nil
		}
		switch sub {
		case "list":
			list, err := srv.Orgs(ctx)
			if err != nil {
				return err
			}
			w := table()
			fmt.Fprintln(w, "ID\tSLUG\tNAME\tDOMAINS\tUPSTREAM")
			for _, o := range list {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", o.ID, o.Slug, o.Name, strings.Join(o.Domains, ","), o.Upstream)
			}
			return w.Flush()
		case "create":
			if fs.NArg() < 2 {
				return errors.New(orgsUsage)
			}
			o, err := srv.CreateOrg(ctx, server.OrgSpec{Slug: fs.Arg(0), Name: strings.Join(fs.Args()[1:], " "), Domains: splitList(*domains), Upstream: *upstream}, "cli")
			if err != nil {
				return err
			}
			fmt.Printf("created organization %s\n", o.ID)
			return nil
		case "show":
			if err := need(1); err != nil {
				return err
			}
			o, err := srv.Org(ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			fmt.Printf("id:       %s\nslug:     %s\nname:     %s\ndomains:  %s\nupstream: %s\n", o.ID, o.Slug, o.Name, strings.Join(o.Domains, ","), o.Upstream)
			members, err := srv.OrgMembers(ctx, o.ID)
			if err != nil {
				return err
			}
			w := table()
			fmt.Fprintln(w, "\nMEMBER\tEMAIL\tROLES")
			for _, m := range members {
				fmt.Fprintf(w, "%s\t%s\t%s\n", m.User.ID, m.User.Email, strings.Join(append([]string{m.Role}, m.Roles...), " "))
			}
			invs, err := srv.OrgInvites(ctx, o.ID)
			if err != nil {
				return err
			}
			for _, inv := range invs {
				fmt.Fprintf(w, "invited %s\t%s\t%s\n", inv.ID, inv.Email, strings.Join(append([]string{inv.Role}, inv.Roles...), " "))
			}
			return w.Flush()
		case "update":
			if err := need(1); err != nil {
				return err
			}
			var u server.OrgUpdate
			if set["name"] {
				u.Name = name
			}
			if set["domains"] {
				d := splitList(*domains)
				u.Domains = &d
			}
			if set["upstream"] {
				u.Upstream = upstream
			}
			if _, err := srv.UpdateOrg(ctx, fs.Arg(0), u, "cli"); err != nil {
				return err
			}
			fmt.Println("saved")
			return nil
		case "delete":
			if err := need(1); err != nil {
				return err
			}
			if err := srv.DeleteOrg(ctx, fs.Arg(0), "cli"); err != nil {
				return err
			}
			fmt.Println("deleted")
			return nil
		case "add-member":
			if err := need(2); err != nil {
				return err
			}
			if err := srv.SetOrgMember(ctx, fs.Arg(0), fs.Arg(1), *role, splitList(*roles), "cli"); err != nil {
				return err
			}
			fmt.Println("saved")
			return nil
		case "remove-member":
			if err := need(2); err != nil {
				return err
			}
			if err := srv.RemoveOrgMember(ctx, fs.Arg(0), fs.Arg(1), "cli"); err != nil {
				return err
			}
			fmt.Println("removed")
			return nil
		case "invite":
			if err := need(2); err != nil {
				return err
			}
			inv, err := srv.InviteToOrg(ctx, nil, fs.Arg(0), fs.Arg(1), *role, splitList(*roles), "", "cli")
			if err != nil {
				return err
			}
			fmt.Printf("invitation %s for %s\n", inv.Invite.ID, inv.Invite.Email)
			if inv.Emailed {
				fmt.Println("an email is queued: the running server sends it")
			}
			fmt.Printf("the invitee signs in with that address and accepts it at %s\n", inv.Link)
			return nil
		case "revoke-invite":
			if err := need(2); err != nil {
				return err
			}
			if err := srv.RevokeOrgInvite(ctx, fs.Arg(0), fs.Arg(1), "cli"); err != nil {
				return err
			}
			fmt.Println("revoked")
			return nil
		}
		return errors.New(orgsUsage)
	}, func(fs *flag.FlagSet) {
		name = fs.String("name", "", "the organization's name (update)")
		domains = fs.String("domains", "", "comma-separated email domains of the organization")
		upstream = fs.String("upstream", "", "the upstream the organization's members sign in through")
		role = fs.String("role", "member", "owner, admin or member")
		roles = fs.String("roles", "", "comma-separated custom organization roles")
	}, true)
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

// metricsMux serves /metrics, /healthz and /readyz on the metrics listener.
func metricsMux(h interface{ ReadyHandler() http.Handler }, prom http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", prom)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"status":"ok"}`)
	})
	mux.Handle("GET /readyz", h.ReadyHandler())
	return mux
}

// testSendCmd is "gatehouse mail test ADDRESS" and "gatehouse sms test NUMBER": a test
// message sent from here, now, with the provider's answer.
func testSendCmd(name, what string, send func(*server.Server, context.Context, string, string) (*server.SendResult, error)) func([]string) error {
	usage := "usage: gatehouse " + name + " test " + what
	return func(args []string) error {
		args = configFirst(args)
		if len(args) == 0 || args[0] != "test" {
			return errors.New(usage)
		}
		return withServer(args[1:], func(_ *store.Store, srv *server.Server, fs *flag.FlagSet) error {
			if fs.NArg() != 1 {
				return errors.New(usage)
			}
			res, err := send(srv, context.Background(), fs.Arg(0), "cli")
			if err != nil {
				return err
			}
			if res.Error != "" {
				return fmt.Errorf("%s didn't take the message: %s", res.Provider, res.Error)
			}
			fmt.Printf("sent through %s to %s\n", res.Provider, fs.Arg(0))
			return nil
		}, nil, true)
	}
}

const webhooksUsage = "usage: gatehouse webhooks list | deliveries ID [--status pending|delivered|failed] [--limit N] [--json] | redeliver ID DELIVERY | test ID | secret"

func webhooksCmd(args []string) error {
	args = configFirst(args)
	if len(args) == 0 {
		return errors.New(webhooksUsage)
	}
	sub, rest := args[0], args[1:]
	if sub == "secret" {
		fmt.Println("whsec_" + base64.StdEncoding.EncodeToString(randomBytes(32)))
		fmt.Fprintln(os.Stderr, "Put it in the webhook's secret (or secret_file), and give it to the receiver to verify signatures with.")
		return nil
	}
	var status *string
	var limit *int
	var asJSON *bool
	return withServer(rest, func(st *store.Store, srv *server.Server, fs *flag.FlagSet) error {
		ctx := context.Background()
		switch {
		case sub == "list" && fs.NArg() == 0:
			list, err := srv.Webhooks(ctx)
			if err != nil {
				return err
			}
			w := table()
			fmt.Fprintln(w, "ID\tURL\tEVENTS\tPII\tPENDING\tFAILED")
			for _, h := range list {
				fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%d\t%d\n", h.ID, h.URL, strings.Join(h.Events, ","), h.IncludePII, h.Pending, h.Failed)
			}
			return w.Flush()
		case sub == "deliveries" && fs.NArg() == 1:
			list, err := st.WebhookDeliveries(ctx, store.WebhookFilter{WebhookID: fs.Arg(0), Status: *status, Limit: *limit, Payload: *asJSON})
			if err != nil {
				return err
			}
			if *asJSON {
				enc := json.NewEncoder(os.Stdout)
				for _, d := range list {
					enc.Encode(d)
				}
				return nil
			}
			w := table()
			fmt.Fprintln(w, "DELIVERY\tCREATED\tEVENT\tSTATUS\tATTEMPTS\tLAST\tERROR\tMSG_ID")
			for _, d := range list {
				last := "-"
				if d.LastStatus != 0 {
					last = fmt.Sprint(d.LastStatus)
				}
				fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n", d.ID, ts(d.CreatedAt), d.EventType, d.Status, d.Attempts, last, d.LastError, d.MsgID)
			}
			return w.Flush()
		case sub == "redeliver" && fs.NArg() == 2:
			id, err := strconv.ParseInt(fs.Arg(1), 10, 64)
			if err != nil {
				return fmt.Errorf("delivery %q: not a delivery number", fs.Arg(1))
			}
			if err := srv.RedeliverWebhook(ctx, fs.Arg(0), id); err != nil {
				return err
			}
			fmt.Println("queued")
			return nil
		case sub == "test" && fs.NArg() == 1:
			msgID, err := srv.TestWebhook(ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			fmt.Println("queued", msgID)
			return nil
		}
		return errors.New(webhooksUsage)
	}, func(fs *flag.FlagSet) {
		status = fs.String("status", "", "only deliveries with this status (pending, delivered or failed)")
		limit = fs.Int("limit", 50, "how many deliveries")
		asJSON = fs.Bool("json", false, "one JSON object per line, with the payload")
	}, true)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
