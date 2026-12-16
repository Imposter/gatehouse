// Command gatehouse runs the Gatehouse identity server and administers it.
//
//	gatehouse serve            run the server
//	gatehouse check-config     load and validate the config, then exit
//	gatehouse keygen FILE      write a new RSA signing key (for rotation)
//	gatehouse secret           generate a client secret or admin token and print its hash
//	gatehouse users  list [QUERY] | disable ID | enable ID
//	gatehouse grants list [--user ID] [--client ID] [--all] | revoke ID
//	gatehouse audit  [--event NAME] [--limit N]
//
// Every command reads --config (default $GATEHOUSE_CONFIG, else gatehouse.yaml).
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

func usage() error {
	return errors.New("usage: gatehouse [serve|check-config|keygen|secret|users|grants|audit|version] [--config FILE] ...")
}

func run(args []string) error {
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
		fmt.Printf("ok: issuer %s, %d upstream(s), %d client(s), %d resource(s)\n", cfg.Issuer, len(cfg.Upstreams), len(cfg.Clients), len(cfg.Resources))
		return nil
	case "keygen":
		if len(rest) != 1 {
			return errors.New("usage: gatehouse keygen FILE")
		}
		pem, err := keys.GeneratePEM()
		if err != nil {
			return err
		}
		f, err := os.OpenFile(rest[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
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

func loadConfig(args []string) (*config.Config, error) {
	fs := flag.NewFlagSet("gatehouse", flag.ContinueOnError)
	path := configFlag(fs)
	if err := fs.Parse(args); err != nil {
		return nil, err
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
	ks, err := keys.Load(cfg.SigningKeyFile, cfg.PreviousSigningKeys)
	if err != nil {
		return err
	}
	srv, err := server.New(cfg, st, ks, server.Options{UI: ui.FS(), Logger: log})
	if err != nil {
		return err
	}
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
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	log.Info("gatehouse listening", "addr", cfg.Listen, "issuer", cfg.Issuer, "version", version, "kid", ks.KID())
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return hs.Shutdown(shutdown)
}

// ---- admin commands (they use the database directly; run them next to the server) ------

func withStore(args []string, fn func(*store.Store, *flag.FlagSet) error, setup func(*flag.FlagSet)) error {
	fs := flag.NewFlagSet("gatehouse", flag.ContinueOnError)
	path := configFlag(fs)
	if setup != nil {
		setup(fs)
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	return fn(st, fs)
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
	if len(args) == 0 {
		return errors.New("usage: gatehouse users list [QUERY] | disable ID | enable ID")
	}
	sub, rest := args[0], args[1:]
	return withStore(rest, func(st *store.Store, fs *flag.FlagSet) error {
		ctx := context.Background()
		switch sub {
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
		return errors.New("usage: gatehouse users list [QUERY] | disable ID | enable ID")
	}, nil)
}

func grants(args []string) error {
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
