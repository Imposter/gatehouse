package config

// Checks of the database setting from the eighth security review: PostgreSQL URLs are judged
// as the driver reads them, messages carry no part of them, and keyword strings are refused.

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func r8Database(t *testing.T, value string) (string, error) {
	t.Helper()
	c, err := Parse([]byte(base+"database: "+value+"\n"), t.TempDir())
	if err != nil {
		return "", err
	}
	return c.Database, nil
}

// PoC8 (K3): the check reads the URL with net/url, the driver (pgx 5.13) with its own
// libpq-style parser. Each URL here passes the check as "local, no sslmode needed", and the
// driver connects to another host, trying TLS without verification and then plain text.
// PoC8 (K3): a password with an unencoded @ passes the check (net/url takes the last @),
// and the driver splits at the first: it would look up a host named after the end of the
// password, and its error names that host. A password with @ and / puts part of the
// password in the check's own message.
// Messages for database settings never carry a password, whatever the shape.
func TestDatabaseMessagesHideThePassword(t *testing.T) {
	for _, v := range []string{
		`"postgres://gh:hunter2@db.internal/gatehouse"`,
		`"postgres://gh:hunter2@db.internal:notaport/gatehouse"`,
		`"postgres://gh:hun%zzter2@db.internal/gatehouse?sslmode=disable"`,
		`"postgres://gh:12#hunter2@db.internal/gatehouse?sslmode=verify-full"`,
		`"postgres://gh:12?hunter2@db.internal/gatehouse?sslmode=verify-full"`,
		`"host=db.internal password=hunter2"`,
		`"password=hunter2 host=db.internal"`,
		`"password = hunter2"`,
		`"host=db.internal password=hunter2 options=a://b"`, // a keyword string that contains ://
		`"mysql://u:hunter2@h/db"`,
		`"postgres ://u:hunter2@h/db"`,
		`"Postgres://u:hunter2@h/db"`,
	} {
		_, err := r8Database(t, v)
		if err == nil {
			t.Errorf("%s: accepted", v)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the message carries the password: %v", v, err)
		}
	}
}

// The keyword check doesn't refuse ordinary SQLite paths, and catches keyword strings.
func TestKeywordDSN(t *testing.T) {
	for _, ok := range []string{
		"gatehouse.db", "/var/lib/gatehouse/gatehouse.db", "data/host/db.sqlite", "/srv/my-host=1/gh.db",
		"/data/sslmode=off.db", "'/data/My Files/gh.db'", "/data/user/password/gh.db", "/data/dbname.db",
		"':memory:'",
	} {
		if _, err := r8Database(t, ok); err != nil {
			t.Errorf("a file path was refused: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"'host=db user=u password=p dbname=d'", "'user=u'", "'dbname=gatehouse'", "'application_name=gh host=db'",
		"'password=p'", "\"host = db\"", "\"connect_timeout=5\\thost=db\"", "'sslmode=disable'",
	} {
		if db, err := r8Database(t, bad); err == nil {
			t.Errorf("a keyword string became the SQLite path %q", db)
		}
	}
	// Strings made only of other keywords, with a secret in them or not.
	for _, bad := range []string{"'service=gatehouse'", "'passfile=/run/secrets/pgpass connect_timeout=5'", "'sslpassword=p sslkey=/k'"} {
		if db, err := r8Database(t, bad); err == nil {
			t.Errorf("a keyword string became the SQLite path %q", db)
		}
	}
	// A path with a keyword-like directory after a space is a path.
	if _, err := r8Database(t, "'/data/my host=a/gh.db'"); err != nil {
		t.Errorf("a file path was refused: %v", err)
	}
}

// Which hosts count as local, and which sslmode values pass.
func TestLocalHostsAndSSLMode(t *testing.T) {
	for _, local := range []string{
		"postgres://gh@localhost/g", "postgres://gh@127.0.0.1:5432/g", "postgres://gh@127.9.9.9/g", "'postgres://gh@[::1]/g'",
		"postgres:///g?host=/run/postgresql", "postgres://gh@/g?host=/tmp",
	} {
		if _, err := r8Database(t, local); err != nil {
			t.Errorf("%s: %v", local, err)
		}
	}
	for _, remote := range []string{
		"postgres://gh@db.internal/g", "postgres://gh@10.0.0.5/g", "postgres://gh@localhost.evil.example/g",
		"postgres://gh@127.0.0.1.evil.example/g", "postgres://gh@0.0.0.0/g", "'postgres://gh@[::ffff:10.0.0.1]/g'",
		"postgres://gh@localhost,db.internal/g", "postgres://gh@db.internal,localhost/g", "postgres://gh@2130706433/g",
		"postgres://gh@017700000001/g", "postgres://gh@0x7f.1/g", "postgres:///g?host=db.internal",
		"postgres://gh@db.internal/g?sslmode=", "postgres://gh@db.internal/g?SSLMODE=verify-full",
		"postgres://gh@db.internal/g#?sslmode=verify-full",
	} {
		if db, err := r8Database(t, remote); err == nil {
			cfg, perr := pgconn.ParseConfig(db)
			host := ""
			if perr == nil {
				host = cfg.Host
			}
			t.Errorf("%s: accepted without sslmode (the driver's host: %q, %v)", remote, host, perr)
		}
	}
	// An explicit sslmode is the operator's choice, except the two that fall back to plain
	// text for the same server (prefer is also the default).
	for _, v := range []string{"prefer", "allow"} {
		if _, err := r8Database(t, "postgres://gh@db.internal/g?sslmode="+v); err == nil {
			t.Errorf("sslmode=%s accepted", v)
		}
	}
	for _, v := range []string{"disable", "require", "verify-ca", "verify-full"} {
		if _, err := r8Database(t, "postgres://gh@db.internal/g?sslmode="+v); err != nil {
			t.Errorf("sslmode=%s: %v", v, err)
		}
	}
}

// URLs the driver and a generic URL parser read differently are refused, and the
// messages carry no part of the password or of a host made from it.
func TestDatabaseURLReadAsTheDriverDoes(t *testing.T) {
	for _, v := range []string{
		`"postgres://gh:pw@localhost/gatehouse?host=db.remote.example"`,
		`"postgres://gh:pw@127.0.0.1/gatehouse?host=db.remote.example"`,
		`"postgres://localhost#@db.remote.example/gatehouse"`,
		`"postgres://localhost?x=@db.remote.example/gatehouse"`,
		`"postgres://gh@db.remote.example,x@localhost/gatehouse"`,
		`"postgres://gh:hunter@TAILSECRET@db.internal/gatehouse?sslmode=verify-full"`,
		`"postgres://gh:hunter@TAILSECRET/more@db.internal/gatehouse"`,
	} {
		_, err := r8Database(t, v)
		if err == nil {
			t.Errorf("%s: accepted", v)
		} else if strings.Contains(err.Error(), "TAILSECRET") || strings.Contains(err.Error(), "remote") {
			t.Errorf("%s: the message names a host: %v", v, err)
		}
	}
}
