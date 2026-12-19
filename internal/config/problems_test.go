package config

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func explainOne(t *testing.T, extra string) []Problem {
	t.Helper()
	raw := []byte("issuer: https://id.example.com\ndata_dir: " + t.TempDir() + "\n" + extra)
	return Explain(raw, t.TempDir())
}

func steps(keys ...any) []Step {
	var out []Step
	for _, k := range keys {
		if i, ok := k.(int); ok {
			out = append(out, Step{Index: i, IsIndex: true})
		} else {
			out = append(out, Step{Key: k.(string)})
		}
	}
	return out
}

func TestExplain(t *testing.T) {
	if got := explainOne(t, "lockout: {max_failures: 5}\n"); got != nil {
		t.Fatalf("a file that loads: %+v", got)
	}
	for _, c := range []struct {
		name, yaml string
		want       Problem
	}{
		{"unknown key", "lockout: {duraton: 1h}\n", Problem{Path: steps("lockout", "duraton"), Field: "lockout.duraton", Code: ProblemUnknownField, Suggestion: "duration"}},
		{"unknown setting", "lockot: {}\n", Problem{Path: steps("lockot"), Field: "lockot", Code: ProblemUnknownField, Suggestion: "lockout"}},
		{"wrong type", "lockout: {max_failures: lots}\n", Problem{Path: steps("lockout", "max_failures"), Field: "lockout.max_failures", Code: ProblemWrongType, Want: KindInt}},
		{"bad duration", "tokens: {access_ttl: forever}\n", Problem{Path: steps("tokens", "access_ttl"), Field: "tokens.access_ttl", Code: ProblemWrongType, Want: KindDuration}},
		{"too large", "lockout: {max_failures: 5, duration: 48h}\n", Problem{Path: steps("lockout", "duration"), Field: "lockout.duration", Code: ProblemTooLarge, Limit: "24h"}},
		{"not an option", "smtp: {host: mail.example.com, from: a@example.com, tls: bogus}\n", Problem{Path: steps("smtp", "tls"), Field: "smtp.tls", Code: ProblemNotOption}},
		{"a list's item", "clients: [{client_id: other, redirect_uris: ['https://a.example/cb'], access: {any_user: true}}, {client_id: app, redirect_uris: ['https://a.example/cb']}]\n",
			Problem{Path: steps("clients", 1), Field: "clients.[]", Code: ProblemInvalid}},
		{"in a list's item", "upstreams: [{id: gh, preset: github, client_id: x, client_secert: y}]\n",
			Problem{Path: steps("upstreams", 0, "client_secert"), Field: "upstreams.[].client_secert", Code: ProblemUnknownField, Suggestion: "client_secret"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := explainOne(t, c.yaml)
			if len(got) == 0 {
				t.Fatal("no problems")
			}
			p := got[0]
			if !slices.Equal(p.Path, c.want.Path) || p.Field != c.want.Field || p.Code != c.want.Code ||
				p.Suggestion != c.want.Suggestion || p.Want != c.want.Want || p.Limit != c.want.Limit || p.Message == "" {
				t.Errorf("got %+v\nwant %+v", p, c.want)
			}
		})
	}
}

func TestExplainRealm(t *testing.T) {
	raw := []byte("data_dir: " + t.TempDir() + "\nrealms:\n  - id: main\n    issuer: https://id.example.com\n    lockout: {duraton: 1h}\n")
	got := Explain(raw, t.TempDir())
	if len(got) != 1 || got[0].Realm != "main" || !slices.Equal(got[0].Path, steps("lockout", "duraton")) || got[0].Code != ProblemUnknownField {
		t.Fatalf("%+v", got)
	}
}

// A realm that takes a setting from the top level: the problem is in that realm, and its
// code comes from the top level's value.
func TestExplainShared(t *testing.T) {
	raw := []byte("data_dir: " + t.TempDir() + "\nlockout: {max_failures: 5, duration: 48h}\nrealms:\n  - id: main\n    issuer: https://id.example.com\n")
	got := Explain(raw, t.TempDir())
	if len(got) != 1 || got[0].Realm != "main" || !slices.Equal(got[0].Path, steps("lockout", "duration")) || got[0].Code != ProblemTooLarge || got[0].Limit != "24h" {
		t.Fatalf("%+v", got)
	}
}

func TestStepJSON(t *testing.T) {
	b, err := json.Marshal(steps("clients", 2, "client_id"))
	if err != nil || string(b) != `["clients",2,"client_id"]` {
		t.Fatalf("%s %v", b, err)
	}
	var back []Step
	if err := json.Unmarshal(b, &back); err != nil || !slices.Equal(back, steps("clients", 2, "client_id")) {
		t.Fatalf("%+v %v", back, err)
	}
}

// enablers are what a setting needs in the file before the loader checks its fields'
// limits, by its key.
var enablers = map[string]string{
	"lockout":      "max_failures: 5",
	"sms":          "provider: webhook\nallowed_prefixes: ['+1']\nwebhook: {url: 'https://sms.example.com/send', secret: test-webhook-value}",
	"captcha":      "provider: recaptcha_v3\nsite_key: test-site\nsecret_key: test-value\nmode: after_failures",
	"saml":         "idp: {enabled: true}",
	"telemetry":    "otlp: {endpoint: 'https://otel.example.com'}\ntraces: {enabled: true}",
	"sendgrid":     "api_key: test-value\nfrom: a@example.com",
	"twilio_email": "api_key_sid: SK" + strings.Repeat("0", 32) + "\napi_key_secret: test-value\nfrom: 'Gatehouse <a@example.com>'",
	"scim":         "clients: [{id: idp, token_hash: 'sha256:" + strings.Repeat("0", 64) + "'}]",
	"passwords":    "breach_check: {enabled: true}",
	"admin":        "console: {access: {emails: [admin@example.com]}, impersonation: {access: {emails: [admin@example.com]}}}",
}

// Each min and max the catalogue gives is a limit the loader enforces, and Explain names
// it: a value past it doesn't load, and the problem is too_small or too_large at the field.
func TestLimitsMatchLoader(t *testing.T) {
	for path, d := range Catalog() {
		if strings.Contains(path, "[]") || strings.Contains(path, "*") || (d.Min == "" && d.Max == "") {
			continue
		}
		keys := strings.Split(path, ".")
		f, ok := fieldAt(Schema(nil), keys)
		if !ok {
			t.Fatalf("%s: not in the schema", path)
		}
		for _, lim := range []struct{ code, value string }{{ProblemTooSmall, d.Min}, {ProblemTooLarge, d.Max}} {
			if lim.value == "" {
				continue
			}
			past, ok := beyond(f.Kind, lim.value, lim.code == ProblemTooLarge)
			if !ok {
				continue
			}
			doc := map[string]any{}
			if e := enablers[keys[0]]; e != "" {
				inner := map[string]any{}
				if err := yaml.Unmarshal([]byte(e), &inner); err != nil {
					t.Fatalf("enabler %s: %v", keys[0], err)
				}
				doc[keys[0]] = inner
			}
			setIn(doc, keys, past)
			b, err := yaml.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			got := explainOne(t, string(b))
			if len(got) == 0 {
				t.Errorf("%s: %s loads, past its limit %s", path, past, lim.value)
				continue
			}
			if !slices.ContainsFunc(got, func(p Problem) bool { return p.Field == path && p.Code == lim.code && p.Limit == lim.value }) {
				t.Errorf("%s = %s: problems %+v, want %s %s", path, past, got, lim.code, lim.value)
			}
		}
	}
}

// setIn sets the value at keys in nested mappings, making them as needed.
func setIn(m map[string]any, keys []string, v string) {
	for _, k := range keys[:len(keys)-1] {
		next, ok := m[k].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[k] = next
		}
		m = next
	}
	var n any = v
	if i, err := strconv.ParseInt(v, 10, 64); err == nil {
		n = i
	} else if f, err := strconv.ParseFloat(v, 64); err == nil {
		n = f
	}
	m[keys[len(keys)-1]] = n
}

// beyond is a value just past a limit (none when that would be 0, which means the
// default).
func beyond(kind, limit string, above bool) (string, bool) {
	switch kind {
	case KindInt:
		n, err := strconv.ParseInt(limit, 10, 64)
		if err != nil {
			return "", false
		}
		if above {
			return strconv.FormatInt(n+1, 10), true
		}
		if n-1 == 0 {
			return "", false
		}
		return strconv.FormatInt(n-1, 10), true
	case KindFloat:
		n, err := strconv.ParseFloat(limit, 64)
		if err != nil {
			return "", false
		}
		if above {
			return strconv.FormatFloat(n+0.1, 'g', -1, 64), true
		}
		return strconv.FormatFloat(n-0.1, 'g', -1, 64), true
	case KindDuration:
		d, err := time.ParseDuration(limit)
		if err != nil {
			return "", false
		}
		if above {
			return (d + time.Second).String(), true
		}
		if d <= time.Second {
			return "", false // nothing a duration can be below it but 0, which means the default
		}
		return (d - time.Second).String(), true
	}
	return "", false
}
