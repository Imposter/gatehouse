package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSendGridConfig(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "sg"), []byte("SG.from-file\n"), 0o600)
	c, err := Parse([]byte(base+"sendgrid: {api_key_file: sg, from: \"Gatehouse <id@example.com>\"}\nlocal: {signup: domains, signup_domains: [example.com]}\n"), dir)
	if err != nil {
		t.Fatal(err)
	}
	sg := c.SendGrid
	if !c.MailEnabled() || sg.APIKey != "SG.from-file" || sg.Region != "global" || sg.Timeout.D() != 10*time.Second || !c.RequireVerifiedEmail() {
		t.Errorf("sendgrid: %+v", sg)
	}
	for name, raw := range map[string]string{
		"both":       "smtp: {host: smtp.example.com, from: id@example.com}\nsendgrid: {api_key: SG.x, from: id@example.com}\n",
		"no from":    "sendgrid: {api_key: SG.x}\n",
		"region":     "sendgrid: {api_key: SG.x, from: id@example.com, region: us}\n",
		"two keys":   "sendgrid: {api_key: SG.x, api_key_file: sg, from: id@example.com}\n",
		"spaced key": "sendgrid: {api_key: \"SG x\", from: id@example.com}\n",
		"slow":       "sendgrid: {api_key: SG.x, from: id@example.com, timeout: 5m}\n",
	} {
		if _, err := Parse([]byte(base+raw), dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTwilioEmailConfig(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "te"), []byte("from-file\n"), 0o600)
	sid := fakeSID("SK")
	c, err := Parse([]byte(base+"twilio_email: {api_key_sid: "+sid+", api_key_secret_file: te, from: \"Gatehouse <id@example.com>\"}\nlocal: {signup: domains, signup_domains: [example.com]}\n"), dir)
	if err != nil {
		t.Fatal(err)
	}
	te := c.TwilioEmail
	if !c.MailEnabled() || te.APIKeySecret != "from-file" || te.Timeout.D() != 10*time.Second || !c.RequireVerifiedEmail() {
		t.Errorf("twilio_email: %+v", te)
	}
	if _, err := Parse([]byte(base+"twilio_email: {api_key_sid: "+fakeSID("AC")+", api_key_secret: tok, from: \"Gatehouse <id@example.com>\"}\n"), dir); err != nil {
		t.Errorf("account SID: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "tsid"), []byte(sid+"\n"), 0o600)
	if c, err := Parse([]byte(base+"twilio_email: {api_key_sid_file: tsid, api_key_secret_file: te, from: \"Gatehouse <id@example.com>\"}\n"), dir); err != nil || c.TwilioEmail.APIKeySID != sid || !c.MailEnabled() {
		t.Errorf("SID from a file: %v", err)
	}
	ok := "api_key_sid: " + sid + ", api_key_secret: s, "
	for name, raw := range map[string]string{
		"with smtp":     "smtp: {host: smtp.example.com, from: id@example.com}\ntwilio_email: {" + ok + "from: \"G <id@example.com>\"}\n",
		"with sendgrid": "sendgrid: {api_key: SG.x, from: id@example.com}\ntwilio_email: {" + ok + "from: \"G <id@example.com>\"}\n",
		"no sid":        "twilio_email: {api_key_secret: s, from: \"G <id@example.com>\"}\n",
		"bad sid":       "twilio_email: {api_key_sid: " + fakeSID("VA") + ", api_key_secret: s, from: \"G <id@example.com>\"}\n",
		"no secret":     "twilio_email: {api_key_sid: " + sid + ", from: \"G <id@example.com>\"}\n",
		"two secrets":   "twilio_email: {" + ok + "api_key_secret_file: te, from: \"G <id@example.com>\"}\n",
		"two sids":      "twilio_email: {" + ok + "api_key_sid_file: tsid, from: \"G <id@example.com>\"}\n",
		"no from":       "twilio_email: {" + ok + "}\n",
		"no name":       "twilio_email: {" + ok + "from: id@example.com}\n",
		"unicode":       "twilio_email: {" + ok + "from: \"Gâtehouse <id@example.com>\"}\n",
		"slow":          "twilio_email: {" + ok + "from: \"G <id@example.com>\", timeout: 5m}\n",
	} {
		if _, err := Parse([]byte(base+raw), dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// fakeSID is a Twilio SID of the given kind, all zeros (built here, so no SID-shaped
// string is in the source).
func fakeSID(kind string) string { return kind + strings.Repeat("0", 32) }
