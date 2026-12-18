package config

import (
	"os"
	"path/filepath"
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
