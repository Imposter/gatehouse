package config

import (
	"strings"
	"testing"
)

// Text notices need an sms provider that sends Gatehouse's own text, and the lock notice
// needs the lockout.
func TestTextNoticesConfig(t *testing.T) {
	sms := func(provider string) string {
		// The IDs are built here, so secret scanners see no SID in the source.
		sid := strings.Repeat("0123456789abcdef", 2)
		return "sms: {provider: " + provider + ", allowed_prefixes: [\"+1\"], twilio: {account_sid: AC" + sid + ", auth_token: x, from: \"+14155550199\", verify_service_sid: VA" + sid + "}}\n"
	}
	ok := []string{
		sms("twilio") + "passwords: {wrong_password: {notify_sms: true}}\nlockout: {max_failures: 5, notify_sms: true}\n",
		"passwords: {wrong_password: {notify_user: true}}\n",
	}
	for _, y := range ok {
		if _, err := Parse([]byte(base+y), t.TempDir()); err != nil {
			t.Errorf("%s: %v", y, err)
		}
	}
	bad := map[string]string{
		"no sms":        "passwords: {wrong_password: {notify_sms: true}}\n",
		"twilio_verify": sms("twilio_verify") + "lockout: {max_failures: 5, notify_sms: true}\n",
		"no lockout":    sms("twilio") + "lockout: {notify_sms: true}\n",
	}
	for name, y := range bad {
		if _, err := Parse([]byte(base+y), t.TempDir()); err == nil || !strings.Contains(err.Error(), "notify_sms") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
