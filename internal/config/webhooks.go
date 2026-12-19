package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// WebhookEventTypes are the event types a webhook can subscribe to. Each comes from one or
// more audit events (internal/webhooks maps them); "webhook.test" is only ever sent by
// `gatehouse webhooks test` and the admin API.
var WebhookEventTypes = []string{
	"user.created", "user.updated", "user.deleted", "user.disabled", "user.enabled", "user.locked", "user.unlocked",
	"user.required_actions_set", "user.terms_accepted",
	"login.succeeded", "login.failed", "login.denied", "login.stepped_up",
	"session.ended",
	"grant.created", "grant.revoked", "consent.denied",
	"token.revoked", "token.reuse_detected",
	"password.changed", "password.removed", "password.reset_requested",
	"mfa.enrolled", "mfa.removed", "mfa.recovery_codes_created", "mfa.recovery_code_used",
	"passkey.added", "passkey.removed",
	"identity.linked", "identity.unlinked",
	"email.verified", "email.changed", "phone.verified", "phone.removed",
	"role.assigned", "role.unassigned",
	"group.created", "group.updated", "group.deleted", "group.member_added", "group.member_removed",
	"org.created", "org.updated", "org.deleted", "org.member_added", "org.member_removed",
	"org.invitation_created", "org.invitation_accepted", "org.invitation_declined", "org.invitation_revoked",
	"client.registered", "client.created", "client.updated", "client.deleted", "client.secret_rotated",
	"resource.created", "resource.updated", "resource.deleted", "resource.secret_rotated",
	"role.created", "role.updated", "role.deleted", "config.settings_changed",
	"impersonation.started", "impersonation.ended", "impersonation.token_issued",
	"device.approved", "device.denied", "ciba.approved", "ciba.denied",
	"directory.synced", "directory.sync_failed",
	"security.many_failed_logins", "security.captcha_failed", "security.scim_auth_failed",
	"security.saml_rejected",
	"webhook.test",
}

// Webhook sends the realm's events to an HTTP endpoint, as Standard Webhooks
// (https://www.standardwebhooks.com): a JSON body signed with HMAC-SHA256 in the
// webhook-signature header. The URL is the operator's: it is the only place the events go,
// redirects aren't followed, and each attempt has a timeout.
type Webhook struct {
	// Webhook ID: Names the webhook in the admin API, the CLI and the delivery log: 1 to 63
	// lowercase letters, digits, - and _. Unique in the realm.
	ID string `yaml:"id" example:"crm" docs:"configuration.md#webhooks"`
	// Endpoint URL: Where the events are posted. Must be https (http only to localhost),
	// without credentials or a fragment; redirects aren't followed.
	URL string `yaml:"url" example:"https://hooks.example.com/gatehouse"`
	// Signing secret: The secret deliveries are signed with: "whsec_" and the base64 of 24
	// to 64 random bytes, as `gatehouse webhooks secret` makes. Set it or secret_file.
	Secret string `yaml:"secret" file:"secret_file"`
	// Signing secret file: A file holding the signing secret, instead of secret.
	SecretFile string `yaml:"secret_file" example:"secrets/webhook-crm"`
	// Previous signing secret: The secret being replaced, while receivers move to the new
	// one. Each delivery then carries a signature with both.
	PreviousSecret string `yaml:"previous_secret" file:"previous_secret_file" advanced:"true"`
	// Previous signing secret file: A file holding the previous signing secret, instead of
	// previous_secret.
	PreviousSecretFile string `yaml:"previous_secret_file" advanced:"true"`
	// Events: The event types to send, or "*" for all of them. Required.
	Events []string `yaml:"events" docs:"observability.md#event-types"`
	// Include personal data: Adds the client's IP address and the user's email address,
	// name and account state to each event. Without it, an event names the user only by
	// their Gatehouse ID.
	IncludePII bool `yaml:"include_pii"`
	// Attempt timeout: How long one delivery attempt may take.
	Timeout Duration `yaml:"timeout" default:"10s" min:"1s" max:"30s" advanced:"true"`
	// Retry for: How long a failing delivery is retried, with exponential backoff, before
	// it is given up.
	RetryFor Duration `yaml:"retry_for" default:"24h" min:"1m" max:"168h" advanced:"true"`

	key, previousKey []byte
}

// Keys are the HMAC keys deliveries are signed with: the secret's, then the previous one's.
func (w *Webhook) Keys() [][]byte {
	if w.previousKey != nil {
		return [][]byte{w.key, w.previousKey}
	}
	return [][]byte{w.key}
}

// Wants says whether the webhook subscribes to an event type.
func (w *Webhook) Wants(eventType string) bool {
	return slices.Contains(w.Events, "*") || slices.Contains(w.Events, eventType)
}

// Webhook returns the realm's webhook id, or nil.
func (c *Config) Webhook(id string) *Webhook {
	for _, w := range c.Webhooks {
		if w.ID == id {
			return w
		}
	}
	return nil
}

var webhookIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ParseWebhookSecret decodes a Standard Webhooks secret: "whsec_" and base64.
func ParseWebhookSecret(s string) ([]byte, error) {
	b64, ok := strings.CutPrefix(s, "whsec_")
	if !ok {
		return nil, errors.New(`must start with "whsec_" (see: gatehouse webhooks secret)`)
	}
	key, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New(`must be "whsec_" and base64`)
	}
	if len(key) < 24 || len(key) > 64 {
		return nil, errors.New("must hold 24 to 64 bytes")
	}
	return key, nil
}

func (c *Config) finishWebhooks(baseDir string) error {
	seen := map[string]bool{}
	for i, w := range c.Webhooks {
		if w == nil {
			return fmt.Errorf("webhooks[%d]: empty entry", i)
		}
		if !webhookIDRe.MatchString(w.ID) {
			return fmt.Errorf("webhooks[%d]: id: use 1-63 lowercase letters, digits, - and _, starting with a letter or digit", i)
		}
		if seen[w.ID] {
			return fmt.Errorf("webhooks: duplicate id %q", w.ID)
		}
		seen[w.ID] = true
		where := "webhook " + w.ID
		u, err := url.Parse(w.URL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Fragment != "" {
			return fmt.Errorf("%s: url must be an absolute http(s) URL without credentials or a fragment", where)
		}
		if err := requireHTTPS(w.URL); err != nil {
			return fmt.Errorf("%s: url %w", where, err)
		}
		secret := func(name string, value, file *string, required bool) ([]byte, error) {
			if *value != "" && *file != "" {
				return nil, fmt.Errorf("%s: set %s or %s_file, not both", where, name, name)
			}
			if *file != "" {
				s, err := readSecretFile(baseDir, *file)
				if err != nil {
					return nil, fmt.Errorf("%s: %s_file: %w", where, name, err)
				}
				*value = s
			}
			if *value == "" {
				if required {
					return nil, fmt.Errorf("%s: set secret or secret_file", where)
				}
				return nil, nil
			}
			key, err := ParseWebhookSecret(*value)
			if err != nil {
				return nil, fmt.Errorf("%s: %s %w", where, name, err)
			}
			return key, nil
		}
		if w.key, err = secret("secret", &w.Secret, &w.SecretFile, true); err != nil {
			return err
		}
		if w.previousKey, err = secret("previous_secret", &w.PreviousSecret, &w.PreviousSecretFile, false); err != nil {
			return err
		}
		if len(w.Events) == 0 {
			return fmt.Errorf(`%s: list the events to send (or "*" for all)`, where)
		}
		for _, e := range w.Events {
			if e != "*" && !slices.Contains(WebhookEventTypes, e) {
				return fmt.Errorf("%s: unknown event %q (one of %s, or *)", where, e, strings.Join(WebhookEventTypes, ", "))
			}
		}
		def(&w.Timeout, Duration(10*time.Second))
		if w.Timeout.D() < time.Second || w.Timeout.D() > 30*time.Second {
			return fmt.Errorf("%s: timeout must be between 1s and 30s", where)
		}
		def(&w.RetryFor, Duration(24*time.Hour))
		if w.RetryFor.D() < time.Minute || w.RetryFor.D() > 7*24*time.Hour {
			return fmt.Errorf("%s: retry_for must be between 1m and 168h", where)
		}
	}
	return nil
}
