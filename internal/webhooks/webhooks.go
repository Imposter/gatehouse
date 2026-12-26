// Package webhooks turns audit events into Standard Webhooks (https://www.standardwebhooks.com)
// messages: which audit event is which event type, what each message holds, and how it is
// signed. Delivery is the server's (internal/server/webhooks.go); queueing is the store's.
package webhooks

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// eventTypes maps audit events to webhook event types. An audit event not listed here (a
// token issued, a notification delivered) is sent to no webhook.
var eventTypes = map[string]string{
	"signup":       "user.created",
	"user_invited": "user.created",
	"user_created": "user.created",

	"profile_updated":      "user.updated",
	"user_updated":         "user.updated",
	"attributes_changed":   "user.updated",
	"account_deleted":      "user.deleted",
	"user_disabled":        "user.disabled",
	"user_enabled":         "user.enabled",
	"account_locked":       "user.locked",
	"account_locked_out":   "user.locked",
	"account_unlocked":     "user.unlocked",
	"second_factor_locked": "user.locked",
	"required_actions_set": "user.required_actions_set",
	"terms_accepted":       "user.terms_accepted",

	"login":        "login.succeeded",
	"login_failed": "login.failed",
	"login_denied": "login.denied",
	"step_up":      "login.stepped_up",

	"logout":           "session.ended",
	"session_revoked":  "session.ended",
	"sessions_revoked": "session.ended",

	"grant_created":  "grant.created",
	"grant_revoked":  "grant.revoked",
	"grants_revoked": "grant.revoked",
	"consent_denied": "consent.denied",

	"token_revoked":              "token.revoked",
	"refresh_reuse_detected":     "token.reuse_detected",
	"code_reuse_detected":        "token.reuse_detected",
	"device_code_reuse_detected": "token.reuse_detected",
	"ciba_reuse_detected":        "token.reuse_detected",

	"password_changed":         "password.changed",
	"password_set":             "password.changed",
	"password_removed":         "password.removed",
	"password_reset_requested": "password.reset_requested",

	"mfa_added":              "mfa.enrolled",
	"mfa_removed":            "mfa.removed",
	"mfa_reset":              "mfa.removed",
	"recovery_codes_created": "mfa.recovery_codes_created",
	"recovery_code_used":     "mfa.recovery_code_used",
	"passkey_added":          "passkey.added",
	"passkey_removed":        "passkey.removed",

	"identity_linked":   "identity.linked",
	"identity_unlinked": "identity.unlinked",
	"email_verified":    "email.verified",
	"email_changed":     "email.changed",
	"phone_verified":    "phone.verified",
	"phone_removed":     "phone.removed",

	"role_assigned":   "role.assigned",
	"role_unassigned": "role.unassigned",

	"group_created":        "group.created",
	"group_updated":        "group.updated",
	"group_deleted":        "group.deleted",
	"group_member_added":   "group.member_added",
	"group_member_removed": "group.member_removed",

	"org_created":             "org.created",
	"org_updated":             "org.updated",
	"org_deleted":             "org.deleted",
	"org_member_set":          "org.member_added",
	"org_member_removed":      "org.member_removed",
	"org_invited":             "org.invitation_created",
	"org_invitation_accepted": "org.invitation_accepted",
	"org_invitation_declined": "org.invitation_declined",
	"org_invitation_revoked":  "org.invitation_revoked",

	"client_registered": "client.registered",

	// Runtime-managed configuration.
	"client_created":          "client.created",
	"client_updated":          "client.updated",
	"client_deleted":          "client.deleted",
	"client_secret_rotated":   "client.secret_rotated",
	"resource_created":        "resource.created",
	"resource_updated":        "resource.updated",
	"resource_deleted":        "resource.deleted",
	"resource_secret_rotated": "resource.secret_rotated",
	"settings_changed":        "config.settings_changed",
	"role_created":            "role.created",
	"role_updated":            "role.updated",
	"role_deleted":            "role.deleted",

	"impersonation_started":      "impersonation.started",
	"impersonation_ended":        "impersonation.ended",
	"impersonation_token_issued": "impersonation.token_issued",

	"device_approved": "device.approved",
	"device_denied":   "device.denied",
	"ciba_approved":   "ciba.approved",
	"ciba_denied":     "ciba.denied",

	"directory_synced":      "directory.synced",
	"directory_sync_failed": "directory.sync_failed",

	"many_failed_logins": "security.many_failed_logins",
	"captcha_failed":     "security.captcha_failed",
	"scim_auth_failed":   "security.scim_auth_failed",
	// A SAML message refused: an authentication or logout request from a service
	// provider, or a response from a SAML upstream.
	"saml_request_rejected":  "security.saml_rejected",
	"saml_response_rejected": "security.saml_rejected",
}

// notSent are the audit events deliberately sent to no webhook: token issuance and refusals
// (high volume; metrics count them), Gatehouse's own deliveries (mail, text messages,
// notifications), requests whose outcome is its own event, and sign-in requests refused
// before anyone signs in (anyone can make those up).
var notSent = []string{
	"code_issued", "client_token_issued", "device_code_issued", "token_refreshed", "token_exchanged",
	"refresh_denied", "token_exchange_denied", "ciba_requested",
	"mail_failed", "mail_dropped", "sms_sent", "sms_failed", "sms_dropped",
	"mail_test_sent", "mail_test_failed", "sms_test_sent", "sms_test_failed",
	"backchannel_logout_delivered", "backchannel_logout_failed", "ciba_ping_delivered", "ciba_ping_failed",
	"email_code_sent", "email_change_requested", "login_continued_in_browser", "password_reset_link",
	"upstream_token_revoked", "upstream_token_revoke_failed",
	"saml_assertion_issued", "wrong_password_notified", "sign_in_refused", "app_attested", "app_attestation_failed",
}

// AuditEvents are the names of every audit event Gatehouse writes (those sent to webhooks
// and those that aren't), sorted.
func AuditEvents() []string {
	out := make([]string, 0, len(eventTypes)+len(notSent))
	for ev := range eventTypes {
		out = append(out, ev)
	}
	out = append(out, notSent...)
	slices.Sort(out)
	return slices.Compact(out)
}

// EventType is the webhook event type of an audit event, or "".
func EventType(auditEvent string) string { return eventTypes[auditEvent] }

// TestEvent is the event type of a test message.
const TestEvent = "webhook.test"

// Envelope is a message's body (Standard Webhooks' payload structure): the event type, when
// it happened, and its data.
type Envelope struct {
	Type      string `json:"type"`
	Timestamp string `json:"timestamp"` // RFC 3339, UTC
	Data      Data   `json:"data"`
}

// Data is what an event is about. IDs are Gatehouse's (the user's sub); IP and User are
// personal data, sent only to webhooks with include_pii.
type Data struct {
	// ID is the event's own ID (the same for every webhook it is sent to).
	ID         string `json:"id"`
	Realm      string `json:"realm"`
	AuditEvent string `json:"audit_event"`
	UserID     string `json:"user_id,omitempty"`
	ClientID   string `json:"client_id,omitempty"`
	GrantID    string `json:"grant_id,omitempty"`
	Resource   string `json:"resource,omitempty"`
	// Detail is the audit event's own particulars, as the audit log records them: each
	// event has its own (who did it, how, why), so they stay free-form here too.
	Detail map[string]any `json:"detail,omitempty"`
	IP     string         `json:"ip,omitempty"`
	User   *User          `json:"user,omitempty"`
}

// User is the user an event is about, for webhooks with include_pii (when they still exist).
type User struct {
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name,omitempty"`
	Upstream      string `json:"upstream,omitempty"`
	Disabled      bool   `json:"disabled"`
}

// Router routes a realm's audit events to its webhooks (a store.EventRouter).
type Router struct {
	realm string
	hooks []*config.Webhook
}

// NewRouter routes to the realm's configured webhooks; nil if it has none.
func NewRouter(cfg *config.Config) *Router {
	if len(cfg.Webhooks) == 0 {
		return nil
	}
	return &Router{realm: cfg.RealmID(), hooks: cfg.Webhooks}
}

// Route implements store.EventRouter.
func (r *Router) Route(ctx context.Context, st *store.Store, e *store.AuditEvent) []*store.WebhookMessage {
	typ := EventType(e.Event)
	if typ == "" {
		return nil
	}
	var want []*config.Webhook
	pii := false
	for _, h := range r.hooks {
		if h.Wants(typ) {
			want = append(want, h)
			pii = pii || h.IncludePII
		}
	}
	if len(want) == 0 {
		return nil
	}
	ts := e.TS
	if ts == 0 {
		ts = time.Now().Unix()
	}
	env := Envelope{Type: typ, Timestamp: time.Unix(ts, 0).UTC().Format(time.RFC3339), Data: Data{
		ID: "evt_" + store.NewID(), Realm: r.realm, AuditEvent: e.Event, UserID: e.UserID, ClientID: e.ClientID,
		GrantID: e.GrantID, Resource: e.Resource, Detail: e.Detail,
	}}
	plain, _ := json.Marshal(env)
	var withPII []byte
	if pii {
		env.Data.IP = e.IP
		if e.UserID != "" {
			if u, err := st.User(ctx, e.UserID); err == nil {
				env.Data.User = &User{Email: u.Email, EmailVerified: u.EmailVerified, Name: u.Name, Upstream: u.Upstream, Disabled: u.Disabled}
			}
		}
		withPII, _ = json.Marshal(env)
	}
	out := make([]*store.WebhookMessage, 0, len(want))
	for _, h := range want {
		body := plain
		if h.IncludePII {
			body = withPII
		}
		out = append(out, &store.WebhookMessage{WebhookID: h.ID, MsgID: "msg_" + store.NewID(), EventType: typ, Payload: body, RetryFor: h.RetryFor.D()})
	}
	return out
}

// TestMessage is a webhook.test message for h.
func TestMessage(realm string, h *config.Webhook) *store.WebhookMessage {
	env := Envelope{Type: TestEvent, Timestamp: time.Now().UTC().Format(time.RFC3339), Data: Data{
		ID: "evt_" + store.NewID(), Realm: realm, AuditEvent: "webhook_test",
	}}
	body, _ := json.Marshal(env)
	return &store.WebhookMessage{WebhookID: h.ID, MsgID: "msg_" + store.NewID(), EventType: TestEvent, Payload: body, RetryFor: h.RetryFor.D()}
}

// ---- signatures (Standard Webhooks) --------------------------------------------------------

// Headers of a signed message.
const (
	HeaderID        = "webhook-id"
	HeaderTimestamp = "webhook-timestamp"
	HeaderSignature = "webhook-signature"
)

// Sign returns the webhook-signature value for a message: "v1," and the base64 of the
// HMAC-SHA256 of "<msgID>.<timestamp>.<body>", for each key, separated by spaces.
func Sign(keys [][]byte, msgID string, ts int64, body []byte) string {
	sigs := make([]string, 0, len(keys))
	for _, k := range keys {
		sigs = append(sigs, "v1,"+base64.StdEncoding.EncodeToString(mac(k, msgID, ts, body)))
	}
	return strings.Join(sigs, " ")
}

func mac(key []byte, msgID string, ts int64, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msgID + "." + strconv.FormatInt(ts, 10) + "."))
	m.Write(body)
	return m.Sum(nil)
}

// Tolerance is how far a message's timestamp may be from the receiver's clock.
const Tolerance = 5 * time.Minute

// ErrSignature is a message that doesn't verify.
var ErrSignature = errors.New("webhook signature does not verify")

// Verify checks a received message as a receiver would: its timestamp is within Tolerance
// of now and one of its v1 signatures is key's. (Gatehouse's tests, and the reference for
// receivers written in Go.)
func Verify(key []byte, msgID, timestamp, signature string, body []byte, now time.Time) error {
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return ErrSignature
	}
	if d := now.Sub(time.Unix(ts, 0)); d > Tolerance || d < -Tolerance {
		return ErrSignature
	}
	want := mac(key, msgID, ts, body)
	for _, sig := range strings.Fields(signature) {
		v, b64, ok := strings.Cut(sig, ",")
		if !ok || v != "v1" {
			continue
		}
		got, err := base64.StdEncoding.DecodeString(b64)
		if err == nil && subtle.ConstantTimeCompare(got, want) == 1 {
			return nil
		}
	}
	return ErrSignature
}
