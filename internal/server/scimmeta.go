package server

import (
	"maps"
	"net/http"
	"slices"

	"github.com/Imposter/gatehouse/internal/config"
)

// SCIM discovery (RFC 7644 §4): what this server supports, and the resources' schemas.

type scimSupported struct {
	Supported bool `json:"supported"`
}

type scimFilterSupport struct {
	Supported  bool `json:"supported"`
	MaxResults int  `json:"maxResults"`
}

type scimBulkSupport struct {
	Supported      bool `json:"supported"`
	MaxOperations  int  `json:"maxOperations"`
	MaxPayloadSize int  `json:"maxPayloadSize"`
}

type scimAuthScheme struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Primary     bool   `json:"primary"`
}

type scimServiceProvider struct {
	Schemas               []string          `json:"schemas"`
	DocumentationURI      string            `json:"documentationUri,omitempty"`
	Patch                 scimSupported     `json:"patch"`
	Bulk                  scimBulkSupport   `json:"bulk"`
	Filter                scimFilterSupport `json:"filter"`
	ChangePassword        scimSupported     `json:"changePassword"`
	Sort                  scimSupported     `json:"sort"`
	ETag                  scimSupported     `json:"etag"`
	AuthenticationSchemes []scimAuthScheme  `json:"authenticationSchemes"`
	Meta                  *scimMeta         `json:"meta,omitempty"`
}

type scimExtension struct {
	Schema   string `json:"schema"`
	Required bool   `json:"required"`
}

type scimResourceTypeBody struct {
	Schemas          []string        `json:"schemas"`
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	Endpoint         string          `json:"endpoint"`
	Description      string          `json:"description"`
	Schema           string          `json:"schema"`
	SchemaExtensions []scimExtension `json:"schemaExtensions,omitempty"`
	Meta             *scimMeta       `json:"meta,omitempty"`
}

// scimAttribute is an attribute definition (RFC 7643 §7).
type scimAttribute struct {
	Name          string          `json:"name"`
	Type          string          `json:"type"`
	MultiValued   bool            `json:"multiValued"`
	Description   string          `json:"description,omitempty"`
	Required      bool            `json:"required"`
	CaseExact     bool            `json:"caseExact"`
	Mutability    string          `json:"mutability"`
	Returned      string          `json:"returned"`
	Uniqueness    string          `json:"uniqueness"`
	SubAttributes []scimAttribute `json:"subAttributes,omitempty"`
}

type scimSchemaBody struct {
	Schemas     []string        `json:"schemas"`
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Attributes  []scimAttribute `json:"attributes"`
	Meta        *scimMeta       `json:"meta,omitempty"`
}

func scimStr(name, desc string, required bool, uniqueness string) scimAttribute {
	if uniqueness == "" {
		uniqueness = "none"
	}
	return scimAttribute{Name: name, Type: "string", Description: desc, Required: required, Mutability: "readWrite", Returned: "default", Uniqueness: uniqueness}
}

func (s *Server) scimSchemaList() []scimSchemaBody {
	readOnly := func(a scimAttribute) scimAttribute { a.Mutability = "readOnly"; return a }
	multi := func(a scimAttribute, subs ...scimAttribute) scimAttribute {
		a.Type, a.MultiValued, a.SubAttributes = "complex", true, subs
		return a
	}
	active := scimAttribute{Name: "active", Type: "boolean", Description: "Whether the account can sign in.", Mutability: "readWrite", Returned: "default", Uniqueness: "none"}
	name := scimStr("name", "The user's name.", false, "")
	name.Type, name.SubAttributes = "complex", []scimAttribute{scimStr("formatted", "", false, ""), scimStr("givenName", "", false, ""), scimStr("familyName", "", false, "")}
	user := []scimAttribute{
		scimStr("userName", "Unique identifier for the user, as the provider knows them.", true, "server"),
		scimStr("externalId", "The provider's identifier for the user.", false, ""),
		name,
		scimStr("displayName", "The name shown for the user.", false, ""),
		active,
		multi(scimStr("emails", "The user's email address; the primary one is kept.", false, ""), scimStr("value", "", false, ""), scimStr("type", "", false, ""),
			scimAttribute{Name: "primary", Type: "boolean", Mutability: "readWrite", Returned: "default", Uniqueness: "none"}),
		readOnly(multi(scimStr("groups", "The SCIM groups the user is in.", false, ""), scimStr("value", "", false, ""), scimStr("display", "", false, ""))),
	}
	var enterprise []scimAttribute
	paths := slices.Sorted(maps.Values(s.cfg().SCIM.Attributes))
	for _, attr := range slices.Compact(paths) {
		if a, ok := cutEnterprise(attr); ok {
			enterprise = append(enterprise, scimStr(a, "", false, ""))
		} else {
			user = append(user, scimStr(attr, "", false, ""))
		}
	}
	members := multi(scimStr("members", "The group's members: users provisioned here.", false, ""), scimStr("value", "", false, ""), scimStr("display", "", false, ""))
	group := []scimAttribute{scimStr("displayName", "The group's name.", true, "server"), scimStr("externalId", "", false, ""), members}
	out := []scimSchemaBody{
		{ID: scimUserSchema, Name: "User", Description: "User Account", Attributes: user},
		{ID: scimGroupSchema, Name: "Group", Description: "Group", Attributes: group},
	}
	if len(enterprise) > 0 {
		out = append(out, scimSchemaBody{ID: config.SCIMEnterprise, Name: "EnterpriseUser", Description: "Enterprise User", Attributes: enterprise})
	}
	for i := range out {
		out[i].Schemas = []string{scimSchemaSchema}
		out[i].Meta = &scimMeta{ResourceType: "Schema", Location: s.cfg().URL("/scim/v2/Schemas/" + out[i].ID)}
	}
	return out
}

func cutEnterprise(attr string) (string, bool) {
	const p = config.SCIMEnterprise + ":"
	if len(attr) > len(p) && attr[:len(p)] == p {
		return attr[len(p):], true
	}
	return "", false
}

func (s *Server) scimResourceTypeList() []scimResourceTypeBody {
	users := scimResourceTypeBody{ID: "User", Name: "User", Endpoint: "/Users", Description: "User Account", Schema: scimUserSchema}
	for _, sc := range s.scimSchemaList() {
		if sc.ID == config.SCIMEnterprise {
			users.SchemaExtensions = []scimExtension{{Schema: config.SCIMEnterprise}}
		}
	}
	out := []scimResourceTypeBody{users, {ID: "Group", Name: "Group", Endpoint: "/Groups", Description: "Group", Schema: scimGroupSchema}}
	for i := range out {
		out[i].Schemas = []string{scimRTSchema}
		out[i].Meta = &scimMeta{ResourceType: "ResourceType", Location: s.cfg().URL("/scim/v2/ResourceTypes/" + out[i].ID)}
	}
	return out
}

func (s *Server) scimServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	writeSCIM(w, http.StatusOK, scimServiceProvider{
		Schemas: []string{scimSPCSchema},
		Patch:   scimSupported{true},
		Filter:  scimFilterSupport{Supported: true, MaxResults: s.cfg().SCIM.MaxResults},
		AuthenticationSchemes: []scimAuthScheme{{Type: "oauthbearertoken", Name: "Bearer token",
			Description: "A static bearer token configured for the SCIM client.", Primary: true}},
		Meta: &scimMeta{ResourceType: "ServiceProviderConfig", Location: s.cfg().URL("/scim/v2/ServiceProviderConfig")},
	})
}

func (s *Server) scimResourceTypes(w http.ResponseWriter, r *http.Request) {
	all := s.scimResourceTypeList()
	writeSCIM(w, http.StatusOK, page(all, 1, len(all)))
}

func (s *Server) scimResourceType(w http.ResponseWriter, r *http.Request) {
	for _, rt := range s.scimResourceTypeList() {
		if rt.ID == r.PathValue("id") {
			writeSCIM(w, http.StatusOK, rt)
			return
		}
	}
	writeSCIMError(w, http.StatusNotFound, "", "no such resource type")
}

func (s *Server) scimSchemas(w http.ResponseWriter, r *http.Request) {
	all := s.scimSchemaList()
	writeSCIM(w, http.StatusOK, page(all, 1, len(all)))
}

func (s *Server) scimSchema(w http.ResponseWriter, r *http.Request) {
	for _, sc := range s.scimSchemaList() {
		if sc.ID == r.PathValue("id") {
			writeSCIM(w, http.StatusOK, sc)
			return
		}
	}
	writeSCIMError(w, http.StatusNotFound, "", "no such schema")
}

// SCIMClientInfo is a SCIM client, for the admin API: never its token.
type SCIMClientInfo struct {
	ID     string `json:"id"`
	Users  int    `json:"users"`
	Groups int    `json:"groups"`
	// DisabledUsers are its users that are disabled (deprovisioned, with delete: disable).
	DisabledUsers int `json:"disabled_users"`
	// LastActivityAt is when it last created or changed a user or group (unix seconds), or 0.
	LastActivityAt int64 `json:"last_activity_at"`
}

// SCIMInfo is the realm's SCIM provisioning, for the admin API.
type SCIMInfo struct {
	Endpoint       string `json:"endpoint"`
	Delete         string `json:"delete"`
	TrustEmail     bool   `json:"trust_email"`
	LinkUpstream   string `json:"link_upstream,omitempty"`
	LocalPasswords bool   `json:"local_passwords"`
	// Attributes maps Gatehouse attribute names to the SCIM attributes they are set from
	// (the operator's names, so a map).
	Attributes map[string]string `json:"attributes"`
	Clients    []*SCIMClientInfo `json:"clients"`
}

// adminSCIM shows the SCIM clients and how many users and groups each provisioned.
func (s *Server) adminSCIM(w http.ResponseWriter, r *http.Request) {
	cfg := s.cfg()
	if !cfg.SCIMEnabled() {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	users, err := s.store.ProvisionedUsers(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	groups, err := s.store.ProvisionedGroups(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	out := &SCIMInfo{Endpoint: cfg.URL("/scim/v2"), Delete: cfg.SCIM.Delete, TrustEmail: cfg.SCIM.TrustEmail, LinkUpstream: cfg.SCIM.LinkUpstream,
		LocalPasswords: cfg.SCIM.LocalPasswords, Attributes: cfg.SCIM.Attributes, Clients: []*SCIMClientInfo{}}
	if out.Attributes == nil {
		out.Attributes = map[string]string{}
	}
	byID := map[string]*SCIMClientInfo{}
	for _, cl := range cfg.SCIM.Clients {
		c := &SCIMClientInfo{ID: cl.ID}
		byID[cl.ID] = c
		out.Clients = append(out.Clients, c)
	}
	for _, u := range users {
		if c := byID[u.SCIM.ClientID]; c != nil {
			c.Users++
			if u.User.Disabled {
				c.DisabledUsers++
			}
			c.LastActivityAt = max(c.LastActivityAt, u.SCIM.UpdatedAt)
		}
	}
	for _, g := range groups {
		if c := byID[g.SCIM.ClientID]; c != nil {
			c.Groups++
			c.LastActivityAt = max(c.LastActivityAt, g.SCIM.UpdatedAt)
		}
	}
	writeJSON(w, http.StatusOK, out)
}
