package server

// What the console's People pages need besides the user and organization records: the
// sign-in providers a user can have (the user list's "Signs in with" filter and an
// organization's home upstream).

// adminUpstream is a sign-in provider, as the console names it in a filter.
type adminUpstream struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Kind is "upstream" (OpenID Connect, OAuth 2.0 or SAML) or "ldap" (a directory).
	Kind string `json:"kind"`
}

// adminUpstreams lists the realm's configured providers and directories, in the
// configuration's order. Password accounts ("local") are not in it.
func (s *Server) adminUpstreams() []adminUpstream {
	c := s.cfg()
	out := []adminUpstream{}
	for _, up := range c.Upstreams {
		out = append(out, adminUpstream{ID: up.ID, Name: s.signInName(up.ID), Kind: "upstream"})
	}
	for _, l := range c.LDAP {
		out = append(out, adminUpstream{ID: l.ID, Name: s.signInName(l.ID), Kind: "ldap"})
	}
	return out
}
