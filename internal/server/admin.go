package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Imposter/gatehouse/internal/store"
)

// The admin API: a bearer token whose SHA-256 is in the config (admin.token_hash).

func (s *Server) requireAdmin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !s.cfg.Admin.Check(token) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="gatehouse-admin"`)
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "unauthorized"})
			return
		}
		h(w, r)
	}
}

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.Users(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if users == nil {
		users = []*store.User{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) adminSetDisabled(disabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		err := s.store.SetUserDisabled(r.Context(), id, disabled)
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
		event := "user_enabled"
		if disabled {
			event = "user_disabled"
		}
		s.audit(r, store.AuditEvent{Event: event, UserID: id, Detail: map[string]any{"by": "admin"}})
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) adminGrants(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	grants, err := s.store.Grants(r.Context(), store.GrantFilter{UserID: q.Get("user_id"), ClientID: q.Get("client_id"), All: q.Get("all") == "true"})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if grants == nil {
		grants = []*store.Grant{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": grants})
}

func (s *Server) adminRevokeGrant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	changed, err := s.store.RevokeGrant(r.Context(), id, "", "revoked_by_admin")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if !changed {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	s.audit(r, store.AuditEvent{Event: "grant_revoked", GrantID: id, Detail: map[string]any{"by": "admin"}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	events, err := s.store.AuditEvents(r.Context(), r.URL.Query().Get("event"), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if events == nil {
		events = []*store.AuditEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) adminClients(w http.ResponseWriter, r *http.Request) {
	type out struct {
		ID           string   `json:"client_id"`
		Name         string   `json:"name"`
		Public       bool     `json:"public"`
		RedirectURIs []string `json:"redirect_uris"`
		FirstParty   bool     `json:"first_party"`
	}
	list := []out{}
	for _, c := range s.cfg.Clients {
		list = append(list, out{c.ID, c.Name, c.Public(), c.RedirectURIs, c.FirstParty})
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": list})
}
