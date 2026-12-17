package server

import (
	"net/http"

	"github.com/Imposter/gatehouse/internal/store"
)

func (s *Server) smsSecondFactor(u *store.User) bool { return false }

func (s *Server) sendSMSCode(w http.ResponseWriter, r *http.Request, key string, u *store.User, phone, msg string) string {
	return ""
}

func userPhone(u *store.User) string { return "" }
