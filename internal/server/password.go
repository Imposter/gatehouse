package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2id with OWASP's recommended parameters (19 MiB, 2 passes). At most four hashes run
// at once, so a burst of logins can't exhaust memory.
const (
	argonMemory  = 19 * 1024
	argonTime    = 2
	argonThreads = 1
	argonKeyLen  = 32
)

var hashSlots = make(chan struct{}, 4)

func hashPassword(pw string) string {
	hashSlots <- struct{}{}
	defer func() { <-hashSlots }()
	salt := make([]byte, 16)
	rand.Read(salt)
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

// dummyHash is checked against when an account doesn't exist, so a wrong email takes as
// long as a wrong password.
var dummyHash = hashPassword("gatehouse-timing-equaliser")

func checkPassword(encoded, pw string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m > 256*1024 || t > 10 || p == 0 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	hashSlots <- struct{}{}
	defer func() { <-hashSlots }()
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

var errWeakPassword = errors.New("weak_password")

// checkPasswordPolicy follows NIST 800-63B: a minimum length, a generous maximum, no
// composition rules, and not the account's own email.
func (s *Server) checkPasswordPolicy(pw, email string) error {
	n := utf8.RuneCountInString(pw)
	if n < s.cfg.Local.PasswordMinLength || len(pw) > 512 {
		return errWeakPassword
	}
	lower := strings.ToLower(pw)
	if email != "" && (lower == strings.ToLower(email) || lower == strings.ToLower(strings.Split(email, "@")[0])) {
		return errWeakPassword
	}
	if strings.Count(pw, pw[:1]) == len(pw) { // "aaaaaaaaaaaa"
		return errWeakPassword
	}
	for _, common := range commonPasswords {
		if lower == common {
			return errWeakPassword
		}
	}
	return nil
}

var commonPasswords = []string{
	"password", "password1", "password123", "1234567890", "12345678910", "qwertyuiop", "1q2w3e4r5t",
	"iloveyou123", "letmein123", "administrator", "welcome123", "qwerty12345", "passw0rd123", "123456789a",
	"abcdefghij", "0987654321", "1111111111", "football123", "baseball123", "monkey12345", "dragon12345",
	"sunshine123", "princess123", "trustno1234", "changeme123", "gatehouse123",
}
