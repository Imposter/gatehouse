package mail

import "strings"

// ValidAddress reports whether e looks like an address mail can be sent to.
func ValidAddress(e string) bool {
	at := strings.LastIndexByte(e, '@')
	return at > 0 && at < len(e)-3 && strings.Contains(e[at:], ".") && len(e) <= 254 && !strings.ContainsAny(e, " \t\r\n<>,;\"")
}
