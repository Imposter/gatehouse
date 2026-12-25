//go:build race

package password

import "time"

// The race detector slows argon2 several times over, so with many parallel tests the four
// hash slots stay busy past the production wait, and unrelated tests get 429. Wait longer
// in these builds.
func init() { hashWait = 30 * time.Second }
