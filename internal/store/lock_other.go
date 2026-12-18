//go:build !unix

package store

// lockFile is a no-op where flock is unavailable (Gatehouse supports Linux and macOS).
func lockFile(string) (func(), error) { return func() {}, nil }
