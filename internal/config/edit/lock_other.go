//go:build !unix

package edit

// lockFile is a no-op where flock is unavailable (Gatehouse supports Linux and macOS).
func lockFile(string) (func(), error) { return func() {}, nil }
