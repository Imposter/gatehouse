package edit

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Imposter/gatehouse/internal/config"
)

// SecretsDir is where SetSecret puts new secret files, relative to the config file.
const SecretsDir = "secrets"

var slugRe = regexp.MustCompile(`[^a-z0-9_]+`)

// SetSecret stores secret in a new file under secrets/ and points key_file at it (the
// last step of path is the key, as in sendgrid.api_key), replacing key or an older
// key_file. The file is written by Save, with mode 0600. It refuses a key whose value is
// a ${NAME} reference.
func (d *Doc) SetSecret(path, secret string) error {
	steps, err := parsePath(path)
	if err != nil {
		return err
	}
	last := steps[len(steps)-1]
	if last.list {
		return fmt.Errorf("%s: a secret is a mapping key", path)
	}
	if secret == "" || strings.ContainsAny(secret, "\r\n") {
		return fmt.Errorf("%s: a secret is one line, not empty", path)
	}
	fileSteps := append(slices.Clone(steps[:len(steps)-1]), step{key: last.key + "_file"})
	for _, s := range [][]step{steps, fileSteps} {
		if n, _, _, err := d.find(s, false); err == nil && hasEnvRef(n) {
			return fmt.Errorf("%s: %w", pathString(s), ErrFromEnvironment)
		} else if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	var b [4]byte
	rand.Read(b[:])
	name := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(pathString(steps)), "-"), "-")
	rel := SecretsDir + "/" + name + "-" + hex.EncodeToString(b[:])
	if d.Has(path) {
		if err := d.Delete(path); err != nil {
			return err
		}
	}
	if d.Has(pathString(fileSteps)) {
		if err := d.Delete(pathString(fileSteps)); err != nil {
			return err
		}
	}
	if err := d.put(fileSteps, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: rel}); err != nil {
		return err
	}
	d.secrets[rel] = secret
	return nil
}

// InvalidError is a save refused because the edited file doesn't pass Options.Validate.
type InvalidError struct{ Err error }

func (e *InvalidError) Error() string { return "the edited config doesn't load: " + e.Err.Error() }
func (e *InvalidError) Unwrap() error { return e.Err }

// Options are Save's settings.
type Options struct {
	// Validate checks the edited file before it is written; nil: config.Parse, the check
	// `gatehouse check-config` runs. raw is the file as it would be written; dir is its
	// directory, against which relative paths (key_file, the new secrets) are read.
	Validate func(raw []byte, dir string) error
	// Backups is how many earlier versions are kept beside the file
	// (gatehouse.yaml.bak-20261218T120000Z). Default 5; negative keeps none.
	Backups int
	// Now is the clock for backup names (tests).
	Now func() time.Time
}

// Save checks the edited document and replaces the file with it. It refuses (ErrStale) if
// the file changed since it was read, and an invalid document (the check's error), leaving
// the file as it was. New secret files are written first and removed again if the save
// fails. On success, d.Hash is the new file's.
func (d *Doc) Save(opts Options) error {
	if d.path == "" {
		return errors.New("edit: the document was not read from a file")
	}
	if opts.Validate == nil {
		opts.Validate = func(raw []byte, dir string) error { _, err := config.Parse(raw, dir); return err }
	}
	if opts.Backups == 0 {
		opts.Backups = 5
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	dir, base := filepath.Split(d.path)
	if dir == "" {
		dir = "."
	}
	unlock, err := lockFile(filepath.Join(dir, "."+base+".lock"))
	if err != nil {
		return err
	}
	defer unlock()
	current, err := os.ReadFile(d.path)
	if err != nil {
		return err
	}
	if hashOf(current) != d.Hash {
		return ErrStale
	}
	raw, err := d.Bytes()
	if err != nil {
		return err
	}
	var written []string
	ok := false
	defer func() {
		if !ok {
			for _, f := range written {
				os.Remove(f)
			}
		}
	}()
	if len(d.secrets) > 0 {
		if err := os.MkdirAll(filepath.Join(dir, SecretsDir), 0o700); err != nil {
			return err
		}
	}
	for rel, v := range d.secrets {
		f := filepath.Join(dir, filepath.FromSlash(rel))
		if err := writeNew(f, []byte(v+"\n"), 0o600); err != nil {
			return err
		}
		written = append(written, f)
	}
	if err := opts.Validate(raw, dir); err != nil {
		return &InvalidError{err}
	}
	info, err := os.Stat(d.path)
	if err != nil {
		return err
	}
	if opts.Backups > 0 {
		// Named by the time, to the millisecond; a second save in the same millisecond
		// gets the next free name, so no backup replaces another.
		stamp := d.path + ".bak-" + opts.Now().UTC().Format("20060102T150405.000Z")
		bak := stamp
		for n := 1; ; n++ {
			f, err := os.OpenFile(bak, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
			if errors.Is(err, os.ErrExist) && n < 100 {
				bak = fmt.Sprintf("%s-%02d", stamp, n)
				continue
			}
			if err != nil {
				return err
			}
			_, err = f.Write(current)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				os.Remove(bak)
				return err
			}
			break
		}
		pruneBackups(d.path, opts.Backups)
	}
	if err := replace(d.path, raw, info.Mode().Perm()); err != nil {
		return err
	}
	ok = true
	d.Hash, d.secrets = hashOf(raw), map[string]string{}
	return nil
}

// writeNew writes a file that must not exist yet, and syncs it.
func writeNew(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// replace writes b to path atomically: a temporary file beside it, synced, renamed over it.
func replace(path string, b []byte, mode os.FileMode) error {
	dir, base := filepath.Split(path)
	tmp, err := os.CreateTemp(dir, "."+base+".new-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // after a successful rename it is gone already
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if dir == "" {
		dir = "."
	}
	if df, err := os.Open(dir); err == nil { // make the rename itself durable
		df.Sync()
		df.Close()
	}
	return nil
}

// pruneBackups keeps the newest keep backups of path.
func pruneBackups(path string, keep int) {
	old, _ := filepath.Glob(path + ".bak-*")
	slices.Sort(old) // the names sort by time
	for len(old) > keep {
		os.Remove(old[0])
		old = old[1:]
	}
}
