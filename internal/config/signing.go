package config

import (
	"fmt"
	"path/filepath"
	"slices"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Imposter/gatehouse/internal/keys"
)

// Signing chooses the JWT signing algorithms. Each enabled algorithm gets its own key in
// keys_dir (generated on first start). Only asymmetric algorithms exist: RS256/384/512,
// PS256/384/512, ES256/384/512 and EdDSA (Ed25519).
type Signing struct {
	// Algorithms enabled (published in discovery and JWKS). Default: all of them.
	Algorithms []string `yaml:"algorithms"`
	// Default is used unless a client or resource sets signing_alg. Default ES256.
	Default string `yaml:"default"`
	KeysDir string `yaml:"keys_dir"` // default <data_dir>/keys
	// PreviousKeys are retired key files ("path" or "ALG:path") whose public keys stay in
	// the JWKS after a rotation, so tokens they signed keep verifying until they expire.
	PreviousKeys []string `yaml:"previous_keys"`

	algs     []jose.SignatureAlgorithm
	previous []keys.Previous
}

func (s *Signing) Algs() []jose.SignatureAlgorithm { return s.algs }
func (s *Signing) Previous() []keys.Previous       { return s.previous }
func (s *Signing) DefaultAlg() jose.SignatureAlgorithm {
	return jose.SignatureAlgorithm(s.Default)
}

func (c *Config) finishSigning(baseDir string) error {
	s := &c.Signing
	if s.Algorithms == nil {
		s.algs = slices.Clone(keys.Supported)
	} else {
		for _, name := range s.Algorithms {
			a, err := keys.ParseAlg(name)
			if err != nil {
				return fmt.Errorf("signing.algorithms: %w", err)
			}
			if !slices.Contains(s.algs, a) {
				s.algs = append(s.algs, a)
			}
		}
		if len(s.algs) == 0 {
			return fmt.Errorf("signing.algorithms: enable at least one")
		}
	}
	def(&s.Default, "ES256")
	a, err := keys.ParseAlg(s.Default)
	if err != nil {
		return fmt.Errorf("signing.default: %w", err)
	}
	s.Default = string(a)
	if !slices.Contains(s.algs, a) {
		return fmt.Errorf("signing.default %s is not in signing.algorithms", a)
	}
	// The default realm keeps its keys where a configuration without realms always has;
	// every other realm has a directory of its own.
	if c.realmID == "" || c.realmID == DefaultRealm {
		def(&s.KeysDir, filepath.Join(c.DataDir, "keys"))
	} else {
		def(&s.KeysDir, filepath.Join(c.DataDir, "realms", c.realmID, "keys"))
	}
	if !filepath.IsAbs(s.KeysDir) {
		s.KeysDir = filepath.Join(baseDir, s.KeysDir)
	}
	for _, raw := range s.PreviousKeys {
		p, err := keys.ParsePrevious(raw)
		if err != nil {
			return fmt.Errorf("signing.previous_keys: %w", err)
		}
		if !filepath.IsAbs(p.Path) {
			p.Path = filepath.Join(baseDir, p.Path)
		}
		s.previous = append(s.previous, p)
	}
	check := func(where, name string) error {
		if name == "" {
			return nil
		}
		a, err := keys.ParseAlg(name)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if !slices.Contains(s.algs, a) {
			return fmt.Errorf("%s: %s is not in signing.algorithms", where, a)
		}
		return nil
	}
	for _, cl := range c.Clients {
		if err := check("client "+cl.ID+" signing_alg", cl.SigningAlg); err != nil {
			return err
		}
		if cl.SigningAlg != "" {
			a, _ := keys.ParseAlg(cl.SigningAlg)
			cl.SigningAlg = string(a)
		}
	}
	for _, r := range c.Resources {
		if err := check("resource "+r.URL+" signing_alg", r.SigningAlg); err != nil {
			return err
		}
		if r.SigningAlg != "" {
			a, _ := keys.ParseAlg(r.SigningAlg)
			r.SigningAlg = string(a)
		}
	}
	return nil
}
