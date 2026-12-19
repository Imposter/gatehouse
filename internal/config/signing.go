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
	// Signing algorithms: The JWT signing algorithms to enable, each with its own key,
	// published in discovery and the JWKS: RS256/384/512, PS256/384/512, ES256/384/512 and
	// EdDSA. Empty means all ten.
	Algorithms []string `yaml:"algorithms" docs:"signing.md"`
	// Default algorithm: The algorithm tokens are signed with unless a client or resource
	// sets signing_alg. It must be one of the enabled algorithms.
	Default string `yaml:"default" default:"ES256" docs:"signing.md#choosing-per-client-or-resource"`
	// Keys directory: Where the signing keys are kept, one per algorithm, generated on first
	// start. Empty means `keys` in data_dir (`realms/<id>/keys` for a realm other than the
	// default one).
	KeysDir string `yaml:"keys_dir" example:"/var/lib/gatehouse/keys" advanced:"true"`
	// Previous keys: Retired key files ("path" or "ALG:path") whose public keys stay in the
	// JWKS after a rotation, so tokens they signed keep verifying until they expire.
	PreviousKeys []string `yaml:"previous_keys" advanced:"true" docs:"signing.md#rotation"`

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
	for _, cl := range c.Clients {
		if err := c.normalizeClientAlg(cl); err != nil {
			return err
		}
	}
	for _, r := range c.Resources {
		if err := c.normalizeResourceAlg(r); err != nil {
			return err
		}
	}
	return nil
}

// checkAlg checks that a signing_alg names an enabled algorithm, and returns its canonical
// name ("" stays "").
func (s *Signing) checkAlg(where, name string) (string, error) {
	if name == "" {
		return "", nil
	}
	a, err := keys.ParseAlg(name)
	if err != nil {
		return "", fmt.Errorf("%s: %w", where, err)
	}
	if !slices.Contains(s.algs, a) {
		return "", fmt.Errorf("%s: %s is not in signing.algorithms", where, a)
	}
	return string(a), nil
}

func (c *Config) normalizeClientAlg(cl *Client) (err error) {
	cl.SigningAlg, err = c.Signing.checkAlg("client "+cl.ID+" signing_alg", cl.SigningAlg)
	return err
}

func (c *Config) normalizeResourceAlg(r *Resource) (err error) {
	r.SigningAlg, err = c.Signing.checkAlg("resource "+r.URL+" signing_alg", r.SigningAlg)
	return err
}
