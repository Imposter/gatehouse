package i18n

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"strings"
	"sync"

	"github.com/Imposter/gatehouse/ui"
)

// The config field catalogs (ui/locales/config): the words for each field of the config
// file, which only the admin console shows, kept apart from the pages' catalogs so the
// sign-in pages don't load them. en.json is made from the config types' comments (go
// generate ./internal/config). Each other locale's file holds, for each key, its Text and
// the English Source it translates: when the English changes, the translation is stale
// and the English is shown until it is translated again.

// Translation is one entry of a config field catalog other than English's.
type Translation struct {
	Text   string `json:"text"`
	Source string `json:"source"`
}

// ConfigCatalog is one locale's config field catalog, as read.
type ConfigCatalog struct {
	Tag string
	// English is the source's text by key (only for the source's own catalog).
	English map[string]string
	// Translated are the entries by key (other locales).
	Translated map[string]Translation
}

var (
	configOnce sync.Once
	configCats map[string]*ConfigCatalog
	configErr  error
)

func loadConfigCatalogs() {
	configCats = map[string]*ConfigCatalog{}
	configErr = fs.WalkDir(ui.ConfigLocales(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(name, ".json") {
			return err
		}
		tag := strings.TrimSuffix(name, ".json")
		if c, err := Canonical(tag); err != nil || c != tag {
			return fmt.Errorf("i18n: config/%s: name the file after the locale's canonical tag", name)
		}
		b, err := fs.ReadFile(ui.ConfigLocales(), name)
		if err != nil {
			return err
		}
		c := &ConfigCatalog{Tag: tag}
		if tag == Source {
			err = json.Unmarshal(b, &c.English)
		} else {
			err = json.Unmarshal(b, &c.Translated)
		}
		if err != nil {
			return fmt.Errorf("i18n: config/%s: %w", name, err)
		}
		configCats[tag] = c
		return nil
	})
	if configErr == nil && configCats[Source] == nil {
		configErr = fmt.Errorf("i18n: no config/%s.json", Source)
	}
}

// ConfigCatalogs are the config field catalogs, by tag.
func ConfigCatalogs() (map[string]*ConfigCatalog, error) {
	configOnce.Do(loadConfigCatalogs)
	return configCats, configErr
}

// ConfigWords are the config field words in tag's language, by key: its translation where
// it is up to date, the English otherwise.
func ConfigWords(tag string) map[string]string {
	cats, err := ConfigCatalogs()
	if err != nil {
		return map[string]string{}
	}
	en := cats[Source].English
	out := maps.Clone(en)
	if c := cats[tag]; c != nil && tag != Source {
		for k, src := range en {
			if t, ok := c.Translated[k]; ok && t.Source == src && t.Text != "" {
				out[k] = t.Text
			}
		}
	}
	return out
}
