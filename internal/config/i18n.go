package config

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Imposter/gatehouse/internal/i18n"
)

// I18n is the languages the UI and the account emails are offered in. Each page picks one:
// the app's ui_locales, then the user's saved choice, then the language picker's cookie,
// then the browser's Accept-Language, then DefaultLocale.
type I18n struct {
	// Default language: The language used when nothing else picks one. Must be one of the
	// offered languages.
	DefaultLocale string `yaml:"default_locale" default:"en" docs:"configuration.md#localization"`
	// Languages: The languages offered, as BCP 47 tags of shipped catalogs: en, de, es, fr,
	// pt-BR, ja, zh-Hans, ar. Empty means every shipped language.
	Locales []string `yaml:"locales" docs:"localization.md#configuration"`
	// Language picker: Shows a language picker on the sign-in pages when more than one
	// language is offered.
	Picker *bool `yaml:"picker" default:"true"`
}

// Offered lists the enabled locales, the default first. Without a finished configuration
// it is the source locale alone.
func (c *I18n) Offered() []string {
	if c.DefaultLocale == "" {
		return []string{i18n.Source}
	}
	out := []string{c.DefaultLocale}
	for _, l := range c.Locales {
		if l != c.DefaultLocale {
			out = append(out, l)
		}
	}
	return out
}

// ShowPicker says whether the sign-in pages show the language picker.
func (c *I18n) ShowPicker() bool {
	return (c.Picker == nil || *c.Picker) && len(c.Offered()) > 1
}

func (c *Config) finishI18n() error {
	if err := i18n.Err(); err != nil {
		return err
	}
	shipped := i18n.Shipped()
	known := func(field, tag string) (string, error) {
		canon, err := i18n.Canonical(tag)
		if err != nil {
			return "", fmt.Errorf("i18n.%s: %w", field, err)
		}
		if !slices.Contains(shipped, canon) {
			return "", fmt.Errorf("i18n.%s: no catalog for %q (shipped: %s)", field, tag, strings.Join(shipped, ", "))
		}
		return canon, nil
	}
	l := &c.I18n
	def(&l.DefaultLocale, i18n.Source)
	canon, err := known("default_locale", l.DefaultLocale)
	if err != nil {
		return err
	}
	l.DefaultLocale = canon
	if len(l.Locales) == 0 {
		l.Locales = shipped
	}
	var locales []string
	for _, t := range l.Locales {
		canon, err := known("locales", t)
		if err != nil {
			return err
		}
		if !slices.Contains(locales, canon) {
			locales = append(locales, canon)
		}
	}
	if !slices.Contains(locales, l.DefaultLocale) {
		return fmt.Errorf("i18n.default_locale %s must be one of i18n.locales", l.DefaultLocale)
	}
	l.Locales = locales
	return nil
}
