package server

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/config/edit"
	"github.com/Imposter/gatehouse/internal/i18n"
	"github.com/Imposter/gatehouse/internal/store"
)

// The console's settings: every top-level setting of the realm, what this realm uses (with
// the defaults filled in) and where it comes from, and the config file's own text for it,
// which an admin can change. A change is shown as a diff of the file before it is saved,
// saved the way `gatehouse config` saves (comments and ${ENV} kept, the file must still
// load, a backup), and applied at once, or on the next restart for the settings that need
// one.

// settingView is one top-level setting.
type settingView struct {
	Key string `json:"key"`
	// Scope: "server" (the server's, for every realm), "realm" (only ever a realm's own) or
	// "shared" (set at the top level for every realm, and a realm may set its own).
	Scope string `json:"scope"`
	// Source: where this realm's value comes from: "realm" (the realm's entry in realms),
	// "top" (the top level of the file) or "default".
	Source string `json:"source"`
	// The file's text for it, secrets redacted: in the realm's entry, and at the top level.
	RealmYAML string `json:"realm_yaml,omitempty"`
	TopYAML   string `json:"top_yaml,omitempty"`
	// Effective is what the realm uses, defaults filled in, secrets redacted.
	Effective string `json:"effective"`
	// Restart: a change is applied when the server restarts.
	Restart bool `json:"restart,omitempty"`
	// Locked is why it can't be changed here: "elsewhere" (its own pages: clients,
	// resources, roles), "anchors" (the file shares it through YAML anchors), "realms".
	Locked string `json:"locked,omitempty"`
}

type realmLink struct {
	ID      string `json:"id"`
	Issuer  string `json:"issuer"`
	Console string `json:"console"`
}

type settingsResponse struct {
	Realm string `json:"realm"`
	// Realms are every realm of the server, with their consoles (from the config file).
	Realms []realmLink `json:"realms"`
	// Editable: the server has a config file to change.
	Editable bool `json:"editable"`
	// Multi: the file has a realms list, so a setting can be the realm's or every realm's.
	Multi bool `json:"multi"`
	// Hash is the file as read; a change made against another is refused.
	Hash     string        `json:"hash,omitempty"`
	Settings []settingView `json:"settings"`
	// YAML is the whole effective configuration, as before.
	YAML string `json:"yaml"`
}

// realmLinks are the server's realms with their consoles, from the config file; this realm
// alone without one.
func (s *Server) realmLinks() []realmLink {
	var out []realmLink
	if s.configFile != "" {
		if cfg, err := config.Load(s.configFile); err == nil {
			for _, rc := range cfg.Realms() {
				out = append(out, realmLink{ID: rc.RealmID(), Issuer: rc.Issuer, Console: rc.URL("/admin/")})
			}
		}
	}
	if len(out) == 0 {
		out = []realmLink{{ID: s.Realm(), Issuer: s.base.Issuer, Console: s.base.URL("/admin/")}}
	}
	return out
}

// managedElsewhere are the settings with pages of their own.
var managedElsewhere = []string{"clients", "resources", "roles"}

// envOnly is a value that is just a reference to an environment variable: not a secret
// in itself, and shown as written.
var envOnly = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\}$`)

const redactedValue = "[redacted]"

// isSecretKey is a setting whose value is a secret. A _file is the path of one, and a
// hash isn't one; both are shown. So is a key whose value is never text (a number, a switch,
// a section: password_min_length, scim.local_passwords, passwords), and a public one
// (captcha.site_key).
func isSecretKey(k string) bool {
	return secretKey.MatchString(k) && !strings.HasSuffix(k, "_file") && !nonTextKeys()[k] && !publicKeys[k]
}

// nonTextKeys are the keys of the config types whose values are never text (nor a list of
// text, nor any YAML), wherever they are.
var nonTextKeys = sync.OnceValue(func() map[string]bool {
	kinds := map[string][]string{}
	var walk func(f config.Field)
	walk = func(f config.Field) {
		if f.Name != "" {
			k := f.Kind
			if f.Kind == config.KindList && f.Item != nil {
				k = "list of " + f.Item.Kind
			}
			kinds[f.Name] = append(kinds[f.Name], k)
		}
		for _, c := range f.Fields {
			walk(c)
		}
		if f.Item != nil {
			walk(*f.Item)
		}
		if f.Value != nil {
			walk(*f.Value)
		}
	}
	for _, f := range config.Schema(nil) {
		walk(f)
	}
	out := map[string]bool{}
	for name, ks := range kinds {
		text := slices.ContainsFunc(ks, func(k string) bool {
			return k == config.KindString || k == config.KindAny || k == "list of "+config.KindString || k == "list of "+config.KindAny || k == config.KindMap
		})
		out[name] = !text
	}
	return out
})

// redactFile redacts the config file's own text: secrets, but not ${NAME} references or
// paths to files.
func redactFile(n *yaml.Node) {
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if v.Kind == yaml.ScalarNode && v.Value != "" && isSecretKey(k.Value) && !envOnly.MatchString(v.Value) && !strings.HasPrefix(v.Value, "sha256:") {
				v.Value, v.Tag, v.Style = redactedValue, "!!str", 0
				continue
			}
			if v.Kind == yaml.ScalarNode && strings.Contains(v.Value, "://") {
				v.Value = redactUserinfo(v.Value)
			}
			redactFile(v)
		}
		return
	}
	for _, c := range n.Content {
		redactFile(c)
	}
}

// unflow writes in block style the [flow] and {flow} collections whose plain values the
// encoder would quote there (a URL: [https://x] would read ['https://x']).
func unflow(n *yaml.Node) {
	if (n.Kind == yaml.SequenceNode || n.Kind == yaml.MappingNode) && n.Style&yaml.FlowStyle != 0 && quotedInFlow(n) {
		var block func(*yaml.Node)
		block = func(x *yaml.Node) {
			x.Style &^= yaml.FlowStyle
			for _, c := range x.Content {
				block(c)
			}
		}
		block(n)
		return
	}
	for _, c := range n.Content {
		unflow(c)
	}
}

func quotedInFlow(n *yaml.Node) bool {
	if n.Kind == yaml.ScalarNode {
		return n.Style == 0 && strings.ContainsAny(n.Value, ":#,[]{}")
	}
	for _, c := range n.Content {
		if quotedInFlow(c) {
			return true
		}
	}
	return false
}

func nodeYAML(n *yaml.Node) string {
	var b strings.Builder
	e := yaml.NewEncoder(&b)
	e.SetIndent(2)
	if e.Encode(n) != nil || e.Close() != nil {
		return ""
	}
	return b.String()
}

// copyNode is a deep copy (redaction changes the copy, not the document).
func copyNode(n *yaml.Node) *yaml.Node {
	c := *n
	c.Content = nil
	for _, x := range n.Content {
		c.Content = append(c.Content, copyNode(x))
	}
	return &c
}

// adminSettings answers the settings view.
func (s *Server) adminSettings(w http.ResponseWriter, r *http.Request) {
	out := settingsResponse{Realm: s.Realm(), Settings: []settingView{}}
	// What the realm uses.
	raw, err := yaml.Marshal(s.base)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	var eff yaml.Node
	if err := yaml.Unmarshal(raw, &eff); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	redactNode(&eff)
	out.YAML = nodeYAML(&eff)
	effective := map[string]*yaml.Node{}
	if len(eff.Content) > 0 {
		m := eff.Content[0]
		for i := 0; i+1 < len(m.Content); i += 2 {
			effective[m.Content[i].Value] = m.Content[i+1]
		}
	}
	// The file as written.
	var d *edit.Doc
	if s.configFile != "" {
		if d, err = edit.Open(s.configFile); err != nil {
			s.log.Warn("settings: the config file can't be read", "err", err)
			d = nil
		}
	}
	prefix := ""
	if d != nil {
		out.Editable, out.Hash = true, d.Hash
		prefix = RealmPrefix(d, s.Realm())
		out.Multi = prefix != ""
	}
	out.Realms = s.realmLinks()
	fileText := func(path string) (string, bool, bool) { // text, there, uses anchors
		var n yaml.Node
		if d == nil || d.Get(path, &n) != nil {
			return "", false, false
		}
		c := copyNode(&n)
		redactFile(c)
		unflow(c)
		return nodeYAML(c), true, hasAnchors(&n)
	}
	for _, k := range config.SettingKeys() {
		if k == "realms" {
			continue
		}
		v := settingView{Key: k, Scope: "shared", Source: "default", Restart: slices.Contains(config.RestartKeys, k)}
		switch {
		case config.IsServerKey(k):
			v.Scope = "server"
		case config.IsRealmKey(k):
			v.Scope = "realm"
		}
		if n := effective[k]; n != nil {
			v.Effective = nodeYAML(n)
		}
		var inTop, inRealm, anchors bool
		if v.Scope != "realm" || !out.Multi {
			var a bool
			v.TopYAML, inTop, a = fileText(k)
			anchors = anchors || a
		}
		if out.Multi && v.Scope != "server" {
			var a bool
			v.RealmYAML, inRealm, a = fileText(prefix + k)
			anchors = anchors || a
		}
		switch {
		case inRealm:
			v.Source = "realm"
		case inTop:
			v.Source = "top"
		}
		switch {
		case slices.Contains(managedElsewhere, k):
			v.Locked = "elsewhere"
		case anchors:
			v.Locked = "anchors"
		}
		out.Settings = append(out.Settings, v)
	}
	writeJSON(w, http.StatusOK, out)
}

// settingsSchema is the shape of every top-level setting, from the config types: what the
// console's forms are made from.
type settingsSchema struct {
	Settings []config.Field `json:"settings"`
}

// adminSettingsSchema answers the settings' shapes.
func (s *Server) adminSettingsSchema(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, settingsSchema{Settings: config.Schema(isSecretKey)})
}

// settingsWords are the config fields' words in one language, by key (see
// ui/locales/config).
type settingsWords struct {
	Locale string            `json:"locale"`
	Words  map[string]string `json:"words"` // open-ended: catalog key -> text
}

// adminSettingsWords answers the config fields' words in the language asked for (locale),
// or the page's, matched to the offered languages; English where a translation is missing.
func (s *Server) adminSettingsWords(w http.ResponseWriter, r *http.Request) {
	tag := r.URL.Query().Get("locale")
	if tag == "" {
		tag = r.Header.Get(localeHeader)
	}
	l := s.offeredLocale(tag)
	if l == "" {
		l = s.offeredLocales()[0]
	}
	writeJSON(w, http.StatusOK, settingsWords{Locale: l, Words: i18n.ConfigWords(l)})
}

func hasAnchors(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return true
	}
	for _, c := range n.Content {
		if hasAnchors(c) {
			return true
		}
	}
	return false
}

// settingChange is a change to one setting: its new text in the file, at the top level
// ("top") or in the realm's entry ("realm"), made against the file as read (hash).
type settingChange struct {
	Key  string `json:"key"`
	At   string `json:"at"`
	YAML string `json:"yaml"`
	Hash string `json:"hash"`
}

type settingPreview struct {
	Diff string `json:"diff"`
	// Problem is why the file wouldn't load with the change ("" if it would).
	Problem string `json:"problem,omitempty"`
	// Problems are the same, field by field.
	Problems []config.Problem `json:"problems,omitempty"`
	Restart  bool             `json:"restart,omitempty"`
}

// planSetting makes a change on the file, unsaved: the document, the file before, and the
// diff.
func (s *Server) planSetting(c settingChange) (*edit.Doc, []byte, string, error) {
	if s.configFile == "" {
		return nil, nil, "", refused(http.StatusForbidden, "no_config_file", "the server has no config file to change")
	}
	k := c.Key
	if !slices.Contains(config.SettingKeys(), k) || k == "realms" {
		return nil, nil, "", store.ErrNotFound
	}
	if slices.Contains(managedElsewhere, k) {
		return nil, nil, "", refused(http.StatusConflict, "managed_elsewhere", k+" are changed on their own pages")
	}
	before, err := os.ReadFile(s.configFile)
	if err != nil {
		return nil, nil, "", err
	}
	d, err := edit.Open(s.configFile)
	if err != nil {
		return nil, nil, "", err
	}
	if c.Hash != d.Hash {
		return nil, nil, "", refused(http.StatusConflict, "stale", "the config file changed since it was read: reload the page")
	}
	prefix := RealmPrefix(d, s.Realm())
	path := k
	switch c.At {
	case "top":
		if prefix != "" && config.IsRealmKey(k) {
			return nil, nil, "", refused(http.StatusBadRequest, "invalid_scope", k+" is set in each realm")
		}
	case "realm":
		if prefix == "" {
			return nil, nil, "", refused(http.StatusBadRequest, "invalid_scope", "the config file has no realms list: change the top level")
		}
		if config.IsServerKey(k) {
			return nil, nil, "", refused(http.StatusBadRequest, "invalid_scope", k+" is the server's, for every realm")
		}
		path = prefix + k
	default:
		return nil, nil, "", refused(http.StatusBadRequest, "invalid_scope", `at is "top" or "realm"`)
	}
	src, err := restoreSecrets(d, path, c.YAML)
	if err != nil {
		return nil, nil, "", err
	}
	// A secret may become a reference to the environment: the server reads it there.
	secretRef := func(key, _ string) bool { return isSecretKey(key) }
	if err := d.MergeRefs(path, src, secretRef); err != nil {
		for _, e := range []error{edit.ErrEnvReference, edit.ErrAlias, edit.ErrFromEnvironment, edit.ErrFromFile} {
			if errors.Is(err, e) {
				return nil, nil, "", refused(http.StatusConflict, "config_file", err.Error())
			}
		}
		return nil, nil, "", refused(http.StatusBadRequest, "invalid_yaml", err.Error())
	}
	after, err := d.Bytes()
	if err != nil {
		return nil, nil, "", err
	}
	return d, before, edit.Diff(filepath.Base(s.configFile), redactText(before), redactText(after), 3), nil
}

// redactText is the config file's text with its secrets redacted where they stand (as
// redactFile redacts the document), every other line as it is: for a diff that shows no
// secret, in its context lines either. Text it can't read is left out whole.
func redactText(raw []byte) []byte {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return []byte("[redacted]\n")
	}
	lines := strings.SplitAfter(string(raw), "\n")
	at := func(n *yaml.Node) (int, int, bool) { // the line and byte where a scalar starts
		l, c := n.Line-1, n.Column-1
		if l < 0 || l >= len(lines) || c < 0 || c > len(lines[l]) {
			return 0, 0, false
		}
		return l, c, true
	}
	// put replaces a scalar's text with v: a block scalar's lines, or its text on its line.
	put := func(n *yaml.Node, v string) {
		l, c, ok := at(n)
		if !ok {
			return
		}
		line := lines[l]
		if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
			lines[l] = line[:c] + v + "\n"
			// The block's own lines are those after it, indented more than its key.
			key := len(line) - len(strings.TrimLeft(line, " -"))
			for i := l + 1; i < len(lines); i++ {
				t := strings.TrimRight(lines[i], "\n")
				if strings.TrimSpace(t) != "" && len(t)-len(strings.TrimLeft(t, " ")) <= key {
					break
				}
				lines[i] = ""
			}
			return
		}
		end := len(strings.TrimRight(line, "\n"))
		rest := line[c:end]
		switch {
		case strings.HasPrefix(rest, "'") || strings.HasPrefix(rest, `"`):
			q := rest[0]
			for i := 1; i < len(rest); i++ {
				if q == '"' && rest[i] == '\\' {
					i++
					continue
				}
				if rest[i] == q {
					if q == '\'' && i+1 < len(rest) && rest[i+1] == '\'' {
						i++
						continue
					}
					end = c + i + 1
					break
				}
			}
		case strings.HasPrefix(rest, n.Value):
			end = c + len(n.Value)
		}
		lines[l] = line[:c] + v + line[end:]
	}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				if v.Kind == yaml.ScalarNode && v.Value != "" && isSecretKey(k.Value) && !envOnly.MatchString(v.Value) && !strings.HasPrefix(v.Value, "sha256:") {
					put(v, redactedValue)
					continue
				}
				walk(v)
			}
			return
		}
		if n.Kind == yaml.ScalarNode && strings.Contains(n.Value, "://") {
			if r := redactUserinfo(n.Value); r != n.Value {
				put(n, r)
			}
			return
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	walk(&doc)
	return []byte(strings.Join(lines, ""))
}

// restoreSecrets puts back the values shown as [redacted] (the file's own, at the same
// place), and refuses a secret typed in: the config file is no place for one.
func restoreSecrets(d *edit.Doc, path, src string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		return "", refused(http.StatusBadRequest, "invalid_yaml", err.Error())
	}
	if len(doc.Content) == 0 {
		return "", nil
	}
	var old yaml.Node
	if err := d.Get(path, &old); err != nil {
		old = yaml.Node{}
	}
	var walk func(nn, on *yaml.Node, at string) error
	walk = func(nn, on *yaml.Node, at string) error {
		switch nn.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(nn.Content); i += 2 {
				k, v := nn.Content[i].Value, nn.Content[i+1]
				var ov *yaml.Node
				if on != nil && on.Kind == yaml.MappingNode {
					for j := 0; j+1 < len(on.Content); j += 2 {
						if on.Content[j].Value == k {
							ov = on.Content[j+1]
						}
					}
				}
				if v.Kind == yaml.ScalarNode && isSecretKey(k) {
					switch {
					case v.Value == redactedValue:
						if ov == nil || ov.Kind != yaml.ScalarNode {
							return refused(http.StatusBadRequest, "invalid_yaml", at+"."+k+": "+redactedValue+" stands for the file's value, and the file has none here")
						}
						*v = *ov
					case v.Value == "" || envOnly.MatchString(v.Value) || strings.HasPrefix(v.Value, "sha256:"):
					case ov != nil && ov.Kind == yaml.ScalarNode && ov.Value == v.Value:
					default:
						return refused(http.StatusBadRequest, "secret_value", fmt.Sprintf("%s.%s: a secret isn't typed in here. Put it in a file and set %s_file, or run gatehouse config set-secret", at, k, k))
					}
					continue
				}
				if err := walk(v, ov, at+"."+k); err != nil {
					return err
				}
			}
		case yaml.SequenceNode:
			for i, v := range nn.Content {
				var ov *yaml.Node
				if on != nil && on.Kind == yaml.SequenceNode && i < len(on.Content) {
					ov = on.Content[i]
				}
				if err := walk(v, ov, fmt.Sprintf("%s[%d]", at, i)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(doc.Content[0], &old, path); err != nil {
		return "", err
	}
	return nodeYAML(doc.Content[0]), nil
}

func readSettingChange(w http.ResponseWriter, r *http.Request) (settingChange, bool) {
	var c settingChange
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err == nil {
		err = decodeStrict(raw, &c)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiErrorDesc{Error: "invalid_request", Description: err.Error()})
		return c, false
	}
	return c, true
}

// adminPreviewSetting shows what a change would do to the file.
func (s *Server) adminPreviewSetting(w http.ResponseWriter, r *http.Request) {
	c, ok := readSettingChange(w, r)
	if !ok {
		return
	}
	d, _, diff, err := s.planSetting(c)
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	out := settingPreview{Diff: diff, Restart: slices.Contains(config.RestartKeys, c.Key)}
	if after, err := d.Bytes(); err == nil {
		if _, err := config.Parse(after, filepath.Dir(s.configFile)); err != nil {
			out.Problem = err.Error()
			out.Problems = config.ExplainError(after, err)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// adminPutSetting saves a change and applies it.
func (s *Server) adminPutSetting(w http.ResponseWriter, r *http.Request) {
	c, ok := readSettingChange(w, r)
	if !ok {
		return
	}
	d, _, diff, err := s.planSetting(c)
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	restart := slices.Contains(config.RestartKeys, c.Key)
	type result struct {
		Changed bool   `json:"changed"`
		Hash    string `json:"hash"`
		Restart bool   `json:"restart_required,omitempty"`
	}
	if diff == "" {
		writeJSON(w, http.StatusOK, result{Hash: d.Hash})
		return
	}
	if err := d.Save(edit.Options{}); err != nil {
		var inv *edit.InvalidError
		switch {
		case errors.As(err, &inv):
			type invalid struct {
				apiErrorDesc
				Problems []config.Problem `json:"problems,omitempty"`
			}
			out := invalid{apiErrorDesc: apiErrorDesc{Error: "invalid_definition", Description: inv.Err.Error()}}
			if after, berr := d.Bytes(); berr == nil {
				out.Problems = config.ExplainError(after, inv.Err)
			}
			writeJSON(w, http.StatusBadRequest, out)
			return
		case errors.Is(err, edit.ErrStale):
			err = refused(http.StatusConflict, "stale", "the config file changed since it was read: reload the page")
		}
		writeDirectoryError(w, err)
		return
	}
	s.auditCtx(r.Context(), store.AuditEvent{Event: "settings_changed", Detail: map[string]any{"by": adminBy(r), "setting": c.Key, "at": c.At}})
	if !restart && s.reloadConfig != nil {
		if err := s.reloadConfig(); err != nil {
			writeDirectoryError(w, refused(http.StatusInternalServerError, "not_applied", "saved in the config file, but not applied: "+err.Error()))
			return
		}
	}
	writeJSON(w, http.StatusOK, result{Changed: true, Hash: d.Hash, Restart: restart})
}
