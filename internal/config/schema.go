package config

import (
	"reflect"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Imposter/gatehouse/internal/keys"
)

// The shape of the config file, from the Config type: what the console's settings forms are
// made from. Each field has its yaml name and a kind; a list its item's shape, a mapping its
// values', an object its fields. Where the code has a fixed set of values, Enum lists them.

// Field kinds.
const (
	KindString   = "string"
	KindInt      = "int"
	KindFloat    = "float"
	KindBool     = "bool"
	KindDuration = "duration"
	KindList     = "list"
	KindMap      = "map"
	KindObject   = "object"
	// KindAny is a value of no fixed shape (any YAML), or a type that reads YAML its own way.
	KindAny = "any"
)

// Field is one field of the config file.
type Field struct {
	// Name is the yaml key ("" for a list's item or a mapping's value).
	Name string `json:"name,omitempty"`
	Kind string `json:"kind"`
	// Fields are an object's, in the type's order.
	Fields []Field `json:"fields,omitempty"`
	// Item is a list's item.
	Item *Field `json:"item,omitempty"`
	// Value is a mapping's value (its keys are strings).
	Value *Field `json:"value,omitempty"`
	// Enum are the values the code accepts, when it has a fixed set.
	Enum []string `json:"enum,omitempty"`
	// Secret: the value is a secret, shown redacted and not typed in.
	Secret bool `json:"secret,omitempty"`
	// Restart (top level): a change is applied when the server restarts.
	Restart bool `json:"restart,omitempty"`
	// Unset is what a list left out of the file means, where that isn't an empty list
	// (signing.algorithms: all of them): a field added in a form starts from it.
	Unset []string `json:"unset,omitempty"`
}

// enums are the values a string field accepts, when the code has a fixed set, by the
// field's path: the keys joined with ".", "[]" for a list's item. Each is the set the
// field's checks accept.
var enums = map[string][]string{
	"local.signup":            {"invite", "domains", "open"},
	"signing.default":         signingAlgs(),
	"signing.algorithms[]":    signingAlgs(),
	"smtp.tls":                {"starttls", "tls", "none"},
	"sendgrid.region":         {"global", "eu"},
	"captcha.provider":        {CaptchaTurnstile, CaptchaRecaptchaV2, CaptchaRecaptchaV3},
	"captcha.mode":            {"always", "after_failures"},
	"captcha.on[]":            CaptchaFlows,
	"sms.provider":            {SMSTwilioVerify, SMSTwilio, SMSWebhook},
	"telemetry.otlp.protocol": {OTLPHTTP, OTLPGRPC},
}

// unsetLists are what a list left out means, by path, where it isn't nothing.
var unsetLists = map[string][]string{
	"signing.algorithms": signingAlgs(),
}

func signingAlgs() []string {
	var out []string
	for _, a := range keys.Supported {
		out = append(out, string(a))
	}
	return out
}

var (
	durationType    = reflect.TypeFor[Duration]()
	timeDuration    = reflect.TypeFor[time.Duration]()
	unmarshalerType = reflect.TypeFor[yaml.Unmarshaler]()
)

// Schema is the shape of every top-level setting, in the order of SettingKeys. secret says
// whether a key's value is a secret.
func Schema(secret func(key string) bool) []Field {
	var out []Field
	for _, f := range objectFields(reflect.TypeFor[Config](), "", secret, nil) {
		f.Restart = slices.Contains(RestartKeys, f.Name)
		out = append(out, f)
	}
	return out
}

// objectFields are a struct's yaml fields (an ,inline struct's in its place).
func objectFields(t reflect.Type, path string, secret func(string) bool, seen []reflect.Type) []Field {
	var out []Field
	for i := range t.NumField() {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(sf.Tag.Get("yaml"), ",")
		if name == "-" {
			continue
		}
		if slices.Contains(strings.Split(opts, ","), "inline") {
			ft := sf.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				out = append(out, objectFields(ft, path, secret, seen)...)
			}
			continue
		}
		if name == "" {
			name = strings.ToLower(sf.Name) // yaml.v3's default key
		}
		p := name
		if path != "" {
			p = path + "." + name
		}
		f := shape(sf.Type, p, secret, seen)
		f.Name = name
		f.Secret = secret != nil && secret(name)
		out = append(out, f)
	}
	return out
}

// shape is the field of a type, at path.
func shape(t reflect.Type, path string, secret func(string) bool, seen []reflect.Type) Field {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == durationType || t == timeDuration:
		return Field{Kind: KindDuration}
	case reflect.PointerTo(t).Implements(unmarshalerType) || t.Implements(unmarshalerType):
		return Field{Kind: KindAny}
	}
	switch t.Kind() {
	case reflect.String:
		return Field{Kind: KindString, Enum: slices.Clone(enums[path])}
	case reflect.Bool:
		return Field{Kind: KindBool}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return Field{Kind: KindInt}
	case reflect.Float32, reflect.Float64:
		return Field{Kind: KindFloat}
	case reflect.Slice, reflect.Array:
		item := shape(t.Elem(), path+"[]", secret, seen)
		return Field{Kind: KindList, Item: &item, Unset: slices.Clone(unsetLists[path])}
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return Field{Kind: KindAny}
		}
		v := shape(t.Elem(), path+".*", secret, seen)
		return Field{Kind: KindMap, Value: &v}
	case reflect.Struct:
		if slices.Contains(seen, t) { // a type within itself
			return Field{Kind: KindAny}
		}
		return Field{Kind: KindObject, Fields: objectFields(t, path, secret, append(seen, t))}
	}
	return Field{Kind: KindAny}
}
