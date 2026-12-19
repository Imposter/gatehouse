# Localization

[← Back to the README](../README.md)

The sign-in pages, the account page and the account emails are translated. Gatehouse ships
these languages:

| Tag | Language | |
|---|---|---|
| `en` | English | The source: every other catalog translates it. |
| `de` | German | |
| `es` | Spanish | |
| `fr` | French | |
| `pt-BR` | Portuguese (Brazil) | |
| `ja` | Japanese | |
| `zh-Hans` | Chinese (Simplified) | |
| `ar` | Arabic | Written right to left. |

The non-English catalogs were machine-assisted. Corrections from native speakers are very
welcome: they are plain JSON files (see [Adding or fixing a language](#adding-or-fixing-a-language)).

## Which language a page is in

Gatehouse picks one of the realm's offered languages (`i18n.locales`), in this order:

1. **`ui_locales`** from the app: the OpenID Connect parameter on `/authorize` (also inside a
   PAR request or a signed request object), or on the logout request. It is a
   space-separated list of BCP 47 tags, most preferred first. Tags Gatehouse can't read are
   ignored, as the spec says. An error page about that request keeps it.
2. **The user's own choice**, saved under *Profile → Language* on the account page.
3. **The language picker** on the sign-in pages, which remembers its choice in a cookie
   (`gh_locale`).
4. **The browser's `Accept-Language`**.
5. **`i18n.default_locale`**.

Matching is by language, not exact tag: `de-AT` gets `de`, `pt` and `pt-PT` get `pt-BR`, and
`zh-CN` gets `zh-Hans` (so do `zh-TW` and `zh-HK`, until a `zh-Hant` catalog ships). A preference with no offered language close to it falls through to
the next step.

The picker is hidden when the app's `ui_locales` or the user's own choice decided the
language, since it couldn't change it, and when only one language is offered.

Discovery advertises the offered languages as `ui_locales_supported`. With the `profile`
scope, ID tokens and userinfo carry the user's chosen language as the `locale` claim, when
they have chosen one.

## Emails

An account email is in the recipient's chosen language. Without one it is in the language
of the page that caused it (the UI sends the page's language with each API call), and
otherwise in `i18n.default_locale`. Invitations from the CLI or the admin API, and CIBA
sign-in requests from an app's back end, have no page, so they use the user's choice or the
default. The message is written in its language when it is queued, so the outbox holds the
finished email.

## Configuration

```yaml
i18n:
  default_locale: en       # default en
  locales: [en, de, fr]    # default: every shipped language
  picker: true             # show the language picker on the sign-in pages (default true)
```

Each realm can set its own `i18n` block, like any other setting. The keys are in
[Configuration](configuration.md#localization).

## Themes

A theme's `strings` override messages in every language, as before. A map under a locale's
tag overrides messages in that language only, and wins over the plain ones:

```json
{
  "strings": {
    "app.name": "Notes",
    "login.title": "Sign in to Notes",
    "de": {"login.title": "Bei Notes anmelden"},
    "fr": {"login.title": "Se connecter à Notes"}
  }
}
```

Locale keys must be shipped languages (`pt-br` is read as `pt-BR`). Themes that `extend`
another merge both kinds. The `ui.theme` theme's overrides also apply to emails (their
messages are the `mail.*` ids). See [Theming](theming.md).

## How the UI loads it

Gatehouse writes the page's language into the HTML it serves: `<html lang dir>` and data
attributes saying which languages are offered and where the catalog is. The UI then loads
`<issuer>/ui/locales/<tag>.json?v=<version>`, which browsers may cache for good (the version
changes with the content), so no inline script is needed and the CSP stays strict. English
is built into the UI. Dates and times use `Intl.DateTimeFormat` in the page's language,
plurals use `Intl.PluralRules`, and the stylesheet uses logical properties so right-to-left
pages mirror correctly. reCAPTCHA is asked for the page's language too.

## Message catalogs

The catalogs are in [`ui/locales`](../ui/locales), one JSON file per language, named after
its canonical BCP 47 tag, and embedded in the binary. Each maps a message id to its text:

```json
{
  "login.title": "Sign in",
  "login.subtitle": "to continue to {client}",
  "account.recovery_left#one": "{n} left",
  "account.recovery_left#other": "{n} left"
}
```

- `{name}` is a placeholder. Every translation of a message has the same placeholders as
  the English one.
- A message whose wording depends on a number has one entry per
  [CLDR plural category](https://cldr.unicode.org/index/cldr-spec/plural-rules) the language
  uses: `#one` and `#other` in English, only `#other` in Japanese and Chinese, and `#zero`,
  `#one`, `#two`, `#few`, `#many` and `#other` in Arabic. The number is `{n}`.
- Ids starting with `mail.` are the emails' and are not sent to the browser.

### The configuration's words

The admin console's Settings page names and explains every configuration field and every
fixed value. Those words have their own catalogs, in
[`ui/locales/config`](../ui/locales/config), so sign-in pages never load them:

- `en.json` is made by `go generate ./internal/config` from the Go doc comments (see
  [Configuration fields](development.md#configuration-fields)). Don't edit it by hand. Its
  keys are `field.<path>.label`, `field.<path>.help`, `option.<path>.<value>.label` and
  `option.<path>.<value>.help`, where `<path>` is the field's dotted path, with `[]` for a
  list's item and `*` for a mapping's value (`field.upstreams.[].client_id.label`).
- Each other language's file maps the same keys to `{"text": ..., "source": ...}`: the
  translation and the English it translates. When the English changes, the translation is
  stale and the console shows the English until it is translated again.
  `go test ./internal/i18n` names every missing, stale or extra key.
- The console loads them from `GET /admin/api/v1/settings/words?locale=<tag>`.

## Adding or fixing a language

1. Copy `ui/locales/en.json` to `ui/locales/<tag>.json` (for example `it.json`, `pt-PT.json`)
   and translate every value. Keep the ids and the placeholders as they are; give plural
   messages the forms your language uses.
2. Run `go test ./internal/i18n/`. It fails for a missing or extra id, a placeholder that
   differs from English, or plural forms that don't match the language's rules.
3. Rebuild the UI (`cd ui && npm run build`) only if you changed `en.json`, which is built
   into the UI. The other catalogs are served by Gatehouse and need no UI build.

A right-to-left language (Arabic, Hebrew, Persian, ...) needs nothing more: its direction
comes from its script. A new message goes into `en.json` first, then into every other
catalog (in English, marked for translation in your pull request, if you can't translate
it).
