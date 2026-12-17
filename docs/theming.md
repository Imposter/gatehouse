# Theming

[← Back to the README](../README.md)

Themes are folders, and Gatehouse loads them at runtime. A theme folder
`<ui.themes_dir>/<name>/` holds a `theme.json`, plus any logo files and extra stylesheet it
names:

```json
{
  "name": "Notes",
  "extends": "default",
  "logo": "logo.svg",
  "logo_dark": "logo-dark.svg",
  "favicon": "favicon.png",
  "tokens":      {"color-primary": "#0b7a5a", "radius": "6px"},
  "dark_tokens": {"color-primary": "#4fd1a5"},
  "strings":     {"login.title": "Sign in to Notes", "app.name": "Notes",
                  "de": {"login.title": "Bei Notes anmelden"}},
  "css": "extra.css"
}
```

- **tokens** become CSS custom properties, `--gh-<name>`, in `<issuer>/theme/<name>/theme.css`.
  **dark_tokens** override them under `prefers-color-scheme: dark`. The built-in
  [`default` theme](../internal/server/themes/default/theme.json) lists every token the UI uses
  (`color-primary`, `color-bg`, `radius`, `card-width`, `logo-height`, `font-family`, ...).
  Headings use `font-heading`, a serif by default. The palette also has `color-bg-accent`
  (the soft glow at the top of the page), `color-surface-sunken` (panels and lists),
  `color-input`, `color-border-strong` (inputs and buttons), `color-primary-hover` and
  `color-focus` (the focus ring). A theme that sets only `color-primary` still looks right,
  because the rest fall back to the default theme's values.
  Token values can't contain `; { } < > \`, newlines or `url(`.
- **strings** override UI text by message id, in every language. A map under a language's
  tag (`"de": {...}`) overrides messages in that language only, over the plain ones. The
  messages and their ids are in the catalogs in [`ui/locales`](../ui/locales), English in
  [`en.json`](../ui/locales/en.json). Some take placeholders such as `{client}`,
  `{provider}`, `{name}` and `{resource}`; a message that depends on a number has one id per
  plural form (`account.recovery_left#one`, `#other`), and a plain override of the bare id
  (`account.recovery_left`) replaces all of them. See [Localization](localization.md).
- **logo**, **logo_dark** and **favicon** are files in the theme folder.
- **css** is an extra `.css` file in the folder, appended to the generated stylesheet.
- **extends** inherits from another theme. Every theme extends `default` unless it says
  otherwise. Tokens and strings merge, and the extra CSS accumulates.
- Theme folder names use lowercase letters, digits, `-` and `_`. Unknown keys in
  `theme.json` are an error, and so is an extends loop.

## Emails

Account emails (confirm your address, reset your password, invitations and security
notices) go out as plain text with an HTML version. The HTML uses the `ui.theme` theme's
`color-*` and font tokens. Mail clients ignore stylesheets, so the values are written into
the email itself, and only plain hex colours (`#1f5c4a`) and font lists are used. Any other
value falls back to the default. The email header shows the name from `passkeys.rp_name`.
Emails are written in the recipient's language ([Localization](localization.md)), and the
`ui.theme` theme's `strings` override their messages (the `mail.*` ids) too.

## Choosing a theme

A sign-in uses the client's `theme` (for CIMD clients, `cimd.theme`),
else the resource's `theme`, else `ui.theme`. The account page uses `ui.theme`.

## CSP

The pages allow no inline scripts or styles. That is why tokens are delivered as a
stylesheet. Your extra CSS must not depend on inline styles. Theme assets are served with a
sandboxing CSP, so an SVG logo can't run script.

## Replacing the UI

With `ui.dir: path/to/build`, Gatehouse serves your build instead of
the embedded one. It needs `index.html` and `assets/`. The pages are `<issuer>/ui/<page>`
for `login`, `signup`, `forgot`, `reset`, `verify`, `consent`, `account`, `logout`,
`logged-out` and `error`, and they talk to the same-origin JSON API under
`<issuer>/api/v1/`.

## Building the bundled UI

Run `cd ui && npm ci && npm run build`. `ui/dist` is committed
and embedded with `go:embed`, so a plain `go build` needs no Node.
