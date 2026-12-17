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
  Text and headings use Inter (`font-family`, `font-heading`), bundled with the UI and
  served from Gatehouse itself (the CSP allows fonts from `'self'` only), with `system-ui`
  as the fallback. A theme can name any font the browser already has. The tokens are
  listed in the table below. A theme that sets only `color-primary` still looks right,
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

### Tokens

Colours are pairs that pass WCAG AA (4.5:1) in the default theme, light and dark.

| Token | Default (light / dark) | Used for |
| --- | --- | --- |
| `font-family`, `font-heading` | Inter, then `system-ui` | Text and headings |
| `font-mono` | `ui-monospace`, Menlo | IDs, URLs, JSON |
| `font-size` | `16px` | The sign-in pages' base size (the console uses 14px) |
| `color-bg` | `#f6f7f9` / `#0d0f13` | The page behind cards and panels |
| `color-bg-accent` | `#eceefb` / `#151833` | The soft glow at the top of the sign-in pages |
| `color-surface` | `#ffffff` / `#15181e` | Cards, panels, the console's sidebar and top bar |
| `color-surface-sunken` | `#f8f9fb` / `#111318` | Table headers, read-only inputs, dialog footers |
| `color-input` | `#ffffff` / `#111318` | Input backgrounds |
| `color-text` | `#16181d` / `#e7e9ee` | Text |
| `color-text-soft` | `#3a3f4a` / `#c3c8d1` | Navigation and secondary text |
| `color-muted` | `#5b6270` / `#9aa1ad` | Hints, labels, table headers |
| `color-border` | `#e3e6eb` / `#262a33` | Card and panel borders |
| `color-border-subtle` | `#eceef2` / `#1f232b` | Lines between table rows |
| `color-border-strong` | `#cdd2da` / `#3a3f4a` | Inputs and buttons |
| `color-primary` | `#4f46e5` / `#8b93ff` | Primary buttons, links, the current item |
| `color-primary-hover` | `#4338ca` / `#a5abff` | Primary buttons under the pointer |
| `color-primary-text` | `#ffffff` / `#0d0f13` | Text on `color-primary` |
| `color-focus` | indigo, 30% | The focus ring |
| `color-danger` | `#b42318` / `#f97066` | Destructive buttons, field errors |
| `color-danger-solid-text` | `#ffffff` / `#0d0f13` | Text on a solid danger button |
| `color-success-bg`, `color-success-text` | `#e7f6ee` `#067647` / `#0f2a1e` `#6ce9a6` | Status: active, delivered |
| `color-danger-bg`, `color-danger-text` | `#fef3f2` `#b42318` / `#2d1513` `#fda29b` | Status: disabled, failed; inline errors |
| `color-warning-bg`, `color-warning-text` | `#fef4e6` `#93370d` / `#2e2113` `#fec84b` | Status: locked, unverified; warnings, secrets shown once |
| `color-neutral-bg`, `color-neutral-text` | `#eff1f4` `#4b5361` / `#1f232b` `#c3c8d1` | Status: configuration file, revoked; chips |
| `color-info-bg`, `color-info-text` | `#eff8ff` `#175cd3` / `#0f2540` `#84caff` | Status: impersonated, informational |
| `color-accent-bg`, `color-accent-text` | from `color-primary` | The current navigation item, selected rows and chips, avatars. Not set by the default theme: the UI mixes them from `color-primary`, so a theme that changes only its primary colour gets matching tints. Set them to override. |
| `color-inverse-bg`, `color-inverse-text`, `color-inverse-link` | `#16181d` `#f6f7f9` `#a5b4fc` / `#2a2f3a` `#e7e9ee` `#a5b4fc` | Toasts |
| `radius` | `16px` | Sign-in cards and dialogs |
| `radius-panel` | `12px` | Console panels, menus, toasts |
| `radius-control` | `8px` | Buttons and inputs |
| `card-width` | `25rem` | The sign-in card |
| `shadow`, `shadow-panel`, `shadow-dialog` | soft, 1px, raised | Cards; panels; dialogs, menus and toasts |
| `logo-height` | `40px` | The logo on the sign-in card |

The status tones are text-on-tint pairs: the `-text` colour is for text on the `-bg` tint
(badges such as "Active" or "Locked"), and the text always names the state, so colour
only repeats it.

## Emails

Account emails (confirm your address, reset your password, invitations and security
notices) go out as plain text with an HTML version. The HTML uses the `ui.theme` theme's
`color-*` and font tokens. Mail clients ignore stylesheets, so the values are written into
the email itself, and only plain hex colours (`#4f46e5`) and font lists are used. Any other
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
