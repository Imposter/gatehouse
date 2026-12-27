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
  [`default` theme](../internal/theme/themes/default/theme.json) lists every token the UI uses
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
| `font-brand` | Iowan Old Style, Palatino, then Georgia | The product name beside the logo: the console's sidebar, and the sign-in card when the theme has no logo |
| `font-size` | `16px` | The sign-in pages' base size (the console uses 14px) |
| `color-bg` | `#f5f6f4` / `#0e1110` | The page behind cards and panels |
| `color-bg-accent` | `#e9f0eb` / `#132620` | The soft glow at the top of the sign-in pages |
| `color-surface` | `#ffffff` / `#151a18` | Cards, panels, the console's sidebar and top bar |
| `color-surface-sunken` | `#f8f9f7` / `#111513` | The account page behind its cards, table headers, read-only inputs, dialog footers |
| `color-input` | `#ffffff` / `#111513` | Input backgrounds |
| `color-text` | `#161a18` / `#e8eae6` | Text |
| `color-text-soft` | `#3a403c` / `#c5cbc7` | Navigation and secondary text |
| `color-muted` | `#5a625e` / `#9aa39f` | Hints, labels, table headers |
| `color-border` | `#e2e5e0` / `#27302c` | Card and panel borders |
| `color-border-subtle` | `#eceeea` / `#1e2421` | Lines between table rows |
| `color-border-strong` | `#cbd1ca` / `#3a433f` | Inputs and buttons |
| `color-primary` | `#1f5c4a` / `#86c7ad` | Primary buttons, links, the current item |
| `color-primary-hover` | `#174a3b` / `#a0d6c0` | Primary buttons under the pointer |
| `color-primary-text` | `#ffffff` / `#0e1110` | Text on `color-primary` |
| `color-focus` | green, 30% | The focus ring |
| `color-danger` | `#b42318` / `#f97066` | Destructive buttons, field errors |
| `color-danger-solid-text` | `#ffffff` / `#0e1110` | Text on a solid danger button |
| `color-success-bg`, `color-success-text` | `#e7f6ee` `#067647` / `#0f2a1e` `#6ce9a6` | Status: active, delivered |
| `color-danger-bg`, `color-danger-text` | `#fef3f2` `#b42318` / `#2d1513` `#fda29b` | Status: disabled, failed; inline errors |
| `color-warning-bg`, `color-warning-text` | `#fef4e6` `#93370d` / `#2e2113` `#fec84b` | Status: locked, unverified; warnings, secrets shown once |
| `color-neutral-bg`, `color-neutral-text` | `#eff1ee` `#4b534f` / `#1e2421` `#c5cbc7` | Status: configuration file, revoked; chips |
| `color-info-bg`, `color-info-text` | `#eff8ff` `#175cd3` / `#0f2540` `#84caff` | Status: impersonated, informational |
| `color-accent-bg`, `color-accent-text` | from `color-primary` | The current navigation item, selected rows and chips, avatars. Not set by the default theme: the UI mixes them from `color-primary`, so a theme that changes only its primary colour gets matching tints. Set them to override. |
| `color-inverse-bg`, `color-inverse-text`, `color-inverse-link` | `#161a18` `#f5f6f4` `#9fd3bd` / `#2a322e` `#e8eae6` `#9fd3bd` | Toasts |
| `radius` | `16px` | Sign-in cards and dialogs |
| `radius-panel` | `12px` | Console panels, menus, toasts |
| `radius-control` | `8px` | Buttons and inputs |
| `card-width` | `25rem` | The sign-in card |
| `shadow`, `shadow-panel`, `shadow-dialog` | soft, 1px, raised | Cards; panels; dialogs, menus and toasts |
| `logo-height` | `48px` | The logo on the sign-in card |

The status tones are text-on-tint pairs: the `-text` colour is for text on the `-bg` tint
(badges such as "Active" or "Locked"), and the text always names the state, so colour
only repeats it.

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
else the resource's `theme`, else `ui.theme`. The account page, and pages outside a sign-in
(signed out, password reset, device code, errors), use `ui.theme`.

Each page arrives with its theme: Gatehouse links the theme's stylesheet in the page's
`<head>` and puts its name, logo and strings beside it, so nothing is drawn in the built-in
look first. While a page waits for its data it shows the theme's background, and after half a
second an empty card.

## Extra CSS and the page's class names

The sign-in, consent and account pages are built on [shadcn/ui](https://ui.shadcn.com)
components and Tailwind. Their colours, fonts and radii come from the tokens above, so a
theme normally needs no CSS at all. For what tokens can't say, a theme's `css` file can
target the stable `gh-*` class names the pages keep on their elements. These classes carry
no styles of their own any more; they are only hooks. The page's own styles are in a CSS
cascade layer, and a theme's stylesheet is not, so a plain rule such as
`.gh-card { border-width: 2px }` wins without `!important`.

| Class | Element |
| --- | --- |
| `gh-page` | The page behind the card |
| `gh-card`, `gh-card-wide` | The card; `gh-card-wide` on the required-actions page. The account page has none |
| `gh-brand`, `gh-logo`, `gh-brand-name` | The card's header: the logo, or the theme's name when it has none |
| `gh-subtitle` | The line under the page's heading |
| `gh-form`, `gh-field`, `gh-input`, `gh-select`, `gh-check` | Forms, a labelled field, inputs, selects, a checkbox with its label |
| `gh-actions` | A row of buttons |
| `gh-button`, with `gh-button-primary`, `gh-button-secondary`, `gh-button-danger`, `gh-button-provider`, `gh-button-small` | Buttons |
| `gh-link` | Text links and link-like buttons |
| `gh-stack`, `gh-divider` | The column of sign-in choices, and the "or" line |
| `gh-alert`, `gh-alert-error`, `gh-alert-info`, `gh-warning` | Messages and warnings |
| `gh-muted` | Muted text |
| `gh-scopes`, `gh-host`, `gh-resource` | The consent page's list, the app's address, its organization or resource |
| `gh-section`, `gh-section-body` | An account section and its content |
| `gh-list`, `gh-strong` | A list of things (sessions, passkeys, apps), and a row's name |
| `gh-badge`, `gh-badge-<tone>` | Pills; the tone is `neutral`, `success`, `warning`, `danger`, `info` or `primary` |
| `gh-account`, `gh-account-bar`, `gh-account-nav` | The account page (beside `gh-page`), its top bar, its menu (at the side, or at the bottom of a phone) |
| `gh-user`, `gh-avatar`, `gh-roles` | On the account page: the signed-in user, their initials, their roles |
| `gh-protection`, `gh-waiting` | On the account page: how well the account is protected, and a card that waits for an answer (an invitation, a sign-in request) |
| `gh-row-icon` | The icon at the start of a row on the account page |
| `gh-panel`, `gh-codes`, `gh-secret`, `gh-qr` | Recovery codes, a secret, the authenticator QR code |
| `gh-language`, `gh-captcha`, `gh-impersonation` | The language picker, a captcha widget, the support-session banner |

Dark mode follows `prefers-color-scheme`; use `dark_tokens` rather than CSS for it where
you can.

## CSP

The pages allow no inline scripts or styles. That is why tokens are delivered as a
stylesheet. Your extra CSS must not depend on inline styles. Theme assets are served with a
sandboxing CSP, so an SVG logo can't run script.

## Replacing the UI

With `ui.dir: path/to/build`, Gatehouse serves your build instead of
the embedded one. It needs `index.html` and `assets/`. The pages are `<issuer>/ui/<page>`
for `login`, `signup`, `forgot`, `reset`, `verify`, `consent`, `account`, `logout`,
`logged-out` and `error`, and they talk to the same-origin JSON API under
`<issuer>/api/v1/`. To receive the theme with the page, put
`<meta name="gh-theme" />` in the `<head>`: Gatehouse replaces it with the theme's
stylesheet, icon and logo, and its data in `<script type="application/json" id="gh-theme">`.

## Building the bundled UI

Run `cd ui && npm ci && npm run build`. `ui/dist` is committed
and embedded with `go:embed`, so a plain `go build` needs no Node.
