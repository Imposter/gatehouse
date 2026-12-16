// Default UI text. A theme overrides any key through its "strings" map, and may use
// {client}, {provider}, {name}, {resource} placeholders where they are listed here.

export const defaults: Record<string, string> = {
  "app.name": "Gatehouse",
  "loading": "Loading…",
  "login.title": "Sign in",
  "login.subtitle": "to continue to {client}",
  "login.subtitle_plain": "Choose how to sign in",
  "login.provider": "Continue with {provider}",
  "consent.title": "{client} wants access",
  "consent.signed_in_as": "Signed in as {name}",
  "consent.resource": "Access to {resource}",
  "consent.scopes_heading": "This will let it:",
  "consent.redirect": "You will be sent back to {host}.",
  "consent.loopback_warning": "This app runs on your own computer. Only continue if you just started it.",
  "consent.unverified": "Gatehouse could not verify who publishes this app.",
  "consent.remember": "Don't ask again for this app",
  "consent.allow": "Allow",
  "consent.deny": "Cancel",
  "scope.openid": "Know who you are",
  "scope.profile": "See your name and profile picture",
  "scope.email": "See your email address",
  "scope.offline_access": "Stay connected when you're not using it",
  "logout.title": "Sign out?",
  "logout.body": "{client} asked to sign you out of Gatehouse.",
  "logout.body_plain": "You will be signed out of every app that uses this sign-in.",
  "logout.confirm": "Sign out",
  "logout.cancel": "Stay signed in",
  "logged_out.title": "You're signed out",
  "logged_out.body": "You can close this window.",
  "logged_out.account": "Sign in again",
  "account.title": "Your account",
  "account.roles": "Roles",
  "account.apps": "Connected apps",
  "account.apps_empty": "No apps have access to your account.",
  "account.app_revoke": "Remove access",
  "account.app_last_used": "Last used {when}",
  "account.sessions": "Where you're signed in",
  "account.session_current": "This browser",
  "account.session_revoke": "Sign out",
  "account.sign_out": "Sign out everywhere here",
  "error.title": "Something went wrong",
  "error.expired": "This sign-in link has expired. Go back to the app and try again.",
  "error.wrong_browser": "This sign-in was started in another browser. Go back to the app and try again.",
  "error.invalid_client": "This app is not allowed to use this sign-in.",
  "error.invalid_redirect_uri": "This app sent an address that isn't registered for it.",
  "error.invalid_request": "The app sent a request Gatehouse couldn't understand.",
  "error.access_denied": "Your account doesn't have access to this app.",
  "error.login_failed": "Signing in with your provider didn't work. Try again.",
  "error.csrf": "Your session changed. Reload the page and try again.",
  "error.login_cancelled": "Sign-in was cancelled.",
  "error.upstream_unavailable": "Your sign-in provider can't be reached right now. Try again in a moment.",
  "error.rate_limited": "Too many attempts. Wait a minute and try again.",
  "error.server_error": "Gatehouse hit an error. Try again in a moment.",
  "error.not_found": "This page doesn't exist.",
};

export type Strings = (key: string, vars?: Record<string, string>) => string;

export function makeStrings(overrides: Record<string, string> = {}): Strings {
  return (key, vars) => {
    let s = overrides[key] ?? defaults[key] ?? key;
    if (vars) for (const [k, v] of Object.entries(vars)) s = s.split(`{${k}}`).join(v);
    return s;
  };
}
