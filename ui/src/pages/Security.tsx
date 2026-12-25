import { useEffect, useState } from "react";
import { useUI } from "../App";
import { languageName } from "../i18n";
import { api, ApiError, go, type Account, type TotpSetup } from "../api";
import { passkeyCreate, passkeysSupported, type PasskeyCreation } from "../passkey";
import { Alert, Btn, ConfirmButton, errorCode, Field, Form, Item, List, Muted, passwordHint, Pill, Section, SelectField, WhenIn } from "../ui";

/** Profile, password, two-step verification, passkeys, linked sign-ins and account deletion. */

type Reload = () => Promise<void>;

/** Runs an account change; a stale sign-in sends the user to confirm it's them. */
function useAction(reload: Reload) {
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setErr(undefined);
    try {
      await fn();
      await reload();
    } catch (e) {
      if (e instanceof ApiError && e.code === "reauth_required" && e.loginUrl) return go(e.loginUrl);
      setErr(errorCode(e));
    } finally {
      setBusy(false);
    }
  };
  return { err, busy, run };
}

/** Rethrows reauth_required as a redirect from inside <Form>. */
async function guarded<T>(p: Promise<T>): Promise<T> {
  try {
    return await p;
  } catch (e) {
    if (e instanceof ApiError && e.code === "reauth_required" && e.loginUrl) go(e.loginUrl);
    throw e;
  }
}

export function Profile({ data, reload }: { data: Account; reload: Reload }) {
  const { t } = useUI();
  const [name, setName] = useState(data.profile.name);
  const [email, setEmail] = useState(data.profile.email);
  const [note, setNote] = useState<string>();
  return (
    <Section title={t("account.profile")}>
      <Alert code={note} kind="info" />
      <Form
        submit={t("account.save")}
        onSubmit={async () => {
          await api.patch("/api/v1/account/profile", data.csrf, { name });
          setNote("account.saved");
          await reload();
        }}
      >
        <Field label={t("account.name")} value={name} onChange={setName} autoComplete="name" required={false} />
      </Form>
      {data.profile.locales.length > 1 && (
        <SelectField
          id="f-account-language"
          label={t("account.language")}
          value={data.profile.locale}
          onChange={async (v) => {
            await api.patch("/api/v1/account/profile", data.csrf, { locale: v });
            window.location.reload(); // the page, in the language just chosen
          }}
          options={[{ value: "", label: t("account.language_auto") }, ...data.profile.locales.map((l) => ({ value: l, label: languageName(l), lang: l }))]}
        />
      )}
      {data.security.features.email && (
        <Form
          submit={t("account.change_email")}
          onSubmit={async () => {
            const r = await guarded(api.post<{ pending: boolean }>("/api/v1/account/email", data.csrf, { email }));
            setNote(r.pending ? t("account.email_pending", { email }) : "account.saved");
            await reload();
          }}
        >
          <Field
            label={t("account.email")}
            type="email"
            value={email}
            onChange={setEmail}
            autoComplete="email"
            hint={data.profile.email_verified ? undefined : t("account.email_unverified")}
          />
        </Form>
      )}
      {data.security.features.email && data.profile.email && !data.profile.email_verified && (
        <Btn
          type="button"
          onClick={async () => {
            await api.post("/api/v1/account/email/resend", data.csrf, {});
            setNote("account.verify_sent");
          }}
        >
          {t("account.verify_resend")}
        </Btn>
      )}
    </Section>
  );
}

export function Password({ data, reload }: { data: Account; reload: Reload }) {
  const { t } = useUI();
  const sec = data.security;
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [note, setNote] = useState<string>();
  const remove = useAction(reload);
  if (!sec.features.password) return null;
  return (
    <Section title={t("account.password")}>
      <Alert code={note} kind="info" />
      <Form
        submit={sec.has_password ? t("account.password_change") : t("account.password_set")}
        onSubmit={async () => {
          await guarded(api.post("/api/v1/account/password", data.csrf, { current, new: next }));
          setCurrent("");
          setNext("");
          setNote("account.password_changed");
          await reload();
        }}
        secondary={
          sec.has_password &&
          (sec.email_sign_in || sec.identities.length > 0 || sec.passkeys.length > 0) && (
            <Btn type="button" disabled={remove.busy} onClick={() => remove.run(() => api.del("/api/v1/account/password", data.csrf))}>
              {t("account.password_remove")}
            </Btn>
          )
        }
      >
        <input className="gh-hidden sr-only" type="email" autoComplete="username" value={data.profile.email} readOnly tabIndex={-1} aria-hidden="true" />
        {sec.has_password && <Field label={t("account.password_current")} type="password" value={current} onChange={setCurrent} autoComplete="current-password" />}
        <Field
          label={t("account.password_new")}
          type="password"
          value={next}
          onChange={setNext}
          autoComplete="new-password"
          minLength={sec.password_policy.min_length}
          maxLength={sec.password_policy.max_length}
          hint={passwordHint(t, sec.password_policy)}
        />
      </Form>
      <Alert code={remove.err} />
    </Section>
  );
}

/** New recovery codes, shown once. */
function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const { t } = useUI();
  const [copied, setCopied] = useState(false);
  return (
    <div className="gh-panel flex flex-col gap-3 rounded-xl border border-warning-foreground/25 bg-warning p-4" role="status">
      <p className="text-sm font-medium text-warning-foreground">{t("account.recovery_show")}</p>
      <ul className="gh-codes grid grid-cols-2 gap-1.5 rounded-lg border border-border bg-card p-3 font-mono text-sm tracking-[0.04em]">
        {codes.map((c) => (
          <li key={c}>
            <code>{c}</code>
          </li>
        ))}
      </ul>
      <div className="gh-actions flex flex-wrap gap-2">
        <Btn type="button" tone="primary" onClick={onDone}>
          {t("continue")}
        </Btn>
        <Btn
          type="button"
          aria-live="polite"
          onClick={() => navigator.clipboard?.writeText(codes.join("\n")).then(() => setCopied(true), () => {})}
        >
          {copied ? t("account.copied") : t("account.copy")}
        </Btn>
      </div>
    </div>
  );
}

export function TwoStep({ data, reload }: { data: Account; reload: Reload }) {
  const { t } = useUI();
  const sec = data.security;
  const [setup, setSetup] = useState<TotpSetup & { qr?: string }>();
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[]>();
  const a = useAction(reload);
  useEffect(() => {
    if (setup && !setup.qr)
      import("qrcode").then((m) => m.default.toDataURL(setup.uri, { margin: 1, width: 192 })).then((qr) => setSetup({ ...setup, qr }), () => {});
  }, [setup]);
  // An authenticator app is the second step after a password or an emailed code.
  if (!(sec.features.password && sec.has_password) && !sec.email_sign_in) return null;
  return (
    <Section title={t("mfa.title")}>
      {codes && <RecoveryCodes codes={codes} onDone={() => setCodes(undefined)} />}
      <Alert code={a.err} />
      {setup ? (
        <Form
          submit={t("mfa.verify")}
          onSubmit={async () => {
            const r = await guarded(api.post<{ recovery_codes?: string[] }>("/api/v1/account/totp/confirm", data.csrf, { code }));
            setSetup(undefined);
            setCode("");
            if (r.recovery_codes) setCodes(r.recovery_codes);
            await reload();
          }}
          secondary={
            <Btn type="button" onClick={() => setSetup(undefined)}>
              {t("account.cancel")}
            </Btn>
          }
        >
          <Muted>{t("account.totp_scan")}</Muted>
          {/* White behind the code, in dark mode too: scanners need the contrast. */}
          {setup.qr && <img className="gh-qr block size-48 rounded-lg bg-white p-2 [image-rendering:pixelated]" src={setup.qr} alt="" width={192} height={192} />}
          <p>
            <code className="gh-secret font-mono text-sm tracking-[0.04em] break-all">{setup.secret.replace(/(.{4})/g, "$1 ").trim()}</code>
          </p>
          <Field label={t("mfa.code")} value={code} onChange={setCode} autoComplete="one-time-code" inputMode="numeric" autoFocus />
        </Form>
      ) : (
        <List>
          <Item
            title={t("account.totp")}
            pills={<Pill tone={sec.totp ? "success" : "neutral"}>{t(sec.totp ? "account.totp_on" : "account.totp_off")}</Pill>}
            actions={
              sec.totp ? (
                <Btn small disabled={a.busy} onClick={() => a.run(() => api.del("/api/v1/account/totp", data.csrf))}>
                  {t("account.totp_remove")}
                </Btn>
              ) : (
                <Btn small tone="primary" disabled={a.busy} onClick={() => a.run(async () => setSetup(await api.post<TotpSetup>("/api/v1/account/totp", data.csrf)))}>
                  {t("account.totp_setup")}
                </Btn>
              )
            }
          />
          {(sec.totp || sec.passkeys.length > 0 || (sec.phone_verified && sec.features.sms)) && (
            <Item
              title={t("account.recovery")}
              meta={[t("account.recovery_left", { n: String(sec.recovery_codes_left) })]}
              actions={
                <Btn
                  small
                  disabled={a.busy}
                  onClick={() => a.run(async () => setCodes((await api.post<{ recovery_codes: string[] }>("/api/v1/account/recovery-codes", data.csrf)).recovery_codes))}
                >
                  {t("account.recovery_new")}
                </Btn>
              }
            />
          )}
        </List>
      )}
    </Section>
  );
}

/** The account's phone number: added once the code texted to it is typed back. */
export function Phone({ data, reload }: { data: Account; reload: Reload }) {
  const { t } = useUI();
  const sec = data.security;
  const [phone, setPhone] = useState("");
  const [sent, setSent] = useState<string>();
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[]>();
  const a = useAction(reload);
  if (!sec.features.phone) return null;
  return (
    <Section title={t("account.phone")}>
      {codes && <RecoveryCodes codes={codes} onDone={() => setCodes(undefined)} />}
      <Alert code={a.err} />
      {sec.phone && !sent && (
        <List>
          <Item
            title={<span dir="ltr">{sec.phone}</span>}
            pills={<Pill tone={sec.phone_verified ? "success" : "warning"}>{t(sec.phone_verified ? "account.phone_verified" : "account.phone_unverified")}</Pill>}
            meta={[sec.phone_verified && sec.features.sms && t("account.phone_sms")]}
            actions={
              <Btn small disabled={a.busy} onClick={() => a.run(() => api.del("/api/v1/account/phone", data.csrf))}>
                {t("account.phone_remove")}
              </Btn>
            }
          />
        </List>
      )}
      {sent ? (
        <Form
          submit={t("mfa.verify")}
          onSubmit={async () => {
            const r = await guarded(api.post<{ recovery_codes?: string[] }>("/api/v1/account/phone/verify", data.csrf, { code }));
            setSent(undefined);
            setCode("");
            setPhone("");
            if (r.recovery_codes) setCodes(r.recovery_codes);
            await reload();
          }}
          secondary={
            <Btn type="button" onClick={() => setSent(undefined)}>
              {t("account.cancel")}
            </Btn>
          }
        >
          <Muted>{t("account.phone_sent", { phone: sent })}</Muted>
          <Field label={t("mfa.code")} value={code} onChange={setCode} autoComplete="one-time-code" inputMode="numeric" autoFocus />
        </Form>
      ) : (
        <Form
          submit={t(sec.phone ? "account.phone_change" : "account.phone_add")}
          onSubmit={async () => {
            await guarded(api.post("/api/v1/account/phone", data.csrf, { phone }));
            setSent(phone);
          }}
        >
          <Field label={t("account.phone_new")} type="tel" value={phone} onChange={setPhone} autoComplete="tel" hint={t("account.phone_hint")} />
        </Form>
      )}
    </Section>
  );
}

export function Passkeys({ data, reload }: { data: Account; reload: Reload }) {
  const { t } = useUI();
  const sec = data.security;
  const [name, setName] = useState("");
  const [codes, setCodes] = useState<string[]>();
  const a = useAction(reload);
  if (!sec.features.passkeys) return null;
  return (
    <Section title={t("account.passkeys")}>
      {codes && <RecoveryCodes codes={codes} onDone={() => setCodes(undefined)} />}
      {sec.passkeys.length === 0 ? (
        <Muted>{t("account.passkeys_none")}</Muted>
      ) : (
        <List>
          {sec.passkeys.map((p) => (
            <Item
              key={p.id}
              title={<span title={p.name}>{p.name}</span>}
              meta={[
                <WhenIn text={t("account.added", { when: WhenIn.mark })} unix={p.created_at} />,
                p.last_used_at ? <WhenIn text={t("account.app_last_used", { when: WhenIn.mark })} unix={p.last_used_at} /> : t("account.never_used"),
              ]}
              actions={
                <ConfirmButton
                  small
                  label={t("account.passkey_remove")}
                  title={t("account.passkey_remove_title", { name: p.name })}
                  body={t("account.passkey_remove_body")}
                  disabled={a.busy}
                  onConfirm={() => a.run(() => api.del(`/api/v1/account/passkeys/${encodeURIComponent(p.id)}`, data.csrf))}
                />
              }
            />
          ))}
        </List>
      )}
      <Alert code={a.err} />
      {passkeysSupported() && (
        <form
          className="gh-form gh-inline flex flex-wrap items-end gap-2 *:[[data-slot=field]]:min-w-48 *:[[data-slot=field]]:flex-1"
          onSubmit={(e) => {
            e.preventDefault();
            a.run(async () => {
              const opts = await api.post<PasskeyCreation>("/api/v1/account/passkeys/begin", data.csrf);
              const credential = await passkeyCreate(opts);
              const r = await api.post<{ recovery_codes?: string[] }>("/api/v1/account/passkeys/finish", data.csrf, { name, credential });
              setName("");
              if (r.recovery_codes) setCodes(r.recovery_codes);
            });
          }}
        >
          <Field label={t("account.passkey_name")} value={name} onChange={setName} required={false} />
          <Btn tone="primary" type="submit" disabled={a.busy}>
            {t("account.passkey_add")}
          </Btn>
        </form>
      )}
    </Section>
  );
}

export function Linked({ data, reload }: { data: Account; reload: Reload }) {
  const { t } = useUI();
  const sec = data.security;
  const a = useAction(reload);
  if (sec.identities.length === 0 && (!sec.features.link || sec.linkable.length === 0)) return null;
  return (
    <Section title={t("account.linked")}>
      {sec.identities.length > 0 && (
        <List>
          {sec.identities.map((i) => (
            <Item
              key={i.id}
              title={i.provider}
              meta={[i.email, i.last_login_at ? <WhenIn text={t("account.last_sign_in", { when: WhenIn.mark })} unix={i.last_login_at} /> : null]}
              actions={
                <ConfirmButton
                  small
                  label={t("account.unlink")}
                  title={t("account.unlink_title", { provider: i.provider })}
                  body={t("account.unlink_body", { provider: i.provider })}
                  disabled={a.busy}
                  onConfirm={() => a.run(() => api.del(`/api/v1/account/identities/${encodeURIComponent(i.id)}`, data.csrf))}
                />
              }
            />
          ))}
        </List>
      )}
      <Alert code={a.err} />
      {sec.features.link && sec.linkable.length > 0 && (
        <div className="gh-stack flex flex-wrap gap-2">
          {sec.linkable.map((p) => (
            <Btn
              key={p.id}
              type="button"
              className="gh-button-provider"
              data-provider={p.id}
              disabled={a.busy}
              onClick={() => a.run(async () => go((await api.post<{ redirect: string }>(`/api/v1/account/link/${encodeURIComponent(p.id)}`, data.csrf)).redirect))}
            >
              {t("account.link", { provider: p.name })}
            </Btn>
          ))}
        </div>
      )}
    </Section>
  );
}

export function DeleteAccount({ data }: { data: Account }) {
  const { t } = useUI();
  if (!data.security.features.delete) return null;
  return (
    <Section title={t("account.danger")}>
      <Muted>{t("account.delete_body")}</Muted>
      <ConfirmButton
        label={t("account.delete_button")}
        title={t("account.delete_title")}
        body={t("account.delete_body")}
        confirmWord="delete"
        onConfirm={async () => {
          const r = await guarded(api.del<{ redirect: string }>("/api/v1/account", data.csrf, { confirm: "delete" }));
          go(r.redirect);
        }}
      />
    </Section>
  );
}
