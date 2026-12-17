import { useEffect, useState, type ReactNode } from "react";
import { useUI } from "../App";
import { languageName } from "../i18n";
import { api, ApiError, go, type Account, type TotpSetup } from "../api";
import { passkeyCreate, passkeysSupported, type PasskeyCreation } from "../passkey";
import { Alert, errorCode, Field, Form, passwordHint } from "../ui";

/** Profile, password, two-step verification, passkeys, linked sign-ins and account deletion. */

type Reload = () => Promise<void>;

/** A settings section: its label beside its content on wide screens, above it on narrow ones. */
export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="gh-section">
      <h2>{title}</h2>
      <div className="gh-section-body">{children}</div>
    </section>
  );
}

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
        <div className="gh-field">
          <label htmlFor="f-account-language">{t("account.language")}</label>
          <select
            id="f-account-language"
            className="gh-select"
            value={data.profile.locale}
            onChange={async (e) => {
              await api.patch("/api/v1/account/profile", data.csrf, { locale: e.target.value });
              window.location.reload(); // the page, in the language just chosen
            }}
          >
            <option value="">{t("account.language_auto")}</option>
            {data.profile.locales.map((l) => (
              <option key={l} value={l} lang={l}>
                {languageName(l)}
              </option>
            ))}
          </select>
        </div>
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
        <button
          type="button"
          className="gh-button gh-button-secondary"
          onClick={async () => {
            await api.post("/api/v1/account/email/resend", data.csrf, {});
            setNote("account.verify_sent");
          }}
        >
          {t("account.verify_resend")}
        </button>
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
          (sec.identities.length > 0 || sec.passkeys.length > 0) && (
            <button type="button" className="gh-button gh-button-secondary gh-push" disabled={remove.busy} onClick={() => remove.run(() => api.del("/api/v1/account/password", data.csrf))}>
              {t("account.password_remove")}
            </button>
          )
        }
      >
        <input className="gh-hidden" type="email" autoComplete="username" value={data.profile.email} readOnly tabIndex={-1} aria-hidden="true" />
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

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const { t } = useUI();
  return (
    <div className="gh-panel" role="status">
      <p>{t("account.recovery_show")}</p>
      <ul className="gh-codes">
        {codes.map((c) => (
          <li key={c}>
            <code>{c}</code>
          </li>
        ))}
      </ul>
      <div className="gh-actions">
        <button type="button" className="gh-button gh-button-secondary" onClick={() => navigator.clipboard?.writeText(codes.join("\n"))}>
          Copy
        </button>
        <button type="button" className="gh-button gh-button-primary" onClick={onDone}>
          {t("continue")}
        </button>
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
  if (!sec.features.password || !sec.has_password) return null;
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
            <button type="button" className="gh-button gh-button-secondary gh-push" onClick={() => setSetup(undefined)}>
              {t("consent.deny")}
            </button>
          }
        >
          <p className="gh-muted">{t("account.totp_scan")}</p>
          {setup.qr && <img className="gh-qr" src={setup.qr} alt="" width={192} height={192} />}
          <p>
            <code className="gh-secret">{setup.secret.replace(/(.{4})/g, "$1 ").trim()}</code>
          </p>
          <Field label={t("mfa.code")} value={code} onChange={setCode} autoComplete="one-time-code" inputMode="numeric" autoFocus />
        </Form>
      ) : (
        <ul className="gh-list">
          <li>
            <div>
              <div className="gh-strong">{t("account.totp")}</div>
              <div className="gh-muted gh-small">{t(sec.totp ? "account.totp_on" : "account.totp_off")}</div>
            </div>
            {sec.totp ? (
              <button className="gh-button gh-button-small gh-button-secondary" disabled={a.busy} onClick={() => a.run(() => api.del("/api/v1/account/totp", data.csrf))}>
                {t("account.totp_remove")}
              </button>
            ) : (
              <button
                className="gh-button gh-button-small gh-button-primary"
                disabled={a.busy}
                onClick={() => a.run(async () => setSetup(await api.post<TotpSetup>("/api/v1/account/totp", data.csrf)))}
              >
                {t("account.totp_setup")}
              </button>
            )}
          </li>
          {(sec.totp || sec.passkeys.length > 0 || (sec.phone_verified && sec.features.sms)) && (
            <li>
              <div>
                <div className="gh-strong">{t("account.recovery")}</div>
                <div className="gh-muted gh-small">{t("account.recovery_left", { n: String(sec.recovery_codes_left) })}</div>
              </div>
              <button
                className="gh-button gh-button-small gh-button-secondary"
                disabled={a.busy}
                onClick={() => a.run(async () => setCodes((await api.post<{ recovery_codes: string[] }>("/api/v1/account/recovery-codes", data.csrf)).recovery_codes))}
              >
                {t("account.recovery_new")}
              </button>
            </li>
          )}
        </ul>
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
        <ul className="gh-list">
          <li>
            <div>
              <div className="gh-strong" dir="ltr">{sec.phone}</div>
              <div className="gh-muted gh-small">
                {t(!sec.phone_verified ? "account.phone_unverified" : sec.features.sms ? "account.phone_sms_on" : "account.phone_verified")}
              </div>
            </div>
            <button className="gh-button gh-button-small gh-button-secondary" disabled={a.busy} onClick={() => a.run(() => api.del("/api/v1/account/phone", data.csrf))}>
              {t("account.phone_remove")}
            </button>
          </li>
        </ul>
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
            <button type="button" className="gh-button gh-button-secondary gh-push" onClick={() => setSent(undefined)}>
              {t("consent.deny")}
            </button>
          }
        >
          <p className="gh-muted">{t("account.phone_sent", { phone: sent })}</p>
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
  const { t, fmt } = useUI();
  const when = fmt.date;
  const sec = data.security;
  const [name, setName] = useState("");
  const [codes, setCodes] = useState<string[]>();
  const a = useAction(reload);
  if (!sec.features.passkeys) return null;
  return (
    <Section title={t("account.passkeys")}>
      {codes && <RecoveryCodes codes={codes} onDone={() => setCodes(undefined)} />}
      {sec.passkeys.length === 0 ? (
        <p className="gh-muted">{t("account.passkeys_none")}</p>
      ) : (
        <ul className="gh-list">
          {sec.passkeys.map((p) => (
            <li key={p.id}>
              <div>
                <div className="gh-strong">{p.name}</div>
                <div className="gh-muted gh-small">
                  {when(p.created_at)} · {t("account.app_last_used", { when: when(p.last_used_at) })}
                </div>
              </div>
              <button
                className="gh-button gh-button-small gh-button-secondary"
                disabled={a.busy}
                onClick={() => a.run(() => api.del(`/api/v1/account/passkeys/${encodeURIComponent(p.id)}`, data.csrf))}
              >
                {t("account.passkey_remove")}
              </button>
            </li>
          ))}
        </ul>
      )}
      <Alert code={a.err} />
      {passkeysSupported() && (
        <form
          className="gh-form gh-inline"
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
          <button className="gh-button gh-button-primary" type="submit" disabled={a.busy}>
            {t("account.passkey_add")}
          </button>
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
      <ul className="gh-list">
        {sec.identities.map((i) => (
          <li key={i.id}>
            <div>
              <div className="gh-strong">{i.provider}</div>
              <div className="gh-muted gh-small">{i.email}</div>
            </div>
            <button className="gh-button gh-button-small gh-button-secondary" disabled={a.busy} onClick={() => a.run(() => api.del(`/api/v1/account/identities/${encodeURIComponent(i.id)}`, data.csrf))}>
              {t("account.unlink")}
            </button>
          </li>
        ))}
      </ul>
      <Alert code={a.err} />
      {sec.features.link && (
        <div className="gh-stack">
          {sec.linkable.map((p) => (
            <button
              key={p.id}
              type="button"
              className="gh-button gh-button-provider"
              data-provider={p.id}
              disabled={a.busy}
              onClick={() => a.run(async () => go((await api.post<{ redirect: string }>(`/api/v1/account/link/${encodeURIComponent(p.id)}`, data.csrf)).redirect))}
            >
              {t("account.link", { provider: p.name })}
            </button>
          ))}
        </div>
      )}
    </Section>
  );
}

export function DeleteAccount({ data }: { data: Account }) {
  const { t } = useUI();
  const [confirm, setConfirm] = useState("");
  if (!data.security.features.delete) return null;
  return (
    <Section title={t("account.danger")}>
      <p className="gh-muted">{t("account.delete_body")}</p>
      <Form
        danger
        submit={t("account.delete_button")}
        onSubmit={async () => {
          const r = await guarded(api.del<{ redirect: string }>("/api/v1/account", data.csrf, { confirm }));
          go(r.redirect);
        }}
      >
        <Field label={t("account.delete_confirm", { word: "delete" })} value={confirm} onChange={setConfirm} autoComplete="off" />
      </Form>
    </Section>
  );
}
