import { useEffect, useState, type ReactNode } from "react";
import { useUI } from "../App";
import { api, ApiError, go, type Account, type TotpSetup } from "../api";
import { passkeyCreate, passkeysSupported, type PasskeyCreation } from "../passkey";
import { Alert, Btn, ConfirmButton, errorCode, Field, Form, Item, List, Muted, passwordHint, Pill, Section, WhenIn } from "../ui";

/**
 * The account's forms (name, email, password, authenticator app, phone, passkey), and each
 * as a section of its own for the required-actions page (Actions.tsx). The account page
 * shows them in dialogs (AccountSecurity.tsx).
 */

export type Reload = () => Promise<void>;

/** Runs an account change; a stale sign-in sends the user to confirm it's them. */
export function useAction(reload: Reload) {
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
export async function guarded<T>(p: Promise<T>): Promise<T> {
  try {
    return await p;
  } catch (e) {
    if (e instanceof ApiError && e.code === "reauth_required" && e.loginUrl) go(e.loginUrl);
    throw e;
  }
}

interface FormProps {
  data: Account;
  reload: Reload;
  /** Beside the submit button. */
  secondary?: ReactNode;
}
type WithCodes = { recovery_codes?: string[] };

// ---- the forms ---------------------------------------------------------------------------

export function NameForm({ data, reload, onDone, secondary }: FormProps & { onDone: () => void }) {
  const { t } = useUI();
  const [name, setName] = useState(data.profile.name);
  return (
    <Form
      submit={t("account.save")}
      secondary={secondary}
      onSubmit={async () => {
        await api.patch("/api/v1/account/profile", data.csrf, { name });
        await reload();
        onDone();
      }}
    >
      <Field label={t("account.name")} value={name} onChange={setName} autoComplete="name" required={false} />
    </Form>
  );
}

/** onDone gets the address still to be confirmed, or "" when the change is made. */
export function EmailForm({ data, reload, onDone, secondary }: FormProps & { onDone: (pending: string) => void }) {
  const { t } = useUI();
  const [email, setEmail] = useState(data.profile.email);
  return (
    <Form
      submit={t("account.change_email")}
      secondary={secondary}
      onSubmit={async () => {
        const r = await guarded(api.post<{ pending: boolean }>("/api/v1/account/email", data.csrf, { email }));
        await reload();
        onDone(r.pending ? email : "");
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
  );
}

/** Whether the account has another way in, so its password can go. */
export const canRemovePassword = ({ security: s }: Account) => s.has_password && (s.email_sign_in || s.identities.length > 0 || s.passkeys.length > 0);

export function PasswordForm({ data, reload, onDone, secondary }: FormProps & { onDone: () => void }) {
  const { t } = useUI();
  const sec = data.security;
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  return (
    <Form
      submit={sec.has_password ? t("account.password_change") : t("account.password_set")}
      secondary={secondary}
      onSubmit={async () => {
        await guarded(api.post("/api/v1/account/password", data.csrf, { current, new: next }));
        setCurrent("");
        setNext("");
        await reload();
        onDone();
      }}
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
  );
}

/** New recovery codes, shown once. */
export function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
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

/** An authenticator app's code to scan, and the first code it shows. */
export function TotpForm({ data, reload, setup, onDone, secondary }: FormProps & { setup: TotpSetup; onDone: (codes?: string[]) => void }) {
  const { t } = useUI();
  const [code, setCode] = useState("");
  const [qr, setQR] = useState<string>();
  useEffect(() => {
    import("qrcode").then((m) => m.default.toDataURL(setup.uri, { margin: 1, width: 192 })).then(setQR, () => {});
  }, [setup.uri]);
  return (
    <Form
      submit={t("mfa.verify")}
      secondary={secondary}
      onSubmit={async () => {
        const r = await guarded(api.post<WithCodes>("/api/v1/account/totp/confirm", data.csrf, { code }));
        onDone(r.recovery_codes);
        await reload();
      }}
    >
      <Muted>{t("account.totp_scan")}</Muted>
      {/* White behind the code, in dark mode too: scanners need the contrast. */}
      {qr && <img className="gh-qr block size-48 rounded-lg bg-white p-2 [image-rendering:pixelated]" src={qr} alt="" width={192} height={192} />}
      <p>
        <code className="gh-secret font-mono text-sm tracking-[0.04em] break-all">{setup.secret.replace(/(.{4})/g, "$1 ").trim()}</code>
      </p>
      <Field label={t("mfa.code")} value={code} onChange={setCode} autoComplete="one-time-code" inputMode="numeric" autoFocus />
    </Form>
  );
}

/** A phone number, then the code texted to it. */
export function PhoneForm({ data, reload, onDone, secondary, cancel }: FormProps & { onDone: (codes?: string[]) => void; cancel?: ReactNode }) {
  const { t } = useUI();
  const [phone, setPhone] = useState("");
  const [sent, setSent] = useState<string>();
  const [code, setCode] = useState("");
  if (sent)
    return (
      <Form
        key="code"
        submit={t("mfa.verify")}
        onSubmit={async () => {
          const r = await guarded(api.post<WithCodes>("/api/v1/account/phone/verify", data.csrf, { code }));
          setSent(undefined);
          setCode("");
          setPhone("");
          onDone(r.recovery_codes);
          await reload();
        }}
        secondary={
          cancel ?? (
            <Btn type="button" onClick={() => setSent(undefined)}>
              {t("account.cancel")}
            </Btn>
          )
        }
      >
        <Muted>{t("account.phone_sent", { phone: sent })}</Muted>
        <Field label={t("mfa.code")} value={code} onChange={setCode} autoComplete="one-time-code" inputMode="numeric" autoFocus />
      </Form>
    );
  return (
    <Form
      key="number"
      submit={t(data.security.phone ? "account.phone_change" : "account.phone_add")}
      secondary={secondary}
      onSubmit={async () => {
        await guarded(api.post("/api/v1/account/phone", data.csrf, { phone }));
        setSent(phone);
      }}
    >
      <Field label={t("account.phone_new")} type="tel" value={phone} onChange={setPhone} autoComplete="tel" hint={t("account.phone_hint")} />
    </Form>
  );
}

/** Names a passkey and makes it. */
export function PasskeyForm({ data, reload, onDone, secondary }: FormProps & { onDone: (codes?: string[]) => void }) {
  const { t } = useUI();
  const [name, setName] = useState("");
  return (
    <Form
      submit={t("account.passkey_add")}
      secondary={secondary}
      onSubmit={async () => {
        const opts = await guarded(api.post<PasskeyCreation>("/api/v1/account/passkeys/begin", data.csrf));
        const credential = await passkeyCreate(opts);
        const r = await guarded(api.post<WithCodes>("/api/v1/account/passkeys/finish", data.csrf, { name, credential }));
        setName("");
        onDone(r.recovery_codes);
        await reload();
      }}
    >
      <Field label={t("account.passkey_name")} value={name} onChange={setName} required={false} />
    </Form>
  );
}

/** Whether recovery codes are of use: there is a second step to lose. */
export const hasSecondStep = ({ security: s }: Account) => s.totp || s.passkeys.length > 0 || (s.phone_verified && s.features.sms);

/** Whether a sign-in can start with a password or an emailed code, which a second step then backs up. */
export const signsInHere = ({ security: s }: Account) => (s.features.password && s.has_password) || s.email_sign_in;

// ---- sections, for the required-actions page ------------------------------------------------

export function Profile({ data, reload }: { data: Account; reload: Reload }) {
  const { t } = useUI();
  const [note, setNote] = useState<string>();
  return (
    <Section title={t("account.profile")}>
      <Alert code={note} kind="info" />
      <NameForm data={data} reload={reload} onDone={() => setNote("account.saved")} />
      {data.security.features.email && (
        <EmailForm data={data} reload={reload} onDone={(email) => setNote(email ? t("account.email_pending", { email }) : "account.saved")} />
      )}
    </Section>
  );
}

export function Password({ data, reload }: { data: Account; reload: Reload }) {
  const { t } = useUI();
  const [note, setNote] = useState<string>();
  if (!data.security.features.password) return null;
  return (
    <Section title={t("account.password")}>
      <Alert code={note} kind="info" />
      <PasswordForm data={data} reload={reload} onDone={() => setNote("account.password_changed")} />
    </Section>
  );
}

export function TwoStep({ data, reload }: { data: Account; reload: Reload }) {
  const { t } = useUI();
  const [setup, setSetup] = useState<TotpSetup>();
  const [codes, setCodes] = useState<string[]>();
  const a = useAction(reload);
  // An authenticator app is the second step after a password or an emailed code.
  if (!signsInHere(data)) return null;
  const on = data.security.totp;
  return (
    <Section title={t("mfa.title")}>
      {codes && <RecoveryCodes codes={codes} onDone={() => setCodes(undefined)} />}
      <Alert code={a.err} />
      {setup ? (
        <TotpForm
          data={data}
          reload={reload}
          setup={setup}
          onDone={(c) => {
            setSetup(undefined);
            setCodes(c);
          }}
          secondary={
            <Btn type="button" onClick={() => setSetup(undefined)}>
              {t("account.cancel")}
            </Btn>
          }
        />
      ) : (
        <List>
          <Item
            title={t("account.totp")}
            pills={<Pill tone={on ? "success" : "neutral"}>{t(on ? "account.totp_on" : "account.totp_off")}</Pill>}
            actions={
              !on && (
                <Btn small tone="primary" disabled={a.busy} onClick={() => a.run(async () => setSetup(await api.post<TotpSetup>("/api/v1/account/totp", data.csrf)))}>
                  {t("account.totp_setup")}
                </Btn>
              )
            }
          />
        </List>
      )}
    </Section>
  );
}

/** The account's phone number: added once the code texted to it is typed back. */
export function Phone({ data, reload }: { data: Account; reload: Reload }) {
  const { t } = useUI();
  const sec = data.security;
  const [codes, setCodes] = useState<string[]>();
  if (!sec.features.phone) return null;
  return (
    <Section title={t("account.phone")}>
      {codes && <RecoveryCodes codes={codes} onDone={() => setCodes(undefined)} />}
      {sec.phone && (
        <List>
          <Item
            title={<span dir="ltr">{sec.phone}</span>}
            pills={<Pill tone={sec.phone_verified ? "success" : "warning"}>{t(sec.phone_verified ? "account.phone_verified" : "account.phone_unverified")}</Pill>}
            meta={[sec.phone_verified && sec.features.sms && t("account.phone_sms")]}
          />
        </List>
      )}
      <PhoneForm data={data} reload={reload} onDone={setCodes} />
    </Section>
  );
}

export function Passkeys({ data, reload }: { data: Account; reload: Reload }) {
  const { t } = useUI();
  const sec = data.security;
  const [codes, setCodes] = useState<string[]>();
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
              meta={[<WhenIn text={t("account.added", { when: WhenIn.mark })} unix={p.created_at} />]}
            />
          ))}
        </List>
      )}
      {passkeysSupported() && <PasskeyForm data={data} reload={reload} onDone={setCodes} />}
    </Section>
  );
}

export function DeleteAccount({ data }: { data: Account }) {
  const { t } = useUI();
  if (!data.security.features.delete) return null;
  return (
    <section className="gh-section flex flex-wrap items-center justify-between gap-x-6 gap-y-3 border-t border-border pt-6">
      <div className="min-w-0 flex-1 basis-72">
        <h2 className="text-base font-semibold">{t("account.danger")}</h2>
        <Muted>{t("account.delete_body")}</Muted>
      </div>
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
    </section>
  );
}
