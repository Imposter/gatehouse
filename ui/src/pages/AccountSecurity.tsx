import { useState } from "react";
import { KeyRound, Link2, List as ListIcon, Lock, Mail, MessageSquare, ShieldCheck } from "lucide-react";
import { useUI } from "../App";
import { api, go, type Account, type TotpSetup } from "../api";
import { passkeysSupported } from "../passkey";
import { Alert, Btn, ConfirmButton, Pill, WhenIn } from "../ui";
import { DialogCancel, dots, FormDialog, Group, Row, RowBtn, rowButton, RowIcon, Rows } from "./AccountParts";
import {
  canRemovePassword,
  hasSecondStep,
  PasskeyForm,
  PasswordForm,
  PhoneForm,
  RecoveryCodes,
  signsInHere,
  TotpForm,
  useAction,
  type Reload,
} from "./Security";

/**
 * Sign-in and security: each way in, and each second step, is a row that says how it stands
 * and has one button. What a button needs to ask, it asks in a dialog.
 */
export function SecurityView({ data, reload }: { data: Account; reload: Reload }) {
  const { t } = useUI();
  const sec = data.security;
  const a = useAction(reload);
  const [open, setOpen] = useState<"password" | "passkey">();
  const [setup, setSetup] = useState<TotpSetup>();
  const [codes, setCodes] = useState<string[]>();
  const [note, setNote] = useState<string>();
  const start = (fn: () => Promise<unknown>) => {
    setNote(undefined);
    return a.run(fn);
  };
  const close = () => setOpen(undefined);
  const second = hasSecondStep(data);
  const secondRows = signsInHere(data) || second || (sec.features.phone && sec.features.sms);
  return (
    <>
      <Alert code={a.err} />
      <Alert code={note} kind="info" />
      <Group title={t("account.methods")} help={t("account.methods_body")}>
        <Rows>
          {sec.features.passkeys &&
            sec.passkeys.map((p) => (
              <Row
                key={p.id}
                icon={<RowIcon icon={KeyRound} />}
                title={p.name}
                meta={dots(
                  t("account.passkey"),
                  p.last_used_at ? <WhenIn ago text={t("account.app_last_used", { when: WhenIn.mark })} unix={p.last_used_at} /> : t("account.never_used"),
                )}
                actions={
                  <ConfirmButton
                    quiet
                    small
                    className={rowButton}
                    ariaLabel={`${t("account.passkey_remove")}: ${p.name}`}
                    label={t("account.passkey_remove")}
                    title={t("account.passkey_remove_title", { name: p.name })}
                    body={t("account.passkey_remove_body")}
                    disabled={a.busy}
                    onConfirm={() => start(() => api.del(`/api/v1/account/passkeys/${encodeURIComponent(p.id)}`, data.csrf))}
                  />
                }
              />
            ))}
          {sec.features.passkeys && passkeysSupported() && (
            <Row
              icon={<RowIcon icon={KeyRound} />}
              title={t("account.passkey_add")}
              meta={t("account.passkey_add_body")}
              actions={
                <RowBtn add of={t("account.passkey")} onClick={() => setOpen("passkey")}>
                  {t("account.add")}
                </RowBtn>
              }
            />
          )}
          {sec.features.password && (
            <Row
              icon={<RowIcon icon={Lock} />}
              title={t("account.password")}
              meta={sec.has_password ? t(second ? "account.password_second" : "account.password_alone") : t("account.not_set")}
              actions={
                <RowBtn add={!sec.has_password} of={t("account.password")} onClick={() => setOpen("password")}>
                  {t(sec.has_password ? "account.change" : "account.add")}
                </RowBtn>
              }
            />
          )}
          {sec.email_sign_in && <Row icon={<RowIcon icon={Mail} />} title={t("account.email_code")} meta={data.profile.email} />}
          {sec.identities.map((i) => (
            <Row
              key={i.id}
              icon={<RowIcon icon={Link2} />}
              title={i.provider}
              meta={dots(i.email, i.last_login_at ? <WhenIn ago text={t("account.app_last_used", { when: WhenIn.mark })} unix={i.last_login_at} /> : null)}
              actions={
                <ConfirmButton
                  quiet
                  small
                  className={rowButton}
                  ariaLabel={`${t("account.unlink")}: ${i.provider}`}
                  label={t("account.unlink")}
                  title={t("account.unlink_title", { provider: i.provider })}
                  body={t("account.unlink_body", { provider: i.provider })}
                  disabled={a.busy}
                  onConfirm={() => start(() => api.del(`/api/v1/account/identities/${encodeURIComponent(i.id)}`, data.csrf))}
                />
              }
            />
          ))}
          {sec.features.link &&
            sec.linkable.map((p) => (
              <Row
                key={p.id}
                icon={<RowIcon icon={Link2} />}
                title={p.name}
                meta={t("account.not_linked")}
                actions={
                  <RowBtn
                    add
                    of={p.name}
                    className="gh-button-provider"
                    data-provider={p.id}
                    disabled={a.busy}
                    onClick={() => start(async () => go((await api.post<{ redirect: string }>(`/api/v1/account/link/${encodeURIComponent(p.id)}`, data.csrf)).redirect))}
                  >
                    {t("account.link_short")}
                  </RowBtn>
                }
              />
            ))}
        </Rows>
      </Group>
      {secondRows && (
        <Group title={t("account.second")} help={t("account.second_body")}>
          <Rows>
            {(signsInHere(data) || sec.totp) && (
              <Row
                icon={<RowIcon icon={ShieldCheck} />}
                title={t("account.totp")}
                meta={t(sec.totp ? "account.totp_on" : "account.totp_off")}
                actions={
                  sec.totp ? (
                    <ConfirmButton
                      quiet
                      small
                      className={rowButton}
                      ariaLabel={`${t("account.totp_remove")}: ${t("account.totp")}`}
                      label={t("account.totp_remove")}
                      title={t("account.totp_remove_title")}
                      body={t("account.totp_remove_body")}
                      disabled={a.busy}
                      onConfirm={() => start(() => api.del("/api/v1/account/totp", data.csrf))}
                    />
                  ) : (
                    <RowBtn
                      add
                      of={t("account.totp")}
                      disabled={a.busy}
                      onClick={() => start(async () => setSetup(await api.post<TotpSetup>("/api/v1/account/totp", data.csrf)))}
                    >
                      {t("account.totp_setup")}
                    </RowBtn>
                  )
                }
              />
            )}
            {sec.features.phone && sec.features.sms && <PhoneRow data={data} reload={reload} onCodes={setCodes} title={t("account.phone_codes")} />}
            {second && (
              <Row
                icon={<RowIcon icon={ListIcon} />}
                title={t("account.recovery")}
                meta={dots(t("account.recovery_left", { n: String(sec.recovery_codes_left) }), t("account.recovery_body"))}
                actions={
                  <RowBtn
                    of={t("account.recovery")}
                    disabled={a.busy}
                    onClick={() =>
                      start(async () => setCodes((await api.post<{ recovery_codes: string[] }>("/api/v1/account/recovery-codes", data.csrf)).recovery_codes))
                    }
                  >
                    {t("account.recovery_new")}
                  </RowBtn>
                }
              />
            )}
          </Rows>
        </Group>
      )}

      {open === "password" && (
        <FormDialog
          title={t(sec.has_password ? "account.password_change" : "account.password_set")}
          body={t("account.password_dialog")}
          onClose={close}
        >
          <PasswordForm
            data={data}
            reload={reload}
            onDone={() => {
              close();
              setNote("account.password_changed");
            }}
            secondary={
              <>
                <DialogCancel />
                {canRemovePassword(data) && (
                  <Btn
                    type="button"
                    tone="danger"
                    className="ms-auto"
                    disabled={a.busy}
                    onClick={() => {
                      close();
                      start(() => api.del("/api/v1/account/password", data.csrf));
                    }}
                  >
                    {t("account.password_remove")}
                  </Btn>
                )}
              </>
            }
          />
        </FormDialog>
      )}
      {open === "passkey" && (
        <FormDialog title={t("account.passkey_add")} body={t("account.passkey_add_body")} onClose={close}>
          <PasskeyForm
            data={data}
            reload={reload}
            onDone={(c) => {
              close();
              setCodes(c);
            }}
            secondary={<DialogCancel />}
          />
        </FormDialog>
      )}
      {setup && (
        <FormDialog title={t("account.totp")} onClose={() => setSetup(undefined)} keep>
          <TotpForm
            data={data}
            reload={reload}
            setup={setup}
            onDone={(c) => {
              setSetup(undefined);
              setCodes(c);
            }}
            secondary={<DialogCancel />}
          />
        </FormDialog>
      )}
      {codes && <CodesDialog codes={codes} onDone={() => setCodes(undefined)} />}
    </>
  );
}

/** New recovery codes, which the user has to dismiss: they are shown once. */
export function CodesDialog({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const { t } = useUI();
  return (
    <FormDialog title={t("account.recovery")} onClose={onDone} keep>
      <RecoveryCodes codes={codes} onDone={onDone} />
    </FormDialog>
  );
}

/** The phone number: with the second steps where codes are texted to it, else with the personal info. */
export function PhoneRow({ data, reload, onCodes, title }: { data: Account; reload: Reload; onCodes: (codes?: string[]) => void; title?: string }) {
  const { t } = useUI();
  const sec = data.security;
  const [open, setOpen] = useState(false);
  const a = useAction(reload);
  const number = sec.phone ? <span dir="ltr">{sec.phone}</span> : t("account.not_set");
  const pill = sec.phone && !sec.phone_verified && <Pill tone="warning">{t("account.phone_unverified")}</Pill>;
  return (
    <>
      <Row
        icon={title ? <RowIcon icon={MessageSquare} /> : undefined}
        label={title ? undefined : t("account.phone")}
        title={title ?? number}
        pills={pill}
        meta={title ? number : undefined}
        actions={
          <RowBtn add={!sec.phone} of={t("account.phone")} disabled={a.busy} onClick={() => setOpen(true)}>
            {t(sec.phone ? "account.change" : "account.add")}
          </RowBtn>
        }
      >
        {a.err && (
          <div className="mt-2">
            <Alert code={a.err} />
          </div>
        )}
      </Row>
      {open && (
        <FormDialog title={t("account.phone")} onClose={() => setOpen(false)}>
          <PhoneForm
            data={data}
            reload={reload}
            onDone={(c) => {
              setOpen(false);
              onCodes(c);
            }}
            cancel={<DialogCancel />}
            secondary={
              <>
                <DialogCancel />
                {sec.phone && (
                  <Btn
                    type="button"
                    tone="danger"
                    className="ms-auto"
                    disabled={a.busy}
                    onClick={() => {
                      setOpen(false);
                      a.run(() => api.del("/api/v1/account/phone", data.csrf));
                    }}
                  >
                    {t("account.phone_remove")}
                  </Btn>
                )}
              </>
            }
          />
        </FormDialog>
      )}
    </>
  );
}
