import { useId, useState } from "react";
import { useUI } from "../App";
import { useOps, type TestKind, type TestSendResult } from "./api/ops";
import { ActionError, Button, Dialog, Field, Icon, useAsyncAction } from "./components";
import { CodeBlock } from "./pages/opsParts";

/** The settings whose rows offer a test send, and what they send. */
export const testKindOf: Record<string, TestKind> = { smtp: "mail", sendgrid: "mail", twilio_email: "mail", sms: "sms" };

/** "Send a test" on an email or SMS setting: a message sent now, and the provider's answer. */
export function TestSendButton({ kind }: { kind: TestKind }) {
  const { t } = useUI();
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button small icon="send" onClick={() => setOpen(true)}>
        {t("admin.ops.set.test.button")}
      </Button>
      {open && <TestSendDialog kind={kind} onClose={() => setOpen(false)} />}
    </>
  );
}

function TestSendDialog({ kind, onClose }: { kind: TestKind; onClose: () => void }) {
  const { t } = useUI();
  const ops = useOps();
  const sending = useAsyncAction();
  const [to, setTo] = useState("");
  const [result, setResult] = useState<TestSendResult>();
  const formId = useId();
  const title = t(`admin.ops.set.test.${kind}_title`);
  const send = () => {
    setResult(undefined);
    sending.run(() => ops.testSend(kind, to.trim()), { action: title, then: setResult });
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title={title}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t("admin.close")}
          </Button>
          <Button variant="primary" type="submit" form={formId} busy={sending.busy} disabled={!to.trim()}>
            {t("admin.ops.set.test.send")}
          </Button>
        </>
      }
    >
      <form
        id={formId}
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          send();
        }}
      >
        <p className="m-0 text-sm text-muted-foreground">{t(`admin.ops.set.test.${kind}_body`)}</p>
        <Field
          label={t(`admin.ops.set.test.${kind}_to`)}
          type={kind === "mail" ? "email" : "tel"}
          value={to}
          onChange={setTo}
          mono={kind === "sms"}
          placeholder={kind === "mail" ? "you@example.com" : "+14155550123"}
          hint={kind === "sms" ? t("admin.ops.set.test.sms_hint") : undefined}
          autoFocus
        />
      </form>
      {result &&
        (result.failure ? (
          <div className="flex flex-col gap-1.5 rounded-md bg-danger px-3 py-2 text-danger-foreground" role="alert">
            <p className="m-0 flex items-center gap-2 text-sm font-medium">
              <Icon name="alert" size={16} />
              {t("admin.ops.set.test.failed", { provider: result.provider })}
            </p>
            <CodeBlock label={t("admin.ops.set.test.failed", { provider: result.provider })} className="bg-transparent break-words whitespace-pre-wrap">
              {result.failure}
            </CodeBlock>
          </div>
        ) : (
          <p className="m-0 flex items-center gap-2 rounded-md bg-success px-3 py-2 text-sm text-success-foreground" role="status">
            <Icon name="check" size={16} />
            {t(`admin.ops.set.test.sent_${kind}`, { provider: result.provider })}
          </p>
        ))}
      <ActionError err={sending.err} />
    </Dialog>
  );
}
