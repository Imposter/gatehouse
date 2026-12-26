import { useMemo, useState } from "react";
import { useUI } from "../../App";
import type { ClientEntity, ClientSpec, TokenExchangePolicy } from "../api/apps";
import { useConsole, usePage, useRoute } from "../context";
import { link, linkWith } from "../route";
import {
  activeTab,
  Button,
  Checkbox,
  ChipsField,
  ConfirmDialog,
  CopyField,
  Field,
  Fieldset,
  ListField,
  PageHeader,
  Panel,
  Pending,
  RadioCards,
  SecretDialog,
  Select,
  Tabs,
  Toggle,
  TypedConfirmDialog,
  useAsyncAction,
  useLoad,
  useFormat,
  useToast,
  type TabItem,
} from "../components";
import {
  applyKind,
  AUTH_METHODS,
  authMethodOf,
  changedKeys,
  CLIENT_SECTIONS,
  clean,
  clientKind,
  clientProblems,
  countBySection,
  GRANT,
  GRANTS,
  grantsOf,
  newClient,
  STANDARD_SCOPES,
  TLS_FIELDS,
  type ClientKind,
  type Problems,
  type TLSField,
} from "./appsForm";
import { NEW } from "./Clients";
import {
  AccessFields,
  EditorLayout,
  EntityBadges,
  EntityNotes,
  formGrid,
  JsonView,
  ProblemLine,
  rowErrors,
  SaveBar,
  SectionHint,
  ToggleRows,
  useApps,
  useCanEdit,
  useEditableSource,
  useChangedBy,
  useProblemSummary,
  useProblemText,
} from "./appsShared";

// One client: a typed form in sections (SectionNav), with the whole definition as JSON in
// the Advanced tab. Both edit one draft, saved from the bar at the bottom. The form covers
// config.Client's fields but a few (inline jwks, the client's own roles, claim mappers),
// which stay in the JSON and are kept as they are.

/** The problem keys shown for a new client before Save is pressed: those of the fields touched. */
function touched(problems: Problems, changed: string[]): Problems {
  const fieldOf = (k: string) => (k === "tls_identity" ? TLS_FIELDS : [k.split(".")[0]]);
  return Object.fromEntries(Object.entries(problems).filter(([k]) => fieldOf(k).some((f) => changed.includes(f))));
}

export function ClientEditor({ id }: { id: string }) {
  const { t } = useUI();
  const apps = useApps();
  const create = id === NEW;
  const title = create ? t("admin.apps.client.new") : id;
  usePage({
    title,
    crumbs: [{ label: t("admin.nav.group.applications") }, { label: t("admin.nav.clients"), href: link("clients") }, { label: title }],
  });
  const loaded = useLoad<ClientEntity | undefined>(() => (create ? Promise.resolve(undefined) : apps.client(id)), [id]);
  const groups = useLoad(() => apps.groupNames().catch(() => [] as string[]));
  const resources = useLoad(() => apps.resources().catch(() => []));
  const clients = useLoad(() => apps.clients().catch(() => []));
  if (!create && !loaded.data) {
    return (
      <>
        <PageHeader title={title} />
        <Pending err={loaded.err} onRetry={loaded.reload} />
      </>
    );
  }
  return (
    <Editor
      key={loaded.data?.updated_at ?? 0}
      id={id}
      entity={loaded.data}
      reload={loaded.reload}
      groups={groups.data ?? []}
      resourceURLs={resources.data?.map((r) => r.name) ?? []}
      resourceScopes={Array.from(new Set(resources.data?.flatMap((r) => r.spec.scopes ?? []) ?? []))}
      clientIDs={clients.data?.map((c) => c.client_id).filter((c) => c !== id) ?? []}
    />
  );
}

/** The app attestation lists: the field, its add button, a placeholder and a hint. */
const attestationLists = [
  ["apple_app_ids", "admin.apps.add_app_id", "ABCDE12345.com.example.app", "admin.apps.client.apple_app_ids_hint"],
  ["android_packages", "admin.apps.add_package", "com.example.app", ""],
  ["android_certificates", "admin.apps.add_certificate", "AB:CD:…", "admin.apps.client.android_certificates_hint"],
] as const;

function Editor({
  id,
  entity,
  reload,
  groups,
  resourceURLs,
  resourceScopes,
  clientIDs,
}: {
  id: string;
  entity?: ClientEntity;
  reload: () => Promise<void>;
  groups: string[];
  resourceURLs: string[];
  resourceScopes: string[];
  clientIDs: string[];
}) {
  const { t } = useUI();
  const f = useFormat();
  const summary = useProblemSummary();
  const { tab } = useRoute();
  const { can } = useConsole();
  const apps = useApps();
  const toast = useToast();
  const text = useProblemText();
  const changedBy = useChangedBy();
  const create = !entity;
  const canEdit = useCanEdit();
  const editableSource = useEditableSource();
  const readOnly = !canEdit || (entity !== undefined && !editableSource(entity.source));
  const original = useMemo<ClientSpec>(() => entity?.spec ?? newClient("web"), [entity]);
  const [draft, setDraft] = useState<ClientSpec>(original);
  const [jsonOK, setJsonOK] = useState(true);
  const [attempted, setAttempted] = useState(false);
  const [secret, setSecret] = useState<{ value: string; title: string; body: string; then?: () => void }>();
  const [rotating, setRotating] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const save = useAsyncAction();

  const hasSecret = !!entity?.has_secret && !draft.token_endpoint_auth_method;
  const problemsAll = clientProblems(draft, { create, hasSecret });
  const changed = changedKeys(original, draft);
  const problems = readOnly ? {} : create && !attempted ? touched(problemsAll, changed) : problemsAll;
  const errorCount = Object.keys(problemsAll).length;
  const perSection = countBySection(problems, CLIENT_SECTIONS);
  const set = (patch: Partial<ClientSpec>) => setDraft((d) => ({ ...d, ...patch }));
  const grants = grantsOf(draft);
  const g = (x: string) => grants.includes(x);
  const method = authMethodOf(draft, hasSecret);
  const kind = clientKind(draft, hasSecret);
  const clientID = entity?.client_id ?? draft.client_id ?? "";
  const name = entity?.spec.name || entity?.name || draft.name || clientID;
  const signsIn = g(GRANT.code) || g(GRANT.device) || g(GRANT.ciba);

  const tabs: TabItem[] = [
    { id: "settings", label: t("admin.apps.tab.settings") },
    { id: "json", label: t("admin.apps.tab.json") },
  ];
  const current = activeTab(tabs, tab);
  const base = ["clients", id];

  const doSave = () => {
    setAttempted(true);
    if (!jsonOK || errorCount > 0) return;
    const spec = clean(draft);
    save.run(() => (create ? apps.createClient(spec) : apps.updateClient(id, spec)), {
      action: t(create ? "admin.apps.client.creating" : "admin.apps.client.saving", { name: spec.client_id ?? id }),
      then: async (r) => {
        const target = r.entity.name;
        const after = create ? () => (window.location.hash = link("clients", target)) : () => reload();
        toast(t(create ? "admin.apps.client.created" : "admin.apps.saved", { name: target }));
        if (r.secret) {
          setSecret({ value: r.secret, title: t("admin.apps.client.secret_title", { name: target }), body: t("admin.apps.client.secret_new"), then: after });
        } else {
          await after();
        }
      },
    });
  };

  const tokenExchange = (patch: Partial<TokenExchangePolicy>) => set({ token_exchange: { ...(draft.token_exchange ?? {}), ...patch } });
  const toggleGrant = (value: string, on: boolean) => {
    const next = on ? [...grants, value] : grants.filter((x) => x !== value);
    set({ grant_types: GRANTS.map((x) => x.value).filter((x) => next.includes(x)).concat(next.filter((x) => !GRANTS.some((y) => y.value === x))) });
  };
  const tlsField: TLSField = TLS_FIELDS.find((f) => draft[f]?.trim()) ?? "tls_client_auth_subject_dn";
  const setTLS = (field: TLSField, value: string) => set(Object.fromEntries(TLS_FIELDS.map((f) => [f, f === field ? value : undefined])) as Partial<ClientSpec>);
  const disabled = readOnly;

  const header = (
    <PageHeader
      title={create ? t("admin.apps.client.new") : name}
      badges={entity && <EntityBadges source={entity.source} problem={entity.problem} dirty={!readOnly && changed.length > 0} />}
      subtitle={
        entity && (
          <>
            <span className="font-mono text-[0.8125rem]">{entity.client_id}</span> · {f.clientType(kind)}
            {entity.source === "database" && <> · {t("admin.apps.instances")}</>}
          </>
        )
      }
      actions={
        entity &&
        !readOnly && (
          <>
            {entity.has_secret && (
              <Button icon="key" onClick={() => setRotating(true)}>
                {t("admin.apps.rotate")}
              </Button>
            )}
            <Button variant="danger" onClick={() => setDeleting(true)}>
              {t("admin.delete")}
            </Button>
          </>
        )
      }
    />
  );

  const form = (
    <EditorLayout
      label={t("admin.apps.client.sections")}
      sections={[
        { id: "cl-general", label: t("admin.apps.sec.general"), errors: perSection.general },
        { id: "cl-signin", label: t("admin.apps.sec.signin"), errors: perSection.signin },
        { id: "cl-tokens", label: t("admin.apps.sec.tokens"), errors: perSection.tokens },
        { id: "cl-security", label: t("admin.apps.sec.security"), errors: perSection.security },
        { id: "cl-logout", label: t("admin.apps.sec.logout"), errors: perSection.logout },
        { id: "cl-access", label: t("admin.apps.sec.access"), errors: perSection.access },
        { id: "cl-advanced", label: t("admin.apps.sec.advanced"), errors: perSection.advanced },
      ]}
    >
      <Panel id="cl-general" title={t("admin.apps.sec.general")}>
        <div className={formGrid}>
          <Field label={t("admin.apps.client.name")} value={draft.name ?? ""} onChange={(v) => set({ name: v })} hint={t("admin.apps.client.name_hint")} readOnly={disabled} />
          {create ? (
            <Field
              label={t("admin.apps.client.id")}
              value={draft.client_id ?? ""}
              onChange={(v) => set({ client_id: v })}
              required
              mono
              hint={t("admin.apps.client.id_hint")}
              error={text(problems.client_id)}
              autoComplete="off"
            />
          ) : (
            <CopyField label={t("admin.apps.client.id")} value={clientID} hint={t("admin.apps.client.id_fixed")} />
          )}
          <Select<ClientKind>
            label={t("admin.apps.col.type")}
            value={kind}
            onChange={(k) => setDraft((d) => applyKind(d, k))}
            disabled={disabled}
            hint={t("admin.apps.client.type_hint")}
            options={(["web", "public", "service", "device"] as const).map((k) => ({ value: k, label: f.clientType(k, "long") }))}
          />
          <Field label={t("admin.apps.theme")} value={draft.theme ?? ""} onChange={(v) => set({ theme: v })} hint={t("admin.apps.theme_hint")} readOnly={disabled} mono />
        </div>
        <Toggle
          label={t("admin.apps.client.first_party")}
          description={text(problems.first_party) ?? t("admin.apps.client.first_party_d")}
          checked={!!draft.first_party}
          onChange={(v) => set({ first_party: v })}
          disabled={disabled}
        />
        {(g(GRANT.code) || problems.in_app_sign_in) && (
          <Toggle
            label={t("admin.apps.client.in_app")}
            description={text(problems.in_app_sign_in) ?? t("admin.apps.client.in_app_d")}
            checked={!!draft.in_app_sign_in}
            onChange={(v) => set({ in_app_sign_in: v, passkey_origins: v ? draft.passkey_origins : undefined, attestation: v ? draft.attestation : undefined })}
            disabled={disabled}
          />
        )}
        {draft.in_app_sign_in && (
          <ListField
            label={t("admin.apps.client.passkey_origins")}
            values={draft.passkey_origins ?? []}
            onChange={(v) => set({ passkey_origins: v })}
            addLabel={t("admin.apps.client.add_origin")}
            placeholder="android:apk-key-hash:"
            hint={t("admin.apps.client.passkey_origins_hint")}
            errors={rowErrors(problems, "passkey_origins", draft.passkey_origins?.length ?? 0, text)}
            mono
            disabled={disabled}
          />
        )}
        {draft.in_app_sign_in && (
          <Select
            label={t("admin.apps.client.attestation")}
            value={draft.attestation ? draft.attestation.mode || "required" : ""}
            onChange={(v) => set({ attestation: v ? { ...draft.attestation, mode: v } : undefined })}
            disabled={disabled}
            hint={t("admin.apps.client.attestation_hint")}
            error={text(problems.attestation)}
            options={[
              { value: "", label: t("admin.apps.off") },
              { value: "report", label: t("admin.apps.client.attestation_report") },
              { value: "required", label: t("admin.apps.client.attestation_required") },
            ]}
          />
        )}
        {draft.in_app_sign_in &&
          draft.attestation &&
          attestationLists.map(([field, add, placeholder, hint]) => (
            <ListField
              key={field}
              label={t(`admin.apps.client.${field}`)}
              values={draft.attestation?.[field] ?? []}
              onChange={(v) => set({ attestation: { ...draft.attestation, [field]: v } })}
              addLabel={t(add)}
              placeholder={placeholder}
              hint={hint ? t(hint) : undefined}
              errors={rowErrors(problems, `attestation.${field}`, draft.attestation?.[field]?.length ?? 0, text)}
              mono
              disabled={disabled}
            />
          ))}
      </Panel>

      <Panel id="cl-signin" title={t("admin.apps.sec.signin")}>
        {g(GRANT.code) ? (
          <>
            <ListField
              label={t("admin.apps.client.redirect_uris")}
              values={draft.redirect_uris ?? []}
              onChange={(v) => set({ redirect_uris: v })}
              addLabel={t("admin.apps.add_uri")}
              placeholder="https://app.example.com/callback"
              hint={t("admin.apps.client.redirect_hint")}
              errors={rowErrors(problems, "redirect_uris", draft.redirect_uris?.length ?? 0, text)}
              error={text(problems.redirect_uris)}
              mono
              disabled={disabled}
            />
            <ListField
              label={t("admin.apps.client.post_logout")}
              values={draft.post_logout_redirect_uris ?? []}
              onChange={(v) => set({ post_logout_redirect_uris: v })}
              addLabel={t("admin.apps.add_uri")}
              placeholder="https://app.example.com/"
              errors={rowErrors(problems, "post_logout_redirect_uris", draft.post_logout_redirect_uris?.length ?? 0, text)}
              mono
              disabled={disabled}
            />
          </>
        ) : (
          <>
            <SectionHint>{t("admin.apps.client.no_redirects")}</SectionHint>
            <ProblemLine>{text(problems.redirect_uris)}</ProblemLine>
          </>
        )}
      </Panel>

      <Panel id="cl-tokens" title={t("admin.apps.sec.tokens")}>
        <Fieldset legend={t("admin.apps.client.grant_types")}>
          {GRANTS.map((x) => (
            <Checkbox
              key={x.value}
              label={t(`admin.apps.grant.${x.short}`)}
              description={t(`admin.apps.grant.${x.short}_d`)}
              checked={g(x.value)}
              onChange={(on) => toggleGrant(x.value, on)}
              disabled={disabled}
            />
          ))}
        </Fieldset>
        <ProblemLine>{text(problems.grant_types)}</ProblemLine>
        <RadioCards
          legend={t("admin.apps.client.auth")}
          value={method}
          onChange={(m) =>
            set({
              token_endpoint_auth_method: m,
              ...(m === "none" ? { tls_client_certificate_bound_access_tokens: undefined } : {}),
              ...(m !== "tls_client_auth" ? Object.fromEntries(TLS_FIELDS.map((f) => [f, undefined])) : {}),
            })
          }
          disabled={disabled}
          options={AUTH_METHODS.map((m) => ({
            value: m,
            label: f.authMethod(m),
            code: m,
            description: m === "private_key_jwt" ? t("admin.apps.client.needs_keys") : m === "none" ? t("admin.apps.client.auth_none_d") : undefined,
          }))}
        />
        <ProblemLine>{text(problems.token_endpoint_auth_method)}</ProblemLine>
        {!readOnly && (method === "client_secret_basic" || method === "client_secret_post") && !entity?.has_secret && <SectionHint>{t("admin.apps.client.secret_on_save")}</SectionHint>}
        {(method === "private_key_jwt" || method === "self_signed_tls_client_auth" || draft.jwks_uri || draft.jwks || problems.jwks_uri) &&
          (draft.jwks ? (
            <>
              <SectionHint>{t("admin.apps.client.inline_jwks")}</SectionHint>
              <ProblemLine>{text(problems.jwks_uri)}</ProblemLine>
            </>
          ) : (
            <Field label={t("admin.apps.client.jwks_uri")} value={draft.jwks_uri ?? ""} onChange={(v) => set({ jwks_uri: v })} type="url" mono placeholder="https://app.example.com/jwks.json" hint={t("admin.apps.client.jwks_hint")} error={text(problems.jwks_uri)} readOnly={disabled} />
          ))}
        {(method === "tls_client_auth" || problems.tls_identity) && (
          <div className={formGrid}>
            <Select<TLSField>
              label={t("admin.apps.client.tls_kind")}
              value={tlsField}
              onChange={(f) => setTLS(f, draft[tlsField] ?? "")}
              disabled={disabled}
              options={TLS_FIELDS.map((f) => ({ value: f, label: t(`admin.apps.tls.${f}`) }))}
            />
            <Field label={t("admin.apps.client.tls_value")} value={draft[tlsField] ?? ""} onChange={(v) => setTLS(tlsField, v)} mono error={text(problems.tls_identity)} readOnly={disabled} />
          </div>
        )}
        <ChipsField
          label={t("admin.apps.client.scopes")}
          values={draft.scopes ?? []}
          onChange={(v) => set({ scopes: v })}
          placeholder={t("admin.apps.add_scope")}
          suggestions={resourceScopes.filter((s) => !STANDARD_SCOPES.includes(s))}
          hint={t("admin.apps.client.scopes_hint")}
          disabled={disabled}
        />
        <ChipsField
          label={t("admin.nav.resources")}
          values={draft.resources ?? []}
          onChange={(v) => set({ resources: v })}
          placeholder={t("admin.apps.add_resource")}
          suggestions={resourceURLs}
          hint={t("admin.apps.client.resources_hint")}
          error={text(problems.resources)}
          disabled={disabled}
        />
      </Panel>

      <Panel id="cl-security" title={t("admin.apps.sec.security")}>
        <ToggleRows>
          <Toggle
            label={t("admin.apps.client.par")}
            description={text(problems.require_pushed_authorization_requests) ?? t("admin.apps.client.par_d")}
            checked={!!draft.require_pushed_authorization_requests}
            onChange={(v) => set({ require_pushed_authorization_requests: v })}
            disabled={disabled}
          />
          {(g(GRANT.code) || problems.pkce) && (
            <Toggle
              label={t("admin.apps.client.pkce_optional")}
              description={text(problems.pkce) ?? t("admin.apps.client.pkce_optional_d")}
              checked={draft.pkce === "optional"}
              onChange={(v) => set({ pkce: v ? "optional" : undefined })}
              disabled={disabled}
            />
          )}
          <Toggle
            label={t("admin.apps.client.signed_request")}
            description={text(problems.require_signed_request_object) ?? t("admin.apps.client.signed_request_d")}
            checked={!!draft.require_signed_request_object}
            onChange={(v) => set({ require_signed_request_object: v })}
            disabled={disabled}
          />
          <Toggle label={t("admin.apps.client.dpop")} description={t("admin.apps.client.dpop_d")} checked={!!draft.dpop_bound_access_tokens} onChange={(v) => set({ dpop_bound_access_tokens: v })} disabled={disabled} />
          <Toggle
            label={t("admin.apps.client.mtls_bound")}
            description={text(problems.tls_client_certificate_bound_access_tokens) ?? t("admin.apps.client.mtls_bound_d")}
            checked={!!draft.tls_client_certificate_bound_access_tokens}
            onChange={(v) => set({ tls_client_certificate_bound_access_tokens: v })}
            disabled={disabled}
          />
        </ToggleRows>
        <div className={formGrid}>
          <Field label={t("admin.apps.signing_alg")} value={draft.signing_alg ?? ""} onChange={(v) => set({ signing_alg: v })} mono placeholder={t("admin.apps.realm_default")} hint={t("admin.apps.signing_alg_hint")} readOnly={disabled} />
          <Field label={t("admin.apps.require_acr")} value={draft.require_acr ?? ""} onChange={(v) => set({ require_acr: v })} mono placeholder={t("admin.apps.no_requirement")} hint={t("admin.apps.require_acr_hint")} readOnly={disabled} />
        </div>
      </Panel>

      <Panel id="cl-logout" title={t("admin.apps.sec.logout")}>
        {g(GRANT.code) ? (
          <>
            <Field
              label={t("admin.apps.client.backchannel")}
              value={draft.backchannel_logout_uri ?? ""}
              onChange={(v) => set({ backchannel_logout_uri: v })}
              type="url"
              mono
              placeholder="https://app.example.com/logout"
              hint={t("admin.apps.client.backchannel_hint")}
              error={text(problems.backchannel_logout_uri)}
              readOnly={disabled}
            />
            <Toggle
              label={t("admin.apps.client.session_required")}
              description={text(problems.backchannel_logout_session_required) ?? t("admin.apps.client.session_required_d")}
              checked={!!draft.backchannel_logout_session_required}
              onChange={(v) => set({ backchannel_logout_session_required: v })}
              disabled={disabled}
            />
          </>
        ) : (
          <>
            <SectionHint>{t("admin.apps.client.no_logout")}</SectionHint>
            <ProblemLine>{text(problems.backchannel_logout_uri)}</ProblemLine>
          </>
        )}
      </Panel>

      <Panel id="cl-access" title={t("admin.apps.sec.access")}>
        <AccessFields
          legend={t("admin.apps.client.who")}
          value={draft.access}
          onChange={(access) => set({ access })}
          problems={problems}
          allowNone={!signsIn}
          noneLabel={t("admin.apps.access.none_client")}
          noneDescription={t("admin.apps.access.none_client_d")}
          groups={groups}
          disabled={disabled}
          hint={t("admin.apps.client.groups_hint", { name })}
        />
      </Panel>

      <Panel id="cl-advanced" title={t("admin.apps.sec.advanced")}>
        <div className={formGrid}>
          <Select
            label={t("admin.apps.client.groups_claim")}
            value={draft.groups_claim ?? ""}
            onChange={(v) => set({ groups_claim: v || undefined })}
            disabled={disabled}
            hint={t("admin.apps.client.groups_claim_hint")}
            error={text(problems.groups_claim)}
            options={[
              { value: "", label: t("admin.apps.off") },
              { value: "names", label: t("admin.apps.client.groups_names") },
              { value: "paths", label: t("admin.apps.client.groups_paths") },
            ]}
          />
          <Select
            label={t("admin.nav.organizations")}
            value={draft.organization ?? ""}
            onChange={(v) => set({ organization: v || undefined })}
            disabled={disabled}
            hint={t("admin.apps.client.organization_hint")}
            error={text(problems.organization)}
            options={[
              { value: "", label: t("admin.apps.off") },
              { value: "optional", label: t("admin.apps.client.org_optional") },
              { value: "required", label: t("admin.apps.client.org_required") },
            ]}
          />
        </div>
        {(g(GRANT.ciba) || problems.backchannel_token_delivery_mode) && (
          <Fieldset legend={t("admin.apps.client.ciba")}>
            <ProblemLine>{text(problems.backchannel_token_delivery_mode)}</ProblemLine>
            <div className={formGrid}>
              <Select
                label={t("admin.apps.client.delivery")}
                value={draft.backchannel_token_delivery_mode || "poll"}
                onChange={(v) => set({ backchannel_token_delivery_mode: v, ...(v === "poll" ? { backchannel_client_notification_endpoint: undefined } : {}) })}
                disabled={disabled}
                options={[
                  { value: "poll", label: t("admin.apps.client.poll") },
                  { value: "ping", label: t("admin.apps.client.ping") },
                ]}
              />
              {draft.backchannel_token_delivery_mode === "ping" && (
                <Field
                  label={t("admin.apps.client.notify")}
                  value={draft.backchannel_client_notification_endpoint ?? ""}
                  onChange={(v) => set({ backchannel_client_notification_endpoint: v })}
                  type="url"
                  mono
                  error={text(problems.backchannel_client_notification_endpoint)}
                  readOnly={disabled}
                />
              )}
            </div>
            <Checkbox label={t("admin.apps.client.ciba_recent")} checked={!!draft.ciba_require_recent_login} onChange={(v) => set({ ciba_require_recent_login: v })} disabled={disabled} />
            <Checkbox label={t("admin.apps.client.ciba_mfa")} checked={!!draft.ciba_require_mfa} onChange={(v) => set({ ciba_require_mfa: v })} disabled={disabled} />
          </Fieldset>
        )}
        {(g(GRANT.exchange) || draft.token_exchange) && (
          <Fieldset legend={t("admin.apps.client.exchange")}>
            <ChipsField
              label={t("admin.apps.client.from_clients")}
              values={draft.token_exchange?.from_clients ?? []}
              onChange={(v) => tokenExchange({ from_clients: v })}
              suggestions={clientIDs}
              placeholder={t("admin.apps.add_client")}
              error={text(problems["token_exchange.from_clients"])}
              disabled={disabled}
            />
            <ChipsField
              label={t("admin.apps.client.exchange_resources")}
              values={draft.token_exchange?.resources ?? []}
              onChange={(v) => tokenExchange({ resources: v })}
              suggestions={resourceURLs}
              placeholder={t("admin.apps.add_resource")}
              error={text(problems["token_exchange.resources"])}
              disabled={disabled}
            />
            <Checkbox
              label={t("admin.apps.client.impersonation")}
              description={t("admin.apps.client.impersonation_d")}
              checked={!!draft.token_exchange?.impersonation}
              onChange={(v) => tokenExchange({ impersonation: v })}
              disabled={disabled}
            />
          </Fieldset>
        )}
        <SectionHint>
          {t("admin.apps.client.json_only")} <a href={link(...base, "json")}>{t("admin.apps.tab.json")}</a>
        </SectionHint>
      </Panel>
    </EditorLayout>
  );

  return (
    <>
      {header}
      {entity && (
        <EntityNotes
          source={entity.source}
          problem={entity.problem}
          summary={entity.problem ? summary(entity.problem, clientProblems(entity.spec, { hasSecret: entity.has_secret }), CLIENT_SECTIONS) : undefined}
          kind="client"
        />
      )}
      {entity && (
        <p className="m-0 flex flex-wrap items-center gap-x-4 gap-y-2">
          <span>{t("admin.apps.client.active_grants", { n: f.number(entity.active_grants) })}</span>
          {can("viewer") && <a href={linkWith({ client: entity.client_id }, "grants")}>{t("admin.apps.client.view_grants")}</a>}
        </p>
      )}
      <Tabs label={t("admin.apps.client.tabs")} tabs={tabs} current={current} base={base} />
      {current === "json" ? (
        <Panel>
          <JsonView spec={draft} onChange={setDraft} readOnly={readOnly} onValidity={setJsonOK} />
        </Panel>
      ) : (
        form
      )}
      {!readOnly && (
        <SaveBar
          changed={changed.length}
          errors={errorCount + (jsonOK ? 0 : 1)}
          changedBy={entity ? changedBy(entity) : undefined}
          history={entity ? linkWith({ client_id: entity.client_id }, "audit") : undefined}
          onDiscard={() => {
            setDraft(original);
            setAttempted(false);
            save.clear();
          }}
          onSave={doSave}
          busy={save.busy}
          err={save.err}
          saveLabel={t(create ? "admin.apps.client.create" : "admin.apps.save_changes")}
          hideDiscard={create}
        />
      )}
      {entity && (
        <>
          <ConfirmDialog
            open={rotating}
            onClose={() => setRotating(false)}
            title={t("admin.apps.rotate_title", { name: entity.client_id })}
            body={t("admin.apps.client.rotate_body")}
            consequences={[t("admin.apps.rotate_old"), t("admin.apps.rotate_audit", { event: "client_secret_rotated" })]}
            confirmLabel={t("admin.apps.rotate")}
            onConfirm={async () => {
              const r = await apps.rotateClientSecret(entity.client_id);
              if (r.secret) setSecret({ value: r.secret, title: t("admin.apps.client.secret_title", { name: entity.client_id }), body: t("admin.apps.rotate_old") });
              await reload();
            }}
          />
          <TypedConfirmDialog
            open={deleting}
            onClose={() => setDeleting(false)}
            title={t("admin.apps.client.delete_title", { name: entity.client_id })}
            body={t("admin.apps.client.delete_body", { name: entity.client_id })}
            consequences={[t("admin.apps.client.delete_grants", { n: String(entity.active_grants) }), t("admin.apps.rotate_audit", { event: "client_deleted" })]}
            expected={entity.client_id}
            confirmLabel={t("admin.apps.client.delete")}
            success={t("admin.apps.deleted", { name: entity.client_id })}
            onConfirm={async () => {
              await apps.deleteClient(entity.client_id);
              window.location.hash = link("clients");
            }}
          />
        </>
      )}
      <SecretDialog
        open={!!secret}
        onClose={() => {
          const then = secret?.then;
          setSecret(undefined);
          then?.();
        }}
        title={secret?.title ?? ""}
        body={secret?.body}
        secret={secret?.value ?? ""}
      />
    </>
  );
}
