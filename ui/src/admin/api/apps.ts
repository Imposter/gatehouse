import { request } from "../../api";
import { base, entityPath } from "../paths";
import type { Entity, SAMLOverview } from "../adminApi";

// The Applications area's calls and shapes: clients, resources and realm roles (their
// definitions in the config file's shape, internal/config's Client, Resource and Role) and
// the SAML overview. The server checks every definition as it checks the config file.

/** Who may use a client or resource (config.Access). A user matching any list gets in. */
export interface AccessRule {
  emails?: string[];
  subjects?: string[];
  domains?: string[];
  groups?: string[];
  any_user?: boolean;
}

/** A client's token exchange policy (config.TokenExchange, RFC 8693). */
export interface TokenExchangePolicy {
  from_clients?: string[];
  resources?: string[];
  impersonation?: boolean;
}

/** A claim added to tokens (config.ClaimMapper); edited in the JSON view only. */
export interface ClaimMapper {
  claim?: string;
  attribute?: string;
  groups?: string;
  upstream_claim?: string;
  upstream?: string;
  /** A constant: a string, number, boolean or list of strings. */
  value?: string | number | boolean | string[];
  scope?: string;
  tokens?: string[];
}

/** A role (config.Role): its rule inline, and the roles it includes. */
export interface RoleSpec extends AccessRule {
  includes?: string[];
}

/** A JSON Web Key Set (inline jwks); edited in the JSON view only. */
export interface JWKSet {
  keys: JWK[];
}

/** One public key. Its members differ by key type (RFC 7517), so they stay open-ended. */
export type JWK = { kty: string } & Record<string, unknown>;

/** What a client's app must prove about itself (config.Attestation). */
export interface AttestationSpec {
  /** "required" (the default) or "report". */
  mode?: string;
  apple_app_ids?: string[];
  apple_development?: boolean;
  android_packages?: string[];
  android_certificates?: string[];
  jwks_uri?: string;
  jwks?: JWKSet;
}

/** A client's definition: config.Client's JSON (secret_hash and secret_file are made by the server). */
export interface ClientSpec {
  client_id?: string;
  name?: string;
  require_acr?: string;
  redirect_uris?: string[];
  post_logout_redirect_uris?: string[];
  scopes?: string[];
  resources?: string[];
  access?: AccessRule;
  first_party?: boolean;
  /** The app signs people in on its own screens (its own native apps only). */
  in_app_sign_in?: boolean;
  /** Where the app's passkey answers come from, with in_app_sign_in. */
  passkey_origins?: string[];
  attestation?: AttestationSpec;
  theme?: string;
  signing_alg?: string;
  grant_types?: string[];
  token_exchange?: TokenExchangePolicy;
  token_endpoint_auth_method?: string;
  jwks?: JWKSet;
  jwks_uri?: string;
  tls_client_auth_subject_dn?: string;
  tls_client_auth_san_dns?: string;
  tls_client_auth_san_uri?: string;
  tls_client_auth_san_ip?: string;
  tls_client_auth_san_email?: string;
  tls_client_certificate_bound_access_tokens?: boolean;
  require_pushed_authorization_requests?: boolean;
  require_signed_request_object?: boolean;
  dpop_bound_access_tokens?: boolean;
  backchannel_logout_uri?: string;
  backchannel_logout_session_required?: boolean;
  backchannel_token_delivery_mode?: string;
  backchannel_client_notification_endpoint?: string;
  ciba_require_recent_login?: boolean;
  ciba_require_mfa?: boolean;
  /** The client's own roles, by name. */
  roles?: Record<string, RoleSpec>;
  groups_claim?: string;
  claims?: ClaimMapper[];
  organization?: string;
  /** "required" (the default) or "optional", for a confidential client that can't send PKCE. */
  pkce?: string;
}

/** A resource's introspection credentials (config.Credentials). */
export interface IntrospectionSpec {
  client_id?: string;
}

/** A resource's definition: config.Resource's JSON. */
export interface ResourceSpec {
  url?: string;
  name?: string;
  scopes?: string[];
  access?: AccessRule;
  theme?: string;
  require_acr?: string;
  signing_alg?: string;
  introspection?: IntrospectionSpec;
  roles?: Record<string, RoleSpec>;
  claims?: ClaimMapper[];
}

/** An entity with its definition typed. */
export type Typed<S> = Omit<Entity, "spec"> & { spec: S };

/** A client as the list and its page give it. */
export interface ClientEntity extends Typed<ClientSpec> {
  client_id: string;
  /** The display name (the entity's own name, its client_id, is hidden behind it). */
  name: string;
  public: boolean;
  redirect_uris: string[];
  first_party: boolean;
  /** Grants neither revoked nor expired. */
  active_grants: number;
}

export type ResourceEntity = Typed<ResourceSpec>;
export type RoleEntity = Typed<RoleSpec>;

/** A change's answer: the entity, and a secret made for it (shown this once). */
export interface Change<S> {
  entity: Typed<S>;
  secret?: string;
}

/** The Applications area's calls, with the session's CSRF token. */
export function appsApi(csrf: string) {
  const call = <T>(method: string, path: string, body?: unknown) => request<T>(method, path, csrf, body);
  return {
    clients: () => call<{ clients: ClientEntity[] }>("GET", entityPath("client")).then((r) => r.clients),
    client: (id: string) => call<ClientEntity>("GET", entityPath("client", id)),
    createClient: (spec: ClientSpec) => call<Change<ClientSpec>>("POST", entityPath("client"), spec),
    updateClient: (id: string, spec: ClientSpec) => call<Change<ClientSpec>>("PUT", entityPath("client", id), spec),
    deleteClient: (id: string) => call<void>("DELETE", entityPath("client", id)),
    rotateClientSecret: (id: string) => call<Change<ClientSpec>>("POST", entityPath("client", id, "/secret"), {}),

    resources: () => call<{ resources: ResourceEntity[] }>("GET", entityPath("resource")).then((r) => r.resources),
    resource: (url: string) => call<ResourceEntity>("GET", entityPath("resource", url)),
    createResource: (spec: ResourceSpec) => call<Change<ResourceSpec>>("POST", entityPath("resource"), spec),
    updateResource: (url: string, spec: ResourceSpec) => call<Change<ResourceSpec>>("PUT", entityPath("resource", url), spec),
    deleteResource: (url: string) => call<void>("DELETE", entityPath("resource", url)),
    rotateResourceSecret: (url: string) => call<Change<ResourceSpec>>("POST", entityPath("resource", url, "/secret"), {}),

    roles: () => call<{ roles: RoleEntity[] }>("GET", entityPath("role")).then((r) => r.roles),
    role: (name: string) => call<RoleEntity>("GET", entityPath("role", name)),
    createRole: (name: string, spec: RoleSpec) => call<Change<RoleSpec>>("POST", entityPath("role", name), spec),
    updateRole: (name: string, spec: RoleSpec) => call<Change<RoleSpec>>("PUT", entityPath("role", name), spec),
    deleteRole: (name: string) => call<void>("DELETE", entityPath("role", name)),

    saml: () => call<SAMLOverview>("GET", `${base}/saml`),
    /** The realm's group names, for access rule suggestions. */
    groupNames: () => call<{ groups: { name: string }[] }>("GET", `${base}/groups`).then((r) => r.groups.map((g) => g.name)),
  };
}

export type AppsApi = ReturnType<typeof appsApi>;
