# Sites without a sign-in of their own

[← Back to the README](../README.md)

Some websites can't use OpenID Connect: an old wiki, a dashboard, a static site, an admin
page with no accounts at all. [gatehouse-proxy](https://github.com/Imposter/gatehouse-proxy)
puts them behind Gatehouse without changing them. It works with Traefik, nginx and Caddy, which
ask it about each request, or carries the requests itself. A site that does support OpenID
Connect is better connected [directly](web-apps.md).

Every protected site shares one client. Create its secret with `gatehouse secret`:

```yaml
clients:
  - client_id: gatehouse-proxy
    name: Example sites
    secret_hash: sha256:...
    redirect_uris: [https://sso.example.com/_gatehouse/callback]
    post_logout_redirect_uris: [https://sso.example.com/_gatehouse/signed-out]
    backchannel_logout_uri: https://sso.example.com/_gatehouse/backchannel-logout
    access: {any_user: true}
    first_party: true
    roles:                       # one per site, say
      wiki: {groups: [staff]}
      ops: {}                    # no rule: assigned to people only
```

- `sso.example.com` is gatehouse-proxy's own address, not one of the sites. Gatehouse must be
  able to reach it for the [back-channel logout](configuration.md#back-channel-logout), which
  ends someone's sessions at every site when they sign out or are disabled.
- The client's [own roles](configuration.md#client-and-resource-roles) decide who may use
  which site: in gatehouse-proxy's config a site has `allow: {app_roles: [wiki]}`. A role given or
  taken away in Gatehouse counts within 5 minutes.
- `access` is who may sign in to any of the sites.
- To go by [groups](configuration.md#groups) instead, add `groups_claim: names`.

The [gatehouse-proxy README](https://github.com/Imposter/gatehouse-proxy#readme) has the rest,
with a complete example for each web server.
