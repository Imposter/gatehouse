# Connecting Claude

[← Back to the README](../README.md)

Whichever Claude you use, first register the MCP server in Gatehouse under `resources`,
with an access rule, and make it serve protected resource metadata. See
[Integrating a resource server](resource-servers.md).

```yaml
resources:
  - url: https://mcp.example.com/mcp
    name: My MCP server
    scopes: [mcp:tools]
    access: {domains: [example.com]}
```

## claude.ai

Go to Settings → Connectors → Add custom connector, and enter the MCP
server URL (`https://mcp.example.com/mcp`).

1. Claude finds Gatehouse through the server's protected resource metadata.
2. It registers through CIMD: its `client_id` is a metadata document URL on `claude.ai`.
3. It sends the server URL as `resource`.

`claude.ai` is in `cimd.allowed_hosts` and `cimd.consent_skip_hosts` by default, so people
sign in and go straight back to Claude without a consent screen.

## Claude Code

```sh
claude mcp add --transport http NAME https://mcp.example.com/mcp
```

Then authenticate from `/mcp` inside Claude Code. Claude Code receives the code on a
loopback redirect (`http://localhost:<port>/callback`), which `cimd.allow_loopback_redirects`
allows by default. Any program on the computer could be listening on a loopback port, so
**consent is always shown** for loopback redirects, even for hosts in `consent_skip_hosts`.
Consent is never remembered for them either. If your Claude Code version registers with
dynamic client registration instead of a metadata document, set `dcr.enabled: true`.
