# Autho proxy

## Run one listener for multiple leases

Use Bun 1.4.4 or newer. Earlier releases can drop HTTPS WebSocket upgrade replies.
Run these commands as the vault owner in a private directory. Keep the vault,
daemon admin state, OS keyring, config and private keys inaccessible to agents.
Use separate OS accounts or equivalent isolation for untrusted code.

```sh
autho proxy init --config proxy.json --host api.example.com --host data.example.com --port 8080
```

This creates a starter config, a public `proxy.json.pem` and its private
`proxy.json.key`. OpenSSL 1.1.1+ must be on PATH for initialization. The
self-signed server certificate covers only the requested names and expires
after 30 days. Autho never installs it globally. Supply your own matching leaf
certificate and unencrypted PEM key for managed deployments. Rotate before
expiry, update client trust, restart the daemon and reissue leases.

Replace the starter config with your own rules. This example uses vault
password entries named `key1` and `key2`.

```json
{
  "port": 8080,
  "certFile": "proxy.json.pem",
  "keyFile": "proxy.json.key",
  "fallback": "deny",
  "controlPrefix": "autho-",
  "routes": [
    {
      "name": "items",
      "host": "api.example.com",
      "path": "/items*",
      "bindings": [
        { "secret": "key1", "header": "Authorization", "template": "Bearer {{value}}" },
        { "secret": "key2", "header": "X-API-Key", "automatic": false }
      ]
    },
    {
      "name": "data",
      "host": "data.example.com",
      "methods": ["GET", "HEAD"],
      "bindings": [
        { "secret": "key2", "query": "api_key" }
      ]
    }
  ]
}
```

```sh
autho proxy check --config proxy.json
autho proxy serve --config proxy.json
```

The foreground process runs both the vault daemon and a proxy bound to
127.0.0.1. Alternatively start `autho daemon serve --proxy-config proxy.json`.
Run only one daemon per state file. Changes take effect on restart.
`proxy check` validates configuration and key pairs offline. Verify live
connectivity with each intended upstream before rollout.

## Issue and revoke access

In another owner terminal, set the two reference variables to the entry names
above. Capture the issuance output privately. The lease key is a bearer credential.

```sh
autho lease create --proxy-only --name coding --ttl 900 \
  --secret "$API_SECRET_REF" --secret "$DATA_SECRET_REF" \
  --route items --route data --fallback deny --json

autho audit list --lease <lease-id>
autho lease revoke --lease <lease-id>
```

Only direct password entries qualify. A grant snapshots their IDs and names.
Repeat `--route` to limit destinations. Omitting it allows any configured rule
whose selected secrets are covered by the lease. A matching rule outside the
grant always fails. The lease's optional `--fallback` overrides the global
setting. Grant keys stay in memory, bypass keyring saving and stop working
after expiry, revocation or daemon restart. Revocation cannot undo a dispatched
request. Audit records identify the authorization, lease, route and secret IDs.

## Configure clients

For a launcher, supply the proxy lease privately in `AUTHO_LEASE_KEY` or use
`autho proxy exec --lease-key-file <path> -- <command>`. The launcher needs the
daemon's public `<state-file>.endpoint.json` and loopback access. It sets both
cases of HTTP_PROXY and HTTPS_PROXY and clears bypass lists. It points
NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, REQUESTS_CA_BUNDLE and CURL_CA_BUNDLE at
a temporary public certificate. Some clients replace their ordinary trust bundle
with these settings. Use a combined bundle where needed.

For a long-lived process, use its secure configuration mechanism to set
`HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy` and `https_proxy` to an HTTP proxy at
127.0.0.1 on the configured port. Use HTTP Basic proxy credentials with username
`autho` and the proxy lease key as password. Set the client's trust bundle to
include the public leaf. Clear applicable `NO_PROXY` entries. Windows Schannel
curl may need explicit `--cacert` with that file. Never disable TLS checks.
Renew client credentials when the lease changes.

A client can read and reuse its **proxy credential** within the grant. Protect
proxy environment variables from logs, child processes and diagnostics. The
provider tokens and upstream mTLS key remain with the owner. Tools ignoring
proxy settings can make direct network calls. Enforce egress separately.

## Select mappings

By default the proxy applies all automatic bindings for the first matching rule.
Explicit selection replaces that set. Header names are case insensitive. Secret
names and query destinations are case sensitive. The owner approves each
secret, destination and prefix combination. The client cannot create new ones.

```sh
# Use automatic injection
autho proxy exec -- curl -sS https://api.example.com/items

# Select two headers in corresponding order
autho proxy exec -- curl -sS -X PATCH https://api.example.com/items/42 \
  -H 'Autho-Secrets: key1,key2' -H 'Autho-Headers: Authorization,X-API-Key' \
  -H 'Autho-Prefixes: Bearer,' -H 'Content-Type: application/json' -d '{"done":true}'

# Select a query destination
autho proxy exec -- curl -sS https://data.example.com/report \
  -H 'Autho-Secrets: key2' -H 'Autho-Query: api_key'
```

Alternatively use `?autho-secrets=key2&autho-query=api_key`. Prefer headers
because URLs often enter logs. For mixed targets use empty CSV slots, for
example `Autho-Headers: Authorization,` and `Autho-Query: ,api_key`.
The configured control prefix applies to both headers and query parameters.
The proxy strips controls, proxy credentials and existing mapped targets before
injection. A missing, ambiguous, duplicate or unauthorized selection fails closed.

## Rule reference

- **Matching** uses descending numeric `priority` (default 0), then file order.
  All predicates must match. `host` accepts an exact host, a subdomain wildcard
  such as `*.example.com` or an anchored `regex:` expression. `path` is exact,
  ends in `*` for a literal prefix, or uses `regex:`. The example `/items*`
  also matches `/items2`. Regex support excludes groups, alternation, braces,
  backreferences and more than two quantifiers. Use only trusted patterns.
- **Protocol and method** default to HTTPS, port 443 and all methods supported
  by Bun's HTTP parser. CONNECT is reserved for TLS. Use uppercase `methods`
  to restrict verbs. A rule with `"protocol":"http"` matches a cleartext
  loopback request on port 80 by default and upgrades it to HTTPS upstream.
  Prefer HTTPS. Nondefault ports are preserved.
- **Conditions** in `headers` and `query` are objects of exact string values.
  Use `removeHeaders` and `removeQuery` arrays to strip fields. For each
  binding specify one `header` or `query`. Use a literal `prefix` or a
  `template` with exactly one `{{value}}`. Set `automatic` false to require
  explicit selection. Do not put secret values in the file.
- **Upstream TLS** uses server certificate and hostname verification. A route
  can specify `caFile` for private PKI and both `certFile` and `keyFile` for
  client mTLS. Paths resolve relative to the configuration. These are separate
  from the top-level proxy server certificate and key.
- **Traffic** supports HTTP/1.1, binary and multipart bodies, SSE, and secure
  WebSocket upgrades when `websocket` is true. No HTTP/2-only protocols,
  arbitrary extension verbs or certificate-pinned clients. The proxy strips
  hop-by-hop headers and response cookies. It limits concurrent HTTP requests
  to 64, open tunnels to 128, upstream response-header wait to 60 seconds
  and tunnel inactivity to 90 seconds. Clients decide whether to follow redirects.
- **Fallback** defaults to `deny`. Opt-in `passthrough` sends unmatched traffic
  without injected credentials. For an unmatched CONNECT host and port the
  proxy relays an opaque connection. It cannot inspect or strip control fields
  there. Do not send control fields to unknown destinations. Passthrough can
  reach services accessible from the daemon. Use deny for restricted agents.

Only delegate trusted services and operations. The caller controls paths, request
bodies and unreserved fields within the rule. Restrict sensitive verbs and avoid
echo, debug, credential-minting and arbitrary forwarding endpoints. Literal echo
checks cannot prevent a service from encoding, splitting or otherwise disclosing
a credential. Query injection can put provider tokens in upstream access logs.

## Single-operation shortcut

With a regular running daemon, `autho proxy create --secret "$API_SECRET_REF"
--url https://api.example.com/items --method GET --auth bearer --ttl 300 --json`
pins one exact operation. Other auth styles are `x-api-key`, `api-key` and
`x-goog-api-key`. Optional `--ca-file`, `--client-cert-file` and
`--client-key-file` configure upstream TLS. Use `autho proxy request` with the
issued key, or `--stdin` for a JSON object. Check the returned `status`.
This shortcut uses a 128 KiB daemon request envelope and a 1 MiB JSON response
limit. Its `proxy exec` starts a temporary listener for the child. Use the
shared listener for multi-service routing, binary payloads or streaming.
