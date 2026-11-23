# SohobOTP login gateway

A sign-in page **in front of** web sites: your own applications, and those with no login of their
own or none you can change (Prometheus, Grafana, a VMware console, any intranet site). People sign
in with their **directory (AD) user name and password and the SohobOTP code** — the same code as at
the Windows sign-in, because it is the same SohobOTP user.

```
browser ──► crm.example.com (DNS: the gateway) ──(only after a right sign-in)──► the real CRM
                 │
                 ├── POST /v1/auth/login {user, password, code} ──► SohobOTP portal ──► AD (password)
                 └── GET  /v1/gateway/config (every minute: the websites) ──► SohobOTP portal
```

1. Someone opens a website's address. Every address points to the gateway in DNS (a wildcard such
   as `*.apps.example.com` makes that one record for any number of websites).
2. Without a session they are sent to **"Sign in"**: user name (`alice`, `CORP\alice` or
   `alice@corp.example.com`), password and the 6-digit code. The portal checks the code first,
   then the password against Active Directory; wrong codes lock the user like any other sign-in,
   and every check is in the portal's audit trail.
3. With a right sign-in, and a user allowed on that website (by name or by AD group), the request
   goes through to the real website, websockets too.
4. **Single sign-on**: with a sign-in address (`login.example.com`), people sign in once there and
   open every website they are allowed on without signing in again until the session ends
   (8 hours by default). Each website still gets its own cookie, through a one-time ticket: no
   cookie is shared between host names.

The website sees the user name in `X-SohobOTP-User` (and, if set, in the website's user header,
e.g. Grafana's `X-WEBAUTH-USER`, so Grafana signs the user in by itself). It never sees the
gateway's cookies.

**The real website must only be reachable through the gateway.** Give it no public port or block
direct access in the firewall; otherwise the gateway protects nothing.

## Set up with the portal (many websites)

1. Portal → **Websites**: add each website — its name, the address people open
   (`crm.apps.example.com`), its real address (`http://10.0.0.15:8080`), and who may open it
   (every user, AD groups, user names). Optionally the sign-in address for single sign-on.
2. Portal → **API keys**: a key with `auth.login` and `gateway.read`, limited to the gateway's
   address. Give it a rate limit that fits your sign-ins per minute (each sign-in is one call,
   plus one call a minute for the list).
3. DNS: the websites' names and the sign-in address point to the gateway. A certificate for them
   (a wildcard `*.apps.example.com` covers them all).
4. Start the gateway:

```sh
docker run -d --name sohobotp-gateway --restart unless-stopped -p 443:443 -p 80:80 \
  -e SOHOBOTP_PORTAL=https://sohobotp.example.com -e SOHOBOTP_GATEWAY_SOURCE=portal \
  -e SOHOBOTP_API_KEY_FILE=/run/key -v /etc/sohobotp/gateway-key:/run/key:ro \
  -e SOHOBOTP_TLS_CERT=/certs/apps.pem -e SOHOBOTP_TLS_KEY=/certs/apps.key -v /etc/sohobotp/certs:/certs:ro \
  -e SOHOBOTP_CA=/certs/portal-ca.pem \
  -v sohobotp-gateway-data:/data sohobotp-gateway
```

The gateway downloads the list at start and then every minute; a website added, changed or
removed in the portal is live within a minute, without a restart. A list nginx would refuse is
not used (the gateway keeps the previous one and logs why); if the portal cannot be reached the
gateway keeps working with the last list (kept in `/data`). A website whose real address does not
resolve or answer only fails for that website. Several gateways can use the same list (behind a
load balancer, they need the same `/data/gateway.key`).

## Configuration

Environment:

| Variable | |
|---|---|
| `SOHOBOTP_PORTAL` | the portal, e.g. `https://sohobotp.example.com` |
| `SOHOBOTP_API_KEY` or `SOHOBOTP_API_KEY_FILE` | an API key: **`auth.login`** (password + code) and **`gateway.read`** (the list from the portal); **`auth.check`** for code-only sites. Limit it to the gateway's address. |
| `SOHOBOTP_CA` | the portal's CA certificate (PEM), when it is not publicly trusted |
| `SOHOBOTP_GATEWAY_SOURCE` | `portal`: the websites come from the portal; otherwise from `sites.json` |
| `SOHOBOTP_TLS_CERT`, `SOHOBOTP_TLS_KEY` | the certificate for the websites' names (HTTPS on 443, port 80 redirects to it). Without them, websites are served over plain HTTP on port 80: a test only. |
| `SOHOBOTP_PUBLIC_PORT` | only when people reach the gateway on another port than 443/80 (e.g. `-p 8443:443`) |
| `SOHOBOTP_SYNC_SECONDS` | how often the list is downloaded (default 60) |

### Without the portal: `sites.json`

`/etc/sohobotp-gateway/sites.json` — either a list of sites, each on its own port (the first
form of the gateway, still supported):

```json
[
  {"id": "prometheus", "name": "Prometheus", "listen": 9091,
   "upstream": "http://prometheus:9090", "allow": ["alice", "bob"], "hours": 8},
  {"id": "vcenter", "name": "vCenter", "listen": 8443, "tls_cert": "/certs/gw.pem", "tls_key": "/certs/gw.key",
   "upstream": "https://vcenter.example.local", "upstream_ca": "/certs/vcenter-ca.pem", "allow": ["*"]}
]
```

or the same object the portal serves, with websites by host name:

```json
{"login_host": "login.apps.example.com", "hours": 8, "sites": [
  {"id": "crm", "name": "CRM", "host": "crm.apps.example.com", "upstream": "http://10.0.0.15:8080",
   "allow": ["group:Finance", "alice"], "password": true}
]}
```

| Field | |
|---|---|
| `id` | lower-case name (letters, digits, dashes) |
| `name` | shown on the sign-in page |
| `host` | the website's address on the gateway (443, or 80 without a certificate) |
| `listen` | instead of `host`: a port of its own |
| `upstream` | where the website really is (`http://` or `https://`) |
| `allow` | user names, `group:<AD group>`, or `["*"]` for every SohobOTP user |
| `password` | `true`: directory password + code (and single sign-on); otherwise the code alone |
| `hours` | session length, 1–24 (default 8) |
| `user_header` | optional: header that carries the user name to the site |
| `tls_cert`, `tls_key` | optional, `listen` sites: HTTPS on this port |
| `upstream_ca` / `verify_tls` | check the website's certificate with this CA / with the public CAs (otherwise not checked) |

The session cookies are signed with `/data/gateway.key` (made at the first start): keep `/data` on a
volume. Deleting the key signs everyone out. Ten failed sign-ins from one address within 15 minutes
make that address wait 15 minutes (the portal also locks the user after wrong codes).

### Sign-in and sign-out

- `https://<website>/_sohobotp/logout` signs out of that website and, with single sign-on, of the
  sign-in address too. Other websites already opened stay open until their session ends.
- `https://<sign-in address>/` lists the websites the signed-in person may open.
- A website with `password` off signs people in by itself, with the code alone (no single
  sign-on): for websites that ask for their own password afterwards.

## Try it: Prometheus and Grafana

```sh
sh gateway/demo/demo.sh start
```

Then open **http://172.16.196.1:9091** (Prometheus) or **http://172.16.196.1:3001** (Grafana),
from the Mac or a VM, and sign in with a SohobOTP user and the code from the phone. Grafana
opens already signed in as that user. `sh gateway/demo/demo.sh stop` removes it.

## Tests

```sh
sh gateway/tests/run.sh
```

Builds the gateway and checks it against a fake portal and a fake site: wrong, right and locked
codes, users not allowed, forged or changed cookies, forged user headers, redirects to other
sites, sign-out, and the limit on wrong codes (`checks.php`); then, with the list from the
portal (`checks-sso.php`): websites by host name, password + code, AD groups, single sign-on and
its one-time tickets, a list changed in the portal, a bad list refused, and 500 more websites.

## VMware consoles

- **VMware Horizon, NSX/Aria through Workspace ONE Access**: use RADIUS instead (portal →
  VPNs and devices); nothing in front.
- **vCenter, Cloud Director**: the gateway in front works; people sign in at the gateway, then
  type their usual vCenter password (or turn `password` off for that website to ask only the code). Scripts (PowerCLI, Terraform) cannot type a code: give them
  a separate, restricted path to the API.
