# Deploying to matchbox-labs

The server runs on the Wazuh host itself and is published at
`https://wazuh.matchbox.host/mcp` through the existing nginx TLS terminator.
Users connect with just the URL: their MCP client opens a browser, they enter
their @matchboxdesigngroup.com address, and a one-time link emailed to it
completes the sign-in (OAuth 2.1 with PKCE, served by this server itself).

```
client ──TLS──> nginx :443 ──plain──> wazuh-mcp :8080 ──loopback──> Wazuh API :55000
 OAuth token    wazuh.matchbox.host    127.0.0.1  ──SMTP──> mail   Indexer  :9200
```

No shared token is needed. Static bearer tokens are still supported, for
clients that cannot do OAuth and as a break-glass path — see
[Static tokens](#static-tokens-optional).

**Running on the Wazuh host means 55000 and 9200 no longer need to face the
internet.** Both are reached over loopback. Closing them replaces two exposed
admin APIs with one authenticated endpoint — do that as step 8.

## 1. Create the service account and layout

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin wazuh-mcp
sudo mkdir -p /opt/wazuh-mcp /etc/wazuh-mcp
```

## 2. Install the code

```bash
sudo git clone https://github.com/matchbox/wazuh-mcp.git /opt/wazuh-mcp
cd /opt/wazuh-mcp
sudo python3 -m venv .venv
sudo .venv/bin/pip install --upgrade pip
sudo .venv/bin/pip install .
sudo .venv/bin/wazuh-mcp --help    # confirms the entry point resolves
```

If the host has no access to this repo, `scp` a tarball of the working tree
instead — nothing in it is host-specific.

## 3. Set up outgoing mail

The server emails sign-in links, so it needs an SMTP server to submit to.
With Google Workspace's SMTP relay (`smtp-relay.gmail.com:587`, STARTTLS),
add an SMTP relay service entry in the Workspace Admin console's Gmail routing
settings that either allows this host's public IP or requires SMTP
authentication (then set `WAZUH_SMTP_USER` and `WAZUH_SMTP_PASSWORD`). Any other submission server (SES, Postmark, …) works the
same way.

The sender address should be one your domain's SPF/DKIM covers, or the links
will land in spam.

## 4. Write the environment file

```bash
sudo cp /opt/wazuh-mcp/deploy/wazuh-mcp.env.example /etc/wazuh-mcp/wazuh-mcp.env
sudo chown root:wazuh-mcp /etc/wazuh-mcp/wazuh-mcp.env
sudo chmod 640 /etc/wazuh-mcp/wazuh-mcp.env
sudo nano /etc/wazuh-mcp/wazuh-mcp.env
```

Fill in the two Wazuh passwords and the mail settings. The example already sets:

| Variable | Value |
| --- | --- |
| `WAZUH_AUTH_MODE` | `oauth` |
| `WAZUH_ALLOWED_EMAIL_DOMAINS` | `matchboxdesigngroup.com` |
| `WAZUH_PUBLIC_URL` | `https://wazuh.matchbox.host/mcp` |
| `WAZUH_MAIL_FROM`, `WAZUH_SMTP_HOST`, `WAZUH_SMTP_PORT` | Google's relay |

Leave `WAZUH_ISSUER_URL` and `WAZUH_AUTH_TOKENS` unset. The server refuses to
start without an allowed email domain or the SMTP settings — without the
domain anyone with an inbox could sign in. Root owns the file; the service
account only reads it.

## 5. Start the service

```bash
sudo cp /opt/wazuh-mcp/deploy/wazuh-mcp.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-mcp
sudo systemctl status wazuh-mcp --no-pager
```

The unit's `StateDirectory=wazuh-mcp` creates `/var/lib/wazuh-mcp`, the only
place the service can write. It holds the OAuth database (registered clients,
sign-ins, and token hashes).

Verify locally before touching nginx:

```bash
curl -s -H 'Host: wazuh.matchbox.host' http://127.0.0.1:8080/.well-known/oauth-authorization-server | python3 -m json.tool
```

It should show `"issuer": "https://wazuh.matchbox.host"` and
`"code_challenge_methods_supported": ["S256"]`.

## 6. Publish it through nginx

Paste `deploy/nginx-mcp.conf` into the existing `server` block for
`wazuh.matchbox.host`. It adds three locations: `/mcp`, `/.well-known/`
(discovery), and an exact match for `/authorize`, `/token`, `/register`,
`/revoke`, `/login` and `/login/verify`. All three take precedence over
`location /` wherever you put them, so the Dashboard proxy is unaffected.

```bash
sudo nginx -t && sudo systemctl reload nginx
curl -s https://wazuh.matchbox.host/.well-known/oauth-authorization-server | python3 -m json.tool
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://wazuh.matchbox.host/mcp
```

The second request should give `401` — no token yet, which is correct.

## 7. Keep Wazuh from banning clients

Append both rules in `deploy/wazuh/local_rules.xml` to
`/var/ossec/etc/rules/local_rules.xml` on the manager and restart it:

```bash
sudo systemctl restart wazuh-manager
```

OAuth clients legitimately get 4xx from discovery probes and from `/token`
(an expired code, a rotated refresh token). Without rules 100210 and 100211,
stock rule 31151 counts those as a web attack and its active response bans the
client's IP. `/login` is left out on purpose, so repeated failures there are
still flagged.

## 8. Connect a client

- **Claude:** add a custom connector with the URL `https://wazuh.matchbox.host/mcp`.
- **Claude Code:**

  ```bash
  claude mcp add --transport http wazuh https://wazuh.matchbox.host/mcp
  ```

No token or header. On first use the client opens a browser:

1. Enter your @matchboxdesigngroup.com address.
2. Open the emailed link **in that same browser** within 10 minutes. A link
   opened elsewhere (say, on your phone) is refused — that is what stops
   someone else starting a sign-in with your address.
3. Check the client name and where access goes back to, then click **Allow**.

Access tokens last an hour and the client refreshes them on its own. A client
unused for 30 days has to sign in again.
`journalctl -u wazuh-mcp` logs each sign-in with the user's email.

## 9. Close the ports you no longer need

With the server on the Wazuh host, nothing outside needs 55000 or 9200:

```bash
sudo ufw delete allow 55000/tcp
sudo ufw delete allow 9200/tcp
sudo ufw status verbose
```

Also remove the matching rules from the DigitalOcean cloud firewall. Confirm
from elsewhere that both ports stop answering, and that `/mcp` still works.

## Operating it

**Logs** — `journalctl -u wazuh-mcp -f`. Sign-ins, link sends and replayed
codes or refresh tokens are logged; secrets never are.

**Sign everyone out** — stop the service, delete
`/var/lib/wazuh-mcp/oauth.sqlite3*`, start it. Clients re-register and users
sign in again.

```bash
sudo systemctl stop wazuh-mcp
sudo rm -f /var/lib/wazuh-mcp/oauth.sqlite3*
sudo systemctl start wazuh-mcp
```

**Remove someone** — sign everyone out as above. If they still have a
@matchboxdesigngroup.com mailbox they can sign back in, so suspend the mailbox
in Workspace when someone leaves.

**Upgrade** —

```bash
cd /opt/wazuh-mcp && sudo git pull && sudo .venv/bin/pip install . \
  && sudo systemctl restart wazuh-mcp
```

**Enabling writes** — set `WAZUH_ALLOW_WRITE=true` to allow agent restarts,
on-demand scans and active response. Active response executes commands on
monitored endpoints, so set `WAZUH_WRITE_USERS` to the few emails that should
be able to use them; everyone else stays read-only. Leave writes off unless you
specifically need them.

## Static tokens (optional)

A shared bearer token still works, alongside OAuth or instead of it. Use one
for a client that cannot do OAuth, or as a break-glass path if mail is down.

```bash
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
```

Put it in `WAZUH_AUTH_TOKENS` (comma-separated to rotate), restart, and send it
as a header:

```json
{
  "mcpServers": {
    "wazuh": {
      "type": "http",
      "url": "https://wazuh.matchbox.host/mcp",
      "headers": { "Authorization": "Bearer YOUR_TOKEN" }
    }
  }
}
```

Tokens shorter than 32 characters are refused. A static token is not tied to a
person, bypasses `WAZUH_WRITE_USERS`, and is logged only as `token-N-<hash>`,
so the server logs a warning at startup while any are configured.

**Rotate** — list old and new, restart, move clients across, remove the old
one, restart again.

**Static only** — `WAZUH_AUTH_MODE=static` turns OAuth off entirely: no mail
settings or state directory needed, and a token becomes mandatory.

## Moving an existing static-token deployment to OAuth

1. Upgrade, then re-copy `deploy/wazuh-mcp.service` (it adds the
   `StateDirectory`) and `systemctl daemon-reload`.
2. Add the mail settings, `WAZUH_AUTH_MODE=oauth` and
   `WAZUH_ALLOWED_EMAIL_DOMAINS`. Keep `WAZUH_AUTH_TOKENS` so current clients
   keep working, and restart.
3. Add the new nginx location (step 6) and rule 100211 (step 7).
4. Reconnect each client without the header (step 8).
5. Once nobody uses the token, empty `WAZUH_AUTH_TOKENS` and restart.

## Notes on the hardening in the unit file

`ProtectSystem=strict` makes the filesystem read-only except the
`StateDirectory`, `CapabilityBoundingSet=` drops every capability, and
`SystemCallFilter=@system-service` blocks everything outside the usual service
syscalls. The process makes outbound HTTP and SMTP connections, writes one
SQLite file and listens on one port, so none of this constrains it.
`RestartPreventExitStatus=2` stops systemd from looping on a configuration
error, which exits 2 — those need a human, not a retry.
