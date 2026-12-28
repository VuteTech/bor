# Server configuration

This page is the complete reference for the Bor server configuration: the
YAML file `/etc/bor/server.yaml`, the environment variables that override
it, and how the two are combined. Every key is listed section by section
with its environment variable, default value and meaning.

Feature-specific pages go deeper on individual sections:

- [TLS and certificates](tls.md) for `tls`, `ca` and `acme`
- [LDAP and Active Directory](ldap.md) for `ldap`
- [Kerberos enrollment](kerberos.md) for `kerberos`
- [Multi-factor authentication](mfa.md) for `webauthn`

## How the configuration is loaded

The server builds its configuration once, at startup, in three layers:

1. **Built-in defaults** compiled into `bor-server`.
2. **The YAML file.** The path is `/etc/bor/server.yaml`, or the value of
   the `BOR_CONFIG` environment variable when it is set. A missing file is
   silently ignored (the server then runs on defaults and environment
   variables only). A file that exists but is not valid YAML stops the
   server with `failed to parse config file`.
3. **Environment variables.** A variable that is set to a non-empty value
   wins over the YAML file. An empty variable is treated as not set.

The precedence is therefore **environment > YAML > built-in defaults**.

!!! note "Restart required"
    The configuration is read only at startup. After changing
    `/etc/bor/server.yaml` or `/etc/bor/server.env`, restart the service:

    ```bash
    sudo systemctl restart bor-server
    ```

    Then check the log for the startup messages and for any configuration
    error:

    ```bash
    sudo journalctl -u bor-server -b --no-pager | tail -n 50
    ```

### Value formats

| Type | YAML | Environment variable |
|------|------|----------------------|
| Boolean | `true` / `false` | `true`, `1`, `yes` or `false`, `0`, `no`. Any other value is ignored and the YAML or default value is kept. |
| Integer | `8444` | `8444`. A non-numeric value stops the server with `invalid <VARIABLE>`. |
| Duration | `"1h"`, `"30m"`, `"24h"` | Same syntax (Go duration: `s`, `m`, `h`). |
| List | YAML sequence | Comma-separated. Whitespace around each item is trimmed. The environment value **replaces** the whole YAML list. |
| Map | YAML mapping | See [`ldap.group_role_map`](#ldap). |

### Files used by the package

| Path | Purpose |
|------|---------|
| `/etc/bor/server.yaml` | Main configuration. Owned `root:bor`, mode `0640`, so the `bor` service user can read it but not change it. Preserved on upgrade. |
| `/etc/bor/server.env` | Optional environment file read by `bor-server.service` (`EnvironmentFile=-/etc/bor/server.env`). Not created by the package. |
| `/var/lib/bor/pki` | Auto-generated internal CA and web UI certificate. |
| `/var/lib/bor/acme` | ACME account key and certificates. |
| `/usr/share/bor/agent-repo` | Agent package repository served at `/agent/`. |

On a fresh install the package's post-install script replaces the
placeholder `jwt_secret` with a random value, writes a random
`security.admin_password` into `server.yaml` (and prints it once on the
console), and points `database.host` at the local PostgreSQL socket.

### Keeping secrets in `/etc/bor/server.env`

Every secret in this reference has an environment variable. Putting
secrets in `/etc/bor/server.env` instead of `server.yaml` keeps them out of
the main file, which you may want to keep in version control or share for
troubleshooting.

1. Create the file, readable only by root (systemd reads it as root before
   starting the service as `bor`):

    ```bash
    sudo install -m 0600 -o root -g root /dev/null /etc/bor/server.env
    ```

2. Add the secrets, one `NAME=value` per line:

    ```bash
    sudo tee /etc/bor/server.env >/dev/null <<'EOF'
    DB_PASSWORD=change-me
    LDAP_BIND_PASSWORD=change-me-too
    BOR_METRICS_TOKEN=a-long-random-string
    EOF
    ```

3. Remove the same keys from `server.yaml` (or leave them empty) and
   restart the service.

!!! warning "Commands run outside systemd do not read server.env"
    `EnvironmentFile` is applied only by systemd. When you run `bor-server`
    by hand, for example `bor-server --reset-mfa`, the variables in
    `/etc/bor/server.env` are not loaded unless you export them yourself.
    See [Reset MFA for a locked-out user](mfa.md#reset-mfa-for-a-locked-out-user).

## server

Network listeners. See [Files and ports](../reference/files-and-ports.md)
for firewall planning.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `server.address` | `BOR_ADDRESS` | `""` (all interfaces) | IP address or hostname to bind the listeners to, without a port. Empty binds both ports on all interfaces. Also used as the bind address of the ACME HTTP-01 listener. |
| `server.enrollment_port` | `BOR_ENROLLMENT_PORT` | `8443` | The web port: web UI, REST API, agent package repository (`/agent/`) and the enrollment gRPC service. TLS 1.2 or newer; a client certificate is optional. Production installations should set `443`; see [Choose the web port](../installation/server.md#step-6-choose-the-web-port). Agents must use the same value in their `server.enrollment_port`. |
| `server.policy_port` | `BOR_POLICY_PORT` | `8444` | Port for agent policy streaming and certificate renewal. TLS 1.3 only, client certificate mandatory. Only enrolled agents connect here. |
| `server.hostnames` | `BOR_HOSTNAMES` | none | Extra DNS names and IP addresses to put in the Subject Alternative Names of the auto-generated server certificate. `localhost`, `127.0.0.1`, `::1` and the system hostname are always included. Add the FQDN that browsers and agents use. See [TLS](tls.md#hostnames-and-subject-alternative-names). |
| `server.proxy_protocol_from` | `BOR_PROXY_PROTOCOL_FROM` | none | TCP load balancers (IP addresses or CIDR ranges) that pass on the client address with the PROXY protocol. See [Client addresses behind a load balancer](#client-addresses-behind-a-load-balancer). |

```yaml
server:
  address: ""
  enrollment_port: 443
  policy_port: 8444
  hostnames:
    - "bor.example.com"
    - "192.0.2.10"
```

!!! tip
    Agents verify the certificate on the policy port against the host name
    in their own `server.address`. If agents connect with
    `bor.example.com`, that name must be in `server.hostnames` (unless it is
    already the system hostname), even when you use ACME for the web UI.

### Client addresses behind a load balancer

A TCP load balancer opens a connection of its own to the server, so the
audit log shows the address of the balancer, and all clients behind it share
one [rate limit](../security/hardening.md). The PROXY protocol solves this:
the balancer sends a short header with the client address at the beginning
of each connection, before TLS. The server accepts versions 1 and 2, on the
web port and the agent port. HTTP/2, gRPC and client certificates work as
without it.

```yaml
server:
  proxy_protocol_from:
    - "192.0.2.20"
```

- Connections from these addresses **must** begin with the header and are
  closed otherwise, with the log line `PROXY protocol: closed a connection
  from ...`. Change the server and the balancer together.
- Clients at any other address connect directly as before. A header they
  send is not believed.
- List only the balancers. Whoever connects from a listed address can claim
  to be any client.
- The monitoring port and the [Tang responder](#disk_encryption) do not
  take the header.

For a reverse proxy that terminates HTTPS and adds `X-Forwarded-For`, use
[`audit.trusted_proxies`](#audit) instead.

## database

Connection to PostgreSQL. The server runs its schema migrations
automatically at every start.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `database.host` | `DB_HOST` | `localhost` | Host name, IP address, or Unix socket directory (for example `/var/run/postgresql`). The packaged `server.yaml` sets the socket directory. |
| `database.port` | `DB_PORT` | `5432` | TCP port, also used to build the socket file name. |
| `database.user` | `DB_USER` | `bor` | Database role. |
| `database.password` | `DB_PASSWORD` | `bor` | Password of the role. Not needed with peer authentication over the local socket. Prefer `DB_PASSWORD` in `server.env` for TCP connections. |
| `database.name` | `DB_NAME` | `bor` | Database name. |
| `database.sslmode` | `DB_SSLMODE` | `require` | PostgreSQL `sslmode`. The packaged `server.yaml` sets `disable`, which is correct for the local Unix socket. Use `require` (or `verify-full`) for a remote server over TCP. |

```yaml
# Local PostgreSQL over the Unix socket (peer authentication, package default)
database:
  host: "/var/run/postgresql"
  port: 5432
  user: "bor"
  name: "bor"
  sslmode: "disable"
```

```yaml
# Remote PostgreSQL over TCP (put the password in /etc/bor/server.env as DB_PASSWORD)
database:
  host: "db.example.com"
  port: 5432
  user: "bor"
  name: "bor"
  sslmode: "require"
```

!!! note
    With peer authentication, PostgreSQL maps the operating system user to
    the database role of the same name. The service runs as `bor`, so the
    role must be called `bor`. This is also why maintenance commands such
    as `bor-server --reset-mfa` must run as the `bor` user.

## security

Web UI sessions and bootstrap credentials.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `security.jwt_secret` | `JWT_SECRET` | `change-me-in-production` (placeholder) | Secret that signs web UI session tokens, refresh tokens and short-lived login tokens. Must be at least 32 characters. If the placeholder is still in use, the server generates a random secret at each start and logs a warning: all sessions are lost on every restart. A value shorter than 32 characters stops the server. The package generates a random value on install. Changing it signs out every user. |
| `security.jwt_lifetime` | `BOR_JWT_LIFETIME` | `1h` | Lifetime of the access token. |
| `security.refresh_lifetime` | `BOR_REFRESH_LIFETIME` | `24h` | Lifetime of the refresh token, kept in an HTTP-only cookie. A user must sign in again after this time. |
| `security.admin_token` | `BOR_ADMIN_TOKEN` | `""` | Static token that authorizes the `CreateEnrollmentToken` gRPC call (header `x-admin-token`) on the enrollment port, for scripted token creation. Empty disables that call. Enrollment tokens created in the web UI do not need it. |
| `security.enroll_rate_limit` | `BOR_ENROLL_RATE_LIMIT` | `60` | Most `Enroll`, `KerberosEnroll` and `CreateEnrollmentToken` calls accepted per client IP address per minute on the enrollment port. Further calls fail with `ResourceExhausted` until the minute is over. Raise it when many machines enroll at once from behind one NAT address; `0` turns the limit off. |
| `security.login_lockout_attempts` | `BOR_LOGIN_LOCKOUT_ATTEMPTS` | `10` | Wrong passwords or authenticator codes after which sign-in to an account is closed. The failures are counted per account name inside `login_lockout_window`, on all servers together, and a completed sign-in clears them. While an account is closed, sign-in answers `429` even with the right password. The closing is written to the audit log as `auth.lockout`. `0` turns the lockout off. |
| `security.login_lockout_window` | `BOR_LOGIN_LOCKOUT_WINDOW` | `15m` | Time in which the failures are counted, and the time an account stays closed. At least `1m`. |
| `security.policy_revision_second_person` | `BOR_POLICY_REVISION_SECOND_PERSON` | `false` | Require a second person for changes to released policies: the user who saved the pending revision of a policy last cannot publish it. See [Change a released policy](../user-guide/policies.md#change-a-released-policy). |
| `security.crypto_strict` | `BOR_CRYPTO_STRICT` | `false` | Accept only post-quantum hybrid key exchange on both server ports, require TLS 1.3 on the web port, and refuse agent certificate requests whose key is not ECDSA P-384/P-521 or RSA 3072+. Agents older than the post-quantum release can no longer connect, renew or enroll. See [Post-quantum key exchange](tls.md#post-quantum-key-exchange). |
| `security.crypto_strict_outbound` | `BOR_CRYPTO_STRICT_OUTBOUND` | `false` | Connect to other services (LDAP, syslog, Tang, Vault, repositories, identity providers, mail relay, webhooks) only over TLS 1.3 with post-quantum hybrid key exchange. A service that does not offer one can no longer be reached. See [Connections to other services](tls.md#connections-to-other-services). |
| `security.master_key_file` | `BOR_MASTER_KEY_FILE` | `""` | Key-encryption key file: exactly 32 random bytes, raw or base64, readable by the `bor` service user only (the server refuses to start otherwise). It protects the [secrets manager](../user-guide/secrets.md), users' authenticator (TOTP) secrets and escrowed disk recovery keys. Without it, secrets and recovery keys cannot be stored. The same setting as `disk_encryption.escrow_kek_file`, which takes precedence when both are set. |
| `security.master_key_id` | `BOR_MASTER_KEY_ID` | `file-1` | Label stored with every record encrypted under the current key. Change it when you rotate the key. Same as `disk_encryption.escrow_kek_id`. |
| `security.master_key_previous_files` | `BOR_MASTER_KEY_PREVIOUS_FILES` | none | Old keys kept readable during a rotation, as `id=path` entries. Same as `disk_encryption.escrow_kek_previous_files`. See [Key rotation](../user-guide/secrets.md#key-rotation). |
| `security.master_key_pkcs11.key_label` | `BOR_MASTER_KEY_PKCS11_KEY_LABEL` | `""` | Label of an AES-256 key on a PKCS#11 token that is the key-encryption key in place of a file. Letters, digits, `.`, `_` and `-`. Records carry the id `pkcs11-<label>`. Needs a server built with PKCS#11 support. See [Key on a PKCS#11 token](../user-guide/secrets.md#key-on-a-pkcs11-token). Same as `disk_encryption.escrow_pkcs11_key_label`. |
| `security.master_key_pkcs11.lib` | `BOR_MASTER_KEY_PKCS11_LIB` | `ca.pkcs11.lib` | Path to the PKCS#11 module of the token. |
| `security.master_key_pkcs11.token_label` | `BOR_MASTER_KEY_PKCS11_TOKEN_LABEL` | `ca.pkcs11.token_label` | Label of the token. |
| `security.master_key_pkcs11.pin` | `BOR_MASTER_KEY_PKCS11_PIN` | `ca.pkcs11.pin` | Token user PIN. Set it in `server.env`, not in YAML. |
| `security.master_key_pkcs11.previous_key_labels` | `BOR_MASTER_KEY_PKCS11_PREVIOUS_KEY_LABELS` | none | Labels of earlier key-encryption keys on the same token, kept readable during a rotation. |
| `security.admin_password` | `BOR_ADMIN_PASSWORD` | `""` | Password for the initial `admin` account. Used only when the user table is empty, that is on the very first start. The package writes a random value here at install time. Once you have signed in and changed the password, remove the value from the file. |

```yaml
security:
  jwt_secret: "6f0c...64-hex-characters..."
  jwt_lifetime: "1h"
  refresh_lifetime: "24h"
  admin_token: ""
```

To generate a new secret:

```bash
openssl rand -hex 32
```

## tls

Certificate for the web UI and enrollment port. See [TLS and
certificates](tls.md) for the three modes and how to choose between them.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `tls.cert_file` | `BOR_TLS_CERT_FILE` | `""` | PEM certificate (chain) to use instead of the auto-generated one. Must be set together with `key_file`. Cannot be combined with ACME. |
| `tls.key_file` | `BOR_TLS_KEY_FILE` | `""` | PEM private key for `cert_file`. |
| `tls.autogen_dir` | `BOR_TLS_AUTOGEN_DIR` | `/var/lib/bor/pki/ui` | Directory for the auto-generated certificate (`ui.crt`, `ui.key`). |

Setting only one of `cert_file` and `key_file` stops the server with
`both BOR_TLS_CERT_FILE and BOR_TLS_KEY_FILE must be set, or neither`.

## ca

The internal certificate authority that signs agent client certificates
and the auto-generated server certificate.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `ca.cert_file` | `BOR_CA_CERT_FILE` | `""` | PEM CA certificate to use instead of the auto-generated CA. Must be set together with `key_file`. |
| `ca.key_file` | `BOR_CA_KEY_FILE` | `""` | PEM private key of the CA (PKCS#8 or traditional ECDSA/RSA). |
| `ca.autogen_dir` | `BOR_CA_AUTOGEN_DIR` | `/var/lib/bor/pki/ca` | Directory for the auto-generated CA (`ca.crt`, `ca.key`). With PKCS#11, the CA certificate is stored here as `ca.crt`. |
| `ca.lifetime` | `BOR_CA_LIFETIME` | `10y` | Validity of the auto-generated CA certificate: years (`10y`), days (`3650d`) or a duration (`87600h`), between 2 and 30 years. Applied only when the CA certificate is first generated, so set it before the first start; an existing CA is never re-issued. Ignored when `cert_file`/`key_file` point to your own CA. |
| `ca.post_quantum` | `BOR_CA_POST_QUANTUM` | `false` | Run an ML-DSA-87 post-quantum CA next to the classical CA and move agents that support ML-DSA to it. See [Post-quantum certificates](tls.md#post-quantum-certificates-ml-dsa). |
| `ca.agent_trust` | `BOR_CA_AGENT_TRUST` | `signing` | CA certificates agents receive at enrollment: `signing` (the Bor signing certificate) or `chain` (also the external authorities above it). `chain` lets every CA under that root impersonate the server to agents; read [What agents trust](tls.md#what-agents-trust) first. No effect with a self-generated CA. |
| `ca.pkcs11.lib` | `BOR_CA_PKCS11_LIB` | `""` | Path to the PKCS#11 module (`.so`) of the HSM. |
| `ca.pkcs11.token_label` | `BOR_CA_PKCS11_TOKEN_LABEL` | `""` | Label of the HSM token. |
| `ca.pkcs11.key_label` | `BOR_CA_PKCS11_KEY_LABEL` | `""` | Label of the CA private key on the token. |
| `ca.pkcs11.pin` | `BOR_CA_PKCS11_PIN` | `""` | Token user PIN. Set it in `server.env`, not in YAML. |

PKCS#11 is active when `lib`, `token_label` and `key_label` are all set. It
needs a server binary built with PKCS#11 support, which the distribution
packages are not. See [Store the CA key in an HSM](tls.md#store-the-ca-key-in-an-hsm-pkcs11).

## acme

Automatic, publicly trusted certificate for the web UI port from Let's
Encrypt or any other RFC 8555 certificate authority. See
[TLS](tls.md#mode-3-acme-lets-encrypt).

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `acme.enabled` | `BOR_ACME_ENABLED` | `false` | Turn on ACME for the web UI port. Cannot be combined with `tls.cert_file`/`tls.key_file`. |
| `acme.domains` | `BOR_ACME_DOMAINS` | none | Domain names the server may request certificates for. Required when enabled. |
| `acme.email` | `BOR_ACME_EMAIL` | `""` | Contact address registered with the CA. Required when enabled. |
| `acme.directory_url` | `BOR_ACME_DIRECTORY` | Let's Encrypt production | ACME directory URL of the CA. |
| `acme.cache_dir` | `BOR_ACME_CACHE_DIR` | `/var/lib/bor/acme` | Account key and issued certificates. |
| `acme.http_port` | `BOR_ACME_HTTP_PORT` | `80` | Port of the plain-HTTP listener that answers HTTP-01 challenges. |

## ldap

Sign-in to the web UI with directory accounts. See [LDAP and Active
Directory](ldap.md) for complete examples and troubleshooting.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `ldap.enabled` | `LDAP_ENABLED` | `false` | Turn on LDAP sign-in. |
| `ldap.host` | `LDAP_HOST` | `localhost` | Directory server host name. Also used to verify its TLS certificate. |
| `ldap.port` | `LDAP_PORT` | `389` | Port. Use `636` for LDAPS. |
| `ldap.use_tls` | `LDAP_USE_TLS` | `false` | LDAPS: TLS from the first byte. Wins over `start_tls`. |
| `ldap.start_tls` | `LDAP_START_TLS` | `false` | Upgrade a plain connection with StartTLS. |
| `ldap.tls_ca_file` | `LDAP_TLS_CA_FILE` | `""` | PEM CA certificate to verify the directory server. Empty uses the system trust store. |
| `ldap.tls_skip_verify` | `LDAP_TLS_SKIP_VERIFY` | `false` | Disable certificate verification. Testing only: the server refuses to start with it unless `BOR_ALLOW_INSECURE_LDAP=true` is also set in the environment. |
| `ldap.bind_dn` | `LDAP_BIND_DN` | `""` | Service account used to search for users. |
| `ldap.bind_password` | `LDAP_BIND_PASSWORD` | `""` | Service account password. Keep it in `server.env`. |
| `ldap.base_dn` | `LDAP_BASE_DN` | `""` | Subtree searched for users. |
| `ldap.user_filter` | `LDAP_USER_FILTER` | `(uid=%s)` | User search filter; `%s` is the escaped login name. |
| `ldap.upn_suffix` | `LDAP_UPN_SUFFIX` | `""` | Active Directory UPN suffix (for example `@EXAMPLE.COM`) for a direct bind when the search finds nothing. |
| `ldap.attr_username` | `LDAP_ATTR_USERNAME` | `uid` | Attribute holding the login name. |
| `ldap.attr_email` | `LDAP_ATTR_EMAIL` | `mail` | Attribute holding the e-mail address. |
| `ldap.attr_full_name` | `LDAP_ATTR_FULL_NAME` | `cn` | Attribute holding the display name. |
| `ldap.attr_member_of` | `LDAP_ATTR_MEMBER_OF` | `memberOf` | User attribute listing group DNs. When set, it is used instead of a group search. |
| `ldap.group_base_dn` | `LDAP_GROUP_BASE_DN` | `""` (uses `base_dn`) | Subtree for the group search. |
| `ldap.group_filter` | `LDAP_GROUP_FILTER` | `""` | Group search filter; `%s` is the escaped user DN. Used only when `attr_member_of` is empty. |
| `ldap.group_member_attr` | `LDAP_GROUP_MEMBER_ATTR` | `member` | Group attribute that lists members. |
| `ldap.page_size` | `LDAP_PAGE_SIZE` | `500` | Paged search size (RFC 2696). `0` disables paging. |
| `ldap.group_role_map` | `BOR_LDAP_GROUP_ROLE_MAP` | none | Map of LDAP group common names to Bor role names. The environment form is `Group A=Role,Group B=Role` and replaces the YAML map. |
| `ldap.sync_user_groups` | `BOR_LDAP_SYNC_USER_GROUPS` | `false` | Put users into the Bor user groups that name one of their LDAP groups, see [Directory groups of user groups](ldap.md#directory-groups-of-user-groups). |

## kerberos

Token-free agent enrollment for domain-joined hosts. See [Kerberos
enrollment](kerberos.md).

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `kerberos.enabled` | `BOR_KERBEROS_ENABLED` | `false` | Turn on the `KerberosEnroll` endpoint. |
| `kerberos.realm` | `BOR_KERBEROS_REALM` | `""` | Kerberos realm, for example `EXAMPLE.COM`. Shown in the startup log. |
| `kerberos.keytab_file` | `BOR_KERBEROS_KEYTAB` | `""` | Service keytab. Loaded at startup; the server does not start if it cannot be read. |
| `kerberos.service_principal` | `BOR_KERBEROS_PRINCIPAL` | `""` | Service principal, for example `HTTP/bor.example.com@EXAMPLE.COM`. |
| `kerberos.default_node_group_id` | `BOR_KERBEROS_DEFAULT_NODE_GROUP` | `""` | ID of the node group that Kerberos-enrolled agents join. Enrollment is refused while it is empty. |

## webauthn

Security keys and passkeys (FIDO2) as a second factor for the web UI. See
[Multi-factor authentication](mfa.md#configure-webauthn-on-the-server).

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `webauthn.rpid` | `BOR_WEBAUTHN_RPID` | `""` | Relying party ID: the host name users type in the browser, without scheme or port, for example `bor.example.com`. Empty disables security keys. |
| `webauthn.origins` | `BOR_WEBAUTHN_ORIGINS` | `https://<rpid>` | Exact origins the browser reports, including a port other than 443, for example `https://bor.example.com` (web port 443) or `https://bor.example.com:8443` (default port). |
| `webauthn.display_name` | `BOR_WEBAUTHN_DISPLAY_NAME` | `Bor Policy Manager` | Name shown by the browser and authenticator. |

## metrics

Prometheus endpoint on a separate listener. It is always started. See
[Monitoring](../operations/monitoring.md).

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `metrics.listen_addr` | `BOR_METRICS_ADDR` | `127.0.0.1:9090` | `host:port` of the listener for metrics (`/metrics`) and [health checks](../operations/monitoring.md#health-checks) (`/healthz`, `/readyz`). Use `:9090` for all interfaces. |
| `metrics.bearer_token` | `BOR_METRICS_TOKEN` | `""` | When set, scrapes must send `Authorization: Bearer <token>`. Health checks need no token. |
| `metrics.tls_cert_file` | `BOR_METRICS_TLS_CERT_FILE` | `""` | PEM certificate. With `tls_key_file` it turns the listener into HTTPS. |
| `metrics.tls_key_file` | `BOR_METRICS_TLS_KEY_FILE` | `""` | PEM private key. Set both or neither. |

!!! warning
    Without `tls_cert_file`/`tls_key_file` the metrics listener speaks plain
    HTTP. Keep it on `127.0.0.1`, or protect it with a firewall and a bearer
    token when a remote Prometheus scrapes it.

## audit

Audit log retention and forwarding to a SIEM. See [Audit
log](../user-guide/audit-log.md).

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `audit.retention_days` | `BOR_AUDIT_RETENTION_DAYS` | `365` | Audit records older than this are purged. `0` keeps them forever. |
| (none) | `BOR_AUDIT_ANONYMIZE_IPS` | `false` | Store client IP addresses truncated to /24 (IPv4) or /48 (IPv6), in every audit record including sign-in and sign-out. Environment variable only: an `anonymize_ips` key in `server.yaml` is ignored. |
| `audit.trusted_proxies` | `BOR_TRUSTED_PROXIES` | empty | Reverse proxies (IP addresses or CIDR ranges; comma-separated in the environment variable) whose `X-Forwarded-For` and `X-Real-IP` headers are believed when the audit log records a client IP. Requests from any other address are recorded with their TCP peer address, and the headers are ignored. Rate limiting does not use these headers. For TCP load balancers see `server.proxy_protocol_from`. |
| `audit.syslog.enabled` | `BOR_AUDIT_SYSLOG_ENABLED` | `false` | Also send every audit event to a syslog receiver. |
| `audit.syslog.network` | `BOR_AUDIT_SYSLOG_NETWORK` | `udp` | `udp`, `tcp` or `tcp+tls`. |
| `audit.syslog.addr` | `BOR_AUDIT_SYSLOG_ADDR` | `localhost:514` | `host:port` of the receiver. |
| `audit.syslog.format` | `BOR_AUDIT_SYSLOG_FORMAT` | `cef` | `cef` (ArcSight Common Event Format) or `ocsf` (JSON). |
| `audit.syslog.facility` | `BOR_AUDIT_SYSLOG_FACILITY` | `16` (local0) | Syslog facility code, 0 to 23. |
| `audit.syslog.tls_ca` | `BOR_AUDIT_SYSLOG_TLS_CA` | `""` | PEM CA certificate to verify the receiver with `tcp+tls`. |

```yaml
audit:
  retention_days: 365
  syslog:
    enabled: true
    network: "tcp+tls"
    addr: "siem.example.com:6514"
    format: "ocsf"
    facility: 16
    tls_ca: "/etc/bor/siem-ca.crt"
```

## ui

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `ui.privacy_policy_url` | `BOR_PRIVACY_POLICY_URL` | `""` | When set, a privacy policy link is shown in the sidebar footer of the web UI. |

## agent_repo

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `agent_repo.dir` | `BOR_AGENT_REPO_DIR` | `/usr/share/bor/agent-repo` | Directory with the signed agent package repository that the server publishes on its web port at `https://<server>/agent/` and that the agent deployment dialog uses. Installed by the `bor-server` package. When the directory is missing or has no `manifest.json`, package downloads under `/agent/` return 404. The CA certificate at `/agent/ca.crt` is served either way. |

## flatpak_catalog

The server downloads the AppStream catalog of each Flatpak repository
registered under **Settings -> Flatpak Repositories**, so that the policy
editor can search applications by name.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `flatpak_catalog.refresh_enabled` | `BOR_FLATPAK_CATALOG_REFRESH` | `true` | Allow outbound catalog downloads. Set `false` on air-gapped servers; catalogs can still be uploaded by hand in the UI. |
| `flatpak_catalog.max_download_mb` | `BOR_FLATPAK_CATALOG_MAX_DOWNLOAD_MB` | `64` | Maximum size of one catalog download, in MB. Must be positive. |
| `flatpak_catalog.allow_private_networks` | `BOR_FLATPAK_CATALOG_ALLOW_PRIVATE_NETWORKS` | `false` | Allow catalog downloads from RFC 1918 and CGNAT addresses (internal mirrors). Loopback, link-local and multicast addresses are always refused. |

## cluster

For [several servers on one database](../operations/multiple-servers.md).
Implemented by the Bor Enterprise server; the community server ignores this
section and has to run alone.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `cluster.enabled` | `BOR_CLUSTER_ENABLED` | `false` | `true` lets this server run next to others on the same database. Set it on all of them, with the same `security.jwt_secret`. The server does not start when its CA, JWT secret or key-encryption key differs from that of a running server. |
| `cluster.server_name` | `BOR_CLUSTER_SERVER_NAME` | the host name | Name of this server in the logs and in **Settings -> Servers**. On Kubernetes the host name is the pod name. |
| `cluster.listen` | `BOR_CLUSTER_LISTEN` | `:8446` | Address this server opens for the other servers, which pass requests for its nodes on to it. Do not open the port to anybody else. |
| `cluster.advertise_address` | `BOR_CLUSTER_ADVERTISE_ADDRESS` | the address of the interface with the default route | Where the other servers reach this one: a host name or IP address, with or without a port. |

## remote_shell

The [remote shell](../user-guide/remote-shell.md) is switched on and off
in the console under **Settings -> Remote Access**. This key is the
switch above that one, for installations where the feature must not be
available at all.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `remote_shell.enabled` | `BOR_REMOTE_SHELL` | `true` | `false` removes the remote shell: no session can be opened and the switch in Settings is locked. `true` leaves the decision to Settings, where the feature is off until an administrator switches it on. |

## remote_desktop

[Desktop assistance](../user-guide/desktop-assistance.md) is switched on
and off in the console under **Settings -> Remote Access**. This key is
the switch above that one.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `remote_desktop.enabled` | `BOR_REMOTE_DESKTOP` | `true` | `false` removes desktop assistance: no screen can be shown and the switch in Settings is locked. `true` leaves the decision to Settings, where the feature is off until an administrator switches it on. |

## disk_encryption

Escrow of LUKS recovery keys reported by agents. See [Disk
encryption](../policy-types/disk-encryption.md). The key-encryption key
configured here is the server's one such key: it also protects the
[secrets manager](../user-guide/secrets.md) and can equally be set as
`security.master_key_file`.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `disk_encryption.escrow_kek_file` | `BOR_ESCROW_KEK_FILE` | `""` | Key-encryption key file: exactly 32 random bytes, raw or base64. It must not be group- or world-readable, or the server refuses to start. Without it, escrow is disabled (fails closed) and the policy editor shows a warning. |
| `disk_encryption.escrow_kek_id` | `BOR_ESCROW_KEK_ID` | `file-1` | Label stored with each record wrapped by the current key. Change it when you rotate the key. |
| `disk_encryption.escrow_kek_previous_files` | `BOR_ESCROW_KEK_PREVIOUS_FILES` | none | Old keys kept readable during rotation, as `id=path` entries. A background job re-wraps records under the current key. |
| `disk_encryption.require_mfa_for_reveal` | `BOR_ESCROW_REQUIRE_MFA` | `true` | Revealing a recovery key requires a second factor: the user's authenticator (TOTP) code in addition to the password, or a security key that verifies the user with a PIN or fingerprint. See [Step-up authentication](mfa.md#step-up-authentication). |
| `disk_encryption.require_reveal_approval` | `BOR_ESCROW_REQUIRE_APPROVAL` | `false` | Every reveal of a recovery key needs a request that a second person with `disk_encryption:approve_reveal` approved. See [Approval by a second person](../policy-types/disk-encryption.md#approval-by-a-second-person). |
| `disk_encryption.tang_listen` | `BOR_TANG_LISTEN` | `""` | Listen address of the built-in Tang responder, plain HTTP (for example `:8445`). Empty disables it. Needs `BOR_TANG_URL` and the escrow key. See [The Bor Tang responder](../policy-types/disk-encryption.md#the-bor-tang-responder). |
| `disk_encryption.tang_url` | `BOR_TANG_URL` | `""` | Address endpoints reach the responder at from their initramfs, for example `http://bor.example.com:8445`. It is written into every binding: changing it later makes agents bind again. |
| `disk_encryption.tang_allowed_networks` | `BOR_TANG_ALLOWED_NETWORKS` | none | Comma-separated CIDRs whose unlock requests are answered. Empty answers every network. |
| `disk_encryption.retired_retention_days` | `BOR_ESCROW_RETIRED_RETENTION_DAYS` | `30` | Days a replaced recovery key stays revealable before it is destroyed. |
| `disk_encryption.orphan_retention_days` | `BOR_ESCROW_ORPHAN_RETENTION_DAYS` | `90` | Days the keys of a deleted node are kept. |
| `disk_encryption.escrow_pkcs11_key_label` | `BOR_ESCROW_PKCS11_KEY_LABEL` | `""` | The same setting as `security.master_key_pkcs11.key_label`, which takes precedence when both are set. |

Create a key file that the `bor` service user can read and nobody else:

```bash
sudo sh -c 'head -c 32 /dev/urandom > /etc/bor/escrow.kek'
sudo chown bor:bor /etc/bor/escrow.kek
sudo chmod 0600 /etc/bor/escrow.kek
```

!!! danger "Back up the key-encryption key"
    Escrowed recovery keys cannot be decrypted without this file. Back it
    up separately from the database backup. See [Backup and
    restore](../operations/backup.md).

## secrets

Where the [secrets manager](../user-guide/secrets.md) keeps values. With
no `secrets` section, values are stored in the database, encrypted under
the key-encryption key (`security.master_key_file`). The `vault` keys
connect an external secret store: HashiCorp Vault or OpenBao.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `secrets.backend` | `BOR_SECRETS_BACKEND` | `builtin` | How new values are protected. `builtin`: in the database, under the key-encryption key. `vault-transit`: in the database, encrypted by the transit engine of the external store. `vault-kv`: in a key-value (version 2) mount of the external store. A backend other than `builtin` needs `secrets.vault.address`; the server does not start otherwise. |
| `secrets.vault.address` | `BOR_VAULT_ADDR` | `""` | URL of the external secret store, for example `https://vault.example.org:8200`. Setting it enables the connector. Use `https`. |
| `secrets.vault.namespace` | `BOR_VAULT_NAMESPACE` | `""` | Namespace sent with every request. |
| `secrets.vault.ca_file` | `BOR_VAULT_CA_FILE` | system trust store | PEM file with the CA certificates the store's certificate must chain to. |
| `secrets.vault.auth_method` | `BOR_VAULT_AUTH_METHOD` | `token` | `token`, `approle` or `kubernetes`. |
| `secrets.vault.auth_mount` | `BOR_VAULT_AUTH_MOUNT` | the method name | Mount path of the auth method. |
| `secrets.vault.token_file` | `BOR_VAULT_TOKEN_FILE` | `""` | File holding a token (`token`). It is read again every few minutes, so an agent that renews the token can rewrite it. |
| `secrets.vault.role_id` | `BOR_VAULT_ROLE_ID` | `""` | AppRole role id (`approle`). |
| `secrets.vault.secret_id_file` | `BOR_VAULT_SECRET_ID_FILE` | `""` | File holding the AppRole secret id (`approle`). |
| `secrets.vault.kubernetes_role` | `BOR_VAULT_KUBERNETES_ROLE` | `""` | Role to sign in as with the pod's service account (`kubernetes`). |
| `secrets.vault.kubernetes_jwt_file` | `BOR_VAULT_KUBERNETES_JWT_FILE` | `/var/run/secrets/kubernetes.io/serviceaccount/token` | Service account token file (`kubernetes`). |
| `secrets.vault.transit_mount` | `BOR_VAULT_TRANSIT_MOUNT` | `transit` | Mount of the transit engine. |
| `secrets.vault.transit_key` | `BOR_VAULT_TRANSIT_KEY` | `""` | Name of the transit key. Required for `vault-transit`. |
| `secrets.vault.kv_mount` | `BOR_VAULT_KV_MOUNT` | `secret` | Key-value (version 2) mount. |
| `secrets.vault.kv_prefix` | `BOR_VAULT_KV_PREFIX` | `bor` | Path below the mount under which Bor writes its own values (`vault-kv`). |
| `secrets.vault.timeout_seconds` | `BOR_VAULT_TIMEOUT_SECONDS` | `10` | Time limit of one request to the store. |

The credentials for the store (token file, secret id file) stay in files
that only the `bor` service user can read. They cannot themselves be
secrets of the secrets manager.

```yaml
secrets:
  backend: "vault-transit"
  vault:
    address: "https://vault.example.org:8200"
    ca_file: "/etc/bor/vault-ca.pem"
    auth_method: "approle"
    role_id: "5c1f0a5e-0f0e-4d5f-9d4a-2f1f5b6c7d8e"
    secret_id_file: "/etc/bor/vault-secret-id"
    transit_key: "bor"
```

## reports

Compliance reports: point-in-time snapshots of the fleet's compliance
results and posture, with schedules, delivery, waivers and sign-off. See
[Compliance reports](../user-guide/reports.md). Compliance reports are
implemented by the Bor Enterprise server; the community server ignores this
section. Every key can also be set with its environment variable, which
wins over the file, so the section can be configured from the environment
alone. **Settings -> Compliance reports** shows the settings in force
(read-only) and sends a test email. Reports are stored in PostgreSQL (tables `ext_reports_*`) and are
part of the normal database backup.

| YAML key | Environment variable | Default | Description |
|----------|----------------------|---------|-------------|
| `reports.retention_days` | `BOR_REPORT_RETENTION_DAYS` | `1095` | Days a report is kept. An hourly job deletes older unpinned reports and records a `report.purge` audit event. `0` keeps reports forever. |
| `reports.stale_after` | `BOR_REPORT_STALE_AFTER` | `168h` | Age after which a compliance result counts as stale and a node that is not online counts as unreachable in a report. A Go duration such as `72h`. |
| `reports.max_results` | `BOR_REPORT_MAX_RESULTS` | `100000` | A report with more node-policy results than this is refused; narrow its scope. |
| `reports.generate_timeout` | `BOR_REPORT_GENERATE_TIMEOUT` | `120s` | Time budget of one generation, including a fresh-evidence wait. |
| `reports.daily_summary` | `BOR_REPORT_DAILY_SUMMARY` | `true` | Store one summary (counts only) per day for the fleet and for every node group; they feed the compliance trend. |
| `reports.refresh_wait` | `BOR_REPORT_REFRESH_WAIT` | `60s` | How long a fresh-evidence report waits for the agents to re-check. Bounded by `generate_timeout`. |
| `reports.refresh_rate` | `BOR_REPORT_REFRESH_RATE` | `50` | Agents per second a fresh-evidence report asks to re-check. |
| `reports.public_url` | `BOR_REPORT_PUBLIC_URL` | (none) | The web UI's address, `https://...`; deliveries link to reports under it. Without it, webhook payloads and emails carry no links. |
| `reports.timestamp_url` | `BOR_REPORT_TIMESTAMP_URL` | (none) | An RFC 3161 time-stamping authority that time-stamps the PDF signature. Leave it empty on air-gapped installations; a PDF that cannot be time-stamped is not produced. The answer of the authority is verified before it is used, so an `http` address is as safe as an `https` one. |
| `reports.timestamp_ca_file` | `BOR_REPORT_TIMESTAMP_CA_FILE` | (none) | A PEM file with the certificate authorities that the certificate of the time-stamping authority is checked against. Empty uses the authorities the system trusts, which is right for a public time-stamping service; set it for an authority of your own. A time stamp that is not signed by an authority under them, or whose certificate is not one for time stamping, is refused. |
| `reports.smtp.host` | `BOR_REPORT_SMTP_HOST` | (none) | Mail relay for email delivery; empty disables email. |
| `reports.smtp.port` | `BOR_REPORT_SMTP_PORT` | `587`, or `465` with `tls: implicit` | Relay port. |
| `reports.smtp.tls` | `BOR_REPORT_SMTP_TLS` | `starttls` | `starttls` (the relay must offer it) or `implicit`. Mail is never sent in the clear. |
| `reports.smtp.username` | `BOR_REPORT_SMTP_USERNAME` | (none) | Login for the relay (SMTP AUTH PLAIN over TLS). |
| `reports.smtp.password_file` / `password_env` | `BOR_REPORT_SMTP_PASSWORD_FILE`, `BOR_REPORT_SMTP_PASSWORD` | (none) | The relay password: read from a file, or from the environment variable `password_env` names. `BOR_REPORT_SMTP_PASSWORD` gives the password itself (for example from a container secret) and wins over every other source. Never in `server.yaml`. |
| `reports.smtp.password_ref` | `BOR_REPORT_SMTP_PASSWORD_REF` | (none) | A reference to a secret of the [secrets manager](../user-guide/secrets.md#secrets-in-the-server-configuration) that holds the relay password (`bor-secret:<id>`). Read for every mail, so replacing the secret needs no restart. Not together with `password_file` or `password_env`. |
| `reports.smtp.ca_file` | `BOR_REPORT_SMTP_CA_FILE` | (system CAs) | PEM file of the certificate authorities the relay's certificate is checked against, for a relay with a certificate from a private CA. |
| `reports.smtp.from` | `BOR_REPORT_SMTP_FROM` | (none) | Sender address, for example `Bor <bor@example.com>`. Required with `host`. |
| `reports.allow_http_webhooks` | `BOR_REPORT_ALLOW_HTTP_WEBHOOKS` | `false` | Allow `http://` webhook URLs. Keep it off outside test environments. |
| `reports.ocsf_findings` | `BOR_REPORT_OCSF_FINDINGS` | `true` | Forward compliance status changes as OCSF Compliance Findings when the audit log is forwarded in OCSF format. |
| `reports.required_approvals` | `BOR_REPORT_REQUIRED_APPROVALS` | `1` | Approvals (by people other than the generator) a report needs to count as approved; 1 to 5. |
| `reports.waiver_max_days` | `BOR_REPORT_WAIVER_MAX_DAYS` | `365` | Longest lifetime of a waiver. |
| `reports.catch_up_window` | `BOR_REPORT_CATCH_UP_WINDOW` | `24h` | A schedule run missed while the server was down runs at startup when it is younger than this; older runs are skipped. |

```yaml
reports:
  retention_days: 1095
  public_url: "https://bor.example.com"
  smtp:
    host: "smtp.example.com"
    username: "bor"
    password_file: "/etc/bor/smtp-password"
    from: "Bor <bor@example.com>"
```

## Systemd options that are not configuration keys

Some behavior is controlled through the service environment rather than
through `server.yaml`. Use a drop-in so package upgrades keep it:

```bash
sudo systemctl edit bor-server
```

```ini
[Service]
Environment=GODEBUG=fips140=on
```

| Variable | Effect |
|----------|--------|
| `GODEBUG=fips140=on` | Enforce FIPS 140-3 approved algorithms at runtime. See [TLS](tls.md#fips-140-3-mode). |
| `GODEBUG=x509negativeserial=1` | Accept directory server certificates with negative serial numbers (old Samba AD certificates). See [LDAP](ldap.md#troubleshooting). |

Combine several `GODEBUG` settings with commas, for example
`Environment=GODEBUG=fips140=on,x509negativeserial=1`.

## Complete example

```yaml
server:
  address: ""
  enrollment_port: 443
  policy_port: 8444
  hostnames:
    - "bor.example.com"

database:
  host: "/var/run/postgresql"
  port: 5432
  user: "bor"
  name: "bor"
  sslmode: "disable"

security:
  jwt_secret: "replace-with-output-of-openssl-rand-hex-32"
  jwt_lifetime: "1h"
  refresh_lifetime: "24h"

tls:
  autogen_dir: "/var/lib/bor/pki/ui"

ca:
  autogen_dir: "/var/lib/bor/pki/ca"

ldap:
  enabled: false

webauthn:
  rpid: "bor.example.com"
  origins:
    - "https://bor.example.com"

metrics:
  listen_addr: "127.0.0.1:9090"

audit:
  retention_days: 365

disk_encryption:
  escrow_kek_file: "/etc/bor/escrow.kek"
reports:
  retention_days: 1095
  stale_after: 168h
```
