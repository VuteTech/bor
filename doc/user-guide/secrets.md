# Secrets

Passwords, passphrases, keys and tokens that policies need are kept by
the secrets manager of the server. A policy never holds such a value: it
holds a reference to a secret, and the value joins the policy only at the
moment the policy is sent to a node.

What this gives you:

- **Encrypted in the database.** Every value is encrypted with its own
  key (AES-256-GCM), and that key is wrapped by the server's
  key-encryption key, which lives outside the database. Optionally the
  values are protected by, or kept in, HashiCorp Vault or OpenBao.
- **Write-only.** A value can be set and replaced. Nothing shows it
  again: not the web interface, not the
  <abbr title="Application Programming Interface">API</abbr>, not an
  export, and there is no permission that changes this. A lost value is
  replaced, not recovered.
- **Not in logs.** Values do not appear in the server log, the audit
  log, error messages or metrics. The audit log records who created,
  replaced, changed or deleted which secret, and from where.
- **Named and reusable.** One secret can serve several policies.
  Replacing its value updates every node that uses it within seconds,
  without a new version of any policy.
- **Limited to node groups.** A secret can belong to selected node
  groups. Then only nodes of those groups ever receive the value, and
  only administrators of those groups see the secret.

Open the list from **System -> Settings -> Secrets**.

## Prerequisite

The server needs its key-encryption key (`security.master_key_file`, see
[Server configuration](../configuration/server.md#security)). Without
it, secrets cannot be stored and the **Secrets** tab says so. This is the
same key that protects escrowed disk recovery keys; an installation that
already sets `disk_encryption.escrow_kek_file` needs nothing more.

!!! danger "Back up the key-encryption key"
    The values cannot be decrypted without the key file. Back it up
    separately from the database. See
    [Backup and restore](../operations/backup.md).

## The list

| Column | Meaning |
|---|---|
| **Name** | The name policy authors choose the secret by, with its description. Secrets created by typing a value into a policy are named after the policy and the field and described as "Entered in a policy". |
| **Kind** | Password, Passphrase, Key, Token or Other. A label for people; it changes nothing about how the value is handled. |
| **Available to** | **All node groups**, or the node groups the secret is limited to. |
| **Used by** | The policies that refer to the secret. |
| **Version** | Starts at 1 and goes up with every replaced value. |
| **Last changed** | When the value or the description last changed, and by whom. |
| **Last used** | When the value was last sent to a node, to the hour. |

## Add a secret

1. Select **Add secret**.
2. Enter a **Name**, choose the **Kind**, and optionally a
   **Description**.
3. Enter the **Value**. It is masked as you type; the eye button next to
   the field shows what you have typed, to check it before saving, and
   hides it again. For a key file or another value with several lines,
   tick **The value has several lines**.
4. Under **Available to**, choose **All node groups** or **Selected node
   groups** and tick the groups.
5. Select **Add secret**.

The value is at most 64 KiB of text.

You do not have to come here first. Typing a value into a secret field of
a policy editor creates a secret when the policy is saved, named
`<policy>: <field>`, and the policy keeps the reference.

## Use a secret in a policy

In the [Network](../policy-types/network.md) policy editor every secret
field (Wi-Fi passphrase, 802.1X and VPN passwords, WireGuard and OpenVPN
keys, MACsec key, enrolment passwords) offers two ways:

- type the value, which becomes a new secret on save, or
- **Use a stored secret**, and choose one from the list. Typing in the
  field narrows the list to the secrets whose name, kind or description
  contains the text. **Create a new secret** at the end of the list
  opens the same dialog as **Add secret** under **Settings -> Secrets**
  and puts the new secret into the field, so a secret does not have to
  be prepared before the policy is written. The entry is there for users
  who may create secrets.

A field that refers to a secret shows the name of the secret and
**Change**. The value is never loaded into the editor.

The editors of the Firefox, Thunderbird, Chrome and Edge policies offer
**Use a stored secret** under every text setting, for an enrollment
token or an address that carries one. Unlike in the Network editor, a
value typed into such a setting stays in the policy as it is: only a
chosen secret is kept out of it. A setting that expects an address
accepts a secret in its place. What the secret holds is checked when
the policy is sent to a node, see below.

In the stored policy the field holds `bor-secret:` followed by the id of
the secret. **Copy reference** in the row menu of the list copies that
text. It can be pasted into any text setting of any policy type; the
server replaces a setting that consists of exactly this reference by the
value when it sends the policy to a node. A reference holds no value and
is safe to share.

The server refuses to save a policy that refers to a secret which does
not exist or which the author may not use.

A reference passes the checks of a policy type in place of a value, so
the server checks the values themselves at three moments:

- **Releasing a policy.** The policy is not released when it does not
  pass the checks of its type with the values of its secrets filled in,
  for example because a secret used as an address holds something other
  than an `http` or `https` address.
- **Replacing a value.** The new value is refused when a policy that
  uses the secret would no longer pass the checks of its type. The
  message names the policy; the secret keeps its value.
- **Sending a policy to a node.** The checks run once more. If they
  fail, the node gets the policy without its content: it keeps the
  settings it has, and the policy is reported with an error on the
  **Compliance** page. This catches what the first two cannot, such as
  a value that changed in an external secret store. The server log names
  the policy and the node, never the value.

None of the messages quotes a value.

## Replace a value

Choose **Replace value** in the row menu, enter the new value and
confirm. The version of the secret goes up by one and every node whose
policies use the secret receives its policies again at once. The policy
itself does not change and needs no new release.

The old value is gone. Nodes that are offline pick the new value up when
they reconnect.

**Edit** does the same when a **New value** is entered there; the field
is empty when the dialog opens, and leaving it empty keeps the current
value. In both dialogs the eye button shows only what you are typing.
The stored value is never loaded and cannot be shown. A secret whose
value is read from the external secret store has no such field: its
value is changed in that store.

## Limit a secret to node groups

**Edit** in the row menu changes the name, kind, description and the node
groups, and can [replace the value](#replace-a-value).

- A secret for **All node groups** is sent to any node whose policy
  refers to it. Only users whose role is not limited to node groups can
  create or change such a secret.
- A secret for **Selected node groups** is sent only to nodes that are
  members of at least one of those groups. If a policy that refers to it
  is bound to another group, the nodes of that group do not get the
  value; see [When a value cannot be delivered](#when-a-value-cannot-be-delivered).

With node-group-scoped roles, a user sees a secret when it belongs to at
least one of their node groups, and can replace, edit or delete it when
all of its node groups are theirs. The node groups of other
administrators are not shown. A secret created by typing a value into a
policy belongs to the node groups in which its author may edit policies.

Narrowing the node groups stops future deliveries. It does not recall a
value that nodes already hold; replace the value as well if it must no
longer be valid there.

If every node group of a secret is deleted, the list shows **No node
group** and no node receives the value until groups are chosen again.

## Delete a secret

**Delete** asks you to type the name of the secret. A secret that
policies use cannot be deleted; remove it from those policies first
(drafts count too).

## When a value cannot be delivered

If the server cannot open a secret for a node (the secret is limited to
other node groups, was deleted, or the external secret store does not
answer), it sends the policy to that node without its content and logs
the reason. The node then:

- keeps applying the content of the policy it received before, and
  goes on restoring the managed files when somebody changes them, and
- reports the policy as **Error** with the message that the server did
  not send the content.

An agent that was restarted since then no longer has the earlier
content. It cannot tell what the policy configured, so it leaves every
setting of that policy type on the node as it is, including those of
other policies of the type, until the content arrives or the policy is
no longer bound to the node. Changes to other policies of the type wait
as well, and changed files of the type are not restored during that
time. The policy is reported as **Error** with a message that says so.
This applies to every policy type. It needs an agent of this version or
later: an older agent treats such a policy as empty and removes what it
configured.

Other nodes are not affected. After an outage of the external secret
store the server asks the affected nodes to fetch their policies again
by itself, about two minutes later.

## Key rotation

To change the key-encryption key, configure the new key file and list
the old one in `security.master_key_previous_files`, restart the server,
then select **Re-encrypt with the current key** on the **Secrets** tab.
It encrypts every stored value again with the current key; values and
nodes are untouched. When it reports no failures the old key file is no
longer needed for secrets (escrowed recovery keys are re-wrapped by
their own background job).

## Key on a PKCS#11 token

The key-encryption key can be an AES-256 key in a hardware security
module or any PKCS#11 token in place of a file. The token then wraps and
unwraps the key of every record; the key-encryption key itself never
reaches the server and cannot be read from the token.

!!! warning "Not available in the distribution packages"
    PKCS#11 support needs a server built with `make server-pkcs11`. A
    package build that finds this setting stops with `PKCS#11 support is
    not compiled in`.

```yaml
security:
  master_key_pkcs11:
    lib: "/usr/lib64/pkcs11/libsofthsm2.so"
    token_label: "bor"
    key_label: "bor-kek"
```

```bash
# /etc/bor/server.env
BOR_MASTER_KEY_PKCS11_PIN=123456
```

Library, token and PIN default to those of `ca.pkcs11`, so a token that
already holds the CA key needs the key label only. The token must offer
AES-GCM (`CKM_AES_GCM`).

At startup the server looks for a secret key with that label:

- **Found**: it is used. The key needs the encrypt and decrypt usage.
  More than one secret key with the label is refused.
- **Not found**: the server generates an AES-256 key on the token, marked
  sensitive and not extractable, and logs that it did.

The server then wraps and unwraps a test value. If the token, the PIN or
the key cannot be used, the server does not start.

!!! danger "Back up the token"
    A key that the server generated cannot be exported. If the token is
    lost, every stored secret, escrowed recovery key and authenticator
    secret is lost with it. Use the backup or replication of your HSM
    before you rely on the key, or create the key yourself in a way that
    your HSM can back up, and give it the configured label.

**Move from a key file to a token.** Add `master_key_pkcs11` and leave
`master_key_file` in place, then restart. New records are protected by
the token; records of the key file stay readable. Select **Re-encrypt
with the current key**, wait for the recovery keys and the keys of the
Bor Tang responder (hourly job, see the server log), and let every user with an authenticator sign in once, or
reset their second factor. Then remove `master_key_file` and restart.
The way back from a token to a key file is not supported.

**Rotate the key on the token.** Set `key_label` to a new label and list
the old one in `previous_key_labels`, restart, and re-encrypt as above.
A previous key is never generated: a label that is not on the token
stops the server.

## External secret store (Vault, OpenBao)

Optional. The connector speaks the HTTP API of HashiCorp Vault, which
OpenBao shares. It is configured in the `secrets` section of
[Server configuration](../configuration/server.md#secrets). Three ways
to use it, which can be combined:

| Use | Setting | Where the value is | What Bor holds |
|---|---|---|---|
| The store encrypts for Bor | `secrets.backend: vault-transit` | In Bor's database, encrypted by the transit engine | No key at all |
| Bor writes its values into the store | `secrets.backend: vault-kv` | In a key-value (version 2) mount, under `kv_prefix/<id>` | Only the path |
| Bor reads a value somebody else maintains | **Read it from the external secret store** when adding a secret | Wherever that team keeps it | Only the path |

`secrets.backend` decides how **new** values are protected. Existing
secrets keep working with the backend they were stored with, as long as
that backend stays configured.

For a value that somebody else maintains, enter the path below the
key-value mount, optionally followed by `#` and the field name, for
example `team/wifi#psk` (the field `value` when left out). Bor reads it
each time a policy needs it, so a change in the store reaches nodes with
their next policy delivery; Bor never writes or deletes it, and
**Replace value** is not offered. Because such a path can name anything
the server's token may read, only users whose role is not limited to
node groups can add one.

A minimal policy for the server's token:

```hcl
# vault-transit
path "transit/encrypt/bor" { capabilities = ["update"] }
path "transit/decrypt/bor" { capabilities = ["update"] }
path "transit/rewrap/bor"  { capabilities = ["update"] }

# vault-kv, values written by Bor
path "secret/data/bor/*"     { capabilities = ["create", "update", "read"] }
path "secret/metadata/bor/*" { capabilities = ["delete"] }

# values maintained by others, read only
path "secret/data/network/*" { capabilities = ["read"] }
```

After rotating the transit key (`transit/keys/bor/rotate`), **Re-encrypt
with the current key** rewraps the stored ciphertexts under the newest
key version without the values ever leaving the store.

While the store is unreachable, saving or replacing a secret fails with
an error, nodes that already have their policies keep working, and
nodes that connect are handled as described in
[When a value cannot be delivered](#when-a-value-cannot-be-delivered).

## Secrets in the server configuration

Two settings of `server.yaml` accept a reference instead of the value:
`ldap.bind_password` and `metrics.bearer_token`. Create a secret for
**All node groups**, copy its reference and use it as the setting:

```yaml
ldap:
  bind_password: "bor-secret:0b4ad2a6-5b1e-4c6e-9d3f-0123456789ab"
```

The server reads the value when it starts, so restart it after replacing
such a secret.

Three settings of the Enterprise edition take a reference in a setting
of their own, next to the file and environment variants:

| Setting | Holds |
|---|---|
| `sso.oidc[].client_secret_ref` | Client secret of an OpenID Connect connection |
| `reports.smtp.password_ref` | Password of the mail relay for report delivery |
| `ca_renewal.est.password_ref` | Password for the EST server that renews the certificate authority |

```yaml
reports:
  smtp:
    username: "bor"
    password_ref: "bor-secret:0b4ad2a6-5b1e-4c6e-9d3f-0123456789ab"
```

These are read every time they are needed: a replaced value is used at
the next sign-in, mail or renewal request, without a restart. The server
does not start when such a reference points to a secret that does not
exist or cannot be read.

The **Used by** column names the Enterprise setting that refers to a
secret, and such a secret cannot be deleted while the setting refers to
it.

The database password, `jwt_secret`, the key-encryption
key and the credentials for the external secret store cannot be
references: the server needs them before it can read a secret.

## Other secrets the server keeps

- **Authenticator (TOTP) secrets** of users are encrypted with the
  key-encryption key when one is configured, and no longer depend on
  `jwt_secret`. Existing enrolments are converted the next time the
  user signs in.
- **Webhook signing secrets** of report schedules (Enterprise edition)
  are secrets of the manager. Entering a signing secret in a schedule
  creates a secret named after the schedule; setting a new one in the
  schedule, or replacing the value here, takes effect with the next
  delivery. The secret is removed with the schedule, or when the
  schedule's signing secret is cleared. A schedule can instead **Use a
  stored secret** for all node groups that you may see; the schedule
  then only reads it, and never changes or removes it. Signing secrets saved by earlier
  versions are moved at the first start after the upgrade. Without a
  key-encryption key and without an external store they stay encrypted
  in the schedule, as before.
- **Private keys the server generates for itself** in the Enterprise
  edition (SAML signing keys, the report signing key) stay in their own
  tables and do not appear in the list. They are encrypted with the
  key-encryption key when one is configured, and no longer depend on
  `jwt_secret`; existing keys are converted when the server starts or
  first uses them.
- **Disk recovery keys** stay in the
  [recovery-key escrow](../policy-types/disk-encryption.md). They are
  meant to be revealed in an emergency, with re-authentication and an
  audit record, which is the opposite of a write-only secret. They share
  the key-encryption key.

## Policies saved by earlier versions

Earlier versions encrypted the secrets of a Network policy inside the
policy. At the first start after the upgrade the server moves them into
the secrets manager, one secret per field, and logs each policy it
converted. Nothing has to be entered again.

## Permissions

| Permission | Allows |
|---|---|
| `secret:view` | See the list of secrets (never a value) and choose a secret in a policy editor. Granted to every role that holds `policy:edit`. |
| `secret:manage` | Add secrets, replace values, edit and delete secrets, and re-encrypt. |

Both can be delegated per node group. Typing a value into a policy needs
neither: whoever may edit the policy may give it a secret.

## Audit

Every change is recorded in the [audit log](audit-log.md) with the
actor, the address, the secret and what happened: `secret.create`,
`secret.replace` (with the new version number), `secret.update`,
`secret.delete` and `secret.rewrap`. Values are never part of a record.
Policy changes are recorded as before; secret fields in them show
`[REDACTED]` or a reference.
