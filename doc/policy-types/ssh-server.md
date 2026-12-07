# SSH server

The **SSH server** policy type controls the OpenSSH server (`sshd`) of a
node: how users authenticate, which groups may log in, which certificate
authorities and keys are trusted, session limits and forwarding, and which
cryptographic algorithms the server offers. It can also replace weak host
keys.

Typical uses: turning off password and root logins and letting only the
IT support group in, requiring a key and a one-time code for every login,
or offering post-quantum key exchange first and refusing RSA keys below
3072 bits.

It works on any distribution. On Fedora, RHEL and openSUSE the
[System crypto policy](crypto-policy.md) also configures the algorithms of
the SSH server, together with every other library; where both apply, this
policy wins for the settings it sets.

The policy does not manage the port or listen addresses or `Match`
blocks.

!!! warning "These settings can lock people out of SSH"
    Bind the policy to a test group first, and keep a session open while
    you check that a new login works. The agent does not depend on SSH: if
    a policy locks you out, change it in Bor and the node follows.

## Endpoint prerequisites

| Requirement | Notes |
|---|---|
| OpenSSH server | A node without `sshd` reports the policy as **Inapplicable**. |
| `Include /etc/ssh/sshd_config.d/*.conf` in `/etc/ssh/sshd_config` | The default on current Fedora, RHEL 9 and later, Debian, Ubuntu and openSUSE. Without it the node reports an **Error** and nothing is written. |
| The `ssh` client | Used to ask which algorithms the node's OpenSSH knows. Without it nothing is left out, and an unknown name makes sshd refuse the settings. |

## The editor

A setting that is left empty, zero or **Not managed** stays the node's
own.

### Authentication

| Field | Setting | Notes |
|---|---|---|
| Root login | `PermitRootLogin` | **No**, **With a key only** (`prohibit-password`), **With a key, forced commands only** or **Yes**. |
| Public key login | `PubkeyAuthentication` | |
| Password login | `PasswordAuthentication` | |
| Keyboard-interactive login | `KbdInteractiveAuthentication` | Prompts from PAM, such as one-time codes. PAM can also ask for the password this way, so turn it off as well to rule passwords out. Written as `ChallengeResponseAuthentication` for OpenSSH older than 8.7. |
| Kerberos login | `GSSAPIAuthentication` | Single sign-on with a Kerberos ticket. |
| Accounts with an empty password | `PermitEmptyPasswords` | A policy can only forbid them. |
| Required method combinations | `AuthenticationMethods` | Each entry lists methods that must all succeed, separated by commas, for example `publickey,keyboard-interactive`. A login needs one of the entries. Every method named must also be allowed. |
| Authentication attempts per connection | `MaxAuthTries` | 1 to 100. Each key a client offers counts as an attempt. |
| Time allowed to log in | `LoginGraceTime` | 10 to 3600 seconds. |

The editor warns when public key, password and keyboard-interactive login
are all turned off.

### Who may log in

| Field | Setting | Notes |
|---|---|---|
| Allowed groups | `AllowGroups` | Only members of at least one of these groups may log in over SSH, root included. Patterns are not accepted. |

A node that has none of the listed groups would lock everybody out, so the
agent leaves `AllowGroups` alone there and the policy reports an
**Error**. Its other settings still apply.

### Keys and certificates

| Field | Setting | Notes |
|---|---|---|
| Trusted user certificate authorities | `TrustedUserCAKeys` | Public keys of the authorities whose user certificates are accepted. Users then log in with a short-lived certificate instead of a key in `authorized_keys`. The agent keeps the keys in `/etc/ssh/bor-user-ca.pub`. |
| Where user keys are read from | `AuthorizedKeysFile` | **The home directory** (`.ssh/authorized_keys`), **`/etc/ssh/authorized_keys/<user>`**, which users cannot change, or **Nowhere: certificates only**. |
| Revoked keys | `RevokedKeys` | Public keys that are refused, including CA keys and the keys inside certificates. The agent keeps them in `/etc/ssh/bor-revoked-keys`. |

A key is entered as its type, the key and an optional comment without
spaces, as in a `.pub` file. Options such as `command=` are not accepted.

With `AuthorizedKeysFile` set to anything but the home directory, the keys
users keep in their home directories stop working. Bor does not create
`/etc/ssh/authorized_keys/<user>` files; deploy them by other means, or
use certificates.

### Sessions and forwarding

| Field | Setting | Notes |
|---|---|---|
| Probe idle clients every | `ClientAliveInterval` | 15 to 3600 seconds. |
| Unanswered probes before disconnecting | `ClientAliveCountMax` | 1 to 10. With the interval, it closes connections whose client no longer answers. It does not log out a user who is merely idle. |
| Sessions per connection | `MaxSessions` | 1 to 100. |
| TCP port forwarding | `AllowTcpForwarding` | **Not allowed**, **Local only**, **Remote only** or **Allowed**. |
| SSH agent forwarding | `AllowAgentForwarding` | |
| X11 forwarding | `X11Forwarding` | |
| Tunnel devices | `PermitTunnel` | |
| Banner shown before login | `Banner` | Text of up to 4096 characters, kept in `/etc/ssh/bor-banner`. |
| Log level | `LogLevel` | `VERBOSE` records the fingerprint of the key used for each login. |

### Host keys

**Replace weak host keys** replaces RSA host keys below 3072 bits with a
new 4096-bit key and removes DSA host keys. The old keys are moved to
`/var/lib/bor/agent/ssh-host-keys` on the node.

!!! warning "Host key fingerprints change"
    Clients that have connected to an affected node before warn that the
    host key changed, and automation that pins host keys stops connecting
    until its known hosts are updated. Removing the policy does not put
    the old keys back; to do that by hand, move them from the backup
    directory to `/etc/ssh` and reload the SSH server.

When any policy that reaches a node turns this on, it applies there,
whatever the priorities.

### Cryptographic algorithms

Each list is the complete, ordered list for one `sshd_config` setting.

| Field | Setting | Notes |
|---|---|---|
| Key exchange algorithms | `KexAlgorithms` | Most preferred first. **Fill in: post-quantum first** enters the post-quantum algorithms followed by strong classical ones; **Fill in: post-quantum only** leaves the classical ones out. |
| Ciphers | `Ciphers` | |
| Message authentication codes | `MACs` | Not used with the GCM and ChaCha20-Poly1305 ciphers. |
| Host key algorithms | `HostKeyAlgorithms` | Signature algorithms offered for the host keys the node has. |
| Accepted user key algorithms | `PubkeyAcceptedAlgorithms` | Users whose keys use another algorithm can no longer log in with them. Written as `PubkeyAcceptedKeyTypes` for OpenSSH older than 8.5. |
| Smallest RSA key accepted | `RequiredRSASize` | In bits, 2048 to 16384. Needs OpenSSH 9.1 or later and is skipped on older servers. |

The post-quantum key exchange algorithms of OpenSSH are
`mlkem768x25519-sha256` (OpenSSH 9.9 and later) and
`sntrup761x25519-sha512` (OpenSSH 8.5 and later, also under the name
`sntrup761x25519-sha512@openssh.com`). Both are hybrids with X25519.

Algorithms that a node's OpenSSH does not know are left out on that node,
and the compliance message lists them. A policy can therefore name
`mlkem768x25519-sha256` first even when part of the fleet runs an older
OpenSSH. If none of the algorithms of a list is known on a node, that
list is not applied there and the policy reports an **Error**.

## How several policies combine

Policies that reach the same node are merged setting by setting: each
setting takes its value from the policy with the highest binding priority
that sets it. A baseline policy for every node and a second policy with a
higher priority for one group, changing only what differs, is the
intended use.

The compliance message of each policy says which of its settings are in
force and which are set by a policy with a higher priority. A policy whose
settings are all set elsewhere reports **Inapplicable**.

Policies with the same priority must agree on the settings they share. If
they give a setting different values, that setting is not applied at all
and both report an **Error** that names it; their other settings still
apply. Change a binding priority to say which one wins.

## What happens on the node

1. The agent checks the current configuration with `sshd -t`. If it is
   already invalid, nothing is changed and the policy reports an
   **Error**.
2. It replaces weak host keys, if the policy asks for it.
3. It writes `/etc/ssh/sshd_config.d/00-bor.conf` and the banner, CA and
   revoked key files the policy sets. sshd uses the first value it reads
   for a setting, and the drop-in is read before the distribution's own.
4. It runs `sshd -t` again. If sshd refuses the result, the agent puts
   the previous files and host keys back and reports the reason.
5. It reloads the running SSH server (`sshd.service` or `ssh.service`).
   Open sessions stay connected. A server that is started per connection
   reads the file at the next connection.
6. It reads the effective configuration with `sshd -T` and reports
   **Compliant** when every setting has the policy's value, and
   **Non-compliant** when another file overrides one.

After a change the agent sends its
[cryptography inventory](../user-guide/cryptography.md) again, so the
node's **Cryptography** section shows the new algorithms within moments.

### Tamper protection

The agent watches `/etc/ssh/sshd_config.d/00-bor.conf`,
`/etc/ssh/bor-banner`, `/etc/ssh/bor-user-ca.pub` and
`/etc/ssh/bor-revoked-keys`. If one is changed or deleted by hand, the
agent writes it again, reloads the server and reports a tamper event.

### Removal

When no SSH server policy reaches the node any more, the agent deletes
its files and reloads the server, which returns to the distribution's
settings. Replaced host keys stay replaced.

## Verify

On the node, as root:

```bash
cat /etc/ssh/sshd_config.d/00-bor.conf
sshd -T | grep -E '^(permitrootlogin|passwordauthentication|authenticationmethods|allowgroups|kexalgorithms|ciphers) '
```

From a client, `ssh -vv <node> true 2>&1 | grep 'KEX algorithms'` prints
what the server offers.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| **Error**: "does not include /etc/ssh/sshd_config.d/*.conf" | Add the `Include` line at the top of `/etc/ssh/sshd_config`. |
| **Error**: "the SSH server configuration is not valid, nothing was changed" | The node's configuration was broken before the policy arrived, for example missing host keys. Fix what the message names. |
| **Error**: "sshd refused the settings, nothing was changed" | A name in the policy is not valid for that node's sshd. The message carries sshd's reason. |
| **Error**: "supports none of the ..." | Every algorithm of that list is unknown to the node's OpenSSH. Add one it supports. |
| **Error**: "none of the allowed groups exists on this node" | Create the group on the node, or through your directory, or bind a policy with other groups to those nodes. |
| **Error**: "policies with the same priority give different values" | Two policies of equal priority disagree on the named setting. Change one binding's priority. |
| **Error**: "weak host keys were not replaced" | `ssh-keygen` failed or the old key could not be moved; the message carries the reason and the old keys are still in place. |
| Clients warn that the host key changed | Expected after **Replace weak host keys**. Remove the old entry with `ssh-keygen -R <node>` on the client. |
| Nobody can log in | Check **Allowed groups**, and that at least one login method is allowed and usable on the node. Change the policy in Bor; the agent applies it without SSH. |
| **Non-compliant**: "another configuration file overrides" | A drop-in that sorts before `00-bor.conf`, or a setting above the `Include` line in `sshd_config`, sets the same keyword. Remove it. |
| A client cannot connect any more | It supports none of the listed algorithms. Add one it supports, or update the client. |
