# SSH server

The **SSH server** policy type sets the cryptographic algorithms the
OpenSSH server (`sshd`) of a node offers: key exchange, ciphers, message
authentication codes, the signature algorithms for host keys and user
keys, and the smallest RSA key it accepts.

Typical uses: offering post-quantum key exchange first on every
workstation that allows SSH logins, refusing RSA keys below 3072 bits, or
removing SHA-1 key exchange and CBC ciphers from older installations.

It works on any distribution. On Fedora, RHEL and openSUSE the
[System crypto policy](crypto-policy.md) also configures the SSH server,
together with every other library; use this type when you want to manage
the SSH server on its own or need lists the profiles do not offer. Where
both apply, this policy wins for the settings it sets.

The policy covers algorithms only. It does not manage logins
(`PermitRootLogin`, `PasswordAuthentication` and the like), and it does
not generate or remove host keys.

!!! warning "A wrong list locks SSH clients out"
    Each list replaces the node's own list for that setting. A client that
    supports none of the listed algorithms can no longer connect. Bind the
    policy to a test group first, and keep a session open while you check
    that a new login works.

## Endpoint prerequisites

| Requirement | Notes |
|---|---|
| OpenSSH server | A node without `sshd` reports the policy as **Inapplicable**. |
| `Include /etc/ssh/sshd_config.d/*.conf` in `/etc/ssh/sshd_config` | The default on current Fedora, RHEL 9 and later, Debian, Ubuntu and openSUSE. Without it the node reports an **Error** and nothing is written. |
| The `ssh` client | Used to ask which algorithms the node's OpenSSH knows. Without it nothing is left out, and an unknown name makes sshd refuse the settings. |

## The editor

Each list is the complete, ordered list for one `sshd_config` setting. An
empty list is not managed: the node keeps its own.

| Field | Setting | Notes |
|---|---|---|
| Key exchange algorithms | `KexAlgorithms` | Most preferred first. **Fill in: post-quantum first** enters the post-quantum algorithms followed by strong classical ones; **Fill in: post-quantum only** leaves the classical ones out. |
| Ciphers | `Ciphers` | |
| Message authentication codes | `MACs` | Not used with the GCM and ChaCha20-Poly1305 ciphers. |
| Host key algorithms | `HostKeyAlgorithms` | Signature algorithms offered for the host keys the node has. |
| Accepted user key algorithms | `PubkeyAcceptedAlgorithms` | Users whose keys use another algorithm can no longer log in with them. Written as `PubkeyAcceptedKeyTypes` for OpenSSH older than 8.5. |
| Smallest RSA key accepted | `RequiredRSASize` | In bits, 2048 to 16384; 0 leaves it to the node. Needs OpenSSH 9.1 or later and is skipped on older servers. |

The post-quantum key exchange algorithms of OpenSSH are
`mlkem768x25519-sha256` (OpenSSH 9.9 and later) and
`sntrup761x25519-sha512` (OpenSSH 8.5 and later, also under the name
`sntrup761x25519-sha512@openssh.com`). Both are hybrids with X25519.

### One policy for several OpenSSH releases

Algorithms that a node's OpenSSH does not know are left out on that node,
and the compliance message lists them. A policy can therefore name
`mlkem768x25519-sha256` first even when part of the fleet runs an older
OpenSSH. If none of the algorithms of a list is known on a node, the node
reports an **Error** and nothing is changed.

## How several policies combine

When several SSH server policies reach a node, the one with the highest
binding priority applies as a whole and the others report
**Inapplicable**, naming the winner.

Policies with the same, highest priority must produce the same result on
that node. If they differ, the agent applies nothing and both report an
**Error**: change a binding priority to say which one wins.

## What happens on the node

1. The agent checks the current configuration with `sshd -t`. If it is
   already invalid, nothing is changed and the policy reports an
   **Error**.
2. It writes `/etc/ssh/sshd_config.d/00-bor.conf`. sshd uses the first
   value it reads for a setting, and this file is read before the
   distribution's own drop-ins.
3. It runs `sshd -t` again. If sshd refuses the settings, the agent puts
   the previous file back and reports the reason.
4. It reloads the running SSH server (`sshd.service` or `ssh.service`).
   Open sessions stay connected. A server that is started per connection
   reads the file at the next connection.
5. It reads the effective configuration with `sshd -T` and reports
   **Compliant** when every setting has the policy's value, and
   **Non-compliant** when another file overrides one.

After a change the agent sends its cryptography inventory again, so the
[Quantum Readiness](../user-guide/cryptography.md) page shows the new
algorithms within moments.

### Tamper protection

The agent watches `/etc/ssh/sshd_config.d/00-bor.conf`. If it is changed
or deleted by hand, the agent writes it again, reloads the server and
reports a tamper event.

### Removal

When no SSH server policy reaches the node any more, the agent deletes
the file and reloads the server, which returns to the distribution's
settings.

## Verify

On the node, as root:

```bash
cat /etc/ssh/sshd_config.d/00-bor.conf
sshd -T | grep -E '^(kexalgorithms|ciphers|macs|hostkeyalgorithms|pubkeyacceptedalgorithms|requiredrsasize) '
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
| **Non-compliant**: "another configuration file overrides" | A drop-in that sorts before `00-bor.conf`, or a setting above the `Include` line in `sshd_config`, sets the same keyword. Remove it. |
| A client cannot connect any more | It supports none of the listed algorithms. Add one it supports, or update the client. |
