# System crypto policy

The **System crypto policy** type sets the system-wide cryptographic policy
of a node: the profile that OpenSSL, GnuTLS, NSS, OpenSSH, Libreswan and
other libraries follow when they choose protocol versions, key exchange
groups, ciphers and signature algorithms.

Typical uses: turning on post-quantum key exchange on every desktop that
offers it, moving a department to the stricter `FUTURE` profile ahead of
the rest of the fleet, or making sure nobody switches a workstation to
`LEGACY`.

The agent applies the policy with `update-crypto-policies`, the tool of the
[crypto-policies](https://gitlab.com/redhat-crypto/fedora-crypto-policies)
project. It does not write library configuration itself.

## Endpoint prerequisites

| Requirement | Notes |
|---|---|
| `update-crypto-policies` | Shipped by Fedora, RHEL and its rebuilds (Rocky, AlmaLinux) and openSUSE. On Fedora it is in the `crypto-policies-scripts` package. |

A node without the tool reports the policy as **Inapplicable**. Debian and
Ubuntu do not use crypto-policies by default.

A node that runs in FIPS mode reports an **Error** and keeps its policy:
FIPS mode is more than a profile (it also needs the kernel and boot
configuration), so Bor leaves it alone. For the same reason the `FIPS`
profile cannot be selected.

## The editor

Profile
:   The base profile. `DEFAULT`, `FUTURE` and `LEGACY` are offered;
    **Another profile** takes the name of any profile installed on the
    nodes, for example a distribution profile such as `BSI` or one of your
    own in `/etc/crypto-policies/policies/`.

Subpolicies
:   Applied on top of the profile, in the order listed, for example
    `NO-SHA1`. Every node must have them. A node that lacks one reports an
    **Error** that names it and keeps its current policy.

Subpolicies where available
:   Applied only on the nodes that have them, after the subpolicies above.
    Use this for names that differ between releases. The post-quantum
    subpolicy is the main case: some releases need `PQ` to turn
    post-quantum key exchange on, while newer ones build it into every
    profile and ship `NO-PQ` to turn it off. A policy with `PQ` in this
    list turns it on where it is needed and is still compliant where it is
    already built in. The compliance message lists what was skipped.

What the agent runs
:   A preview of the command, for example
    `update-crypto-policies --set FUTURE:NO-SHA1`.

Names use capital letters, digits, `-` and `_`.

!!! warning "Stricter profiles can break connections"
    `FUTURE` refuses SHA-1 and small keys. VPN gateways, Wi-Fi networks
    with enterprise authentication, older web servers and SSH servers that
    only offer older cryptography stop working. Bind the policy to a test
    group first.

## How several policies combine

A node has one crypto policy. When several System crypto policies reach a
node, the one with the highest binding priority applies and the others
report **Inapplicable**, naming the winner.

Policies with the same, highest priority must ask for the same result on
that node. If they differ, the agent applies nothing and both report an
**Error**: change a binding priority to say which one wins.

## What happens on the node

1. The agent checks that the profile and the subpolicies are installed
   (`.pol` files, and `.pmod` files under `modules/`, in
   `/usr/share/crypto-policies/policies` and
   `/etc/crypto-policies/policies`).
2. If the active policy differs, it records the current one in
   `/var/lib/bor/agent/crypto-policy-state.json` and runs
   `update-crypto-policies --set <policy>`.
3. It reports compliance by reading the active policy back.

Applications that were already running keep their old settings until they
restart. The compliance message says so while the node has not been
rebooted since the change, so plan a reboot.

After a change the agent sends its
[cryptography inventory](../user-guide/cryptography.md) again, so the
node's **Cryptography** section shows the new policy within moments.

### Tamper protection

The agent watches `/etc/crypto-policies/config` and its own state file. If
either is changed by hand, the agent sets the policy again and reports a
tamper event.

### Removal

When no System crypto policy reaches the node any more (unbound, disabled,
archived), the agent puts back the policy the node had before Bor's first
change and deletes its state file.

## Verify

On the node:

```bash
update-crypto-policies --show
cat /etc/crypto-policies/config
```

Both print the policy, for example `FUTURE:NO-SHA1`. In the web UI, the
**Compliance** page shows the policy as compliant with the active policy
in the message.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| **Inapplicable**: "this node has no system-wide crypto policies" | `update-crypto-policies` is not installed. On Fedora install `crypto-policies-scripts`; on Debian and Ubuntu the type does not apply. |
| **Error**: "the profile ... is not installed on this node" | The profile name is wrong for that release, or a custom profile was not deployed to the node. |
| **Error**: "not installed on this node: subpolicy ..." | Move the name to **Subpolicies where available** if it only exists on some releases. |
| **Error**: "several crypto policies with the same priority ..." | Two policies of equal priority disagree. Change one binding's priority. |
| **Error**: "this node runs in FIPS mode" | Expected: Bor does not change the policy of FIPS nodes. |
| A service still negotiates the old algorithms | It was started before the change. Restart it or reboot. |
