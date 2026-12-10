# Nodes

A node is a Linux desktop or laptop running `bor-agent` that has enrolled
with the server. This page explains the **Nodes** page: the node list, what
the status values mean, the summary panel and the node page, filtering, moving nodes
between node groups, decommissioning a node, and re-enrolling a machine.

Open it from **Fleet -> Nodes** in the sidebar. Viewing nodes requires the
`node:view` permission; see [Permissions](../reference/permissions.md) for
the actions below.

## The node list

![Nodes page listing enrolled nodes with status, node group, operating system, last seen time, agent version and notes](../images/screenshots/nodes.webp){ loading=lazy }

The table shows one row per enrolled node:

| Column | Content |
|---|---|
| **Node** | The node name. This is the agent's client ID and the common name (CN) of its client certificate, and it is unique on the server. Sortable. |
| **Status** | `online`, `offline` or `unknown` (see below). Hover the label for the reason. |
| **Node Group** | The node groups the node belongs to, comma separated. |
| **OS** | Operating system name and version reported by the agent. |
| **Last Seen** | How long ago the agent last reported to the server (for example `5m ago`, `Never`). Sortable. |
| **Agent** | The `bor-agent` version on the node. |
| **Notes** | The first characters of the node's note. |

The list is paginated. Use the pagination controls above the table to
change the page size.

### Node status

| Status | Meaning |
|---|---|
| `online` | The agent has an open policy stream to the server (port `8444`). Policy changes reach it immediately. |
| `offline` | The agent's stream disconnected. The node keeps enforcing the policies it last received and reconnects automatically with exponential backoff (up to 60 seconds between attempts). |
| `unknown` | The node never connected, or enrollment is still pending. |

Status is updated when the stream opens or closes. A node that shows
`offline` for a long time is usually powered off, off the network, or its
agent service is stopped. On the node, check with:

```bash
sudo systemctl status bor-agent
sudo journalctl -u bor-agent -n 50
```

Compliance (whether policies are actually enforced) is tracked separately
on the [Compliance](compliance.md) page.

## Search and filter

- **Search** - type in **Search by name, FQDN, IP, group...** and press
  ++enter++.
- **Status** - `online`, `offline` or `unknown`.
- **Group** - a node group, **All Groups**, or **Unassigned** (nodes in no
  group, which therefore receive no policies).
- **OS**, **Desktop**, **Agent version** - values reported by your agents.

Active filters appear as chips; remove one by closing its chip, or clear
all of them at once. The Dashboard cards **Online**, **Offline**,
**Unknown** and **Unassigned Nodes** open this page with the matching
filter applied.

## Export the list

Select **Export CSV** to download `nodes-export.csv` with the name, status,
groups, last seen time, agent version, OS and notes of every node that
matches the current search and filters (all pages). To export only some
nodes, select them with the row checkboxes and choose **Actions -> Export
selected (CSV)**.

## Node details

Select a row to open the **summary panel** on the right: **Status**,
**Last Seen**, **FQDN**, **IP Address**, **OS**, **Node Groups**, the
update state and the note, with **Open node page** and **Change groups**.

Select the node's name in the list (or **Open node page** in the summary
panel) to open the **node page**. Its header shows the name, the status
and the actions; the rest is split into tabs. The address of the page
carries the node and the open tab, so it can be bookmarked or shared.

| Tab | What it holds |
|---|---|
| **Overview** | Summary, notes, certificate and connection |
| **Security** | Disk encryption, network unlock, mandatory access control, cryptography inventory |
| **Software updates** | Update state, pending updates and the update actions |
| **Services** | Services & timers |
| **Network** | NetworkManager state, active connections and devices |
| **Shell** | A terminal as root on the node (holders of `remote_shell:connect`) |
| **Desktop** | The screen of the user who is logged in, after they allowed it, to look at or, with a second permission, to control (holders of `remote_desktop:view`). See [Desktop assistance](desktop-assistance.md). |

### Overview

**Summary**
:   **Status**, **Last seen** (date and relative time), **FQDN**,
    **IP address**, **Machine ID**, **Node groups**, **OS**, **Desktop**,
    **Mandatory access control**, **Agent version** and **Enrolled**.

**Notes**
:   A free-text note for the node, for example the owner or location.
    Select **Edit**, type the note and select **Save**. Requires
    `node:edit`.

**Certificate and connection**
:   The client certificate's serial, when it expires and its key
    algorithm, then the key exchange of the agent's latest connection and
    its quantum readiness. Agent certificates are valid for 90 days and
    the agent renews its certificate automatically within 30 days of
    expiry. The expiry turns to a warning color within 30 days and red
    once expired.

### Security

**Disk encryption**
:   Shown when you hold `disk_encryption:view`: the node's LUKS volumes and
    recovery key status. See [Disk encryption](../policy-types/disk-encryption.md).

**Mandatory access control**
:   The SELinux or AppArmor state the node reported. See
    [SELinux](../policy-types/selinux.md#the-node-details) and
    [AppArmor](../policy-types/apparmor.md#the-node-details).

### Software updates

The update state of the node, its pending updates and the on-demand
actions. See [Software updates](../policy-types/updates.md#the-node-details).

### Services

**Services & timers**
:   The systemd units the node reported (services, timers, sockets, paths
    and targets), with a search box and a type filter. Each row shows the
    unit's activity (`active (running)`), its unit-file state
    (`enabled`), the schedule of a timer, and for services the
    **sandboxing exposure** that `systemd-analyze security` computed on
    the node (`exposure 9.6 UNSAFE`; 0 is fully sandboxed, 10 is
    unrestricted). Units whose stop can cut users off carry a **risky**
    label. Nodes report their units when the agent connects, after every
    sync that changed a unit, and on **Update metadata**; the reload
    button re-reads what the server holds.

    With `systemd:operate` each row has an actions menu with **Start**,
    **Stop** and **Restart**. The action runs on the node immediately
    over the agent's policy stream; the row then shows the state the
    agent reported back and a toast carries the job result. Stopping or
    restarting a risky unit asks for a confirmation. A node that is not
    online cannot take actions, an agent that does not answer within the
    job timeout answers "the agent did not answer", and a unit that a
    bound Services & timers policy keeps in another state is put back by
    the policy's next pass (the result says so). Every action is recorded
    in the [audit log](audit-log.md) as `systemd.unit_action`. See
    [Services & timers](../policy-types/systemd.md#on-demand-actions-from-the-node-details).

### Shell

A terminal as root on the node, opened on request with a stated reason
and a fresh confirmation of who you are. The tab is shown to holders of
`remote_shell:connect`, and the feature is off until it is switched on
under **Settings -> Remote Access**. Where the mode asks the user of the
node, you file a request on this tab and connect once that user allowed
it; such nodes carry the label **Remote access approved** in the nodes
list while your approval can be used. The **Remote shell** filter of the
nodes list finds the nodes that refuse the remote shell in their agent
configuration, those that allow it, and those whose agent is too old to
report it. See [Remote shell](remote-shell.md).

### Actions

The header of the node page carries the actions:

- **Update metadata** - asks the agent to collect fresh system
  information (OS, desktop, IP address and so on) and report it. Only
  available while the node is `online`.
- **Change groups** - see
  [Move nodes between groups](#move-nodes-between-groups).
- **Revoke certificate** (in the actions menu) - see
  [Revoke a certificate](#revoke-a-certificate).
- **Decommission** (in the actions menu) - see
  [Decommission a node](#decommission-a-node).

## Deploy an agent

To add machines, select **Deploy agent** on this page (or the **Deploy
agent** icon in the masthead). When the list is empty the page offers
**Deploy your first agent** instead. The dialog builds an install script
for the platform and architecture you choose and can include the
enrollment step for a node group. The button is shown only when the server
ships the agent package repository. See
[Agent installation](../installation/agent.md) for the full procedure.

## Move nodes between groups

A node can belong to several node groups at the same time; it receives the
policies bound to all of them. See [Node groups](node-groups.md).

One dialog sets the whole membership of a node:

1. Select a node to open its summary panel (or open its node page), or
   tick several nodes and open **Actions**.
2. Choose **Change groups**. The dialog lists every node group; the groups
   the node is already in are ticked.
3. Tick the groups the node should be in, clear the ones it should leave,
   and select **Save**. The line under the list sums up what will be added
   and removed.

With several nodes selected, a group that only some of them are in is
shown in the mixed state, with the number of members under its name.
Tick it to put all selected nodes in the group, clear it to remove them
all, or leave it mixed to keep it as it is. Only the groups you changed
are applied.

Adding nodes needs `node:create`; removing them needs `node:delete`. A
box you may not change is disabled.

To work from the group instead (add many nodes to one group, or review
and remove its members), use **Add nodes...** and **Manage members** on
the [Node groups](node-groups.md#manage-the-members-of-a-group) page.

!!! warning "Group changes take effect on the next agent connection"
    The server reads a node's group memberships when the agent opens its
    policy stream. After you move a node, it receives the policies of its
    new groups the next time the agent reconnects. To apply the change at
    once, restart the agent on the node:

    ```bash
    sudo systemctl restart bor-agent
    ```

    Then check the node's rows on the [Compliance](compliance.md) page.

## Decommission a node

Decommissioning deletes the node record and revokes its client
certificate. Use it when a machine is retired, reinstalled or replaced.

1. Open the node page and choose **Decommission** in its actions menu (or
   tick one or more nodes in the list and choose **Actions ->
   Decommission**).
2. In **Decommission node**, type the node name to confirm. When several
   nodes are selected, type `Yes` instead.
3. Select **Decommission**.

What happens:

- The server first revokes the node's certificate (reason `node deleted`)
  and then deletes the node and its group memberships. If revocation fails,
  the node is not deleted.
- The revocation is permanent and survives the node deletion, so the old
  certificate can never be used again, even if someone copies it from the
  machine.
- Revocations are checked on every request an agent makes, so further
  requests with the old certificate are refused (`certificate has been
  revoked`). To manage the machine again, re-enroll it.

Decommissioning requires `node:delete`.

## Revoke a certificate

**Revoke certificate** in the actions menu of the node page revokes the node's client
certificates (the current one and, shortly after a renewal, the one it
replaced) without deleting the node record. Use it when you suspect the
machine's credentials are compromised. After you confirm, a
**Certificate revoked** notice appears: an open policy stream closes within a minute and
every further request from the agent is denied. The node record, its notes and its group memberships remain. To
bring the machine back, [re-enroll](#re-enroll-a-node) it.

This action requires `node:create`.

## Re-enroll a node

Re-enrollment gives a machine a new certificate, for example after a
reinstall, after its certificate was revoked or expired, or after the
server's CA changed.

The node name must be unique. If a node record with the same name still
exists, the server rejects the enrollment with `a node named "..." already
exists; delete it before re-enrolling`. So:

1. [Decommission](#decommission-a-node) the old node record if it still
   exists.
2. Generate an enrollment token for the target node group on
   [Node groups](node-groups.md#generate-an-enrollment-token).
3. On the machine, stop the agent, save the token to a file and enroll
   again. When a token is supplied to an already-enrolled agent, the agent
   removes its old certificate files first:

    ```bash
    sudo systemctl stop bor-agent
    sudo install -m 0600 /dev/null /root/bor-token
    sudoedit /root/bor-token        # paste the token, save
    sudo bor-agent --token-file /root/bor-token
    sudo systemctl enable --now bor-agent
    sudo rm /root/bor-token
    ```

4. Check that the node appears on the **Nodes** page as `online`.

The token is valid for 5 minutes and for one enrollment only. See
[Agent installation](../installation/agent.md) for Kerberos-based
enrollment, which needs no token.
