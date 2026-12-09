# Remote shell

The **Shell** tab of a [node page](nodes.md#node-details) opens a terminal
on the node in the browser. It is meant for support and repair work that
a policy cannot do: reading a log, restarting something by hand, checking
why a policy did not apply.

The terminal is a **root shell**. Treat the permission to open it like the
root password of every node it covers.

!!! note "Off until you switch it on"
    The remote shell is switched off on a new server. An administrator
    switches it on under **Settings -> Remote Access**, and grants
    `remote_shell:connect` to the people who may use it. Only the built-in
    **Super Admin** role holds it from the start.

## How a session works

What you do depends on the mode chosen for the node
([below](#what-the-user-of-the-node-experiences)). In the two modes that
**ask the user**, you first file a request and connect after a user of
the node allowed it; see
[Asking the user](#asking-the-user). In the two modes that **start at
once**:

1. Open the node page and select the **Shell** tab. The tab is shown to
   holders of `remote_shell:connect`.
2. Type a **reason** (5 to 200 characters). It is recorded with the
   session and, in the notice mode, shown to the user of the node.
3. Select **Open terminal** and confirm who you are: with your password
   (and authenticator code), a security key, or your identity provider.
   The confirmation is valid for this one session.
4. The server asks the node's agent to start the shell. The agent opens a
   connection of its own for the session, and the terminal appears.
5. Work in the terminal. **End session** closes it; so does `exit` in the
   shell, leaving the page, or closing the browser tab.

The terminal stays open while you look at the other tabs of the same node
page.

A session also ends when:

- a user of the node selects **End session** on the notice, or withdraws
  their approval,
- nothing was typed for the idle time (15 minutes unless changed),
- the longest session length is reached (60 minutes unless changed),
- the remote shell is switched off, or you lose the permission,
- the connection between the server and the node breaks,
- the server restarts.

When a session ends, the agent stops everything that was still running
in it, including programs started in the background.

One session can be open per node at a time. The tab tells who holds the
node when it is taken.

## What the user of the node experiences

**Settings -> Remote Access** chooses what happens on the node:

| Mode | What happens on the node |
|---|---|
| **Ask the user** | A user logged in to the desktop of the node has to allow your request first. This is the default. |
| **Ask the user, confirmed with their password** | As above, and the user confirms by authenticating in the desktop's own dialog: password, fingerprint or whatever the node uses. |
| **Start at once and show a notice** | The session starts immediately. Every user logged in to a desktop sees a notification with your name and the reason for as long as the session runs, with an **End session** button, and another one when it ends. |
| **Start at once, nothing shown** | The session starts immediately and nothing is shown. Use it for unattended machines such as kiosks, and only where your rules allow it. |

Node groups can use another mode than the rest of the fleet, for example
nothing shown on the kiosks or a password on the workstations of one
department: add them under **Node groups with another mode** in
**Settings -> Remote Access**. A node in several such groups gets the
most restrictive of their modes; a node in none of them uses the
server-wide mode.

A node can demand a stricter mode than the server, or refuse sessions
altogether, in its agent configuration. The stricter of the two applies;
see [Agent configuration](../configuration/agent.md#remote_shell).

## Asking the user

In the modes that ask the user, a request and the session are two steps,
and they can be hours apart.

1. On the **Shell** tab, type a reason and select **Ask the user**. No
   re-authentication is needed for the request itself.
2. The request appears on the desktop of the node as a notification:
   "Administrator *name* asks to open a terminal on this computer", with
   your reason and the buttons **Allow** and **Deny**. In the password
   mode the buttons are **Review** and **Deny**, and **Review** opens
   the desktop's authentication dialog.
3. The Shell tab shows where the request stands: on a user's screen,
   waiting for somebody to log in or unlock the screen, or waiting for
   the node to connect.
4. When the user allowed it, select **Open terminal** and confirm who
   you are. The session carries the reason the user was shown.

**A request waits for a person.** If nobody is logged in, the screen is
locked or the node is switched off, the request waits: it is shown when
a user unlocks the screen or logs in, and it is sent to the node again
when its agent connects. A request made in the evening can be answered
the next morning. It lapses after the request lifetime (24 hours unless
changed) if nobody answers.

**You are told when it is answered.** Holders of `remote_shell:connect`
with a request get a **Remote access** menu at the top of the console.
It counts the approvals you can use, lists your requests of the last day
with a link to each node, and a message appears in the console when a
user allows or denies a request while you are signed in. After the next
sign-in the menu shows what happened in the meantime.

**An approval lasts for a while.** After **Allow** you may connect for
the approval time (4 hours unless changed), more than once. The user
keeps a notice "Remote support approved until ..." with the button
**Withdraw approval**, which ends the approval and a running session at
once. While a session runs the notice also offers **End session**, which
ends the session and leaves the approval in place.

Other details:

- Dismissing the notification is not an answer. It comes back when the
  screen is unlocked the next time, and after 30 minutes otherwise.
- With several users logged in to desktops of one node, each sees the
  request; the first answer counts.
- After a **Deny** you can ask again 15 minutes later.
- **Cancel request** on the Shell tab takes a request back, and
  **Give the approval back** ends an approval you no longer need. Both
  remove the notice from the user's screen.
- If the agent on the node restarts while an approval is in use, it asks
  the user again.
- A node without a desktop login (a server, a headless machine) has
  nobody to ask, and a request for it waits until it lapses. Put such
  nodes in a node group with a mode that starts at once.
- The desktop needs a notification service that can show buttons (GNOME
  and KDE Plasma do) and, for the password mode, a polkit authentication
  agent, which both bring along. Where the desktop of the logged-in user
  cannot show the request, the Shell tab says so.
- A [Polkit policy](../policy-types/polkit.md) cannot answer in the
  user's place: rules for the actions under `dev.getbor.agent.` are
  refused, and broader rules do not reach them.

!!! note "What the approval protects"
    The approval protects the person at the machine from an
    administrator connecting unseen. It does not protect against
    malicious software already running in that person's own desktop
    session, which could press the button for them. The password mode
    closes that gap, because the authentication dialog cannot be answered
    by another program.

## Approval by a second administrator

With **Another administrator has to approve every access request**
switched on under **Settings -> Remote Access**, no operator opens a
terminal alone, whatever the mode:

1. The operator files a request with a reason on the Shell tab.
2. A holder of `remote_shell:approve` approves or denies it under
   **Remote Access** in the sidebar, optionally with a note. The number
   beside that entry counts the requests that wait. Nobody can decide on
   their own request, and the permission has to cover every group of the
   node.
3. In the modes that ask the user of the node, the request is shown on
   the node only now, and the user answers it as described above. In the
   other modes the operator can connect from the moment of the approval,
   for as long as **An approval can be used for** says.

A request nobody decided on expires like any other.

## The Remote Access page

**Remote Access** in the sidebar is the view across the fleet, for
holders of `remote_shell:audit` or `remote_shell:approve`:

- **Requests waiting for an administrator**, with **Approve** and
  **Deny**.
- **Open sessions**: who is connected to which node, why, and whether
  the session is recorded. **End session** closes the terminal of
  another operator at once; the operator sees "Ended by an
  administrator".
- **Requests** and **Sessions of the last week**, with
  **Play recording** where a recording exists.

You see the nodes your permission covers.

## Session recording

Recording is off by default. With **Keep what the terminal shows in
every session** switched on:

- The server keeps the **output** of the terminal with its timing. What
  the operator types is not kept, so a password typed at a prompt that
  does not echo is not in the recording. Text the operator typed that
  the terminal echoed is.
- The user of the node is told: the request and the notice on the node
  say "What the terminal shows is recorded."
- Recordings are encrypted with the server's escrow key-encryption key
  (see [Server configuration](../configuration/server.md)); without that
  key recording cannot be switched on. A recording is limited to 16 MiB;
  a session that prints more keeps running and its recording ends with a
  note.
- Holders of `remote_shell:audit` play a recording from the Remote
  Access page or the **Recent sessions** list of the node. Each playback
  is audit-logged.
- Recordings are deleted after **Keep recordings for** (90 days by
  default). The session's entry in the audit log stays.

!!! warning "Check before you switch it on"
    A recording of a terminal on somebody's workstation can hold personal
    data. Whether you may record, for how long and who may watch is a
    matter of data protection law and, in many countries, of an agreement
    with employee representatives.

## What is recorded

Every session is written to the [audit log](audit-log.md) with the
operator, the node, the reason and the mode:

| Event | When |
|---|---|
| `remote_shell.access_requested` | An operator asked a user of the node for access. |
| `remote_shell.access_approved` | A user of the node allowed the request. The event names that user and until when the approval can be used. |
| `remote_shell.access_denied` | A user of the node denied the request. |
| `remote_shell.access_withdrawn` | The user took the approval back. |
| `remote_shell.access_cancelled` | The operator took the request or the approval back. |
| `remote_shell.access_expired` | Nobody answered within the request lifetime. |
| `remote_shell.requested` | An operator asked for a session. |
| `remote_shell.started` | The node started the shell. |
| `remote_shell.ended` | The session ended, with the cause, its length, the number of bytes in each direction and whether a recording was stored. |
| `remote_shell.access_admin_approved` | A second administrator approved a request. |
| `remote_shell.access_admin_denied` | A second administrator denied a request. |
| `remote_shell.terminated` | An administrator ended another operator's session. |
| `remote_shell.recording_viewed` | Somebody played the recording of a session. |

A session that never started is recorded as `requested` followed by
`ended` with the cause (for example, the node refused it).

The **Recent sessions** list on the Shell tab shows the same per node:
your own sessions, or those of every operator if you hold
`remote_shell:audit`.

The agent writes the start and the end of each session, with the
operator's name and the reason, to its own log on the node
(`journalctl -u bor-agent`), where the owner of the machine can read it.

**What is typed and shown in the terminal is not recorded**, neither by
the server nor by the agent, unless [session recording](#session-recording)
is switched on; then the server keeps what the terminal showed.

## Switches

The remote shell can be switched off in three places. Each one is enough
on its own:

| Where | Who | Effect |
|---|---|---|
| **Settings -> Remote Access** | Holders of `settings:manage` | Off for the whole server. Open sessions end. |
| `remote_shell.enabled: false` in the server configuration | The administrator of the server host | Off for the whole server, and the switch in Settings is locked. See [Server configuration](../configuration/server.md#remote_shell). |
| `remote_shell.enabled: false` in the agent configuration | The administrator of the node | Off for that node, whatever the server says. See [Agent configuration](../configuration/agent.md#remote_shell). |

## Permissions

| Permission | Allows |
|---|---|
| `remote_shell:connect` | Open a terminal on a node and see your own sessions. |
| `remote_shell:audit` | See the sessions of every operator in the **Recent sessions** list and on the Remote Access page, end a running session, and play recordings. |
| `remote_shell:approve` | Approve or deny the access requests of other operators when a second administrator is required. |

All three can be granted for chosen node groups. To open a terminal on a node,
the permission has to cover **every** group the node is in.

## How the shell runs on the node

- The shell is root's login shell (`/bin/bash -l`, or `/bin/sh` where
  Bash is not installed), started by the agent on a pseudo-terminal with
  a clean environment.
- On nodes with systemd it runs in a scope of its own,
  `bor-remote-shell-<id>.scope`, outside the agent's service. Stopping
  the scope is how the agent ends the session.
- It is not a login session: no PAM session is opened and `loginctl` does
  not list it. On SELinux nodes the shell runs in the domain of the
  agent's service.
- The terminal travels over the same mutually authenticated TLS
  connection type the agent uses for policies, and from the server to
  your browser over the console's HTTPS port as a WebSocket. A reverse
  proxy in front of the console has to pass WebSocket upgrades for
  `/api/v1/remote-shell/`.

## Troubleshooting

| The Shell tab says | Meaning |
|---|---|
| The remote shell is switched off | Switch it on under **Settings -> Remote Access**. |
| The remote shell is disabled on this server | `remote_shell.enabled` is `false` in the server configuration. |
| This node does not support the remote shell | The agent on the node is older than this feature, or has not reported since it was upgraded. |
| The remote shell is disabled on this node | `remote_shell.enabled` is `false` in the agent configuration. |
| Waiting for a user to log in to the desktop of the node, or to unlock its screen | Nobody can see the request right now. It is shown as soon as somebody can. |
| The desktop of *user* cannot show an approval request | The notification service of that desktop has no buttons, `systemd-stdio-bridge` is missing on the node, or, in the password mode, no polkit authentication agent runs in the session. |
| The session ends with "the node has no approval on record" | The agent restarted since the user allowed the request. The user is asked again. |
| The node is not connected | The agent is offline. |
| A session is already open on this node | Wait for it to end; the tab names the operator. |
| Re-authentication fails with "enroll MFA" | The server requires a second factor for privileged actions and your account has none. Set one up under **Account security**. |
| The terminal opens and closes at once behind a reverse proxy | The proxy does not pass WebSocket upgrades. |
