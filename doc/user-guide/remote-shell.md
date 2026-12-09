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
| **Ask the user** | A logged-in user has to allow the session first. This is the default. |
| **Ask the user, confirmed with their password** | As above, and the user confirms with their own password. |
| **Start at once and show a notice** | The session starts immediately. Every user logged in to a desktop sees a notification with your name and the reason for as long as the session runs, and another one when it ends. |
| **Start at once, nothing shown** | The session starts immediately and nothing is shown. Use it for unattended machines such as kiosks, and only where your rules allow it. |

!!! warning "Asking the user is not available yet"
    The two modes that ask the user are not implemented in this version.
    While one of them is selected, no session can be opened and the Shell
    tab says so. To use the remote shell now, select one of the modes that
    start at once.

A node can demand a stricter mode than the server, or refuse sessions
altogether, in its agent configuration. The stricter of the two applies;
see [Agent configuration](../configuration/agent.md#remote_shell).

## What is recorded

Every session is written to the [audit log](audit-log.md) with the
operator, the node, the reason and the mode:

| Event | When |
|---|---|
| `remote_shell.requested` | An operator asked for a session. |
| `remote_shell.started` | The node started the shell. |
| `remote_shell.ended` | The session ended, with the cause, its length and the number of bytes in each direction. |

A session that never started is recorded as `requested` followed by
`ended` with the cause (for example, the node refused it).

The **Recent sessions** list on the Shell tab shows the same per node:
your own sessions, or those of every operator if you hold
`remote_shell:audit`.

The agent writes the start and the end of each session, with the
operator's name and the reason, to its own log on the node
(`journalctl -u bor-agent`), where the owner of the machine can read it.

**What is typed and shown in the terminal is not recorded**, neither by
the server nor by the agent.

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
| `remote_shell:audit` | See the sessions of every operator in the **Recent sessions** list. |

Both can be granted for chosen node groups. To open a terminal on a node,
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
| This node requires the user's approval | The server setting or the node's `min_consent` asks for a mode that is not available yet. |
| The node is not connected | The agent is offline. |
| A session is already open on this node | Wait for it to end; the tab names the operator. |
| Re-authentication fails with "enroll MFA" | The server requires a second factor for privileged actions and your account has none. Set one up under **Account security**. |
| The terminal opens and closes at once behind a reverse proxy | The proxy does not pass WebSocket upgrades. |
