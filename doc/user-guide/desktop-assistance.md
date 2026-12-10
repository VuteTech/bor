# Desktop assistance

The **Desktop** tab of a [node page](nodes.md#node-details) shows the
screen of the person who is logged in to the node, in the browser. It is
meant for support: looking at the dialog a user cannot describe, or
following along while they reproduce a problem.

The operator **sees the screen**. With a separate permission they can
also ask to **control the mouse and the keyboard**, together with the
user. Nothing is shown or controlled without the consent of the person
at the computer, and nothing is recorded.

!!! note "Off until you switch it on"
    Desktop assistance is switched off on a new server. An administrator
    switches it on under **Settings -> Remote Access**, and grants
    `remote_desktop:view` to the people who may use it. Only the built-in
    **Super Admin** role holds it from the start. Asking for control
    needs `remote_desktop:control` as well. It is a switch of its
    own: it can be on while the [remote shell](remote-shell.md) is off,
    and the other way round.

## Requirements on the node

- A **Wayland** session of **GNOME** or **KDE Plasma**. Sessions on X11
  are not supported.
- The desktop's screen sharing: `xdg-desktop-portal` with the backend of
  the desktop, and PipeWire. Both are part of a default installation of
  the supported desktops. The agent uses them the way a video call does;
  no VNC or RDP server is installed or started.
- A user who is logged in, at the computer, with the screen unlocked.
  The login screen and the lock screen cannot be shown.

When a node cannot show a screen, the tab says why.

## How a session works

1. Open the node page and select the **Desktop** tab. The tab is shown to
   holders of `remote_desktop:view`.
2. Type a **reason** (5 to 200 characters) and select **Ask the user**.
   The reason is recorded and shown to the user of the node with your
   name. To work on the screen yourself, tick **Also ask to control the
   mouse and the keyboard**; see [Control](#control).
3. The user of the node gets a notice on their desktop and selects
   **Allow** or **Deny**. If nobody is logged in, the request waits and
   is shown at the next login. You do not have to stay on the page: the
   **Remote access** menu at the top of the console tells you when the
   request was answered.
4. After **Allow**, select **View screen** and confirm who you are: with
   your password (and authenticator code), a security key, or your
   identity provider.
5. The desktop of the node now asks its user **which screen to share**.
   This is the desktop's own dialog, the same one a video call brings
   up, and it appears at **every** session. The picture appears in the
   tab when the user has chosen.
6. **Full screen** enlarges the picture. **End session** closes it; so
   does leaving the page or closing the browser tab.

The user is therefore asked twice: by Bor, which tells them who asks and
why, and by their desktop, which lets them choose what is shown. If they
dismiss the desktop's dialog, the session does not start and the request
counts as denied.

Without control, you see the screen and nothing you do in the tab
reaches the node.

An approval can be used more than once until it runs out (4 hours unless
changed), and the user can withdraw it at any time. How long a request
waits and how long an approval lasts are the settings of the
[remote shell](remote-shell.md#asking-the-user); desktop assistance uses
the same ones.

While a session runs, the user of the node sees a notice that names the
operator and the reason, with **End session** and **Withdraw approval**,
and the desktop shows its own screen sharing indicator.

A session also ends when:

- the user of the node ends it, withdraws their approval, or stops the
  sharing from the desktop's indicator,
- **the screen of the node locks**, or the user switches to another
  session or logs out,
- the longest session length is reached (60 minutes unless changed),
- desktop assistance is switched off, or you lose the permission,
- an administrator ends it on the **Remote Access** page,
- the connection between the server and the node breaks, or the server
  restarts.

One desktop session can be open per node at a time. A terminal of the
remote shell can be open on the same node beside it.

## Control

Holders of `remote_desktop:control` can ask for the mouse and the
keyboard of the screen they are shown. It is asked for with the request,
never afterwards: a request to view does not turn into control.

- The notice on the node says that the operator asks to **view and
  control** the screen.
- The desktop's own dialog lets the user decide once more. On GNOME the
  switch **Allow Remote Interaction** is off until the user turns it on;
  KDE Plasma asks whether to allow remote control. If the user allows
  the screen and not the input, the session runs as view only and the
  tab says so.
- While you have control, the notice on the node reads "is viewing and
  controlling the screen". The user keeps their own mouse and keyboard
  and can end the session at any moment.

In the tab:

- The mouse works in the picture: move, click, drag, right-click and
  the wheel.
- Select the picture to type. While it has the keyboard, what you type
  goes to the node. **Ctrl+Alt+Shift** pressed together gives the
  keyboard back to the console, for example to reach **End session**
  with the Tab key.
- Keys your browser or operating system keep for themselves (such as
  Ctrl+W, Alt+Tab or the Super key) do not reach the node. The buttons
  **Super**, **Alt+Tab** and **Ctrl+Alt+Del** send the common ones.
- Text is typed as characters, so it comes out as you typed it whatever
  keyboard layout the node uses. On GNOME a character that the node's
  layout cannot produce is not typed; KDE Plasma types it.
- When the session ends, every key and button that was still down is
  released on the node.

The clipboard is not shared.

Control can be switched off for the whole installation under
**Settings -> Remote Access**, and for one node with
`remote_desktop.allow_control: false` in the
[agent configuration](../configuration/agent.md#remote_desktop).
Switching it off ends the sessions that have control.

## What is and is not possible

| | |
|---|---|
| See the screen the user chose, with the mouse pointer | Yes |
| Move the mouse and type | Only with `remote_desktop:control`, when the request asked for it and the user allowed it in the dialog of their desktop |
| Use the clipboard | No |
| See the login screen or the lock screen | No |
| Start a session without the user | No. There is no mode without consent, for any node or node group. |
| Record the picture | No. Sessions are never recorded, whatever the recording setting of the remote shell says. |
| Hear sound, transfer files | No |

The picture is an image in the browser. Its contents are not available
to a screen reader; the [remote shell](remote-shell.md) remains the way
to work on a node with one.

## Picture quality and bandwidth

Only the parts of the screen that change are sent, as JPEG images. What
stands still is sent once more in higher quality, so text becomes sharp
shortly after the screen stops moving. Screens larger than 1920 pixels
on the longer side are scaled down.

A screen at rest needs a few hundred kilobits per second. A full screen
of scrolling text can need around 10 megabits per second with the
default settings. On a slow connection the node sends fewer pictures
instead of falling behind. **Settings -> Remote Access** sets the
number of picture updates per second (15 unless changed) and the quality
(70 unless changed); lowering either lowers the bandwidth.

## Second administrator

When **Settings -> Remote Access** requires a second administrator, a
holder of `remote_shell:approve` has to approve a desktop request before
the user of the node is asked, exactly as for the
[remote shell](remote-shell.md#approval-by-a-second-administrator). The
**Remote Access** page lists desktop and terminal requests and sessions
together; the **Kind** column tells them apart. Holders of
`remote_shell:audit` see the sessions of every operator there and can
end a running one.

## What is recorded

The audit log holds every request, answer and session with the operator,
the node, the stated reason, the user of the node who answered, the
desktop, whether control was asked for and given, the times, the end
cause, the amount of data sent and the number of input events. What was
typed is not logged. The
events are named `remote_desktop.*`; see the
[audit log](audit-log.md). The picture itself is never stored, neither
on the server nor on the node.

The agent writes the same events to its log on the node.

## Switching it off

- For the whole installation: `remote_desktop.enabled: false` in the
  [server configuration](../configuration/server.md#remote_desktop).
- In the console: **Settings -> Remote Access -> Desktop assistance**.
  Switching it off ends the sessions that are open.
- For one node: `remote_desktop.enabled: false` in the
  [agent configuration](../configuration/agent.md#remote_desktop).
