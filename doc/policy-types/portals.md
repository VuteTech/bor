# Desktop portals

The **Desktop portals** policy type (technical name `Portals`) manages
what sandboxed applications get from the desktop through
[xdg-desktop-portal](https://flatpak.github.io/xdg-desktop-portal/): the
camera, the location, running in the background, notifications,
screenshots, the wallpaper and USB devices, per application or for all of
them. It can also switch a whole portal off (screen sharing, remote
desktop), lock accesses for everybody with GNOME's lockdown settings, and
take static permissions away from Flatpak applications so that they have
to ask through a portal at all. This page explains what the agent changes
on the endpoint, how strong each control is, how to build a policy in the
editor, how several policies are merged, and how to verify and
troubleshoot the result.

!!! note "The Flatpak apps type installs, this type restricts"
    The [Flatpak apps](flatpak.md) type manages remotes and which
    applications are installed. The Desktop portals type manages what
    those applications may do once they run. The two are independent and
    are usually bound to the same node groups.

## What it controls

The portal system has four separate layers, and a policy can use each of
them. They differ in how strongly they hold, so the editor and this page
state the strength next to every control.

| Section | Layer | Scope | Strength |
|---|---|---|---|
| **Application permissions** | The per-user permission store of the portal | One application, or every sandboxed application | The user can change an entry; the agent puts it back within seconds and reports the change |
| **Lockdown** | Locked GNOME settings read by the portal backend | Every application | The user cannot change the setting |
| **Portals switched off** | The portal configuration (`portals.conf`) | Every application | Holds against users only with **Pin the portal configuration** |
| **Sandbox overrides** | Flatpak's system-wide override files | One application, or every Flatpak application | A user's own override outranks it; the agent reports that or counters it |

### Application permissions

A rule names a permission, a decision and the applications it applies to:

| Permission | Deny | Allow without asking | Ask every time |
|---|---|---|---|
| Camera | yes | yes | yes |
| Location | yes | yes (exact position) | - |
| Background and autostart | yes | yes | yes |
| Notifications | yes | yes | - |
| Screenshots (without the interactive dialog) | yes | yes | yes |
| Wallpaper | yes | yes | yes |
| USB devices | yes | yes | - |

- A rule without applications applies to **every sandboxed application**,
  including the ones installed later. The permission store has no
  wildcard, so the agent writes one entry for each Flatpak application
  installed system-wide or by the user, and adds entries when an
  application appears.
- **Also applications outside a sandbox** writes the entry all unsandboxed
  applications share. Several portals do not consult it, and an
  unsandboxed application can reach the device without any portal, so this
  is a convenience and not a control.
- **Allow without asking** removes the consent dialog. The editor says so
  when a policy contains such a rule.

Screen sharing, remote desktop and input capture have no per-application
setting in the portal (their store tables only hold restore tokens), and
the microphone has none either. Deny them by switching the portal off, or
for one application by taking the socket or device away with a sandbox
override.

### Lockdown

Five switches, each for every application on the node:

| Switch | GNOME setting the agent locks |
|---|---|
| Disable the camera | `org.gnome.desktop.privacy disable-camera = true` |
| Disable location services | `org.gnome.system.location enabled = false` |
| Disable printing | `org.gnome.desktop.lockdown disable-printing = true` |
| Disable saving files | `org.gnome.desktop.lockdown disable-save-to-disk = true` |
| Disable opening files and links in other applications | `org.gnome.desktop.lockdown disable-application-handlers = true` |

The settings are written to the system dconf database with locks, so
users cannot change them and GNOME Settings shows them as unavailable.
GNOME applications honour them directly. Sandboxed applications are
covered when a portal backend that implements the lockdown interface is
installed: `xdg-desktop-portal-gnome`, or `xdg-desktop-portal-gtk` on
distributions whose build declares it (Fedora's does not).

On a node without such a backend, for example a KDE Plasma desktop, the
agent enforces the switches for sandboxed applications with what the
portal offers everywhere:

| Switch | Without a lockdown backend |
|---|---|
| Disable the camera | The camera is denied in the permission store for every application, also the ones outside a sandbox, and whatever an application rule allows |
| Disable location services | The same, for the location |
| Disable printing | The Print portal is switched off |
| Disable opening files and links in other applications | The AppChooser portal is switched off; the portal then does not offer opening files and links at all |
| Disable saving files | No equivalent: switching the file dialog off would also stop opening files. The item says that sandboxed applications are not covered |

The camera and location denials are permission store entries like those
of an application rule: a user can change one, and the agent puts it back
and reports it. The compliance message of each switch says how it is
enforced on the node. The GNOME settings are written and locked on these
nodes as well, for the GTK and GNOME applications that read them. For
KDE's own applications use the action restrictions of the
[KDE Plasma](kconfig.md) type.

### Portals switched off

A portal that is switched off is not offered to any application: the
interface disappears from the portal service and requests fail as on a
desktop without the feature. The agent writes
`org.freedesktop.impl.portal.<Name>=none` into the `[preferred]` section
of every `*portals.conf` in `/etc/xdg-desktop-portal` (creating
`portals.conf` when there is none) and restarts the portal service in the
sessions of logged-in users.

Portals that can be switched off: Account, AppChooser, Background,
Clipboard, DynamicLauncher, Email, FileChooser, GlobalShortcuts, Inhibit,
InputCapture, Notification, Print, RemoteDesktop, ScreenCast, Screenshot,
Secret, Usb and Wallpaper. Switching FileChooser, Print or Secret off
breaks ordinary work in sandboxed applications; the editor warns.

The portal service reads a user's
`~/.config/xdg-desktop-portal/portals.conf` before the system one, and
uses only the first file it finds. A user can therefore bring a portal
back. **Pin the portal configuration** closes that: the agent renders
the backend definitions and the configuration into `/etc/bor/portals` and
adds a drop-in to the `xdg-desktop-portal` user service that sets
`XDG_DESKTOP_PORTAL_DIR` to that directory. The service then reads
nothing else, and files in home directories have no effect.

### Sandbox overrides

A portal is only asked when the application does not hold the access
already. A Flatpak application packaged with `--device=all` opens the
camera without the camera portal, and one with `--filesystem=home` never
needs the file dialog. An override rule takes such static permissions
away:

| Field | Values |
|---|---|
| Filesystem access to remove | `home`, `host`, `host-os`, `host-etc`, `xdg-documents`, `xdg-download`, other `xdg-*` names, `~/path` or an absolute path |
| Devices to remove | `all`, `dri`, `input`, `kvm`, `shm`, `usb` |
| Sockets to remove | `x11`, `wayland`, `fallback-x11`, `pulseaudio`, `session-bus`, `system-bus`, `ssh-auth`, `pcsc`, `cups`, `gpg-agent`, `inherit-wayland-socket` |
| Sharing to stop | `network`, `ipc` |
| Session and system bus names to block | well-known names, or a subtree ending in `.*` |

The agent adds the denials to `/var/lib/flatpak/overrides/global` (rules
for all applications) or `/var/lib/flatpak/overrides/<application ID>`,
keeps every other line of those files, and takes only its own denials out
again when the policy stops applying.

A user's own override (`flatpak override --user`, or Flatseal) outranks
the system-wide one. The agent reads the personal overrides of logged-in
users and reports one that gives a denied permission back as non-compliant.
With **Counter personal Flatpak overrides** it also writes the denial
into the user's own override file. That changes a file in the home
directory and is not undone when the policy is removed.

### What the user sees

Desktops do not mark a permission as managed. In GNOME Settings, KDE
System Settings or Flatseal a user can flip a toggle that a policy sets;
the agent sets it back, usually within a second, and records the change
in the audit log. With **Tell users when a change of theirs is put back**
the user also gets a desktop notification, at most one per minute. Only
the lockdown switches are shown as unavailable by the desktop itself.

A consent dialog that is already open when a denial arrives can no longer
be answered with effect: while an application waits for an answer, the
agent restarts the portal service of that user after writing the denial.
The dialog may stay on screen, but its answer is not stored, and the
application that asked has to be started again. Other applications that
were using a portal at that moment (a screen share, an open file dialog)
lose that request too.

## Endpoint prerequisites

- **xdg-desktop-portal** for application permissions and switched-off
  portals. Without it those items report inapplicable.
- **Flatpak** for sandbox overrides.
- **dconf** for lockdown, and a backend with the lockdown interface for
  it to reach sandboxed applications.
- **systemd user sessions** and `systemd-stdio-bridge`: the agent reaches
  the permission store of a user over that user's session bus. The store
  only exists while the user is logged in, so rules are applied at login
  (the agent notices a new session within two seconds). While nobody is
  logged in the rule reports compliant with the message that it is
  applied at login.
- Snap applications are out of scope.

## Agent configuration

| Key | Default | Description |
|-----|---------|-------------|
| `portals.state_path` | `/var/lib/bor/agent/portals-state.json` | Record of every value the agent replaced, restored when the node leaves every policy. |
| `portals.reconcile_interval` | `30s` | Interval of the pass that checks the sessions for new applications and changes the signals missed; `0` disables it. |

## Create a Desktop portals policy

1. Go to **Policies -> Create a policy** and choose **Desktop portals**
   in the **Desktop environment** group.
2. Fill the tabs described below, review the summary and save.
3. Release the policy and bind it to a node group.

![Desktop portals policy editor with the Application permissions tab open](../images/screenshots/policy-editor-portals.webp){ loading=lazy }

### Editor sections

**Application permissions**
:   One card per rule: the permission, the decision, the application IDs
    (empty for all applications) and the switch for applications outside
    a sandbox.

**All applications**
:   The five lockdown switches and the list of portals to switch off.

**Sandbox overrides**
:   One card per override: the applications and the permissions to take
    away.

**Enforcement**
:   Pin the portal configuration, counter personal Flatpak overrides, and
    notify users when a change is put back.

## Setting reference

| Setting | Field | Values | What the agent does |
|---|---|---|---|
| Rule | `rules[].permission`, `.decision`, `.appIds[]`, `.includeHostApps` | `PORTAL_PERMISSION_CAMERA`, `_LOCATION`, `_BACKGROUND`, `_NOTIFICATIONS`, `_SCREENSHOT`, `_WALLPAPER`, `_USB`; `PORTAL_DECISION_DENY`, `_ALLOW`, `_ASK` | sets the entry in the permission store of every logged-in user |
| Lockdown | `lockdown.disableCamera`, `.disableLocation`, `.disablePrinting`, `.disableSaveToDisk`, `.disableApplicationHandlers` | bool | writes `/etc/dconf/db/local.d/90-bor-portals` and `locks/bor-portals`, runs `dconf update`; without a lockdown backend also denies the permission for every application or switches the portal off |
| Portals switched off | `disabledPortals[]` | portal names | writes `<interface>=none` into the portal configuration |
| Pin | `pinPortalConfig` | bool | renders `/etc/bor/portals` and the service drop-in |
| Sandbox override | `overrides[].appIds[]`, `.denyFilesystems[]`, `.denyDevices[]`, `.denySockets[]`, `.denyShared[]`, `.denyTalkNames[]`, `.denySystemTalkNames[]` | see above | edits the system-wide Flatpak override files |
| Personal overrides | `enforceUserOverrides` | bool | writes the denial into the user's own overrides too |
| Notification | `notifyUsersOnRestore` | bool | notifies the user whose change was put back |

### Example: no camera, except for the meeting client

```json
{
  "rules": [
    {"permission": "PORTAL_PERMISSION_CAMERA", "decision": "PORTAL_DECISION_DENY"},
    {"appIds": ["us.zoom.Zoom"], "permission": "PORTAL_PERMISSION_CAMERA", "decision": "PORTAL_DECISION_ASK"}
  ],
  "overrides": [
    {"denyDevices": ["all"]}
  ]
}
```

The override makes sure no application reaches the camera device without
the portal.

### Example: exam workstations

```json
{
  "disabledPortals": ["ScreenCast", "RemoteDesktop", "Screenshot"],
  "pinPortalConfig": true,
  "lockdown": {"disablePrinting": true},
  "overrides": [
    {"denyFilesystems": ["home", "host"], "denySockets": ["x11"]}
  ]
}
```

## Merging and conflicts

- **Application permissions** are merged per application and permission.
  The policy with the **higher** binding priority wins. A rule that names
  an application and a rule for all applications are compared the same
  way, and on equal priority the rule that names the application wins.
  Two policies of **equal priority** that decide the same application and
  permission differently are a conflict: nothing is applied for that
  entry and both policies report an Error until one of them changes.
- **Lockdown switches, switched-off portals and sandbox overrides** are
  unions: every policy adds to the set. A lockdown switch goes before
  every application rule, whatever its priority.
- **Pin**, **Counter personal Flatpak overrides** and the notification
  are on when any policy turns them on.

## Verify on the endpoint

```bash
# The permission store of the logged-in user
flatpak permissions devices
flatpak permissions location
flatpak permissions background

# The portal configuration and what the service offers
cat /etc/xdg-desktop-portal/*portals.conf
systemctl --user show xdg-desktop-portal -p Environment
busctl --user introspect org.freedesktop.portal.Desktop /org/freedesktop/portal/desktop | grep '^org.freedesktop.portal'

# Overrides
cat /var/lib/flatpak/overrides/global
flatpak override --show org.example.App

# Lockdown
gsettings writable org.gnome.desktop.lockdown disable-printing
```

In the web UI, **Compliance** shows one item per rule, lockdown switch,
portal and override. A rule item states for how many application entries
in how many user sessions it is in place.

## Tamper protection

| Change | How it is noticed | Reaction |
|---|---|---|
| A user changes a managed permission (Settings, Flatseal, `flatpak permission-set`) | the store's change signal | set back, reported as `tamper_detected` with the user as actor |
| The portal configuration, the pinned directory, the drop-in, an override file or the lockdown files are edited | the file watcher | the managed lines are written again, reported as `tamper_detected` |
| A personal Flatpak override gives a denied permission back | the reconcile pass and every sync | reported as non-compliant, or countered |
| The state file is edited | the file watcher | rewritten |

The agent rewrites only its own lines in files it shares with other
software, so a manual addition to an override file stays.

## When the policy stops applying

Every permission store entry returns to the value it had before the
policy (or is deleted when there was none), at once for logged-in users
and at the next login for the others. The denials leave the override
files, the `none` lines leave the portal configuration (a file the agent
created is deleted), the pinned directory, the drop-in and the lockdown
files are removed, the portal service is restarted and the state file is
deleted. Denials written into personal overrides stay.

## Troubleshooting

**A rule says "no user is logged in, the rule is applied at login"**
:   The store of a user is reachable only while the user has a session.
    The entries are written when the user logs in.

**The "save to disk" lockdown item says sandboxed applications are not covered**
:   No installed portal backend implements the lockdown interface, and
    this switch has no other means. Install `xdg-desktop-portal-gnome`,
    or take the filesystem access away with a sandbox override.

**A portal is still offered after it was switched off**
:   Check for `~/.config/xdg-desktop-portal/portals.conf` in the user's
    home and turn on **Pin the portal configuration**.

**An application allowed to use the location is refused with "Location services disabled"**
:   GNOME's own location switch is off (the default on some
    distributions), or a lockdown switch of another policy disables
    location. Lockdown applies before the per-application permission.

**An application still reaches the camera or the files**
:   It holds a static permission. Look at `flatpak info
    --show-permissions <application ID>` and add a sandbox override.

**Screen sharing must stay for one application only**
:   The portal cannot express that. Leave the portal on and take the
    Wayland or X11 socket away from the other applications, or accept the
    interactive dialog as the control.
