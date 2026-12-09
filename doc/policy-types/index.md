# Policy types

A Bor policy always has exactly one **type**. The type decides which editor
the web UI shows, which settings you can configure and what the agent
changes on the endpoint. This page lists all sixteen types, explains where
each one writes on a node and what the node needs, and then describes the
behavior that all types share: how several policies of the same type are
combined, tamper protection, compliance reporting and what happens when a
policy stops applying to a node.

## Overview

The **Type** column shows the label used in the create wizard
(**Policies -> Create a policy**). The web UI groups the types into
*Browsers & mail*, *Desktop environment* and *System & security*.

| Type | What it manages | Where it writes on the endpoint | Endpoint prerequisites |
|---|---|---|---|
| [Firefox](firefox.md) | Firefox enterprise policies: updates, privacy and telemetry, security, extensions, restrictions | `/etc/firefox/policies/policies.json`; Flatpak: `/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/<arch>/stable/policies/policies.json` | Firefox (ESR recommended) from distribution packages or Flatpak |
| [Thunderbird](thunderbird.md) | Thunderbird enterprise policies: updates, security, add-ons, network | `/etc/thunderbird/policies/policies.json`; Flatpak: `/var/lib/flatpak/extension/net.thunderbird.Thunderbird.systemconfig/<arch>/stable/policies/policies.json` | Thunderbird from distribution packages or Flatpak |
| [Chrome](chrome.md) | Managed policies for Google Chrome and Chromium | `bor_managed.json` in `/etc/opt/chrome/policies/managed`, `/etc/chromium/policies/managed`, `/etc/chromium-browser/policies/managed` and the Flatpak Chromium extension directory | Google Chrome or Chromium from packages or Flatpak |
| [Microsoft Edge](edge.md) | Managed policies for Microsoft Edge on Linux | `/etc/opt/edge/policies/managed/bor_managed.json` | Microsoft Edge for Linux |
| [KDE Plasma](kconfig.md) (Kconfig) | KDE Kiosk restrictions, desktop layout lock, System Settings module lockdown, URL restrictions, a catalogue of Plasma and KDE application settings (screen lock, session, power, appearance, privacy, Dolphin, Konsole, Kate, Spectacle, Okular, KWallet, KDE PIM, ...) or any KConfig key, a deployed Konsole profile and applications hidden from menus | `/etc/bor/xdg/*` (system-wide KDE config files), `/etc/bor/xdg/groups/<group>/*` (files of policies scoped to a Unix group), `/etc/bor/share/*` (generated look-and-feel package, Plasma scripts, Konsole profile, hidden application entries), `/etc/xdg/plasma-workspace/env/zz-bor.sh`, `/etc/profile.d/99-bor.sh`; optionally `/etc/kde5rc` and a Flatpak system override | KDE Plasma 5 or 6 |
| [Dconf](dconf.md) | Mandatory GSettings keys with optional locks for GNOME and other GSettings-based software | `/etc/dconf/db/<database>.d/00-bor`, `/etc/dconf/db/<database>.d/locks/bor`, `/etc/dconf/profile/user`, then `dconf update` | `dconf` command; `gsettings` for compliance checks |
| [Polkit](polkit.md) | Which users and groups may run privileged actions | `/etc/polkit-1/rules.d/<priority>-bor-<id>.rules` (one file per policy) | polkit with JavaScript rules support |
| [Firewall](firewalld.md) (firewalld) | firewalld zone services, ports, rich rules and target | `/etc/firewalld/zones/<zone>.xml`, then a firewalld reload | firewalld installed and running |
| [SELinux](selinux.md) | Enforcement mode, booleans, per-domain permissive exceptions, policy modules, Bor-deployed CIL modules, file contexts and login mappings | The runtime mode and `/etc/selinux/config`; booleans through `setsebool -P`; modules `bor-*` at semodule priority 450 with sources in `/etc/bor/selinux`; `/var/lib/bor/agent/selinux-state.json` | SELinux active (Fedora, RHEL, SLES 16); `semodule`, `setsebool`, `restorecon`; `semanage` for login mappings |
| [AppArmor](apparmor.md) | Enabled state and service, the user namespace restriction, profile modes by name or pattern, Bor-deployed profiles, local overrides of vendor profiles, extra home directories | `disable/` and `force-complain/` links, `bor-<name>` profiles, a managed block in `local/<file>` and `tunables/home.d/bor` under `/etc/apparmor.d`; `/etc/sysctl.d/zz-bor-apparmor.conf`; `/var/lib/bor/agent/apparmor-state.json` | AppArmor enabled (Ubuntu, Debian, SLES 15); `apparmor_parser` |
| [System crypto policy](crypto-policy.md) (crypto-policies) | The system-wide cryptographic profile (DEFAULT, FUTURE, a custom one) and its subpolicies, for example the post-quantum one | The active policy through `update-crypto-policies --set`; `/etc/crypto-policies/config`; `/var/lib/bor/agent/crypto-policy-state.json` | `update-crypto-policies` (Fedora, RHEL and rebuilds, openSUSE) |
| [SSH server](ssh-server.md) (sshd) | Authentication (root, password, key and Kerberos logins, required method combinations), allowed groups, trusted certificate authorities and revoked keys, session limits and forwarding, the algorithms the OpenSSH server offers, and replacement of weak host keys | `/etc/ssh/sshd_config.d/00-bor.conf`, `/etc/ssh/bor-banner`, `/etc/ssh/bor-user-ca.pub`, `/etc/ssh/bor-revoked-keys`, weak host keys in `/etc/ssh` (opt-in), then a reload of the SSH server | OpenSSH server whose `sshd_config` includes `/etc/ssh/sshd_config.d/*.conf` |
| [Network](network.md) (NetworkManager) | Wi-Fi, wired, WireGuard, VPN (OpenVPN, IKEv2, OpenConnect, L2TP) and MACsec profiles, 802.1X, device certificates from the Bor server or over EST or SCEP, staged rollout, DNS, routes, proxy and firewall zone per network, a few NetworkManager settings, and what happens to profiles users created | NetworkManager connection profiles (through D-Bus), `/etc/bor/network`, `/etc/NetworkManager/conf.d/90-bor.conf` | NetworkManager 1.20 or newer; the NetworkManager plugin of the VPN |
| [Software updates](updates.md) | What the node installs unattended (nothing, check only, security, all), the schedule, holds, the reboot after updates with a window, a logged-in users rule and a warning, age limits for compliance, and fwupd's metadata refresh | The engine configuration (`/etc/dnf/automatic.conf`, `/etc/apt/apt.conf.d/90bor-updates`, `/etc/os-update.conf`, `/etc/rpm-ostreed.conf`), a `90-bor.conf` drop-in of the engine timer, zypper locks; `/var/lib/bor/agent/updates-state.json` | dnf, apt, zypper or rpm-ostree; the engine package is installed when missing; `needrestart` or the dnf plugins for the reboot signal |
| [Services & timers](systemd.md) (systemd) | Enablement (enabled, disabled, masked) and activity (running, stopped) of existing systemd units; timer schedule and service overrides | Enablement symlinks and masks through systemd; `/etc/systemd/system/<unit>.d/90-bor.conf` drop-ins; `/var/lib/bor/agent/systemd-state.json` | systemd as the init system, the D-Bus system bus; `systemd-analyze` for calendar checks |
| [Flatpak apps](flatpak.md) | Flatpak remotes, required, updated or removed applications, periodic updates | `/etc/bor/flatpak/*.flatpakrepo`, `*.filter`, `*.gpg`; the system Flatpak installation | `flatpak` |
| [Desktop portals](portals.md) (xdg-desktop-portal) | What sandboxed applications get through the portals (camera, location, background, notifications, screenshots, wallpaper, USB) per application or for all, portals switched off, GNOME lockdown settings and static Flatpak permissions taken away | The portal permission store of every logged-in user; `/var/lib/flatpak/overrides/*`; `/etc/xdg-desktop-portal/*portals.conf`; `/etc/bor/portals` and a user service drop-in when pinned; `/etc/dconf/db/local.d/90-bor-portals`; `/var/lib/bor/agent/portals-state.json` | `xdg-desktop-portal`; `flatpak` for overrides; `dconf` and a backend with the lockdown interface for lockdown |
| [Package](packages.md) | Software repositories and packages to install or remove | `bor-*` repository and key files in `/etc/apt/sources.list.d`, `/etc/apt/trusted.gpg.d`, `/etc/yum.repos.d`, `/etc/pki/rpm-gpg` or `/etc/zypp/repos.d`; packages through PackageKit | PackageKit for package installs and removals |
| [Session Access](session-access.md) | Weekly time windows during which users and groups may use the desktop | systemd-logind session lock and terminate; managed block in `/etc/security/time.conf` and the PAM stack | systemd-logind (`loginctl`); `pam_time` for the PAM layer |
| [Disk encryption](disk-encryption.md) (LUKS) | LUKS2 coverage checks, TPM2 and Tang unlocking, escrowed recovery keys | LUKS2 keyslots and tokens; `/etc/dracut.conf.d/90-bor-disk-encryption.conf` and `/etc/crypttab` options in manage mode | `cryptsetup` and LUKS2 volumes; `systemd-cryptenroll`, `clevis` and dracut depending on the protectors used |

Most paths in the table can be changed in the agent configuration file
`/etc/bor/config.yaml`. The individual pages list the keys; see also
[agent configuration](../configuration/agent.md).

!!! note "Prerequisites are checked per node"
    A policy bound to a node that lacks the software it manages does not
    fail the whole node. Depending on the type, the agent still writes its
    files (the browser types do this, so the policy is ready if the
    browser is installed later) or reports the policy as **Inapplicable**
    (for example Firewall when firewalld is not installed, Flatpak apps
    without `flatpak`, Package without PackageKit, a Dconf key whose
    schema is not installed, a Services & timers unit that is not
    installed on the node, or an SELinux policy on a node that runs
    AppArmor and the other way round).

## How a policy reaches a node

Only **released** policies with at least one **enabled** binding to a node
group that contains the node are delivered to that node. When a policy is
bound to several node groups that the node belongs to, the node receives it
once, and its effective priority is the highest priority of those enabled
bindings. See [policy bindings](../user-guide/bindings.md).

The agent keeps a persistent stream to the server. Whenever a policy, a
binding or a node group membership changes, the agent re-applies the whole
set of policies of every affected type, not just the one that changed. That
makes the result independent of the order in which changes arrive.

## Merging and conflicts

Several policies of the same type can apply to one node at the same time
(for example a fleet-wide baseline plus a stricter policy for a lab). The
agent always merges them into one result per type.

For a setting that takes one value, the policy with the **higher** binding
priority wins. When policies of the **same** priority set the same setting
to different values, the agent does not pick a winner: nothing is applied
for that setting, and each of those policies reports an **Error** item with
the message `conflicting values from policies "A" and "B" at the same
priority N; raise one binding's priority`. The other settings of the
policies still apply. A setting that was applied before the conflict
appeared is removed again, like any setting no policy sets any more.

| Type | How policies are merged | Same priority, different values |
|---|---|---|
| Firefox, Thunderbird | Merged into one `policies.json`. Nested settings are merged field by field; lists (extensions to install, bookmarks, cookie allow lists and so on) are the union of all policies, without duplicates, whatever the priority. | Conflict per setting. |
| Chrome, Microsoft Edge | Merged into one `bor_managed.json`. Objects are merged key by key; lists are a union as above. | Conflict per setting. |
| KDE Plasma | All entries from all policies are written into the same KDE config files, each key once; policies scoped to Unix groups are written into per-group files that only members receive. URL restriction rules from all policies are combined and renumbered; System Settings module restrictions and hidden applications are combined. A lower-priority policy reports an overridden setting as Inapplicable. | Conflict per key; also for the desktop layout and the Konsole profile, of which a scope has one. |
| Dconf | Entries are merged by schema, path and key. A lower-priority policy reports an overridden key as Inapplicable. | Conflict per key (value or lock). The database name is one setting too; on a conflict the database `local` is used. |
| Polkit | Not merged: every policy gets its own rules file. Files are evaluated in file-name order, and the file name starts with the binding priority, so the **lower** priority number is evaluated first. The first rule that returns a result wins. | Policies of the same priority that decide the same action differently report an Error. Both files are still written, because leaving one out could open the action to everybody. |
| Firewall | Policies targeting the same zone are merged; services, ports and rich rules are combined. | Conflict for the zone target; the zone keeps the target it has. |
| Services & timers | Units are merged by name; enablement, activity, the timer block, each service directive, each environment variable and each raw directive are resolved separately. Tasks are merged by name. | Enablement and activity: the more restrictive value wins (masked over disabled over enabled, stopped over running). Everything else: conflict. |
| Software updates | Merged per key: the mode, the schedule, the reboot rule as a whole, the firmware refresh setting; holds are a union. | The mode that installs more and the reboot rule that reboots more win. Different schedules, firmware refresh settings, or reboot rules that reboot equally often: conflict. |
| SELinux | Merged per key: the mode, each boolean, each module, each custom module, file context and login mapping. Permissive domains are a union. | Enforcing beats permissive. Everything else: conflict. |
| AppArmor | Merged per profile file, custom profile, local override and switch; home directories are a union. For a profile file an exact entry beats a pattern, then the higher binding priority, then the more specific pattern, then the stricter mode. | Switches take the stricter value. Custom profiles and local overrides with different content: conflict. |
| Flatpak apps | Remotes merged by name, applications by ID and scope. *Auto update* and *Remove unused runtimes* are on if any policy enables them. | Conflict per remote, application, and for the installation name, update interval and operation timeout. |
| Desktop portals | Application permissions merged per application and permission; lockdown switches, switched-off portals and sandbox overrides are unions. A rule naming the application beats the rule for all applications. | Conflict per entry. |
| Package | Repositories are merged by ID and packages by name. | Conflict per package and repository: the package is left as it is, the repository file is not written. |
| Session Access | Rules from all policies are combined: a user's allowed time is the union of every rule that targets them. | Priority is not used; there is nothing to conflict. |
| Disk encryption | `require_*` settings and recovery-key escrow are combined with OR; the shortest non-zero rotation interval applies. Every other setting, including the full Tang server list, comes from the higher-priority policy. | Conflict per setting; the setting stays unset. |
| SSH server, Crypto policy, Network | See the type pages. | Conflict; nothing is applied for the setting, the connection or the crypto policy. |

!!! tip "Resolve a conflict by raising one priority"
    A conflict is always between bindings of the same priority. Give the
    binding of the policy that should win a higher priority, or move the
    setting into one policy. The web UI warns before you create such a
    binding.

## Tamper protection

Every file-based policy type is watched on the endpoint. The agent keeps an
inotify watch on the directories that contain its managed files. When a
local user or administrator edits, replaces or deletes a managed file, the
agent:

1. Immediately re-applies all policies of that type, restoring the file to
   the policy-defined content.
2. Records which processes still held the file open (PID, command name and
   user), if any.
3. Reports a tamper event to the server. It appears in the
   [audit log](../user-guide/audit-log.md) with the action
   `tamper_detected` and resource type `managed_file`, the file path as the
   resource ID and the node as the actor.

Watched files per type:

| Type | Watched files |
|---|---|
| Firefox, Thunderbird | The system `policies.json` and the Flatpak copy (only while at least one policy of the type applies) |
| Chrome, Microsoft Edge | Each `bor_managed.json` (only while at least one policy of the type applies) |
| KDE Plasma | Managed files under `/etc/bor/xdg`; the two `XDG_CONFIG_DIRS` hook scripts while at least one policy applies; `/etc/kde5rc` only when `kconfig.write_kde5rc` is set and module restrictions exist |
| Dconf | `00-bor` and `locks/bor` in each database directory in use |
| Polkit | Every Bor-generated file in `/etc/polkit-1/rules.d` |
| Firewall | Bor-managed zone files in the zones directory |
| Services & timers | The `90-bor.conf` drop-ins and the state file `/var/lib/bor/agent/systemd-state.json` (unit states changed by hand are undone by the periodic reconcile pass, not reported as tamper events) |
| Software updates | The engine configuration file, the `90-bor.conf` timer drop-in and the state file; the timer's enabled state is re-asserted by the reconcile pass |
| SELinux | The `SELINUX=` line of `/etc/selinux/config`, the module sources in `/etc/bor/selinux` and the state file `/var/lib/bor/agent/selinux-state.json`; the runtime mode, booleans and module states are re-asserted by the reconcile pass and, when audit following is on, within seconds of a manual change, each reported as a tamper event |
| AppArmor | The `disable/` and `force-complain/` links, `bor-*` profiles, the managed blocks in `local/` files and the home tunable under `/etc/apparmor.d`, the sysctl file and the state file; loaded profile modes and sysctls are re-asserted by the reconcile pass and on the kernel's profile-change records |
| System crypto policy | `/etc/crypto-policies/config` and the state file `/var/lib/bor/agent/crypto-policy-state.json` |
| SSH server | `/etc/ssh/sshd_config.d/00-bor.conf`, `/etc/ssh/bor-banner`, `/etc/ssh/bor-user-ca.pub` and `/etc/ssh/bor-revoked-keys` |
| Network | The profile files NetworkManager stores for the connections, the CA certificates, device certificates and keys in `/etc/bor/network`, `/etc/NetworkManager/conf.d/90-bor.conf` and the state file `/var/lib/bor/agent/network-state.json`; a check every ten minutes compares the profiles again |
| Flatpak apps | The rendered remote files in `/etc/bor/flatpak` (not Flatpak's own `/var/lib/flatpak/repo/config`) |
| Desktop portals | The denials in the system-wide Flatpak override files, the portal configuration, `/etc/bor/portals` with its service drop-in, the lockdown keyfile and locks, and the state file; permission store entries are watched through the store's change signal and personal overrides by the reconcile pass |
| Package | Bor-managed `bor-*` repository and key files |
| Session Access | `/etc/security/time.conf` while a managed block is present |
| Disk encryption | The dracut drop-in and `/etc/crypttab` in manage mode |

!!! note
    Tamper protection only works while the agent is running. The files
    stay in place when the agent is stopped, so applications keep reading
    the last applied policy, and the agent re-applies everything when it
    reconnects to the server.

## Compliance reporting

After each sync the agent reports a compliance status for every policy it
applied. The [compliance page](../user-guide/compliance.md) shows one row
per node and policy. The possible states are:

| State | Meaning |
|---|---|
| Compliant | The policy is applied as intended. |
| Non-compliant | The policy is not (fully) in effect, for example a value differs or a file is missing or modified. |
| Inapplicable | The software or feature the policy manages is not present on the node. Inapplicable results are left out of the compliance score. |
| Error | The software is present but enforcement or the check failed. |
| Unknown | The agent has not reported yet. |

What "compliant" means depends on the type:

- **Firefox, Thunderbird, Chrome, Microsoft Edge**: the agent
  reports compliant with the message "Deployed" once the managed files are
  written. It does not inspect the running application. If the write fails,
  the policy is reported non-compliant with the error message.
- **KDE Plasma**: one item per setting; compliant once written, inapplicable
  when a higher-priority policy overrides it, error when a value could not
  be written. The running session is not inspected.
- **Dconf**: every key is read back with `gsettings get` and compared with
  the policy value. Per-key results are shown in the expandable row.
- **Polkit**: the rules file on disk is compared with the expected content,
  rule by rule.
- **Desktop portals**: one item per rule, lockdown switch, portal and
  override. Permission store entries are read back in every user
  session, files are compared with the expected lines.
- **Firewall, Services & timers, SELinux, AppArmor, Software updates,
  Flatpak apps, Package, Session Access, Disk encryption**: the agent
  checks the live state (zone configuration, unit states reported by
  systemd, the enforcement mode, booleans and loaded profiles of the
  kernel's security module, the update engine's timer and last run,
  installed applications and packages, PAM and logind tooling, LUKS
  headers). See each type's page.

## When a policy stops applying

A policy stops applying to a node when you delete it, archive or unpublish
it (return it to draft), disable or delete its binding, or remove the node
from the node group. The agent then re-applies the remaining policies of
that type. If none remain, it cleans up:

| Type | Cleanup when no policy of the type applies anymore |
|---|---|
| Firefox, Thunderbird | The system `policies.json` is restored from the `policies.json.bor-backup` copy taken before Bor first wrote it; if there was no file before, it is deleted. The Flatpak copy is deleted. |
| Chrome, Microsoft Edge | `bor_managed.json` is deleted from every policy directory. Other JSON files in those directories are not touched. |
| KDE Plasma | Each managed file under `/etc/bor/xdg` (and `/etc/kde5rc` when mirrored) is restored from its `.bor-backup` copy, or deleted if it did not exist before. The `XDG_CONFIG_DIRS` hook scripts stay in place. |
| Dconf | The keyfile and locks file are emptied (written without entries) and `dconf update` runs, so the keys return to their defaults or user values. |
| Polkit | The policy's rules file is deleted. |
| Firewall | Managed zone files are restored from their backups and firewalld is reloaded. |
| Services & timers | Every drop-in is removed, systemd is reloaded, and each unit returns to the enablement and activity recorded when Bor first touched it (a service Bor stopped is started again if it was running before). |
| Software updates | The engine configuration is restored from its backup (or Bor's file removed), the timer drop-in removed, the timer returned to its recorded state and zypper locks removed. The engine package stays installed. |
| SELinux | The mode, each boolean, each module's enabled flag and each login mapping return to what was recorded when Bor first touched them; Bor's modules and their sources are removed and the paths of its file contexts relabelled. |
| AppArmor | Bor's profiles are unloaded and removed, its blocks leave the local files, the home tunable and the sysctl file are removed, the sysctls restored, every link put back as it was and the profiles reloaded, and vendor files Bor edited are restored from their backups. |
| Flatpak apps | Remotes Bor created are removed (unless installed applications still depend on them), adopted remotes get their original settings back and the managed files are deleted. Installed applications stay. |
| Desktop portals | Every permission store entry returns to its earlier value (at the next login for users who are logged out), the denials leave the override files, the `none` lines leave the portal configuration, the pinned directory, drop-in and lockdown files are removed and the portal service restarts. Denials written into personal overrides stay. |
| Package | Bor-managed repository and key files are removed. Installed packages stay; removing a package always requires an explicit entry. |
| Session Access | The `time.conf` managed block and Bor's `pam_time` configuration are removed; logind enforcement stops. |
| Disk encryption | No protection is removed. Keyslots, enrollments and escrowed keys stay; only Bor's dracut drop-in is withdrawn. |

!!! tip "Editing a released policy"
    Do not unpublish a policy to change it: a draft is not delivered, so
    the nodes would clean up as described above until you release it
    again. Select **Edit** on the released policy instead and publish the
    revision. The nodes keep the released version until then and switch to
    the new one in one step. See
    [Change a released policy](../user-guide/policies.md#change-a-released-policy).

## Desktop notifications

For Firefox, Thunderbird, Chrome, Microsoft Edge and KDE Plasma the agent
can show a desktop notification to logged-in users after a change, asking
them to restart the application or log in again. Notifications are
controlled under **Settings -> Agent Notifications** (**Enable desktop
notifications**, **Notification cooldown (seconds)** and one message per
product). For KDE Plasma the agent also asks KWin, Plasma and the screen
locker to reload their configuration when their files changed.
