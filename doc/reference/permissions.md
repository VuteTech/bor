# Permissions

This page lists every permission Bor knows, what it allows, and which
built-in role holds it. Permissions are `resource:action` pairs. They are
granted through roles; see [Users and roles](../user-guide/users-and-roles.md)
for how roles are assigned.

In the community edition every role assignment is global, so a permission
always applies to all objects of its resource type.

## Permission list

### Policies

| Permission | Allows |
|---|---|
| `policy:view` | List and open policies, export policies, and load the reference data the policy editors use (dconf schemas, polkit actions, Flatpak catalog, repository look-ups). |
| `policy:create` | Create policies, including with the create-policy wizard, and import policy bundles. |
| `policy:edit` | Edit draft policies, save, publish and discard the revision of a released policy, and change the lifecycle state of a policy: **Release**, **Unpublish**, **Archive**, **Restore to draft**. |
| `policy:delete` | Delete policies (and their disabled bindings). |
| `policy:release` | Seeded and assignable, but not currently checked by the server. Lifecycle changes are authorized with `policy:edit`. |

### Policy bindings

| Permission | Allows |
|---|---|
| `binding:view` | List policy bindings. |
| `binding:create` | Create bindings. |
| `binding:toggle` | Enable, disable and edit bindings (state and priority), and delete bindings. |

### Nodes and node groups

| Permission | Allows |
|---|---|
| `node:view` | List and open nodes, export the node list, and use the **Deploy agent** dialog. |
| `node:create` | Add nodes to node groups, request a metadata refresh (**Update metadata**), and revoke a node's certificate. |
| `node:edit` | Edit node notes. |
| `node:delete` | Decommission nodes (deletes the node and revokes its certificate) and remove nodes from node groups. |
| `node:mark_lost` | Mark a node as lost (ends its network unlock at the Bor Tang responder and revokes its certificate) and restore it when it is found. |
| `node_group:view` | List and open node groups. |
| `node_group:create` | Create node groups and generate enrollment tokens. |
| `node_group:edit` | Rename node groups and change their description. |
| `node_group:delete` | Delete node groups. |

### Compliance and audit

| Permission | Allows |
|---|---|
| `compliance:view` | View the **Compliance** page. |
| `audit_log:view` | View the **Audit Logs** page. |
| `audit_log:export` | Export the audit log as CSV or JSON. |

### Users, user groups and roles

| Permission | Allows |
|---|---|
| `user:view` | List users. |
| `user:create` | Create local users. |
| `user:edit` | Edit users: profile, enable and disable, set a local user's password. Password and email address only of users who have no permission you lack. |
| `user:delete` | Delete users. |
| `user:manage` | Assign roles to users and remove role assignments. |
| `user_group:view` | List user groups, their members and role assignments. |
| `user_group:create` | Create user groups, add members, and add role assignments to a group. |
| `user_group:edit` | Change a user group's name, description and directory groups. |
| `user_group:delete` | Delete user groups, remove members, and remove role assignments from a group. |
| `role:view` | List roles and the permission catalog. |
| `role:create` | Create custom roles. |
| `role:edit` | Edit custom roles, including their permissions. |
| `role:delete` | Delete custom roles. |
| `role:manage` | Legacy permission kept for compatibility; superseded by the four `role:*` permissions above and not checked by any page. |

The [privilege-escalation guard](../user-guide/users-and-roles.md#privilege-escalation-guard)
applies on top of these permissions: you can only grant permissions you
hold yourself.

### System settings

| Permission | Allows |
|---|---|
| `settings:manage` | The **Agent Notifications** and **MFA Policy** settings tabs, and settings tabs added by server extensions, unless an extension has permissions of its own for its tab. |
| `flatpak_repo:view` | View the **Flatpak Repositories** tab. |
| `flatpak_repo:create` | Add Flatpak repositories. |
| `flatpak_repo:edit` | Edit Flatpak repositories. |
| `flatpak_repo:delete` | Delete Flatpak repositories (built-in ones cannot be deleted). |
| `flatpak_repo:refresh` | **Refresh now** and **Upload catalog...** for a repository. |
| `tang_server:view` | View the **Tang Servers** tab. |
| `tang_server:create` | Add Tang servers. |
| `tang_server:edit` | Edit Tang servers, confirm keys, and **Check advertisement**. |
| `tang_server:delete` | Delete Tang servers. |
| `secret:view` | View the **Secrets** tab (names, node groups and use of secrets, never a value) and choose a stored secret in a policy editor. Can be delegated per node group: a scoped holder sees the secrets of their node groups. |
| `secret:manage` | Add secrets, replace their values, edit and delete them, and re-encrypt the stored values after a key change. Can be delegated per node group: a scoped holder manages secrets whose node groups are all theirs and cannot create a secret for all node groups. No permission reveals a value. See [Secrets](../user-guide/secrets.md). |

### Disk encryption

| Permission | Allows |
|---|---|
| `disk_encryption:view` | The **Disk Encryption** page and the disk encryption section of the node details. |
| `disk_encryption:reveal` | Reveal an escrowed LUKS recovery key. Revealing also requires re-authentication and is always audit-logged. |
| `disk_encryption:approve_reveal` | Approve or deny another person's request to reveal a recovery key, when the server requires approval. Nobody can decide their own request. |
| `disk_encryption:rotate` | Request rotation of a recovery key. |

### Services & timers

| Permission | Allows |
|---|---|
| `systemd:exec` | Create, save, import or release a Services & timers policy that runs commands on nodes: one with scheduled tasks or raw `Exec*` directives. Checked on top of `policy:create` / `policy:edit`; every such save and release is audit-logged (`policy.systemd_exec`) with the task names and a SHA-256 of each script. A policy that only manages existing units needs no extra permission. |
| `systemd:operate` | Start, stop or restart a unit on one node from the **Services & timers** section of the node details. The action runs on the node at once and is audit-logged (`systemd.unit_action`) with the outcome. Separate from `systemd:exec` so that operators can be allowed to restart services without being allowed to deploy scripts. Can be delegated per node group. |

### Remote shell

| Permission | Allows |
|---|---|
| `remote_shell:connect` | Open a terminal as root on a node from the **Shell** tab of the node page, and see your own sessions. Opening one also requires re-authentication and a stated reason, and is audit-logged (`remote_shell.requested`, `remote_shell.started`, `remote_shell.ended`). The feature is off until it is switched on under **Settings -> Remote Access**. Can be delegated per node group; the grant has to cover every group of the node. |
| `remote_shell:audit` | See the remote shell sessions of every operator in the **Recent sessions** list of a node and on the **Remote Access** page, end a running session (`remote_shell.terminated`) and play session recordings (`remote_shell.recording_viewed`). Can be delegated per node group. |
| `remote_shell:approve` | Approve or deny the remote shell access requests of other operators when **Settings -> Remote Access** requires a second administrator. Nobody can decide on their own request. Can be delegated per node group; the grant has to cover every group of the node. |

`remote_shell:audit` and `remote_shell:approve` cover the sessions and
requests of desktop assistance as well.

### Desktop assistance

| Permission | Allows |
|---|---|
| `remote_desktop:view` | Ask the user of a node to show their screen and, after they allowed it, view it from the **Desktop** tab of the node page; see your own sessions. Viewing only, unless the operator also holds `remote_desktop:control`. Opening a session also requires re-authentication and a stated reason, and is audit-logged (`remote_desktop.access_requested`, `remote_desktop.started`, `remote_desktop.ended`). The feature is off until it is switched on under **Settings -> Remote Access**. Can be delegated per node group; the grant has to cover every group of the node. |
| `remote_desktop:control` | Ask for the mouse and the keyboard of the screen as well, on top of `remote_desktop:view`. The request tells the user of the node, who decides in the dialog of their desktop. Whether control was asked for and given is audit-logged (`remote_desktop.started`, `remote_desktop.control_declined`). An operator who loses the permission while a session with control runs loses the session. Can be delegated per node group; the grant has to cover every group of the node. |

### Mandatory access control

| Permission | Allows |
|---|---|
| `mac:author` | Create, save, import or release an SELinux or AppArmor policy that carries administrator-authored policy text: custom modules or profiles, local overrides, file contexts, login mappings or permissive domains. Checked on top of `policy:create` / `policy:edit`; every such save and release is audit-logged (`policy.mac_custom`) with the names and a SHA-256 of each text. A policy that only sets the mode, booleans, module switches or profile modes needs no extra permission. |
| `mac:operate` | Ask one node for a policy proposal from the **Mandatory access control** section of the node details: `audit2allow` over the node's recent denials, or AppArmor rules derived from them. The proposal runs a tool on the node, reads its audit records and is audit-logged (`mac.action`); nothing is applied. Can be delegated per node group. |

### Software updates

| Permission | Allows |
|---|---|
| `updates:operate` | Run a Software updates action on one node from the **Software updates** section of the node details: refresh the package metadata, run the update engine once with the policy's mode, or reboot the node (forced reboots warn logged-in users first). The action runs on the node at once and is audit-logged (`updates.action`) with the outcome. Can be delegated per node group. |

### Compliance reports

These permissions exist on Bor Enterprise servers, which create them
together with the report tables; a community server has neither.

| Permission | Allows |
|---|---|
| `report:view` | List, open and download compliance reports (the **Reports** page). Downloads are audit-logged (`report.download`). Can be delegated per node group: a scoped holder sees only reports whose scope lies inside their groups. |
| `report:create` | Generate a compliance report. Audit-logged (`report.generate`) with the report's hash. Can be delegated per node group: a scoped holder generates reports over their groups only. |
| `report:manage` | Delete compliance reports (`report.delete`), pin and unpin them (legal hold, `report.pin`, `report.unpin`), and create, change, run and delete report schedules. Global only. |
| `report:attest` | Sign a compliance report off (approve or reject it, `report.attest`) when someone else generated it, and accept and revoke waivers (`report_waiver.create`, `report_waiver.revoke`). Global only. |

## Built-in roles

`Y` means the role holds the permission on a new installation.

| Permission | Super Admin | Org Admin | Policy Editor | Policy Reviewer | Compliance Viewer | Auditor |
|---|---|---|---|---|---|---|
| `policy:view` | Y | Y | Y | Y | Y | Y |
| `policy:create` | Y | Y | Y | | | |
| `policy:edit` | Y | Y | Y | | | |
| `policy:delete` | Y | Y | | | | |
| `policy:release` | Y | Y | | Y | | |
| `binding:view` | Y | Y | Y | Y | | Y |
| `binding:create` | Y | Y | | | | |
| `binding:toggle` | Y | Y | | | | |
| `compliance:view` | Y | Y | | | Y | Y |
| `report:view` | Y | Y | | | Y | Y |
| `report:create` | Y | Y | | | | Y |
| `report:manage` | Y | | | | | |
| `report:attest` | Y | | | | | Y |
| `node:view` | Y | Y | | | | Y |
| `node:create` | Y | Y | | | | |
| `node:edit` | Y | Y | | | | |
| `node:delete` | Y | Y | | | | |
| `node:mark_lost` | Y | | | | | |
| `node_group:view` | Y | Y | | | | Y |
| `node_group:create` | Y | Y | | | | |
| `node_group:edit` | Y | Y | | | | |
| `node_group:delete` | Y | Y | | | | |
| `audit_log:view` | Y | Y | | | | Y |
| `audit_log:export` | Y | Y | | | | Y |
| `user:view` | Y | Y | | | | |
| `user:create` | Y | Y | | | | |
| `user:edit` | Y | Y | | | | |
| `user:delete` | Y | Y | | | | |
| `user:manage` | Y | Y | | | | |
| `user_group:view` | Y | Y | | | | Y |
| `user_group:create` | Y | Y | | | | |
| `user_group:edit` | Y | Y | | | | |
| `user_group:delete` | Y | Y | | | | |
| `role:view` | Y | | | | | |
| `role:create` | Y | | | | | |
| `role:edit` | Y | | | | | |
| `role:delete` | Y | | | | | |
| `role:manage` | Y | | | | | |
| `settings:manage` | Y | Y | | | | |
| `flatpak_repo:view` | Y | Y | | | | |
| `flatpak_repo:create` | Y | Y | | | | |
| `flatpak_repo:edit` | Y | Y | | | | |
| `flatpak_repo:delete` | Y | Y | | | | |
| `flatpak_repo:refresh` | Y | Y | | | | |
| `tang_server:view` | Y | Y | | | | |
| `tang_server:create` | Y | Y | | | | |
| `tang_server:edit` | Y | Y | | | | |
| `tang_server:delete` | Y | Y | | | | |
| `secret:view` | Y | Y | Y | | | |
| `secret:manage` | Y | Y | | | | |
| `disk_encryption:view` | Y | Y | | | | Y |
| `disk_encryption:reveal` | Y | | | | | |
| `disk_encryption:approve_reveal` | Y | | | | | |
| `disk_encryption:rotate` | Y | | | | | |
| `systemd:exec` | Y | | | | | |
| `systemd:operate` | Y | | | | | |
| `mac:author` | Y | | | | | |
| `mac:operate` | Y | | | | | |
| `updates:operate` | Y | | | | | |
| `remote_shell:connect` | Y | | | | | |
| `remote_shell:audit` | Y | | | | | |
| `remote_shell:approve` | Y | | | | | |
| `remote_desktop:view` | Y | | | | | |
| `remote_desktop:control` | Y | | | | | |

Built-in roles cannot be modified or deleted. To grant a different
combination, create a custom role. Because `policy:release` is not
checked, the **Policy Editor** role can release policies (it holds
`policy:edit`) and the **Policy Reviewer** role cannot.

## Navigation and permissions

The sidebar hides **Disk Encryption** without `disk_encryption:view`,
**Reports** without `report:view` or when the edition does not enable
compliance reports,
**Audit Logs** without `audit_log:view`, and **Settings** unless you hold
at least one of `user:view`, `role:view`, `user_group:view`,
`settings:manage` or `flatpak_repo:view`. Other pages are always listed
but show an error when you lack the permission to load their data.
