// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React, { useState, useEffect, useCallback } from "react";
import { LiveAlert } from "../../components/LiveAlert";
import { BorEmptyState } from "../../components/BorEmptyState";
import { ConfirmModal } from "../../components/ConfirmModal";
import { blockedButton, CentralLabel } from "../../components/CentralLabel";
import { useToast } from "../../components/ToastHost";
import {
  Button,
  Spinner,
  Modal,
  ModalVariant,
  ModalHeader,
  ModalBody,
  ModalFooter,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  TextInput,
  TextArea,
  Tabs,
  Tab,
  TabTitleText,
  Flex,
  FlexItem,
  Label,
} from "@patternfly/react-core";
import { Table, Thead, Tr, Th, Tbody, Td } from "@patternfly/react-table";
import PlusCircleIcon from "@patternfly/react-icons/dist/esm/icons/plus-circle-icon";
import PencilAltIcon from "@patternfly/react-icons/dist/esm/icons/pencil-alt-icon";
import TrashIcon from "@patternfly/react-icons/dist/esm/icons/trash-icon";

import {
  FEATURE_NODE_GROUP_SCOPED_RBAC,
  hasFeature,
  hasPermission,
} from "../../apiClient/permissions";
import {
  GLOBAL_SCOPE,
  isRoleScopeComplete,
  RoleScopeFields,
  roleScopeLabel,
  roleScopeRequest,
  RoleScopeValue,
  showRoleScopes,
  useScopeNodeGroups,
} from "../../components/RoleScopeFields";
import {
  fetchUserGroups,
  createUserGroup,
  updateUserGroup,
  deleteUserGroup,
  fetchGroupMembers,
  addGroupMember,
  removeGroupMember,
  fetchGroupRoleBindings,
  addGroupRoleBinding,
  removeGroupRoleBinding,
  UserGroup,
  UserGroupMember,
  UserGroupRoleBinding,
} from "../../apiClient/userGroupsApi";
import { fetchUsers, User } from "../../apiClient/usersApi";
import { fetchRoles, Role } from "../../apiClient/rolesApi";

export const UserGroupsTab: React.FC = () => {
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [editGroup, setEditGroup] = useState<UserGroup | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<UserGroup | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const { addToast } = useToast();

  const canCreate = hasPermission("user_group:create");
  const canEdit = hasPermission("user_group:edit");
  const canDelete = hasPermission("user_group:delete");

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    fetchUserGroups()
      .then(setGroups)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    reload();
  }, [reload]);

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await deleteUserGroup(deleteTarget.id);
      addToast({ variant: "success", title: "User group deleted", detail: deleteTarget.name });
      setDeleteTarget(null);
      reload();
    } catch (e: unknown) {
      setDeleteError(e instanceof Error ? e.message : "Failed to delete user group");
    } finally {
      setDeleteBusy(false);
    }
  };

  const formatDate = (dateStr: string) => {
    try {
      return new Date(dateStr).toLocaleDateString();
    } catch {
      return dateStr;
    }
  };

  if (loading) return <Spinner size="lg" aria-label="Loading" />;

  return (
    <>
      <LiveAlert message={error} isInline style={{ marginBottom: 16 }} />

      <Flex style={{ marginBottom: 16 }}>
        <FlexItem align={{ default: "alignRight" }}>
          {canCreate && (
            <Button
              variant="primary"
              icon={<PlusCircleIcon />}
              onClick={() => setShowCreate(true)}
            >
              Create User Group
            </Button>
          )}
        </FlexItem>
      </Flex>

      {groups.length === 0 ? (
        <BorEmptyState
          isEmptyData
          itemsLabel="user groups"
          emptyTitle="No user groups yet"
          emptyBody="Create a user group to assign roles to several users at once."
          action={
            canCreate ? (
              <Button variant="primary" icon={<PlusCircleIcon />} onClick={() => setShowCreate(true)}>
                Create User Group
              </Button>
            ) : undefined
          }
        />
      ) : (
        <Table aria-label="User groups table" variant="compact">
          <Thead>
            <Tr>
              <Th>Name</Th>
              <Th>Description</Th>
              <Th>Created At</Th>
              {(canEdit || canDelete) && <Th screenReaderText="Actions" />}
            </Tr>
          </Thead>
          <Tbody>
            {groups.map((g) => (
              <Tr key={g.id}>
                <Td>
                  {g.name}
                  {g.managed_by && (
                    <Label isCompact color="blue" style={{ marginLeft: 8 }}>
                      Identity provider
                    </Label>
                  )}{" "}
                  {g.shared_by && <CentralLabel />}
                </Td>
                <Td>{g.description}</Td>
                <Td>{formatDate(g.created_at)}</Td>
                {(canEdit || canDelete) && (
                  <Td>
                    {canEdit && (
                      <Button
                        variant="plain"
                        aria-label={`Edit group ${g.name}`}
                        onClick={() => setEditGroup(g)}
                      >
                        <PencilAltIcon />
                      </Button>
                    )}
                    {canDelete && !g.managed_by && (
                      <Button
                        variant="plain"
                        aria-label={`Delete group ${g.name}`}
                        isDanger
                        onClick={() => setDeleteTarget(g)}
                        {...blockedButton(g.shared_by)}
                      >
                        <TrashIcon />
                      </Button>
                    )}
                  </Td>
                )}
              </Tr>
            ))}
          </Tbody>
        </Table>
      )}

      <ConfirmModal
        isOpen={deleteTarget !== null}
        title="Delete user group?"
        confirmLabel="Delete"
        isDanger
        confirmPhrase={deleteTarget?.name}
        confirmPhraseLabel={
          deleteTarget ? `Type the group name "${deleteTarget.name}" to confirm` : undefined
        }
        isBusy={deleteBusy}
        error={deleteError}
        onConfirm={confirmDelete}
        onCancel={() => setDeleteTarget(null)}
      >
        {deleteTarget && (
          <p>
            This permanently deletes the group <strong>{deleteTarget.name}</strong> and its role
            assignments. Members are not deleted. This cannot be undone.
          </p>
        )}
      </ConfirmModal>

      {showCreate && (
        <CreateGroupModal
          onClose={() => setShowCreate(false)}
          onSaved={() => {
            setShowCreate(false);
            addToast({ variant: "success", title: "User group created" });
            reload();
          }}
        />
      )}

      {editGroup && (
        <EditGroupModal
          group={editGroup}
          onClose={() => setEditGroup(null)}
          onSaved={() => {
            setEditGroup(null);
            addToast({ variant: "success", title: "User group updated" });
            reload();
          }}
        />
      )}
    </>
  );
};

/* ── Create User Group Modal ── */

const CreateGroupModal: React.FC<{
  onClose: () => void;
  onSaved: () => void;
}> = ({ onClose, onSaved }) => {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSave = async () => {
    setSaving(true);
    setError(null);
    try {
      await createUserGroup({ name, description });
      onSaved();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to create user group");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      variant={ModalVariant.medium}
      isOpen
      onClose={onClose}
    >
      <ModalHeader title="Create User Group" />
      <ModalBody>
        <LiveAlert id="err-create-group" message={error} isInline style={{ marginBottom: 16 }} />
        <Form>
          <FormGroup label="Name" isRequired fieldId="cg-name">
            <TextInput
              id="cg-name"
              value={name}
              onChange={(_ev, v) => setName(v)}
              isRequired
              aria-invalid={error ? true : undefined}
              aria-describedby={error ? "err-create-group" : undefined}
            />
          </FormGroup>
          <FormGroup label="Description" fieldId="cg-desc">
            <TextArea
              id="cg-desc"
              value={description}
              onChange={(_ev, v) => setDescription(v)}
            />
          </FormGroup>
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          key="save"
          variant="primary"
          onClick={handleSave}
          isDisabled={saving || !name}
          isLoading={saving}
        >
          Create
        </Button>
        <Button key="cancel" variant="link" onClick={onClose}>
          Cancel
        </Button>
      </ModalFooter>
    </Modal>
  );
};

/* ── Edit User Group Modal (with Details, Members, Role Assignments tabs) ── */

const EditGroupModal: React.FC<{
  group: UserGroup;
  onClose: () => void;
  onSaved: () => void;
}> = ({ group, onClose, onSaved }) => {
  const [activeTab, setActiveTab] = useState("details");

  return (
    <Modal
      variant={ModalVariant.large}
      isOpen
      onClose={onClose}
    >
      <ModalHeader title={`Edit User Group: ${group.name}`} />
      <ModalBody>
        <Tabs
          activeKey={activeTab}
          onSelect={(_ev, k) => setActiveTab(k as string)}
        >
          <Tab eventKey="details" title={<TabTitleText>Details</TabTitleText>}>
            <div style={{ padding: "16px 0" }}>
              <DetailsTab group={group} onSaved={onSaved} />
            </div>
          </Tab>
          <Tab eventKey="members" title={<TabTitleText>Members</TabTitleText>}>
            <div style={{ padding: "16px 0" }}>
              <MembersTab groupId={group.id} readOnly={!!group.managed_by} />
            </div>
          </Tab>
          <Tab eventKey="roles" title={<TabTitleText>Role Assignments</TabTitleText>}>
            <div style={{ padding: "16px 0" }}>
              <GroupRoleAssignmentsTab groupId={group.id} />
            </div>
          </Tab>
        </Tabs>
      </ModalBody>
    </Modal>
  );
};

/* ── Details Tab ── */

const DetailsTab: React.FC<{
  group: UserGroup;
  onSaved: () => void;
}> = ({ group, onSaved }) => {
  const [name, setName] = useState(group.name);
  const [description, setDescription] = useState(group.description);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [directoryGroups, setDirectoryGroups] = useState((group.directory_groups ?? []).join("\n"));
  const managed = !!group.managed_by || !!group.shared_by;

  const handleSave = async () => {
    setSaving(true);
    setError(null);
    try {
      const before = (group.directory_groups ?? []).join("\n");
      await updateUserGroup(group.id, {
        name,
        description,
        ...(directoryGroups !== before && { directory_groups: directoryGroups.split("\n") }),
      });
      onSaved();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to update user group");
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <LiveAlert id="err-edit-group" message={error} isInline style={{ marginBottom: 16 }} />
      {group.shared_by && (
        <LiveAlert
          variant="info"
          isInline
          message="The central site manages this group and the roles it assigned. You decide on the members, and can assign further roles."
          style={{ marginBottom: 16 }}
        />
      )}
      {group.managed_by && (
        <LiveAlert
          variant="info"
          isInline
          message={`This group's name and members come from the identity provider (${group.managed_by}). Assign its roles in Role Assignments.`}
          style={{ marginBottom: 16 }}
        />
      )}
      <Form>
        <FormGroup label="Name" isRequired fieldId="eg-name">
          <TextInput
            id="eg-name"
            value={name}
            onChange={(_ev, v) => setName(v)}
            isRequired
            isDisabled={managed}
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? "err-edit-group" : undefined}
          />
        </FormGroup>
        <FormGroup label="Description" fieldId="eg-desc">
          <TextArea
            id="eg-desc"
            value={description}
            onChange={(_ev, v) => setDescription(v)}
            isDisabled={managed}
          />
        </FormGroup>
        {!group.managed_by && (
          <FormGroup label="Directory groups" fieldId="eg-directory">
            <TextArea
              id="eg-directory"
              value={directoryGroups}
              onChange={(_ev, v) => setDirectoryGroups(v)}
              isDisabled={managed}
              aria-describedby="eg-directory-help"
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem id="eg-directory-help">
                  One per line, as LDAP or the identity provider names them. Their members join this group
                  at sign-in, and others leave it, if sync_user_groups is on for the connection.
                </HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
        )}
        <Button
          variant="primary"
          onClick={handleSave}
          isDisabled={saving || !name || managed}
          isLoading={saving}
        >
          Save
        </Button>
      </Form>
    </>
  );
};

/* ── Members Tab ── */

const MembersTab: React.FC<{ groupId: string; readOnly?: boolean }> = ({ groupId, readOnly }) => {
  const [members, setMembers] = useState<UserGroupMember[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showAdd, setShowAdd] = useState(false);
  const [selectedUserId, setSelectedUserId] = useState("");
  const [addSaving, setAddSaving] = useState(false);

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    Promise.all([fetchGroupMembers(groupId), fetchUsers()])
      .then(([m, u]) => {
        setMembers(m);
        setUsers(u);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, [groupId]);

  useEffect(() => {
    reload();
  }, [reload]);

  const userName = (userId: string) => {
    const u = users.find((user) => user.id === userId);
    if (!u) return userId;
    const detail = u.email || u.full_name;
    return detail ? `${u.username} (${detail})` : u.username;
  };

  const [removeTarget, setRemoveTarget] = useState<UserGroupMember | null>(null);
  const [removeBusy, setRemoveBusy] = useState(false);

  const confirmRemove = async () => {
    if (!removeTarget) return;
    setRemoveBusy(true);
    setError(null);
    try {
      await removeGroupMember(groupId, removeTarget.id);
      setRemoveTarget(null);
      reload();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to remove member");
    } finally {
      setRemoveBusy(false);
    }
  };

  const handleAdd = async () => {
    if (!selectedUserId) return;
    setAddSaving(true);
    setError(null);
    try {
      await addGroupMember(groupId, selectedUserId);
      setShowAdd(false);
      setSelectedUserId("");
      reload();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to add member");
    } finally {
      setAddSaving(false);
    }
  };

  // Users not already in the group
  const memberUserIds = new Set(members.map((m) => m.user_id));
  const availableUsers = users.filter((u) => !memberUserIds.has(u.id));

  if (loading) return <Spinner size="lg" aria-label="Loading" />;

  return (
    <>
      <LiveAlert message={error} isInline style={{ marginBottom: 16 }} />

      {!readOnly && (
        <Flex style={{ marginBottom: 16 }}>
          <FlexItem align={{ default: "alignRight" }}>
            <Button
              variant="primary"
              icon={<PlusCircleIcon />}
              onClick={() => setShowAdd(true)}
            >
              Add Member
            </Button>
          </FlexItem>
        </Flex>
      )}

      <Table aria-label="Group members" variant="compact">
        <Thead>
          <Tr>
            <Th>User</Th>
            <Th>Added At</Th>
            {!readOnly && <Th>Actions</Th>}
          </Tr>
        </Thead>
        <Tbody>
          {members.map((m) => (
            <Tr key={m.id}>
              <Td>{userName(m.user_id)}</Td>
              <Td>{new Date(m.created_at).toLocaleDateString()}</Td>
              {!readOnly && (
                <Td>
                  <Button
                    variant="plain"
                    isDanger
                    aria-label="Remove"
                    onClick={() => setRemoveTarget(m)}
                  >
                    <TrashIcon />
                  </Button>
                </Td>
              )}
            </Tr>
          ))}
          {members.length === 0 && (
            <Tr>
              <Td colSpan={readOnly ? 2 : 3}>No members in this group.</Td>
            </Tr>
          )}
        </Tbody>
      </Table>

      {showAdd && (
        <Modal
          variant={ModalVariant.small}
          isOpen
          onClose={() => setShowAdd(false)}
        >
          <ModalHeader title="Add Member" />
          <ModalBody>
            <Form>
              <FormGroup label="User" isRequired fieldId="am-user">
                <select
                  id="am-user"
                  className="pf-v6-c-form-control"
                  value={selectedUserId}
                  onChange={(e) => setSelectedUserId(e.target.value)}
                >
                  <option value="">Select a user...</option>
                  {availableUsers.map((u) => {
                    const detail = u.email || u.full_name;
                    return (
                      <option key={u.id} value={u.id}>
                        {detail ? `${u.username} (${detail})` : u.username}
                      </option>
                    );
                  })}
                </select>
              </FormGroup>
            </Form>
          </ModalBody>
          <ModalFooter>
            <Button
              key="add"
              variant="primary"
              onClick={handleAdd}
              isDisabled={addSaving || !selectedUserId}
              isLoading={addSaving}
            >
              Add
            </Button>
            <Button key="cancel" variant="link" onClick={() => setShowAdd(false)}>
              Cancel
            </Button>
          </ModalFooter>
        </Modal>
      )}

      <ConfirmModal
        isOpen={removeTarget !== null}
        title="Remove member?"
        confirmLabel="Remove"
        isDanger
        isBusy={removeBusy}
        onConfirm={confirmRemove}
        onCancel={() => setRemoveTarget(null)}
      >
        {removeTarget && (
          <>
            Remove <strong>{userName(removeTarget.user_id)}</strong> from this group?
            They will lose any access granted through it.
          </>
        )}
      </ConfirmModal>
    </>
  );
};

/* ── Group Role Assignments Tab ── */

const GroupRoleAssignmentsTab: React.FC<{ groupId: string }> = ({ groupId }) => {
  const [bindings, setBindings] = useState<UserGroupRoleBinding[]>([]);
  const [roles, setRoles] = useState<Role[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showAdd, setShowAdd] = useState(false);

  const [newRoleId, setNewRoleId] = useState("");
  const [newScope, setNewScope] = useState<RoleScopeValue>(GLOBAL_SCOPE);
  const [addSaving, setAddSaving] = useState(false);
  const nodeGroups = useScopeNodeGroups();
  const scopesEnabled = hasFeature(FEATURE_NODE_GROUP_SCOPED_RBAC);

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    Promise.all([fetchGroupRoleBindings(groupId), fetchRoles()])
      .then(([b, r]) => {
        setBindings(b);
        setRoles(r);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, [groupId]);

  useEffect(() => {
    reload();
  }, [reload]);

  const roleName = (roleId: string) => {
    const r = roles.find((role) => role.id === roleId);
    return r ? r.name : roleId;
  };

  const [removeTarget, setRemoveTarget] = useState<UserGroupRoleBinding | null>(null);
  const [removeBusy, setRemoveBusy] = useState(false);

  const confirmRemove = async () => {
    if (!removeTarget) return;
    setRemoveBusy(true);
    setError(null);
    try {
      await removeGroupRoleBinding(groupId, removeTarget.id);
      setRemoveTarget(null);
      reload();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to remove binding");
    } finally {
      setRemoveBusy(false);
    }
  };

  const handleAdd = async () => {
    if (!newRoleId) return;
    setAddSaving(true);
    setError(null);
    try {
      await addGroupRoleBinding(groupId, newRoleId, roleScopeRequest(newScope));
      setShowAdd(false);
      setNewRoleId("");
      setNewScope(GLOBAL_SCOPE);
      reload();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to add role binding");
    } finally {
      setAddSaving(false);
    }
  };

  if (loading) return <Spinner size="lg" aria-label="Loading" />;

  return (
    <>
      <LiveAlert message={error} isInline style={{ marginBottom: 16 }} />

      <Flex style={{ marginBottom: 16 }}>
        <FlexItem align={{ default: "alignRight" }}>
          <Button
            variant="primary"
            icon={<PlusCircleIcon />}
            onClick={() => setShowAdd(true)}
          >
            Add Role
          </Button>
        </FlexItem>
      </Flex>

      <Table aria-label="Group role assignments" variant="compact">
        <Thead>
          <Tr>
            <Th>Role</Th>
            {showRoleScopes(scopesEnabled, bindings) && <Th>Scope</Th>}
            <Th>Actions</Th>
          </Tr>
        </Thead>
        <Tbody>
          {bindings.map((b) => (
            <Tr key={b.id}>
              <Td>
                {roleName(b.role_id)} {b.managed_by && <CentralLabel />}
              </Td>
              {showRoleScopes(scopesEnabled, bindings) && (
                <Td>{roleScopeLabel(b.scope_type, b.scope_id, nodeGroups, scopesEnabled)}</Td>
              )}
              <Td>
                <Button
                  variant="plain"
                  isDanger
                  aria-label="Remove"
                  onClick={() => setRemoveTarget(b)}
                  {...blockedButton(b.managed_by)}
                >
                  <TrashIcon />
                </Button>
              </Td>
            </Tr>
          ))}
          {bindings.length === 0 && (
            <Tr>
              <Td colSpan={showRoleScopes(scopesEnabled, bindings) ? 3 : 2}>No role assignments.</Td>
            </Tr>
          )}
        </Tbody>
      </Table>

      {showAdd && (
        <Modal
          variant={ModalVariant.small}
          isOpen
          onClose={() => setShowAdd(false)}
        >
          <ModalHeader title="Add Role Assignment" />
          <ModalBody>
            <Form>
              <FormGroup label="Role" isRequired fieldId="gr-role">
                <select
                  id="gr-role"
                  className="pf-v6-c-form-control"
                  value={newRoleId}
                  onChange={(e) => setNewRoleId(e.target.value)}
                >
                  <option value="">Select a role...</option>
                  {roles.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.name}
                    </option>
                  ))}
                </select>
              </FormGroup>
              {scopesEnabled && (
                <RoleScopeFields
                  idPrefix="gr"
                  value={newScope}
                  onChange={setNewScope}
                  nodeGroups={nodeGroups}
                />
              )}
            </Form>
          </ModalBody>
          <ModalFooter>
            <Button
              key="add"
              variant="primary"
              onClick={handleAdd}
              isDisabled={addSaving || !newRoleId || !isRoleScopeComplete(newScope)}
              isLoading={addSaving}
            >
              Add
            </Button>
            <Button key="cancel" variant="link" onClick={() => setShowAdd(false)}>
              Cancel
            </Button>
          </ModalFooter>
        </Modal>
      )}

      <ConfirmModal
        isOpen={removeTarget !== null}
        title="Remove role assignment?"
        confirmLabel="Remove"
        isDanger
        isBusy={removeBusy}
        onConfirm={confirmRemove}
        onCancel={() => setRemoveTarget(null)}
      >
        {removeTarget && (
          <>
            Remove the <strong>{roleName(removeTarget.role_id)}</strong> role
            ({removeTarget.scope_type} scope) from this group? Members will lose the
            access it grants.
          </>
        )}
      </ConfirmModal>
    </>
  );
};
