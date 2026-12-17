// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React, { useState, useEffect, useRef } from "react";
import {
  Modal,
  ModalHeader,
  ModalBody,
  ModalFooter,
  ModalVariant,
  PageSection,
  Button,
  Tabs,
  Tab,
  TabTitleText,
  Form,
  FormGroup,
  TextInput,
  TextArea,
  FormSelect,
  FormSelectOption,
  DescriptionList,
  DescriptionListGroup,
  DescriptionListTerm,
  DescriptionListDescription,
  Alert,
  Label,
  Title,
  Flex,
  FlexItem,
  Card,
  CardBody,
  CardTitle,
} from "@patternfly/react-core";
import { Table, Thead, Tbody, Tr, Th, Td } from "@patternfly/react-table";

import type { Policy, UpdatePolicyRequest } from "../../apiClient/policiesApi";
import {
  updatePolicy,
  setPolicyState,
  deletePolicy,
  fetchPolicyRevision,
  savePolicyRevision,
  discardPolicyRevision,
  publishPolicyRevision,
} from "../../apiClient/policiesApi";
import { ConfirmModal } from "../../components/ConfirmModal";
import ArrowLeftIcon from "@patternfly/react-icons/dist/esm/icons/arrow-left-icon";
import { useUnsavedChangesGuard } from "../../components/UnsavedChangesGuard";
import { useToast } from "../../components/ToastHost";
import { LiveAlert } from "../../components/LiveAlert";
import { CentralLabel, MANAGED_CENTRALLY } from "../../components/CentralLabel";
import { useBindingConflictGuard } from "../../components/BindingConflictGuard";
import { enabledBindingChecks } from "../../apiClient/bindingsApi";
import { PolicyTypeIcon } from "../../components/PolicyTypeIcon";
import {
  POLICY_TYPE_LIST,
  defaultContentForType,
  policyTypeLabel,
  validatePolicyContent,
} from "../../policyTypes/registry";
import { PolicyContentEditor } from "./editors/PolicyContentEditor";
import { NetworkPolicyStatus } from "./NetworkPolicyStatus";
import { KIND_WIREGUARD, parseNetworkContent } from "./networkModel";
import { hasPermission } from "../../apiClient/permissions";
import { normalizePolicyContent } from "./editors/policyContentJson";
import { buildSettingsRows, diffSettingsRows } from "./policySummary";

/* ── Props ── */

interface PolicyEditorProps {
  onClose: () => void;
  onSaved: () => void;
  onDeleted?: () => void;
  /** Label of the back link above the title; names the page onClose returns to. */
  backLabel?: string;
  policy: Policy;
}

/* ── Component ── */

/**
 * The policy edit page: lifecycle bar, Overview / Details / Configuration tabs
 * and the save/delete footer. The per-type configuration UI itself lives
 * behind `PolicyContentEditor`; this component only owns the policy envelope
 * (name, description, type, state) and the content string. Creation is the
 * wizard at `/policies/new` (`wizard/PolicyCreateWizard`).
 */
export const PolicyEditor: React.FC<PolicyEditorProps> = ({
  onClose,
  onSaved,
  onDeleted,
  backLabel = "Back to policies",
  policy,
}) => {
  // Form state, seeded from the loaded policy so child editors see the real
  // content on their first render (they initialise their selection from it).
  const [name, setName] = useState(policy.name);
  const [description, setDescription] = useState(policy.description);
  const [policyType, setPolicyType] = useState(policy.type);
  const [status, setStatus] = useState(policy.state);
  const [contentRaw, setContentRaw] = useState(policy.content || "{}");
  const [activeTab, setActiveTab] = useState(0);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { guard, conflictModal } = useBindingConflictGuard();
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);
  // Track whether the policy was modified in this session (state transition or save)
  const [dirty, setDirty] = useState(false);

  // Baseline of the last-persisted form values, captured on open, on type change,
  // and after a save. Comparing the live form against it detects unsaved edits so
  // we can warn before discarding them (leaving the page by any route) and
  // block lifecycle transitions that would otherwise silently drop them.
  const baselineRef = useRef({
    name: policy.name,
    description: policy.description,
    policyType: policy.type,
    content: normalizePolicyContent(policy.content || "{}"),
  });
  // Pending policy-type switch awaiting confirmation (it would clear configured content).
  const [pendingTypeChange, setPendingTypeChange] = useState<string | null>(null);
  // Whether the content editor currently holds something that cannot be saved
  // (e.g. a JSON field mid-edit). Reported by the editor; `setState` is stable,
  // so it can be passed straight down as the callback.
  const [contentValid, setContentValid] = useState(true);

  // Derived: whether policy fields are editable (DRAFT state only)
  const isEditable = status === "draft";

  // A released policy is changed through a pending revision: an edited copy
  // of its description and configuration that nodes do not get until it is
  // published. `released` is what nodes have now; `hasRevision` says a saved
  // revision exists on the server; `editingRevision` opens the form for one.
  const { addToast } = useToast();
  const [released, setReleased] = useState({ description: policy.description, content: policy.content || "{}" });
  const [hasRevision, setHasRevision] = useState(false);
  const [editingRevision, setEditingRevision] = useState(false);
  const [showDiscardRevision, setShowDiscardRevision] = useState(false);
  // The server asks for a second person and this user saved the revision last.
  const [needsSecondPerson, setNeedsSecondPerson] = useState(false);
  const isRevisionMode = status === "released" && editingRevision;
  // Description and configuration can be changed in a draft and in a revision;
  // name and type only in a draft.
  const canEditContent = isEditable || isRevisionMode;
  // A policy of the central site is only shown here.
  const isManaged = !!policy.managed_by;
  const canEditPolicy = hasPermission("policy:edit") && !isManaged;

  // Derived: does the live form differ from the last-persisted baseline?
  const hasUnsavedChanges =
    name !== baselineRef.current.name ||
    description !== baselineRef.current.description ||
    policyType !== baselineRef.current.policyType ||
    normalizePolicyContent(contentRaw) !== baselineRef.current.content;

  // Any way of leaving the page with unsaved edits asks first: the Cancel
  // button, the sidebar, a link, browser back, closing the tab.
  const { guardModal, allowLeave } = useUnsavedChangesGuard(hasUnsavedChanges, {
    body: "You have unsaved changes to this policy. If you leave now, those changes will be lost.",
  });

  // Initialize the form from the target policy. The editor is mounted fresh by
  // its route for each edit, so this runs on mount (and if `policy` changes
  // underneath it).
  useEffect(() => {
    setName(policy.name);
    setDescription(policy.description);
    setPolicyType(policy.type);
    setStatus(policy.state);
    setContentRaw(policy.content || "{}");
    setActiveTab(0);
    setError(null);
    setShowDeleteConfirm(false);
    setDirty(false);
    setPendingTypeChange(null);
    setContentValid(true);
    // Capture the persisted baseline these setters just established so
    // hasUnsavedChanges reads false until the user actually edits something.
    baselineRef.current = {
      name: policy.name,
      description: policy.description,
      policyType: policy.type,
      content: normalizePolicyContent(policy.content || "{}"),
    };
    setReleased({ description: policy.description, content: policy.content || "{}" });
    setHasRevision(false);
    setEditingRevision(false);
    setShowDiscardRevision(false);
    setNeedsSecondPerson(false);

    // Continue a pending revision where it was left.
    if (policy.state !== "released" || !policy.revision_updated_at) return;
    let cancelled = false;
    fetchPolicyRevision(policy.id)
      .then((rev) => {
        if (cancelled) return;
        setDescription(rev.description);
        setContentRaw(rev.content || "{}");
        baselineRef.current = {
          ...baselineRef.current,
          description: rev.description,
          content: normalizePolicyContent(rev.content || "{}"),
        };
        setHasRevision(true);
        setEditingRevision(true);
        setNeedsSecondPerson(rev.needs_second_person === true);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load the pending revision");
      });
    return () => {
      cancelled = true;
    };
  }, [policy]);

  // Whether the content holds anything beyond the type's empty default — the
  // thing a type switch would throw away.
  const contentHasEdits = normalizePolicyContent(contentRaw) !== normalizePolicyContent(defaultContentForType(policyType));

  // When policy type changes, reset content for the target type.
  const applyTypeChange = (newType: string) => {
    setPolicyType(newType);
    setContentValid(true);
    setContentRaw(defaultContentForType(newType));
    // Content is intentionally reset for the new type, so move the content/type
    // baseline with it — switching type shouldn't count as unsaved work. Any
    // name/description the user already entered stays in the baseline comparison.
    baselineRef.current = {
      ...baselineRef.current,
      policyType: newType,
      content: normalizePolicyContent(defaultContentForType(newType)),
    };
  };

  // Type-change entry point: switching type clears the configured content for
  // the current type, so confirm first when there is configured content to lose.
  const handleTypeChange = (newType: string) => {
    if (newType === policyType) return;
    if (contentHasEdits) {
      setPendingTypeChange(newType);
      return;
    }
    applyTypeChange(newType);
  };

  /* ── Save handler ── */
  const handleSave = async () => {
    setError(null);
    if (!contentValid) {
      setError("Fix the invalid JSON value before saving.");
      return;
    }
    const validationMessage = validatePolicyContent(policyType, contentRaw);
    if (validationMessage) {
      setError(validationMessage);
      return;
    }
    setSaving(true);

    try {
      if (isRevisionMode) {
        // Stay on the page: the next step is to publish the revision.
        const rev = await savePolicyRevision(policy.id, { description, content: contentRaw });
        setDescription(rev.description);
        setContentRaw(rev.content || "{}");
        baselineRef.current = {
          ...baselineRef.current,
          description: rev.description,
          content: normalizePolicyContent(rev.content || "{}"),
        };
        setHasRevision(true);
        setNeedsSecondPerson(rev.needs_second_person === true);
        setDirty(true);
        addToast({
          variant: "success",
          title: "Revision saved",
          detail: "Nodes keep the released version until you publish the revision",
        });
        return;
      }
      const req: UpdatePolicyRequest = { name, description, type: policyType, content: contentRaw };
      await updatePolicy(policy.id, req);

      setDirty(false);
      // The just-saved values are now the persisted baseline.
      baselineRef.current = { name, description, policyType, content: normalizePolicyContent(contentRaw) };
      onSaved();
      allowLeave();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save policy");
    } finally {
      setSaving(false);
    }
  };

  /* ── State transition handler ── */
  const handleStateTransition = async (newState: string) => {
    if (newState === "released") {
      // A release can put this policy's enabled bindings in conflict with
      // another policy of the same priority: warn first.
      setSaving(true);
      await guard(() => enabledBindingChecks([policy.id]), "Release anyway", () => applyStateTransition(newState));
      setSaving(false);
      return;
    }
    await applyStateTransition(newState);
  };

  const applyStateTransition = async (newState: string) => {
    try {
      setSaving(true);
      setError(null);
      const updated = await setPolicyState(policy.id, { state: newState });
      setStatus(updated.state);
      setDirty(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to change policy state");
    } finally {
      setSaving(false);
    }
  };

  /* ── Revision handlers ── */
  // Put the form back to what nodes have now.
  const showReleased = (next: { description: string; content: string }) => {
    setReleased(next);
    setDescription(next.description);
    setContentRaw(next.content);
    baselineRef.current = {
      ...baselineRef.current,
      description: next.description,
      content: normalizePolicyContent(next.content),
    };
    setHasRevision(false);
    setEditingRevision(false);
    setNeedsSecondPerson(false);
    setContentValid(true);
  };

  // Publishing can put the policy's enabled bindings in conflict with another
  // policy of the same priority, like a release: warn first.
  const handlePublishRevision = async () => {
    setSaving(true);
    await guard(
      async () => (await enabledBindingChecks([policy.id])).map((c) => ({ ...c, revision: true })),
      "Publish anyway",
      applyPublishRevision,
    );
    setSaving(false);
  };

  const applyPublishRevision = async () => {
    try {
      setSaving(true);
      setError(null);
      const updated = await publishPolicyRevision(policy.id);
      showReleased({ description: updated.description, content: updated.content || "{}" });
      setDirty(true);
      addToast({ variant: "success", title: "Revision published", detail: "Nodes get the new version now" });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to publish the revision");
    } finally {
      setSaving(false);
    }
  };

  const handleDiscardRevision = async () => {
    try {
      setSaving(true);
      setError(null);
      if (hasRevision) {
        await discardPolicyRevision(policy.id);
        setDirty(true);
      }
      showReleased(released);
      setShowDiscardRevision(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to discard the revision");
      setShowDiscardRevision(false);
    } finally {
      setSaving(false);
    }
  };

  /* ── Delete handler ── */
  const handleDelete = async () => {
    try {
      setSaving(true);
      setError(null);
      await deletePolicy(policy.id);
      setShowDeleteConfirm(false);
      allowLeave();
      if (onDeleted) onDeleted();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete policy");
      setShowDeleteConfirm(false);
    } finally {
      setSaving(false);
    }
  };

  /* ── Close handler ── */
  // Cancel: refresh the parent list if a state transition happened, then
  // leave. With unsaved edits the navigation is held by the guard above.
  const handleClose = () => {
    if (dirty) onSaved();
    onClose();
  };

  /* ── Overview summary tab (read-only, edit mode only) ── */
  const renderOverviewSummaryTab = () => {
    const rows = buildSettingsRows(policyType, contentRaw);
    const hasLockedColumn = rows.some((r) => r.locked !== null);

    // In a revision: what publishing would change on the nodes.
    const changes = isRevisionMode ? diffSettingsRows(policyType, released.content, contentRaw) : [];
    const descriptionChanged = isRevisionMode && description !== released.description;

    return (
      <div style={{ padding: "1rem 0" }}>
        {isRevisionMode && (
          <div style={{ marginBottom: "1.5rem" }}>
            <Title headingLevel="h3" size="lg" style={{ marginBottom: "0.5rem" }}>Changes in this revision</Title>
            {changes.length === 0 && !descriptionChanged ? (
              <p className="bor-text-secondary">
                {normalizePolicyContent(contentRaw) === normalizePolicyContent(released.content)
                  ? "No changes yet. The revision is the same as the released version."
                  : "The configuration differs from the released version in details that this summary does not list."}
              </p>
            ) : (
              <Table aria-label="Changes in this revision" variant="compact">
                <Thead>
                  <Tr>
                    <Th>Setting</Th>
                    <Th>Released</Th>
                    <Th>This revision</Th>
                  </Tr>
                </Thead>
                <Tbody>
                  {descriptionChanged && (
                    <Tr>
                      <Td dataLabel="Setting">Description</Td>
                      <Td dataLabel="Released">{released.description || "-"}</Td>
                      <Td dataLabel="This revision">{description || "-"}</Td>
                    </Tr>
                  )}
                  {changes.map((c) => (
                    <Tr key={c.setting}>
                      <Td dataLabel="Setting">{c.setting}</Td>
                      <Td dataLabel="Released">{c.before}</Td>
                      <Td dataLabel="This revision">{c.after}</Td>
                    </Tr>
                  ))}
                </Tbody>
              </Table>
            )}
          </div>
        )}
        <Title headingLevel="h3" size="lg" style={{ marginBottom: "1rem" }}>Policy Settings</Title>
        {rows.length > 0 ? (
          <Table aria-label="Policy settings summary" variant="compact">
            <Thead>
              <Tr>
                <Th>Setting</Th>
                <Th>Value</Th>
                {hasLockedColumn && <Th>Locked</Th>}
              </Tr>
            </Thead>
            <Tbody>
              {rows.map((row) => (
                <Tr key={row.setting}>
                  <Td dataLabel="Setting">{row.setting}</Td>
                  <Td dataLabel="Value">{row.value}</Td>
                  {hasLockedColumn && (
                    <Td dataLabel="Locked">
                      {row.locked !== null ? (
                        <Label color={row.locked === "Yes" ? "orange" : "grey"} isCompact>
                          {row.locked}
                        </Label>
                      ) : (
                        "—"
                      )}
                    </Td>
                  )}
                </Tr>
              ))}
            </Tbody>
          </Table>
        ) : (
          <Alert variant="info" isInline title="No settings configured">
            This policy does not have any settings configured yet.
          </Alert>
        )}

        {description && (
          <Card isPlain isCompact style={{ marginTop: "1.5rem" }}>
            <CardTitle>Description</CardTitle>
            <CardBody>{description}</CardBody>
          </Card>
        )}
      </div>
    );
  };

  /* ── Details tab ── */
  const renderDetailsTab = () => (
    <div style={{ padding: "1rem 0" }}>
      <Form>
        <FormGroup label="Name" isRequired fieldId="policy-name">
          <TextInput
            id="policy-name"
            value={name}
            onChange={(_ev, val) => setName(val)}
            placeholder="Enter policy name"
            isRequired
            isDisabled={!isEditable}
          />
        </FormGroup>
        <FormGroup label="Description" fieldId="policy-description">
          <TextArea
            id="policy-description"
            value={description}
            onChange={(_ev, val) => setDescription(val)}
            rows={3}
            placeholder="Describe this policy"
            isDisabled={!canEditContent}
          />
        </FormGroup>
        <FormGroup label="Type" isRequired fieldId="policy-type">
          <Flex alignItems={{ default: "alignItemsCenter" }} spaceItems={{ default: "spaceItemsSm" }} flexWrap={{ default: "nowrap" }}>
            <FlexItem style={{ color: "var(--pf-t--global--icon--color--regular)" }}>
              <PolicyTypeIcon type={policyType} size="md" />
            </FlexItem>
            <FlexItem grow={{ default: "grow" }}>
              <FormSelect
                id="policy-type"
                value={policyType}
                onChange={(_ev, val) => handleTypeChange(val)}
                isDisabled={!isEditable}
              >
                {POLICY_TYPE_LIST.map((t) => (
                  <FormSelectOption
                    key={t.id}
                    value={t.id}
                    label={t.technicalName ? `${t.label} (${t.technicalName})` : t.label}
                  />
                ))}
                {!POLICY_TYPE_LIST.some((t) => t.id === policyType) && (
                  <FormSelectOption key={policyType} value={policyType} label={policyTypeLabel(policyType)} />
                )}
              </FormSelect>
            </FlexItem>
          </Flex>
        </FormGroup>
        <FormGroup label="State" fieldId="policy-status">
          {/* Lifecycle buttons live in the status bar above the tabs. */}
          <Label color={status === "released" ? "green" : status === "archived" ? "red" : "blue"}>
            {status.charAt(0).toUpperCase() + status.slice(1)}
          </Label>
        </FormGroup>

        <DescriptionList isHorizontal style={{ marginTop: "1rem" }}>
            <DescriptionListGroup>
              <DescriptionListTerm>Version</DescriptionListTerm>
              <DescriptionListDescription>v{policy.version} (auto-incremented on save)</DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>Created by</DescriptionListTerm>
              <DescriptionListDescription>{policy.created_by || "—"}</DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>Last modified</DescriptionListTerm>
              <DescriptionListDescription>{new Date(policy.updated_at).toLocaleString()}</DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>Created at</DescriptionListTerm>
              <DescriptionListDescription>{new Date(policy.created_at).toLocaleString()}</DescriptionListDescription>
            </DescriptionListGroup>
          </DescriptionList>
      </Form>
    </div>
  );

  /* ── Configuration tab ── */
  const wireguardNames =
    policyType === "Network"
      ? (parseNetworkContent(policy.content || "{}").connections ?? []).filter((c) => c.kind === KIND_WIREGUARD && !!c.name).map((c) => c.name ?? "")
      : [];
  const renderConfigurationTab = () => (
    <>
    {policyType === "Network" && <NetworkPolicyStatus policyId={policy.id} policyName={policy.name} canEdit={hasPermission("policy:edit")} wireguardNames={wireguardNames} />}
    <PolicyContentEditor
      key={policy.id}
      type={policyType}
      contentRaw={contentRaw}
      onChange={setContentRaw}
      isDisabled={!canEditContent}
      onValidityChange={setContentValid}
      policyName={policy.name}
    />
    </>
  );

  const editorTitle = `Edit Policy: ${policy.name}`;
  const canRelease = validatePolicyContent(policyType, contentRaw) === null;

  const editorBody = (
    <>
      <LiveAlert message={error} variant="danger" isInline style={{ marginBottom: "1rem" }} />

      {/* Lifecycle actions - visible on every tab (the state itself sits next to the title) */}
      <Flex
          alignItems={{ default: "alignItemsCenter" }}
          spaceItems={{ default: "spaceItemsSm" }}
          style={{ marginBottom: "1rem" }}
        >
          {status === "draft" && (
            <FlexItem>
              <Button
                variant="primary"
                size="sm"
                onClick={() => handleStateTransition("released")}
                isLoading={saving}
                isDisabled={saving || !name.trim() || !policyType || !canRelease || hasUnsavedChanges}
              >
                Release
              </Button>
            </FlexItem>
          )}
          {status === "released" && !isRevisionMode && canEditPolicy && (
            <FlexItem>
              <Button variant="primary" size="sm" onClick={() => setEditingRevision(true)} isDisabled={saving}>
                Edit
              </Button>
            </FlexItem>
          )}
          {isRevisionMode && (
            <>
              <FlexItem>
                <Button
                  variant="primary"
                  size="sm"
                  onClick={handlePublishRevision}
                  isLoading={saving}
                  isDisabled={saving || !hasRevision || hasUnsavedChanges || !canRelease || needsSecondPerson}
                >
                  Publish revision
                </Button>
              </FlexItem>
              <FlexItem>
                <Button variant="secondary" size="sm" onClick={() => setShowDiscardRevision(true)} isDisabled={saving}>
                  Discard revision
                </Button>
              </FlexItem>
            </>
          )}
          {status === "released" && !isRevisionMode && !isManaged && (
            <>
              <FlexItem>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => handleStateTransition("draft")}
                  isLoading={saving}
                  isDisabled={saving || hasUnsavedChanges}
                >
                  Unpublish
                </Button>
              </FlexItem>
              <FlexItem>
                <Button
                  variant="warning"
                  size="sm"
                  onClick={() => handleStateTransition("archived")}
                  isLoading={saving}
                  isDisabled={saving || hasUnsavedChanges}
                >
                  Archive
                </Button>
              </FlexItem>
            </>
          )}
          {status === "archived" && (
            <FlexItem>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => handleStateTransition("draft")}
                isLoading={saving}
                isDisabled={saving || hasUnsavedChanges}
              >
                Restore to draft
              </Button>
            </FlexItem>
          )}
          {isRevisionMode && needsSecondPerson && !hasUnsavedChanges && (
            <FlexItem>
              <span className="bor-text-secondary">
                You saved this revision last. Someone else has to publish it.
              </span>
            </FlexItem>
          )}
          {hasUnsavedChanges && (
            <FlexItem>
              <span className="bor-text-secondary">
                {isRevisionMode
                  ? "Unsaved changes - save the revision to publish it."
                  : "Unsaved changes - save to enable lifecycle actions."}
              </span>
            </FlexItem>
          )}
        </Flex>

      <Tabs
        activeKey={activeTab}
        onSelect={(_ev, key) => setActiveTab(key as number)}
        aria-label="Policy details tabs"
      >
        <Tab eventKey={0} title={<TabTitleText>Overview</TabTitleText>}>
          {renderOverviewSummaryTab()}
        </Tab>
        <Tab eventKey={1} title={<TabTitleText>Details</TabTitleText>}>
          {renderDetailsTab()}
        </Tab>
        <Tab eventKey={2} title={<TabTitleText>Configuration</TabTitleText>}>
          {isRevisionMode ? (
            <>
              <Alert
                variant="info"
                isInline
                title="You are editing a revision. Nodes keep the released version until you publish it."
                style={{ margin: "1rem 0" }}
              />
              {renderConfigurationTab()}
            </>
          ) : !isEditable ? (
            // Released/archived policies are read-only: show the configuration
            // but disable every form control via a disabled fieldset. Tree
            // navigation still works so the configured settings can be browsed;
            // nothing can be edited or saved.
            <>
              <Alert
                variant="info"
                isInline
                title={
                  isManaged
                    ? MANAGED_CENTRALLY
                    : status === "released"
                    ? "This policy is released and its configuration is read-only. Select Edit to prepare a revision; nodes keep this version until you publish it."
                    : `This policy is ${status} and its configuration is read-only. Move it back to draft to make changes.`
                }
                style={{ margin: "1rem 0" }}
              />
              <fieldset disabled style={{ border: "none", margin: 0, padding: 0, minWidth: 0, minInlineSize: "auto" }}>
                {renderConfigurationTab()}
              </fieldset>
            </>
          ) : (
            renderConfigurationTab()
          )}
        </Tab>
      </Tabs>
    </>
  );

  const editorFooter = (
    <>
      {canEditContent && (
        <Button
          key="save"
          variant="primary"
          onClick={handleSave}
          isLoading={saving}
          isDisabled={saving || !name.trim() || !contentValid || (isRevisionMode && !hasUnsavedChanges)}
        >
          {isRevisionMode ? "Save revision" : "Save Changes"}
        </Button>
      )}
      {!isManaged && (
        <Button key="delete" variant="danger" onClick={() => setShowDeleteConfirm(true)} isDisabled={saving}>
          Delete
        </Button>
      )}
      <Button key="cancel" variant="link" onClick={handleClose}>
        Cancel
      </Button>
      <ConfirmModal
        isOpen={showDiscardRevision}
        title="Discard the revision?"
        confirmLabel="Discard revision"
        isDanger
        isBusy={saving}
        onConfirm={() => void handleDiscardRevision()}
        onCancel={() => setShowDiscardRevision(false)}
      >
        <p>
          The changes in this revision are lost. The released policy and the nodes that have it are
          not affected.
        </p>
      </ConfirmModal>
    </>
  );

  return (
    <>
      <PageSection isFilled style={{ display: "flex", flexDirection: "column", padding: "1.5rem 2rem" }}>
        {/* The Shell's PageHeader already renders the page <h1>; this is the section heading. */}
        <div>
          <Button
            variant="link"
            isInline
            icon={<ArrowLeftIcon />}
            onClick={handleClose}
            style={{ marginBottom: "0.75rem" }}
          >
            {backLabel}
          </Button>
        </div>
        <Flex
          alignItems={{ default: "alignItemsCenter" }}
          spaceItems={{ default: "spaceItemsSm" }}
          style={{ marginBottom: "1rem" }}
        >
          <FlexItem>
            <Title headingLevel="h2" size="2xl">
              {editorTitle}
            </Title>
          </FlexItem>
          <FlexItem>
            <Label color={status === "released" ? "green" : status === "archived" ? "red" : "blue"}>
              {status.charAt(0).toUpperCase() + status.slice(1)}
            </Label>
          </FlexItem>
          {isManaged && (
            <FlexItem>
              <CentralLabel />
            </FlexItem>
          )}
          {status === "released" && hasRevision && (
            <FlexItem>
              <Label color="orange">Revision pending</Label>
            </FlexItem>
          )}
        </Flex>
        <div style={{ flex: 1, minHeight: 0, overflowY: "auto" }}>{editorBody}</div>
        <div
          style={{
            display: "flex",
            gap: "0.5rem",
            marginTop: "1.5rem",
            paddingTop: "1rem",
            borderTop: "1px solid var(--pf-t--global--border--color--default)",
          }}
        >
          {editorFooter}
        </div>
      </PageSection>

      {/* Leaving (Cancel, sidebar, browser back) with unsaved edits */}
      {guardModal}

      {/* Confirm a policy-type switch that would clear configured content */}
      <Modal variant={ModalVariant.small} isOpen={pendingTypeChange !== null} onClose={() => setPendingTypeChange(null)}>
        <ModalHeader title="Change policy type?" titleIconVariant="warning" />
        <ModalBody>
          Switching to <strong>{pendingTypeChange ? policyTypeLabel(pendingTypeChange) : ""}</strong> will clear the
          settings you&rsquo;ve configured for <strong>{policyTypeLabel(policyType)}</strong>. This can&rsquo;t be undone.
        </ModalBody>
        <ModalFooter>
          <Button
            key="change-type"
            variant="danger"
            onClick={() => {
              if (pendingTypeChange) applyTypeChange(pendingTypeChange);
              setPendingTypeChange(null);
            }}
          >
            Change type and clear settings
          </Button>
          <Button key="keep-type" variant="link" onClick={() => setPendingTypeChange(null)}>
            Cancel
          </Button>
        </ModalFooter>
      </Modal>

      {/* Delete confirmation dialog */}
      <Modal variant={ModalVariant.small} isOpen={showDeleteConfirm} onClose={() => setShowDeleteConfirm(false)}>
        <ModalHeader title="Delete Policy" />
        <ModalBody>
          Are you sure you want to delete the policy <strong>{name}</strong>? This action cannot be undone. All
          associated bindings will also be removed.
        </ModalBody>
        <ModalFooter>
          <Button key="confirm-delete" variant="danger" onClick={handleDelete} isLoading={saving} isDisabled={saving}>
            Delete
          </Button>
          <Button key="cancel-delete" variant="link" onClick={() => setShowDeleteConfirm(false)}>
            Cancel
          </Button>
        </ModalFooter>
      </Modal>

      {conflictModal}
    </>
  );
};
