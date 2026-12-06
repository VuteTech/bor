// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React, { useEffect, useState } from "react";
import { Card, CardBody, CardTitle, Grid, GridItem } from "@patternfly/react-core";
import CheckCircleIcon from "@patternfly/react-icons/dist/esm/icons/check-circle-icon";
import InfoCircleIcon from "@patternfly/react-icons/dist/esm/icons/info-circle-icon";
import ExclamationTriangleIcon from "@patternfly/react-icons/dist/esm/icons/exclamation-triangle-icon";
import QuestionCircleIcon from "@patternfly/react-icons/dist/esm/icons/question-circle-icon";

import {
  fetchCryptoReadiness,
  CryptoReadinessSummary,
  CRYPTO_READINESS_LABELS,
} from "../../apiClient/nodesApi";
import { hasPermission } from "../../apiClient/permissions";
import { StatCard } from "../../components/StatCard";

/**
 * Quantum readiness of the agents' connections to the server: how many
 * nodes negotiated a post-quantum key exchange on the policy port and how
 * many hold an ML-DSA certificate. Shown once any node has reported.
 */
export const QuantumReadinessSection: React.FC = () => {
  const enabled = hasPermission("node:view");
  const [summary, setSummary] = useState<CryptoReadinessSummary | null>(null);

  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    fetchCryptoReadiness()
      .then((s) => !cancelled && setSummary(s))
      .catch(() => !cancelled && setSummary(null));
    return () => {
      cancelled = true;
    };
  }, [enabled]);

  if (!enabled || summary === null) return null;
  const r = summary.readiness;
  const reported = (r.post_quantum ?? 0) + (r.pq_key_exchange ?? 0) + (r.classical ?? 0);
  if (reported === 0) return null;
  const groups = Object.entries(summary.groups)
    .filter(([g]) => g !== "")
    .sort((a, b) => b[1] - a[1])
    .map(([g, n]) => `${g}: ${n}`)
    .join(", ");

  return (
    <Card isCompact style={{ margin: "1rem 0 1.5rem" }}>
      <CardTitle>Quantum readiness of agent connections</CardTitle>
      <CardBody>
        <Grid hasGutter>
          <GridItem span={3}>
            <StatCard
              title={CRYPTO_READINESS_LABELS.post_quantum}
              value={r.post_quantum ?? 0}
              icon={<CheckCircleIcon />}
              color="green"
            />
          </GridItem>
          <GridItem span={3}>
            <StatCard
              title={CRYPTO_READINESS_LABELS.pq_key_exchange}
              value={r.pq_key_exchange ?? 0}
              icon={<InfoCircleIcon />}
              color="blue"
            />
          </GridItem>
          <GridItem span={3}>
            <StatCard
              title={CRYPTO_READINESS_LABELS.classical}
              value={r.classical ?? 0}
              icon={<ExclamationTriangleIcon />}
              color={(r.classical ?? 0) > 0 ? "orange" : "grey"}
            />
          </GridItem>
          <GridItem span={3}>
            <StatCard
              title={CRYPTO_READINESS_LABELS.unknown}
              value={r.unknown ?? 0}
              icon={<QuestionCircleIcon />}
              color="grey"
            />
          </GridItem>
        </Grid>
        {groups && (
          <p className="bor-text-secondary" style={{ marginTop: "0.75rem" }}>
            Key exchange groups: {groups}
          </p>
        )}
      </CardBody>
    </Card>
  );
};
