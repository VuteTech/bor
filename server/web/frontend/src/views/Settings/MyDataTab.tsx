// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React, { useState } from "react";
import { Button, Content } from "@patternfly/react-core";
import DownloadIcon from "@patternfly/react-icons/dist/esm/icons/download-icon";
import { LiveAlert } from "../../components/LiveAlert";
import { downloadMyData } from "../../apiClient/authApi";

/** Lets the signed-in user download the personal data the server holds about them. */
export const MyDataTab: React.FC = () => {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const download = async () => {
    setBusy(true);
    setError(null);
    try {
      await downloadMyData();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "The download failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <LiveAlert message={error} isInline style={{ marginBottom: 16 }} />
      <Content component="p">
        Download the personal data this server holds about your account: your profile, whether an
        authenticator app is set up, and the list of your security keys (never their secrets). The file is
        in <abbr title="JavaScript Object Notation">JSON</abbr> format.
      </Content>
      <Button variant="secondary" icon={<DownloadIcon />} onClick={download} isLoading={busy} isDisabled={busy}>
        Download my data
      </Button>
    </>
  );
};
