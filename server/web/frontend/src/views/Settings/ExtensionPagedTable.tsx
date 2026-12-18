// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * ExtensionPagedTable is a table of an extension panel whose rows come from
 * the extension page by page, with a search.
 */

import React, { useEffect, useState } from "react";
import { Pagination, Spinner } from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";

import { fetchPanelTablePage, PanelAction, PanelTable, PanelTablePage } from "../../apiClient/extPanelsApi";
import { BorEmptyState } from "../../components/BorEmptyState";
import { BorToolbar } from "../../components/BorToolbar";
import { LiveAlert } from "../../components/LiveAlert";

const SEARCH_DELAY_MS = 300;

export const ExtensionPagedTable: React.FC<{
  table: PanelTable;
  dataUrl: string;
  renderActions: (actions: PanelAction[] | undefined) => React.ReactNode;
}> = ({ table, dataUrl, renderActions }) => {
  const [search, setSearch] = useState("");
  const [applied, setApplied] = useState("");
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(20);
  const [data, setData] = useState<PanelTablePage | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const timer = setTimeout(() => {
      setApplied(search.trim());
      setPage(1);
    }, SEARCH_DELAY_MS);
    return () => clearTimeout(timer);
  }, [search]);

  // table is a new object after each reload of the panel.
  useEffect(() => {
    let current = true;
    fetchPanelTablePage(dataUrl, { page, perPage, search: applied })
      .then((d) => {
        if (!current) return;
        setData(d);
        setError(null);
      })
      .catch((e: unknown) => {
        if (current) setError(e instanceof Error ? e.message : "Failed to load");
      });
    return () => {
      current = false;
    };
  }, [dataUrl, page, perPage, applied, table]);

  const hasActions = data?.rows.some((r) => r.actions?.length) ?? false;
  const label = table.title.toLowerCase();

  return (
    <>
      <BorToolbar
        searchValue={search}
        onSearchChange={setSearch}
        searchAriaLabel={`Search ${label}`}
        searchPlaceholder="Search"
        onClearAll={() => setSearch("")}
      />
      <LiveAlert variant="danger" isInline message={error} />
      {!data && !error && <Spinner size="lg" aria-label="Loading" />}
      {data && data.rows.length === 0 && (
        <BorEmptyState
          isEmptyData={applied === ""}
          itemsLabel={label}
          emptyBody={table.empty}
          onClearFilters={() => setSearch("")}
        />
      )}
      {data && data.rows.length > 0 && (
        <Table aria-label={table.title} variant="compact">
          <Thead>
            <Tr>
              {table.columns.map((c) => (
                <Th key={c} modifier="wrap">{c}</Th>
              ))}
              {hasActions && <Th screenReaderText="Actions" />}
            </Tr>
          </Thead>
          <Tbody>
            {data.rows.map((r, ri) => (
              <Tr key={ri}>
                {r.cells.map((c, ci) => (
                  <Td key={ci} dataLabel={table.columns[ci]}>
                    {c}
                  </Td>
                ))}
                {hasActions && <Td>{renderActions(r.actions)}</Td>}
              </Tr>
            ))}
          </Tbody>
        </Table>
      )}
      {data && data.total > 0 && (
        <Pagination
          itemCount={data.total}
          page={page}
          perPage={perPage}
          onSetPage={(_ev, p) => setPage(p)}
          onPerPageSelect={(_ev, pp) => {
            setPerPage(pp);
            setPage(1);
          }}
          variant="bottom"
          aria-label={`${table.title} pagination`}
        />
      )}
    </>
  );
};
