import { useRef } from "react";
import {
  VeyButton,
  VeyEmpty,
  VeyInput,
  VeyLoading,
  VeyPagination,
  VeySelect,
  VeyTable,
  VeyTag,
  type VeyTableColumn,
} from "@veydeck/react";
import { packetApi } from "../api";
import type { PacketFilters, PacketSummary, PcapFile } from "../types";
import {
  endpoint,
  formatBytes,
  formatDateTime,
  formatPacketTime,
} from "../utils";
import { ResizableWorkspace } from "./ResizableWorkspace";

interface PcapExplorerProps {
  pcaps: PcapFile[];
  loadingPcaps: boolean;
  listFailed: boolean;
  uploading: boolean;
  pageFailed: boolean;
  selectedPcap: PcapFile | null;
  packets: PacketSummary[];
  loadingPackets: boolean;
  totalPackets: number;
  page: number;
  pageSize: number;
  filters: PacketFilters;
  labels: {
    refresh: string;
    upload: string;
    reset: string;
    stats: string;
    downloadRaw: string;
    delete: string;
    uploaded: string;
    cancelTask: string;
    retryTask: string;
    scope: string;
    empty: string;
    select: string;
    loadingList: string;
    retry: string;
    loadingPackets: string;
    noPackets: string;
    status: Record<PcapFile["status"], string>;
    meta: string;
    protocol: string;
    allProtocols: string;
    srcIp: string;
    dstIp: string;
    port: string;
    table: Record<string, string>;
  };
  onRefresh: () => void;
  onUpload: (file: File) => void;
  onSelectPcap: (pcap: PcapFile) => void;
  onTask: (id: string, action: "cancel" | "retry") => void;
  onDeletePcap: (pcapId: string) => void;
  onChangePage: (page: number) => void;
  onChangeFilters: (filters: PacketFilters) => void;
  onOpenStats: () => void;
  onOpenPacket: (packetIndex: number) => void;
  onRetryPage: () => void;
}

const statusTagType: Record<
  PcapFile["status"],
  "default" | "primary" | "success" | "danger"
> = {
  queued: "default",
  cancelled: "default",
  partial: "danger",
  parsing: "primary",
  parsed: "success",
  failed: "danger",
};

const protocolOptions = [
  "HTTP",
  "TCP",
  "UDP",
  "DNS",
  "ICMP",
  "ARP",
  "TLS",
  "SSH",
  "FTP",
  "MQTT",
  "HTTP/2",
].map((value) => ({
  label: value,
  value,
}));

export function PcapExplorer({
  pcaps,
  loadingPcaps,
  listFailed,
  uploading,
  pageFailed,
  selectedPcap,
  packets,
  loadingPackets,
  totalPackets,
  page,
  pageSize,
  filters,
  labels,
  onRefresh,
  onUpload,
  onSelectPcap,
  onDeletePcap,
  onTask,
  onChangePage,
  onChangeFilters,
  onOpenStats,
  onOpenPacket,
  onRetryPage,
}: PcapExplorerProps) {
  const fileInput = useRef<HTMLInputElement>(null);
  const columns: VeyTableColumn<PacketSummary>[] = [
    {
      prop: "index",
      label: labels.table.index,
      width: 76,
      align: "center",
      renderCell: (row) => (
        <VeyButton
          size="small"
          data-ui="packet-index"
          onClick={(event) => {
            event.stopPropagation();
            onOpenPacket(row.index);
          }}
        >
          {row.index}
        </VeyButton>
      ),
    },
    {
      prop: "timestamp",
      label: labels.table.time,
      width: 132,
      renderCell: (row) => formatPacketTime(row.timestamp),
    },
    {
      prop: "protocol",
      label: labels.table.protocol,
      width: 108,
      align: "center",
      renderCell: (row) => (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            gap: "4px",
          }}
        >
          <span>{row.protocol}</span>
          {row.anomalies ? (
            <span
              title={row.anomalies.split(",").join("\n")}
              style={{
                cursor: "help",
                display: "inline-flex",
                fontSize: "12px",
              }}
            >
              ⚠️
            </span>
          ) : null}
        </div>
      ),
    },
    {
      prop: "source",
      label: labels.table.source,
      minWidth: 180,
      renderCell: (row) => endpoint(row.src_ip, row.src_port, row.src_mac),
    },
    {
      prop: "destination",
      label: labels.table.destination,
      minWidth: 180,
      renderCell: (row) => endpoint(row.dst_ip, row.dst_port, row.dst_mac),
    },
    { prop: "length", label: labels.table.length, width: 122, align: "right" },
    { prop: "summary", label: labels.table.summary, minWidth: 260 },
  ];

  return (
    <ResizableWorkspace
      dataUi="pcap-explorer"
      storageKey="packet-explorer-split"
      left={
        <section className="packet-side-panel" data-slot="pcap-library">
          <div className="packet-panel-title-row">
            <h3 className="packet-panel-title">{labels.uploaded}</h3>
            <div className="packet-actions">
              <VeyButton
                type="secondary"
                size="small"
                data-ui="refresh-files"
                onClick={onRefresh}
              >
                {labels.refresh}
              </VeyButton>
              <VeyButton
                type="secondary"
                size="small"
                data-ui="upload-file"
                loading={uploading}
                onClick={() => fileInput.current?.click()}
              >
                {labels.upload}
              </VeyButton>
              <input
                ref={fileInput}
                hidden
                data-ui="pcap-file"
                type="file"
                accept=".pcap,.pcapng"
                disabled={uploading}
                onChange={(event) => {
                  const file = event.target.files?.[0];
                  if (file) onUpload(file);
                  event.currentTarget.value = "";
                }}
              />
            </div>
          </div>

          <div className="packet-file-list" data-ui="pcap-files">
            {listFailed && pcaps.length === 0 ? (
              <div className="packet-empty-wrap">
                <VeyButton
                  data-ui="retry-files"
                  loading={loadingPcaps}
                  onClick={onRefresh}
                >
                  {labels.retry}
                </VeyButton>
              </div>
            ) : loadingPcaps && pcaps.length === 0 ? (
              <VeyLoading loading text={labels.loadingList} />
            ) : pcaps.length === 0 ? (
              <div className="packet-empty-wrap">
                <VeyEmpty description={labels.empty} />
              </div>
            ) : (
              pcaps.map((pcap) => (
                <div
                  className={`packet-file-item ${selectedPcap?.id === pcap.id ? "is-active" : ""}`}
                  key={pcap.id}
                  data-ui="pcap-item"
                  data-status={pcap.status}
                >
                  <button
                    className="packet-file-main"
                    type="button"
                    data-ui="select-pcap"
                    aria-pressed={selectedPcap?.id === pcap.id}
                    onClick={() => onSelectPcap(pcap)}
                  >
                    <span
                      className="packet-file-name"
                      title={pcap.original_filename}
                    >
                      {pcap.original_filename}
                    </span>
                    <span className="packet-file-meta">
                      {labels.meta
                        .replace("{size}", formatBytes(pcap.file_size))
                        .replace("{count}", String(pcap.packet_count))
                        .replace("{time}", formatDateTime(pcap.created_at))}
                    </span>
                    {pcap.error_message ? (
                      <span className="packet-file-error">
                        {pcap.error_message}
                      </span>
                    ) : null}
                    {pcap.status === "parsing" && (
                      <span
                        className="packet-progress"
                        data-ui="parse-progress"
                      >
                        <progress
                          aria-label={labels.status.parsing}
                          value={pcap.parsed_bytes}
                          max={pcap.file_size || 1}
                        />
                        {formatBytes(pcap.parsed_bytes)} ·{" "}
                        {Math.floor(
                          (1000 * pcap.parsed_bytes) / (pcap.file_size || 1),
                        ) / 10}
                        % · {Math.floor((pcap.elapsed_seconds ?? 0) / 60)}:
                        {String(
                          Math.floor((pcap.elapsed_seconds ?? 0) % 60),
                        ).padStart(2, "0")}
                      </span>
                    )}
                  </button>
                  <div className="packet-file-actions">
                    <VeyTag type={statusTagType[pcap.status]}>
                      {labels.status[pcap.status]}
                    </VeyTag>
                    {pcap.status === "queued" || pcap.status === "parsing" ? (
                      <VeyButton
                        type="secondary"
                        data-ui="cancel-parse"
                        size="small"
                        onClick={() => onTask(pcap.id, "cancel")}
                      >
                        {labels.cancelTask}
                      </VeyButton>
                    ) : (
                      pcap.status !== "parsed" && (
                        <VeyButton
                          type="secondary"
                          size="small"
                          data-ui="retry-parse"
                          onClick={() => onTask(pcap.id, "retry")}
                        >
                          {labels.retryTask}
                        </VeyButton>
                      )
                    )}
                    <VeyButton
                      type="danger"
                      size="small"
                      onClick={(event) => {
                        event.stopPropagation();
                        onDeletePcap(pcap.id);
                      }}
                    >
                      {labels.delete}
                    </VeyButton>
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      }
      right={
        <section className="packet-main-panel" data-slot="packet-list">
          {selectedPcap && selectedPcap.status !== "parsed" && (
            <div className="packet-parse-scope" data-ui="analysis-scope">
              <span>
                {labels.status[selectedPcap.status]} ·{" "}
                {labels.scope.replace(
                  "{count}",
                  String(selectedPcap.packet_count),
                )}
              </span>
              <VeyButton
                size="small"
                type="secondary"
                onClick={() =>
                  window.open(packetApi.downloadUrl(selectedPcap.id))
                }
              >
                {labels.downloadRaw}
              </VeyButton>
            </div>
          )}
          {!selectedPcap ||
          (selectedPcap.status !== "parsed" &&
            selectedPcap.packet_count === 0) ? (
            <div className="packet-empty-wrap">
              <VeyEmpty
                description={
                  selectedPcap
                    ? labels.status[selectedPcap.status]
                    : labels.select
                }
              />
            </div>
          ) : (
            <>
              <div className="packet-filter-bar" data-ui="packet-filters">
                <VeySelect
                  value={filters.protocol}
                  onChange={(value) =>
                    onChangeFilters({
                      ...filters,
                      protocol: String(value ?? ""),
                    })
                  }
                  aria-label={labels.protocol}
                  placeholder={labels.protocol}
                  options={[
                    { label: labels.allProtocols, value: "" },
                    ...protocolOptions,
                  ]}
                />
                <VeyInput
                  value={filters.srcIp}
                  onChange={(value) =>
                    onChangeFilters({ ...filters, srcIp: value })
                  }
                  aria-label={labels.srcIp}
                  placeholder={labels.srcIp}
                />
                <VeyInput
                  value={filters.dstIp}
                  onChange={(value) =>
                    onChangeFilters({ ...filters, dstIp: value })
                  }
                  aria-label={labels.dstIp}
                  placeholder={labels.dstIp}
                />
                <VeyInput
                  value={filters.port}
                  onChange={(value) =>
                    onChangeFilters({ ...filters, port: value })
                  }
                  aria-label={labels.port}
                  placeholder={labels.port}
                />
                <VeyButton
                  type="secondary"
                  size="small"
                  onClick={() =>
                    onChangeFilters({
                      protocol: "",
                      srcIp: "",
                      dstIp: "",
                      port: "",
                    })
                  }
                >
                  {labels.reset}
                </VeyButton>
                <div className="packet-filter-actions">
                  <VeyButton
                    type="secondary"
                    size="small"
                    data-ui="open-stats"
                    onClick={onOpenStats}
                  >
                    {labels.stats}
                  </VeyButton>
                  {selectedPcap.status === "parsed" && (
                    <VeyButton
                      type="secondary"
                      size="small"
                      onClick={() =>
                        window.open(packetApi.downloadUrl(selectedPcap.id))
                      }
                    >
                      {labels.downloadRaw}
                    </VeyButton>
                  )}
                </div>
              </div>

              <div
                className="packet-table-shell"
                data-ui="packet-table"
                aria-busy={loadingPackets}
                onClick={(event) => {
                  const rowElement = (event.target as HTMLElement).closest(
                    ".vl-table-row",
                  );
                  if (!rowElement?.parentElement) return;
                  const rowIndex = Array.from(
                    rowElement.parentElement.children,
                  ).indexOf(rowElement);
                  const packet = packets[rowIndex];
                  if (packet) onOpenPacket(packet.index);
                }}
              >
                {pageFailed && !packets.length ? (
                  <div className="packet-empty-wrap">
                    <VeyButton data-ui="retry-packets" onClick={onRetryPage}>
                      {labels.retry}
                    </VeyButton>
                  </div>
                ) : loadingPackets && !packets.length ? (
                  <VeyLoading loading text={labels.loadingPackets} />
                ) : (
                  <VeyTable
                    rowKey="index"
                    emptyText={labels.noPackets}
                    data={packets}
                    columns={columns}
                    border
                  />
                )}
              </div>

              <div className="packet-pagination">
                {pageFailed && packets.length > 0 && (
                  <VeyButton data-ui="retry-packets" onClick={onRetryPage}>
                    {labels.retry}
                  </VeyButton>
                )}
                <VeyPagination
                  currentPage={page}
                  totalPages={Math.ceil(totalPackets / pageSize) || 1}
                  onPageChange={onChangePage}
                />
              </div>
            </>
          )}
        </section>
      }
    />
  );
}
