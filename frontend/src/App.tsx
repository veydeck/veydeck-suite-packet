import { suiteBridge } from "./suiteBridge";
import { useEffectEvent, useEffect, useMemo, useState } from "react";
import { VeyButton, VeyModal, VeyTabs, VeyToast } from "@veydeck/react";
import { ApiError, packetApi, toApiUrl } from "./api";
import { httpLayer } from "./httpEditor";
import { mapDetailToBuilderLayers } from "./packetToBuilder";
import { BuilderPanel } from "./components/BuilderPanel";
import { PacketDetailDrawer } from "./components/PacketDetailDrawer";
import { PcapExplorer } from "./components/PcapExplorer";
import { StatsDialog } from "./components/StatsDialog";
import { FollowStreamDialog } from "./components/FollowStreamDialog";
import { usePcapLibrary, usePacketPage } from "./hooks/usePcapLibrary";
import { useDetailDialog } from "./hooks/useDetailDialog";
import { useToasts } from "./hooks/useToasts";
import { useLocale } from "./i18n";
import type {
  BuilderPacket,
  BuilderLayerSpec,
  LayerSpec,
  PacketDetail,
  PacketPreviewResponse,
  StatsData,
  FollowStreamResponse,
} from "./types";

const pageSize = 50;

const tcpSynLayers: LayerSpec[] = [
  { name: "Ether", fields: { src: "", dst: "" } },
  {
    name: "IP",
    fields: { src: "192.168.1.10", dst: "192.168.1.20", ttl: "64" },
  },
  { name: "TCP", fields: { sport: "12345", dport: "80", flags: "S" } },
];

function triggerDownload(url: string, filename: string) {
  const downloadName = filename.toLowerCase().endsWith(".pcap")
    ? filename
    : `${filename}.pcap`;
  const link = document.createElement("a");
  link.href = url;
  link.download = downloadName;
  link.style.display = "none";
  document.body.appendChild(link);
  link.click();
  link.remove();
}

const defaultFields: Record<string, Record<string, string>> = {
  Ether: { src: "", dst: "" },
  IP: { src: "192.168.1.10", dst: "192.168.1.20", ttl: "64" },
  IPv6: { src: "", dst: "" },
  TCP: { sport: "12345", dport: "80", flags: "S" },
  UDP: { sport: "12345", dport: "53" },
  ICMP: { type: "8", code: "0", id: "1", seq: "1" },
  DNS: { id: "4660", qr: "0", rd: "1" },
  DNSQR: { qname: "example.com", qtype: "A" },
  Raw: { load: "Hello Packet!" },
};

const arpOpDefaults: Record<string, Record<string, string>> = {
  "who-has": {
    op: "who-has",
    hwsrc: "00:11:22:33:44:55",
    hwdst: "00:00:00:00:00:00",
    psrc: "192.168.1.10",
    pdst: "192.168.1.1",
  },
  "is-at": {
    op: "is-at",
    hwsrc: "66:77:88:99:aa:bb",
    hwdst: "00:11:22:33:44:55",
    psrc: "192.168.1.1",
    pdst: "192.168.1.10",
  },
};

const httpRequestLayers: LayerSpec[] = [
  { name: "Ether", fields: { src: "", dst: "" } },
  {
    name: "IP",
    fields: { src: "192.168.1.10", dst: "93.184.216.34", ttl: "64" },
  },
  {
    name: "TCP",
    fields: { sport: "49152", dport: "80", flags: "PA", seq: "1" },
  },
  httpLayer("request"),
];

const httpResponseLayers: LayerSpec[] = [
  { name: "Ether", fields: { src: "", dst: "" } },
  {
    name: "IP",
    fields: { src: "93.184.216.34", dst: "192.168.1.10", ttl: "64" },
  },
  {
    name: "TCP",
    fields: { sport: "80", dport: "49152", flags: "PA", seq: "1", ack: "1" },
  },
  httpLayer("response"),
];

const templates: Record<string, LayerSpec[]> = {
  tcp_syn: tcpSynLayers,
  udp_dns: [
    { name: "Ether", fields: { src: "", dst: "" } },
    { name: "IP", fields: { src: "192.168.1.10", dst: "8.8.8.8", ttl: "128" } },
    { name: "UDP", fields: { sport: "51234", dport: "53" } },
    { name: "DNS", fields: { id: "1234", qr: "0", rd: "1" } },
    { name: "DNSQR", fields: { qname: "example.com", qtype: "A" } },
  ],
  dns_aaaa: [
    { name: "Ether", fields: { src: "", dst: "" } },
    { name: "IP", fields: { src: "192.168.1.10", dst: "8.8.8.8", ttl: "128" } },
    { name: "UDP", fields: { sport: "51234", dport: "53" } },
    { name: "DNS", fields: { id: "1234", qr: "0", rd: "1" } },
    { name: "DNSQR", fields: { qname: "example.com", qtype: "AAAA" } },
  ],
  icmp_ping: [
    { name: "Ether", fields: { src: "", dst: "" } },
    {
      name: "IP",
      fields: { src: "192.168.1.10", dst: "192.168.1.1", ttl: "64" },
    },
    { name: "ICMP", fields: { type: "8", code: "0", id: "1", seq: "1" } },
    { name: "Raw", fields: { load: "PING_REQUEST" } },
  ],
  http_request: httpRequestLayers,
  http_response: httpResponseLayers,
  tls_client_hello: [
    { name: "Ether", fields: { src: "", dst: "" } },
    {
      name: "IP",
      fields: { src: "192.168.1.10", dst: "104.244.42.1", ttl: "64" },
    },
    {
      name: "TCP",
      fields: { sport: "49152", dport: "443", flags: "PA", seq: "1" },
    },
    {
      name: "Raw",
      fields: {
        load: "\\x16\\x03\\x01\\x00\\xba\\x01\\x00\\x00\\xb6\\x03\\x03\\x00\\x01\\x02\\x03\\x04\\x05\\x06\\x07\\x08\\x09\\x0a\\x0b\\x0c\\x0d\\x0e\\x0f\\x10\\x11\\x12\\x13\\x14\\x15\\x16\\x17\\x18\\x19\\x1a\\x1b\\x1c\\x1d\\x1e\\x1f\\x00\\x00\\x1a\\xc0\\x2b\\xc0\\x2f\\xc0\\x0a\\xc0\\x09\\xc0\\x13\\xc0\\x14\\x00\\x9c\\x00\\x9d\\x00\\x2f\\x00\\x35\\x00\\x0a\\x01\\x00\\x00\\x73\\x00\\x00\\x00\\x0e\\x00\\x0c\\x00\\x00\\x09\\x6c\\x6f\\x63\\x61\\x6c\\x68\\x6f\\x73\\x74\\x00\\x0b\\x00\\x04\\x03\\x00\\x01\\x02\\x00\\x0a\\x00\\x0c\\x00\\x0a\\x00\\x1d\\x00\\x17\\x00\\x18\\x00\\x19\\x00\\x1e\\x00\\x23\\x00\\x00\\x00\\x16\\x00\\x00\\x00\\x17\\x00\\x00\\x00\\x0d\\x00\\x1e\\x00\\x1c\\x04\\x03\\x05\\x03\\x06\\x03\\x08\\x07\\x08\\x08\\x08\\x09\\x08\\x0a\\x08\\x0b\\x08\\x04\\x08\\x05\\x08\\x06\\x04\\x01\\x05\\x01\\x06\\x01\\x03\\x01\\x00\\x2b\\x00\\x03\\x02\\x03\\x04",
      },
    },
  ],
};

/** 保持待导出副本及编辑草稿的 HTTP 头部列表相互独立。 */
function cloneLayers(layers: LayerSpec[]) {
  return structuredClone(layers);
}

function defaultFieldsForLayer(schema: BuilderLayerSpec[], layerName: string) {
  if (layerName === "ARP") return { ...arpOpDefaults["who-has"] };

  const layer = schema.find((item) => item.name === layerName);
  if (!layer) return { ...(defaultFields[layerName] ?? {}) };

  const fields: Record<string, string> = {};
  for (const field of layer.fields) {
    if (field.default) {
      fields[field.key] = field.default;
    }
  }
  return fields;
}

export default function App() {
  const { dict, t } = useLocale();
  const { toasts, addToast, removeToast } = useToasts();
  const [activeTab, setActiveTab] = useState("pcaps");
  const {
    pcaps,
    selectedPcap,
    selectPcap,
    openImported,
    fetchPcaps,
    loadingPcaps,
    listFailed,
    uploading,
    uploadPcap,
    changeTask,
    deletePcapId,
    setDeletePcapId,
    confirmDeletePcap,
    page,
    setPage,
    filters,
    setFilters,
  } = usePcapLibrary(addToast);
  /** 已打开的窗口收到新的成品定位请求时保留构造器状态和窗口上下文。 */
  const openCapture = useEffectEvent((id: string) => {
    setActiveTab("pcaps");
    setSelectedPacketIndex(null);
    openImported(id);
  });
  useEffect(() => {
    if (window.parent === window) return;
    const unsubscribe = suiteBridge.onMessage<{ pcapId: string }>(
      "host:packet:select",
      ({ payload }, event) => {
        if (
          event.source === window.parent &&
          event.origin === location.origin &&
          typeof payload?.pcapId === "string"
        )
          openCapture(payload.pcapId);
      },
    );
    suiteBridge.postMessage("suite:packet:ready");
    return unsubscribe;
  }, []);
  const fileId =
    selectedPcap &&
    (selectedPcap.status === "parsed" || selectedPcap.packet_count > 0)
      ? selectedPcap.id
      : undefined;
  const { packets, totalPackets, loadingPackets, pageFailed, retryPage } =
    usePacketPage(
      fileId,
      selectedPcap?.packet_count ?? 0,
      page,
      pageSize,
      filters,
      addToast,
    );
  const detail = useDetailDialog<PacketDetail>(fileId);
  const stats = useDetailDialog<StatsData>(fileId);
  const stream = useDetailDialog<FollowStreamResponse>(fileId);
  const [selectedPacketIndex, setSelectedPacketIndex] = useState<number | null>(
    null,
  );
  const [streamPosition, setStreamPosition] = useState({
    index: 0,
    cursors: [0],
  });
  const [streamProto, setStreamProto] = useState("TCP");

  const [builderLayers, setBuilderLayers] = useState<LayerSpec[]>([]);
  const [schemaFailed, setSchemaFailed] = useState(false);
  const [schemaAttempt, retrySchema] = useState(0);
  const [builderSchema, setBuilderSchema] = useState<BuilderLayerSpec[]>([]);
  const [builderPackets, setBuilderPackets] = useState<BuilderPacket[]>([]);
  const [editingPacketIndex, setEditingPacketIndex] = useState<number | null>(
    null,
  );
  const [selectedTemplate, setSelectedTemplate] = useState("");
  // 只允许使用与当前草稿完全对应的预览进行转换和保存。
  const [previewResult, setPreview] = useState<{
    layers: LayerSpec[];
    data: PacketPreviewResponse;
  } | null>(null);
  const preview =
    previewResult?.layers === builderLayers ? previewResult.data : null;
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [outputFilename, setOutputFilename] = useState("generated.pcap");
  const [buildingPcap, setBuildingPcap] = useState(false);
  const [exportVisible, setExportVisible] = useState(false);

  useEffect(() => {
    if (activeTab !== "builder" || builderSchema.length) return;
    let cancelled = false;
    setSchemaFailed(false);
    async function fetchBuilderSchema() {
      try {
        const schema = await packetApi.getBuilderSchema();
        if (!cancelled) setBuilderSchema(schema.layers);
      } catch (error) {
        if (!cancelled) {
          setSchemaFailed(true);
          addToast(
            "error",
            dict.builder.schemaFailed,
            (error as Error).message,
          );
        }
      }
    }

    void fetchBuilderSchema();
    return () => {
      cancelled = true;
    };
  }, [
    activeTab,
    builderSchema.length,
    schemaAttempt,
    addToast,
    dict.builder.schemaFailed,
  ]);

  useEffect(() => {
    if (activeTab !== "builder") return;
    if (builderLayers.length === 0) {
      setPreview(null);
      setPreviewError(null);
      setPreviewLoading(false);
      return;
    }

    let active = true;
    setPreviewLoading(true);
    const timer = window.setTimeout(async () => {
      setPreviewError(null);
      try {
        const result = await packetApi.previewPacket(builderLayers);
        if (active) setPreview({ layers: builderLayers, data: result });
      } catch (error) {
        if (!active) return;
        setPreview(null);
        if (error instanceof ApiError && [400, 422].includes(error.status))
          setPreviewError(error.message);
        else
          addToast(
            "error",
            dict.builder.previewFailed,
            (error as Error).message,
          );
      } finally {
        if (active) setPreviewLoading(false);
      }
    }, 350);

    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [activeTab, builderLayers, addToast, dict.builder.previewFailed]);

  /** 详情请求固定当前文件和帧号，重试沿用相同的选择。 */
  function openPacketDetail(index: number) {
    if (!fileId) return;
    setSelectedPacketIndex(index);
    void detail.open(
      () => packetApi.getPacketDetail(fileId, index),
      (error) =>
        addToast("error", t(dict.detail.title, { index }), error.message),
    );
  }

  /** 载荷范围无效时保留当前详情与构造器草稿，避免将残缺报文当成成功。 */
  const handleSendToBuilder = (packet: PacketDetail) => {
    try {
      const result = mapDetailToBuilderLayers(packet);
      if (!result) {
        addToast("error", dict.builder.invalid, dict.builder.invalidPayload);
        return;
      }
      const { layers, skippedLayers } = result;
      setBuilderLayers(layers);
      setSelectedTemplate("");
      setEditingPacketIndex(null);
      setActiveTab("builder");
      detail.close();
      addToast("success", dict.actions.sendToBuilder, dict.builder.savedMsg);
      if (skippedLayers.length > 0) {
        addToast(
          "warning",
          dict.actions.sendToBuilder,
          `${dict.builder.skippedLayers} ${[...new Set(skippedLayers)].join(", ")}`,
        );
      }
    } catch (error) {
      addToast("error", dict.builder.invalid, (error as Error).message);
    }
  };

  /** 会话窗口只显示所选帧对应的结果。 */
  function handleFollowStream(index: number, cursors = [0]) {
    setStreamPosition({ index, cursors });
    if (!fileId) return;
    setStreamProto(
      (
        packets.find((packet) => packet.index === index)?.protocol || "TCP"
      ).toUpperCase(),
    );
    void stream.open(
      () => packetApi.followStream(fileId, index, cursors.at(-1) ?? 0),
      (error) => addToast("error", dict.actions.followStream, error.message),
    );
  }

  /** 切换文件后不再复用旧文件的统计。 */
  function openStats() {
    if (fileId)
      void stats.open(
        () => packetApi.getStats(fileId),
        (error) => addToast("error", dict.stats.title, error.message),
      );
  }

  /** 空白构造器快速创建请求模板，已有 TCP 栈则只插入 HTTP 层。 */
  const addLayer = (name: string) => {
    if (name === "HTTP") {
      setBuilderLayers((current) => {
        if (!current.length) return cloneLayers(httpRequestLayers);
        const next = [...current];
        next.splice(
          current.at(-1)?.name === "Padding"
            ? current.length - 1
            : current.length,
          0,
          httpLayer("request"),
        );
        return next;
      });
      return;
    }
    setBuilderLayers((current) => [
      ...current,
      { name, fields: defaultFieldsForLayer(builderSchema, name) },
    ]);
  };

  const updateLayerField = (layerIndex: number, key: string, value: string) => {
    setBuilderLayers((current) =>
      current.map((layer, index) => {
        if (index !== layerIndex) return layer;
        if (layer.name === "ARP" && key === "op" && arpOpDefaults[value]) {
          return { ...layer, fields: { ...arpOpDefaults[value] } };
        }
        return { ...layer, fields: { ...layer.fields, [key]: value } };
      }),
    );
  };

  const saveBuilderPacket = () => {
    if (!preview || previewError) {
      addToast("error", dict.builder.invalid, dict.builder.invalidMsg);
      return;
    }

    const packet = {
      layers: cloneLayers(builderLayers),
      summary: preview.summary,
    };
    if (editingPacketIndex === null) {
      setBuilderPackets((current) => [...current, packet]);
      addToast("success", dict.builder.saved, dict.builder.savedMsg);
    } else {
      setBuilderPackets((current) =>
        current.map((item, index) =>
          index === editingPacketIndex ? packet : item,
        ),
      );
      setEditingPacketIndex(null);
      addToast("success", dict.builder.updated, dict.builder.updatedMsg);
    }

    setBuilderLayers([]);
    setSelectedTemplate("");
  };

  const copyBuilderPacket = (index: number) => {
    setBuilderPackets((current) => {
      const packet = current[index];
      if (!packet) return current;
      const next = [...current];
      next.splice(index + 1, 0, {
        summary: packet.summary,
        layers: cloneLayers(packet.layers),
      });
      return next;
    });
  };

  const moveBuilderPacket = (index: number, direction: -1 | 1) => {
    setBuilderPackets((current) => {
      const target = index + direction;
      if (target < 0 || target >= current.length) return current;
      const next = [...current];
      const [packet] = next.splice(index, 1);
      next.splice(target, 0, packet);
      return next;
    });
  };

  const compilePcap = async () => {
    if (builderPackets.length === 0) {
      addToast("warning", dict.builder.emptyList, dict.builder.emptyListMsg);
      return;
    }

    setExportVisible(false);
    setBuildingPcap(true);
    try {
      const result = await packetApi.buildPcap(outputFilename, builderPackets);
      triggerDownload(
        toApiUrl(result.download_url),
        outputFilename || "generated.pcap",
      );
      addToast("success", dict.builder.buildOk, outputFilename);
    } catch (error) {
      addToast("error", dict.builder.buildFailed, (error as Error).message);
    } finally {
      setBuildingPcap(false);
    }
  };

  const handleTabChange = (name: string) => {
    setActiveTab(name);
    if (name === "pcaps") {
      void fetchPcaps();
    }
  };

  const pcapLabels = useMemo(
    () => ({
      refresh: dict.actions.refresh,
      upload: dict.actions.upload,
      reset: dict.actions.reset,
      stats: dict.actions.stats,
      downloadRaw: dict.actions.downloadRaw,
      delete: dict.actions.delete,
      uploaded: dict.pcaps.uploaded,
      empty: dict.pcaps.empty,
      select: dict.pcaps.select,
      loadingList: dict.pcaps.loadingList,
      retry: dict.actions.retry,
      noPackets: dict.pcaps.noPackets,
      loadingPackets: dict.pcaps.loadingPackets,

      status: dict.pcaps.status,
      meta: dict.pcaps.meta,
      cancelTask: dict.pcaps.cancelTask,
      retryTask: dict.pcaps.retryTask,
      scope: dict.pcaps.scope,
      protocol: dict.filters.protocol,
      allProtocols: dict.filters.allProtocols,
      srcIp: dict.filters.srcIp,
      dstIp: dict.filters.dstIp,
      port: dict.filters.port,
      table: dict.table,
    }),
    [dict],
  );

  return (
    <div className="view-shell" data-page="packet-suite">
      <div className="view-toolbar" data-ui="toolbar">
        <div className="toolbar-left">
          <VeyTabs
            value={activeTab}
            onChange={handleTabChange}
            tabs={[
              { name: "pcaps", label: dict.tabs.pcaps },
              { name: "builder", label: dict.tabs.builder },
            ]}
          />
        </div>
      </div>

      <div className="view-content" data-slot="content">
        {activeTab === "pcaps" ? (
          <PcapExplorer
            pcaps={pcaps}
            loadingPcaps={loadingPcaps}
            listFailed={listFailed}
            uploading={uploading}
            pageFailed={pageFailed}
            onRetryPage={retryPage}
            selectedPcap={selectedPcap}
            packets={packets}
            loadingPackets={loadingPackets}
            totalPackets={totalPackets}
            page={page}
            pageSize={pageSize}
            filters={filters}
            labels={pcapLabels}
            onRefresh={() => void fetchPcaps()}
            onUpload={uploadPcap}
            onTask={changeTask}
            onSelectPcap={selectPcap}
            onDeletePcap={setDeletePcapId}
            onChangePage={setPage}
            onChangeFilters={(nextFilters) => {
              setFilters(nextFilters);
              setPage(1);
            }}
            onOpenStats={openStats}
            onOpenPacket={openPacketDetail}
          />
        ) : schemaFailed ? (
          <div className="packet-empty-wrap">
            <VeyButton
              data-ui="retry-schema"
              onClick={() => retrySchema((n) => n + 1)}
            >
              {dict.actions.retry}
            </VeyButton>
          </div>
        ) : (
          <BuilderPanel
            schema={builderSchema}
            layers={builderLayers}
            pendingPackets={builderPackets}
            editingPacketIndex={editingPacketIndex}
            selectedTemplate={selectedTemplate}
            preview={previewResult?.data ?? null}
            previewError={previewError}
            previewLoading={previewLoading || (!!previewResult && !preview)}
            outputFilename={outputFilename}
            building={buildingPcap}
            labels={{
              ...dict.builder,
              remove: dict.actions.remove,
              edit: dict.actions.edit,
              copy: dict.actions.copy,
              moveUp: dict.actions.moveUp,
              moveDown: dict.actions.moveDown,
              savePacket: dict.actions.savePacket,
              saveEdit: dict.actions.saveEdit,
              compile: dict.actions.compile,
              noHex: dict.detail.noHex,
            }}
            onAddLayer={addLayer}
            onRemoveLayer={(index) =>
              setBuilderLayers((current) =>
                current.filter((_, itemIndex) => itemIndex !== index),
              )
            }
            onReplaceLayer={(index, next) =>
              setBuilderLayers((current) =>
                current.map((layer, i) => (i === index ? next : layer)),
              )
            }
            onUpdateLayerField={updateLayerField}
            onLoadTemplate={(template) => {
              setSelectedTemplate(template);
              if (templates[template])
                setBuilderLayers(cloneLayers(templates[template]));
            }}
            onSavePacket={saveBuilderPacket}
            onEditPacket={(index) => {
              setBuilderLayers(cloneLayers(builderPackets[index].layers));
              setEditingPacketIndex(index);
            }}
            onCopyPacket={copyBuilderPacket}
            onMovePacket={moveBuilderPacket}
            onDeletePacket={(index) => {
              setBuilderPackets((current) =>
                current.filter((_, itemIndex) => itemIndex !== index),
              );
              addToast("info", dict.builder.removed, dict.builder.removedMsg);
            }}
            onChangeOutputFilename={setOutputFilename}
            onCompile={() => setExportVisible(true)}
          />
        )}
      </div>

      <PacketDetailDrawer
        visible={detail.visible}
        onRetry={detail.retry}
        title={t(dict.detail.title, { index: selectedPacketIndex ?? "-" })}
        loading={detail.loading}
        detail={detail.data}
        anomalies={
          packets.find((p) => p.index === selectedPacketIndex)?.anomalies
        }
        labels={{
          loading: dict.detail.loading,
          retry: dict.actions.retry,
          summary: dict.detail.summary,
          insights: dict.detail.insights,
          insightsEmpty: dict.detail.insightsEmpty,
          protocolTree: dict.detail.protocolTree,
          hex: dict.detail.hex,
          noHex: dict.detail.noHex,
          close: dict.actions.close,
          sendToBuilder: dict.actions.sendToBuilder,
          followStream: dict.actions.followStream,
          anomaliesLabel: dict.detail.anomalies,
        }}
        onClose={detail.close}
        onSendToBuilder={handleSendToBuilder}
        onFollowStream={handleFollowStream}
      />

      <StatsDialog
        visible={stats.visible}
        onRetry={stats.retry}
        loading={stats.loading}
        stats={stats.data}
        labels={{
          ...dict.stats,
          title:
            stats.data &&
            (selectedPcap?.status !== "parsed" ||
              selectedPcap.packet_count !== stats.data.total_packets)
              ? dict.stats.title +
                " · " +
                dict.pcaps.scope.replace(
                  "{count}",
                  String(stats.data.total_packets),
                )
              : dict.stats.title,
          retry: dict.actions.retry,
          close: dict.actions.close,
        }}
        onClose={stats.close}
      />

      <FollowStreamDialog
        visible={stream.visible}
        onRetry={stream.retry}
        loading={stream.loading}
        proto={streamProto}
        data={stream.data}
        segment={streamPosition.cursors.length}
        onPrevious={() =>
          handleFollowStream(
            streamPosition.index,
            streamPosition.cursors.slice(0, -1),
          )
        }
        onNext={() => {
          const next = stream.data?.next_after;
          if (next)
            handleFollowStream(streamPosition.index, [
              ...streamPosition.cursors,
              next,
            ]);
        }}
        labels={{
          ...dict.stream,
          retry: dict.actions.retry,
          close: dict.actions.close,
        }}
        onClose={stream.close}
      />

      <VeyModal
        visible={Boolean(deletePcapId)}
        title={dict.pcaps.deleteTitle}
        message={dict.pcaps.deleteConfirm}
        confirmText={dict.actions.confirmDelete}
        cancelText={dict.actions.cancel}
        type="danger"
        onConfirm={confirmDeletePcap}
        onCancel={() => setDeletePcapId(null)}
      />

      <VeyModal
        visible={exportVisible}
        title={dict.builder.exportTitle}
        message={t(dict.builder.exportConfirm, { name: outputFilename })}
        confirmText={dict.actions.confirmExport}
        cancelText={dict.actions.cancel}
        onConfirm={compilePcap}
        onCancel={() => setExportVisible(false)}
      />

      <VeyToast
        closeLabel={dict.actions.close}
        toasts={toasts}
        onClose={removeToast}
      />
    </div>
  );
}
