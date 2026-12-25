/** 将单帧详情转换为构造器协议层，应用层只取原始帧中的字节。 */
import type { LayerSpec, PacketDetail, PacketPreviewResponse } from "./types";

const layerNameMap: Record<string, string> = {
  Ethernet: "Ether",
  "802.1Q": "Dot1Q",
  ARP: "ARP",
  IP: "IP",
  IPv6: "IPv6",
  TCP: "TCP",
  UDP: "UDP",
  ICMP: "ICMP",
  DNS: "DNS",
  "DNS Question Record": "DNSQR",
  Raw: "Raw",
  Padding: "Padding",
};

const allowedFields: Record<string, string[]> = {
  Ether: ["src", "dst"],
  Dot1Q: ["vlan", "prio", "type"],
  ARP: ["op", "hwsrc", "hwdst", "psrc", "pdst"],
  IP: ["src", "dst", "ttl"],
  IPv6: ["src", "dst"],
  TCP: ["sport", "dport", "flags", "seq", "ack"],
  UDP: ["sport", "dport"],
  ICMP: ["type", "code", "id", "seq"],
  DNS: ["id", "qr", "rd"],
  DNSQR: ["qname", "qtype"],
  Raw: ["load"],
  Padding: ["load"],
};

const arpOpAliases: Record<string, string> = {
  "1": "who-has",
  "who-has": "who-has",
  "2": "is-at",
  "is-at": "is-at",
};

const dnsQtypeAliases: Record<string, string> = {
  "1": "A",
  A: "A",
  "5": "CNAME",
  CNAME: "CNAME",
  "15": "MX",
  MX: "MX",
  "16": "TXT",
  TXT: "TXT",
  "28": "AAAA",
  AAAA: "AAAA",
};

const tcpFlagsByBit: Array<[number, string]> = [
  [0x01, "F"],
  [0x02, "S"],
  [0x04, "R"],
  [0x08, "P"],
  [0x10, "A"],
  [0x20, "U"],
  [0x40, "E"],
  [0x80, "C"],
];

/** 将数字位掩码转换为构造器可编辑的标志串。 */
function normalizeTcpFlags(value: string) {
  const numeric = Number(value);
  if (!Number.isInteger(numeric)) return value;
  const flags = tcpFlagsByBit
    .filter(([bit]) => (numeric & bit) !== 0)
    .map(([, flag]) => flag)
    .join("");
  return flags || "";
}

/** 统一详情中的数字枚举与构造器选项值。 */
function normalizeBuilderField(
  layerName: string,
  field: string,
  value: unknown,
) {
  const text = String(value);
  if (layerName === "ARP" && field === "op") {
    return arpOpAliases[text] ?? text;
  }
  if (layerName === "DNSQR" && field === "qtype") {
    return dnsQtypeAliases[text.toUpperCase()] ?? text;
  }
  if (layerName === "TCP" && field === "flags") {
    return normalizeTcpFlags(text);
  }
  return text;
}

/** 沿用构造器的字节转义格式，保留反斜杠、换行和非文本内容。 */
function escapeFrameRange(hex: string, start: number, end: number): string {
  const escaped: string[] = [];
  for (let i = start * 2; i < end * 2; i += 2) {
    const pair = hex.slice(i, i + 2);
    const byte = parseInt(pair, 16);
    if (byte === 9) escaped.push("\\t");
    else if (byte === 10) escaped.push("\\n");
    else if (byte === 13) escaped.push("\\r");
    else if (byte === 92) escaped.push("\\\\");
    else if (byte >= 32 && byte < 127) escaped.push(String.fromCharCode(byte));
    else escaped.push(`\\x${pair}`);
  }
  return escaped.join("");
}

// 这些详情层的字节已完整保留在 Raw 或独立的 Padding 中。
const payloadLayers = new Set([
  "HTTP 1",
  "HTTP Request",
  "HTTP Response",
  "DNS",
  "DNS Question Record",
  "Raw",
  "Padding",
]);

/** 从原始帧取出捕获到的载荷，分离尾部填充，避免重复加入已解码的正文。 */
function appendPayload(detail: PacketDetail, layers: LayerSpec[]): boolean {
  const range = detail.transport_payload;
  if (
    !range ||
    !Number.isSafeInteger(range.offset) ||
    !Number.isSafeInteger(range.length) ||
    range.offset <= 0 ||
    range.length < 0 ||
    range.offset + range.length > detail.length ||
    detail.hex.length !== detail.length * 2 ||
    !/^[0-9a-f]+$/i.test(detail.hex)
  ) {
    return false;
  }

  const end = range.offset + range.length;
  if (range.length > 0 && detail.http && layers.at(-1)?.name === "TCP") {
    layers.push({ name: "HTTP", fields: {}, http: detail.http });
  } else if (range.length > 0) {
    layers.push({
      name: "Raw",
      fields: { load: escapeFrameRange(detail.hex, range.offset, end) },
    });
  }
  if (end < detail.length) {
    layers.push({
      name: "Padding",
      fields: { load: escapeFrameRange(detail.hex, end, detail.length) },
    });
  }
  return true;
}

/** 映射可编辑的协议头，遇到首个传输层后直接使用原始载荷。 */
export function mapDetailToBuilderLayers(detail: PacketDetail) {
  const layers: LayerSpec[] = [];
  const skippedLayers: string[] = [];
  for (const [index, layer] of detail.layers.entries()) {
    const name = layerNameMap[layer.name] ?? layer.name;
    if (!allowedFields[name]) {
      skippedLayers.push(layer.name);
      continue;
    }

    const fields: Record<string, string> = {};
    for (const field of allowedFields[name]) {
      const value = layer.fields[field];
      if (value != null) {
        fields[field] = normalizeBuilderField(name, field, value);
      }
    }
    layers.push({ name, fields });
    if (name === "TCP" || name === "UDP") {
      if (!appendPayload(detail, layers)) return null;
      for (const inner of detail.layers.slice(index + 1)) {
        if (!payloadLayers.has(inner.name)) skippedLayers.push(inner.name);
      }
      break;
    }
  }
  return { layers, skippedLayers };
}

/** 仅转换当前预览中的单个 TCP 载荷，避免重复包含其他 Raw 层或链路填充。 */
export function convertPayload(
  layer: LayerSpec,
  preview: PacketPreviewResponse,
): LayerSpec | null {
  const range = preview.transport_payload;
  if (
    !range ||
    !preview.http ||
    range.length <= 0 ||
    range.offset < 0 ||
    (range.offset + range.length) * 2 > preview.hex.length
  )
    return null;
  if (layer.name === "Raw")
    return { name: "HTTP", fields: {}, http: preview.http };
  if (layer.name !== "HTTP") return null;
  return {
    name: "Raw",
    fields: {
      load: escapeFrameRange(
        preview.hex,
        range.offset,
        range.offset + range.length,
      ),
    },
  };
}
