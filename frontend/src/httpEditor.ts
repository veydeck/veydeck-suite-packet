/** HTTP 编辑辅助逻辑。最终的消息边界、首行与长度由后端校验和序列化。 */
import type { HttpMessage, LayerSpec, PacketPreviewResponse } from "./types";

export const statusReasons: Record<string, string> = {
  100: "Continue",
  101: "Switching Protocols",
  200: "OK",
  201: "Created",
  202: "Accepted",
  204: "No Content",
  206: "Partial Content",
  301: "Moved Permanently",
  302: "Found",
  304: "Not Modified",
  307: "Temporary Redirect",
  308: "Permanent Redirect",
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  409: "Conflict",
  415: "Unsupported Media Type",
  429: "Too Many Requests",
  500: "Internal Server Error",
  502: "Bad Gateway",
  503: "Service Unavailable",
  504: "Gateway Timeout",
};

/** 新建层和两种模板使用一致的消息结构，长度由实际正文决定。 */
export function httpLayer(kind: HttpMessage["kind"]): LayerSpec {
  const request = kind === "request";
  const headers = request
    ? [
        ["Host", "example.com"],
        ["User-Agent", "Veydeck-Packet"],
        ["Accept", "*/*"],
        ["Connection", "close"],
      ]
    : [
        ["Content-Type", "application/json"],
        ["Connection", "close"],
      ];
  return {
    name: "HTTP",
    fields: {},
    http: {
      kind,
      version: "1.1",
      method: "GET",
      target: "/",
      status: "200",
      reason: "OK",
      headers: headers.map(([name, value]) => ({
        name,
        value,
        whitespace: " ",
      })),
      body_format: request ? "text" : "json",
      body: request ? "" : '{"status":"ok","source":"veydeck"}',
    },
  };
}

/** 只接受完整的十六进制字节，不把输入到一半的内容截断成有效正文。 */
function parseHex(value: string): Uint8Array | null {
  const hex = value.replace(/[ \t\r\n]/g, "");
  if (hex.length % 2 || /[^0-9a-f]/i.test(hex)) return null;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++)
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

/** 与后端一致，按编码后的字节数计算长度。 */
export function bodyBytes(message: HttpMessage) {
  return message.body_format === "hex"
    ? parseHex(message.body)
    : new TextEncoder().encode(message.body);
}

/** 严格解码 UTF-8 并保留 BOM，无法无损切换时由界面保留原输入。 */
export function changeBodyFormat(
  message: HttpMessage,
  format: HttpMessage["body_format"],
): HttpMessage | null {
  if (message.body_format === format) return message;
  const bytes = bodyBytes(message);
  if (!bytes) return null;
  try {
    const body =
      format === "hex"
        ? Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(" ")
        : new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
            bytes,
          );
    return { ...message, body_format: format, body };
  } catch {
    return null;
  }
}

/** JSON 只调整字符串外的空白，避免丢掉重复键、大整数和数字原始精度。 */
export function formatJson(source: string, pretty: boolean): string {
  JSON.parse(source);
  const parts =
    source.match(/"(?:\\.|[^"\\])*"|[^\s"{}[\],:]+|[{}[\],:]/g) ?? [];
  let depth = 0;
  let result = "";
  const newline = () => (pretty ? "\n" + "  ".repeat(depth) : "");
  for (const [i, token] of parts.entries()) {
    if (token === "{" || token === "[") {
      result += token;
      if (parts[i + 1] !== "}" && parts[i + 1] !== "]") {
        if (++depth > 128) throw new Error("JSON nesting");
        result += newline();
      }
    } else if (token === "}" || token === "]") {
      if (parts[i - 1] !== "{" && parts[i - 1] !== "[") {
        depth--;
        result += newline();
      }
      result += token;
    } else if (token === ",") result += "," + newline();
    else if (token === ":") result += pretty ? ": " : ":";
    else result += token;
  }
  return result;
}

/** 预览直接取后端实际输出的传输层字节，二进制正文单独以十六进制表示。 */
export function httpPreview(preview: PacketPreviewResponse) {
  const span = preview.transport_payload;
  if (!span || !preview.http) return "";
  const payload = parseHex(
    preview.hex.slice(span.offset * 2, (span.offset + span.length) * 2),
  );
  if (!payload) return "";
  const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
  if (preview.http.body_format !== "hex") return decoder.decode(payload);
  const length = bodyBytes(preview.http)?.length ?? 0;
  return (
    decoder.decode(payload.subarray(0, payload.length - length)) +
    preview.http.body
  );
}
