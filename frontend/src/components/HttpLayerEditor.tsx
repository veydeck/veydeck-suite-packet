/** HTTP/1.x 专用表单，头部按行编辑，正文显式切换字节表示。 */
import { useId, useState } from "react";
import { VeyButton, VeyInput, VeySelect, VeyTabs } from "@veydeck/react";
import {
  bodyBytes,
  changeBodyFormat,
  formatJson,
  statusReasons,
} from "../httpEditor";
import { useLocale } from "../i18n";
import type { HttpHeader, HttpMessage } from "../types";

const methods = [
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
  "CONNECT",
  "TRACE",
];
const commonHeaders = [
  "Host",
  "Content-Type",
  "Accept",
  "Accept-Language",
  "Cache-Control",
  "Connection",
  "User-Agent",
  "Authorization",
  "Cookie",
  "Set-Cookie",
  "Server",
  "Location",
  "Date",
  "Referer",
  "Origin",
  "ETag",
  "Last-Modified",
];

/** 原生 datalist 支持建议和自由输入，适用于自定义方法、状态码及头字段。 */
function SuggestedInput({
  value,
  label,
  options,
  onChange,
}: {
  value: string;
  label: string;
  options: string[];
  onChange: (value: string) => void;
}) {
  const id = useId();
  return (
    <>
      <input
        className="http-suggest"
        autoComplete="off"
        aria-label={label}
        placeholder={label}
        list={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      <datalist id={id}>
        {options.map((option) => (
          <option value={option} key={option} />
        ))}
      </datalist>
    </>
  );
}

/** 首行切换请求或响应时保留两组输入和正文，不重置已有字段。 */
export function HttpLayerEditor({
  message,
  onChange,
}: {
  message: HttpMessage;
  onChange: (next: HttpMessage) => void;
}) {
  const { dict } = useLocale();
  const l = dict.http;
  const [conversionError, setConversionError] = useState(false);
  const request = message.kind === "request";
  const headers = message.headers;
  const bytes = bodyBytes(message);
  const noBody =
    !request &&
    (/^1\d\d$/.test(message.status) || ["204", "304"].includes(message.status));
  const autoLength =
    !noBody &&
    (!request || !!bytes?.length) &&
    !headers.some((h) => h.name.toLowerCase() === "content-length");
  const isJson = message.body_format === "json";
  let validJson = true;
  if (isJson && message.body) {
    try {
      JSON.parse(message.body);
    } catch {
      validJson = false;
    }
  }

  /** 一次更新整条消息，保证预览始终对应同一份表单。 */
  function update(patch: Partial<HttpMessage>) {
    setConversionError(false);
    onChange({ ...message, ...patch });
  }

  /** 对同名头按下标操作，保留其相对顺序及未修改的空白。 */
  function changeHeader(index: number, patch: Partial<HttpHeader>) {
    update({
      headers: headers.map((h, i) => (i === index ? { ...h, ...patch } : h)),
    });
  }

  /** 通过重排数组移动整行，重复字段不做合并。 */
  function move(index: number, delta: number) {
    const next = [...headers];
    [next[index], next[index + delta]] = [next[index + delta], next[index]];
    update({ headers: next });
  }

  /** 切换编码失败时保持选项与原数据不变。 */
  function changeFormat(format: string) {
    const next = changeBodyFormat(
      message,
      format as HttpMessage["body_format"],
    );
    if (next) update(next);
    else setConversionError(true);
  }

  /** 只有用户主动操作时才改写 JSON 的缩进。 */
  function adjustJson(pretty: boolean) {
    try {
      update({ body: formatJson(message.body, pretty) });
    } catch {
      setConversionError(true);
    }
  }

  /** 输入不完整时仅提示，不自动重写用户正文。 */
  function feedback() {
    if (!bytes) return l.invalidHex;
    if (conversionError && !isJson) return l.invalidText;
    if (!validJson || conversionError) return l.invalidJson;
    if (noBody && message.body) return l.noBody;
    return "";
  }

  return (
    <section className="http-editor" data-ui="http-editor">
      <VeyTabs
        variant="inline"
        value={message.kind}
        tabs={[
          { name: "request", label: l.request },
          { name: "response", label: l.response },
        ]}
        onChange={(kind) =>
          update({ kind: kind === "request" ? "request" : "response" })
        }
      />
      <div className="http-start" data-slot="http-start-line">
        <label className="packet-form-field">
          {request ? l.method : l.status}
          {request ? (
            <SuggestedInput
              label={l.method}
              options={methods}
              value={message.method}
              onChange={(method) => update({ method })}
            />
          ) : (
            <SuggestedInput
              label={l.status}
              options={Object.keys(statusReasons)}
              value={message.status}
              onChange={(status) =>
                update({ status, reason: statusReasons[status] ?? "" })
              }
            />
          )}
        </label>
        <label className="packet-form-field">
          {request ? l.target : l.reason}
          <VeyInput
            ariaLabel={request ? l.target : l.reason}
            value={request ? message.target : message.reason}
            onChange={(value) =>
              update(request ? { target: value } : { reason: value })
            }
          />
        </label>
        <label className="packet-form-field">
          {l.version}
          <VeySelect
            value={message.version}
            options={["1.0", "1.1"].map((value) => ({
              value,
              label: "HTTP/" + value,
            }))}
            onChange={(value) =>
              update({ version: value === "1.0" ? "1.0" : "1.1" })
            }
          />
        </label>
      </div>
      <div className="http-section-title">
        <strong>
          {l.headers} ({headers.length + Number(autoLength)})
        </strong>
        <VeyButton
          size="small"
          type="secondary"
          data-ui="http-add-header"
          onClick={() =>
            update({
              headers: [...headers, { name: "", value: "", whitespace: " " }],
            })
          }
        >
          {l.add}
        </VeyButton>
      </div>
      <div className="http-headers" data-slot="http-headers">
        {headers.map((header, index) => {
          const length =
            header.name.toLowerCase() === "content-length" && !noBody;
          return (
            <div
              className="http-header-row"
              key={index}
              data-slot="http-header"
            >
              <SuggestedInput
                label={l.name}
                value={header.name}
                options={commonHeaders}
                onChange={(name) =>
                  changeHeader(index, {
                    name,
                    ...(name.toLowerCase() === "content-length"
                      ? { value: String(bytes?.length ?? 0) }
                      : {}),
                  })
                }
              />
              <VeyInput
                ariaLabel={l.value}
                placeholder={l.value}
                readOnly={length}
                value={
                  length ? `${bytes?.length ?? "–"} · ${l.auto}` : header.value
                }
                onChange={(value) => changeHeader(index, { value })}
              />
              <div className="http-actions">
                <VeyButton
                  size="small"
                  type="secondary"
                  aria-label={dict.actions.moveUp}
                  title={dict.actions.moveUp}
                  disabled={index === 0}
                  onClick={() => move(index, -1)}
                >
                  ↑
                </VeyButton>
                <VeyButton
                  size="small"
                  type="secondary"
                  aria-label={dict.actions.moveDown}
                  title={dict.actions.moveDown}
                  disabled={index === headers.length - 1}
                  onClick={() => move(index, 1)}
                >
                  ↓
                </VeyButton>
                <VeyButton
                  size="small"
                  type="danger"
                  aria-label={dict.actions.remove}
                  title={dict.actions.remove}
                  onClick={() =>
                    update({ headers: headers.filter((_, i) => index !== i) })
                  }
                >
                  ×
                </VeyButton>
              </div>
            </div>
          );
        })}
        {autoLength ? (
          <div className="http-auto-length" data-slot="http-auto-length">
            Content-Length{" "}
            <span>
              {bytes?.length ?? "–"} · {l.auto}
            </span>
          </div>
        ) : null}
      </div>
      <div className="http-section-title">
        <strong>{l.body}</strong>
        <span>{bytes?.length ?? "–"} B</span>
      </div>
      <div className="http-actions">
        <VeyTabs
          variant="inline"
          value={message.body_format}
          tabs={[
            { name: "text", label: l.text },
            { name: "json", label: "JSON" },
            { name: "hex", label: l.hex },
          ]}
          onChange={changeFormat}
        />
        {isJson && (
          <>
            <VeyButton
              size="small"
              type="secondary"
              disabled={!validJson || !message.body}
              onClick={() => adjustJson(true)}
            >
              {l.format}
            </VeyButton>
            <VeyButton
              size="small"
              type="secondary"
              disabled={!validJson || !message.body}
              onClick={() => adjustJson(false)}
            >
              {l.compact}
            </VeyButton>
          </>
        )}
      </div>
      <VeyInput
        data-ui="http-body"
        ariaLabel={l.body}
        type="textarea"
        rows={6}
        value={message.body}
        invalid={!bytes || !validJson}
        onChange={(body) => update({ body })}
      />
      <div className="http-feedback" role="status">
        {feedback()}
      </div>
    </section>
  );
}
