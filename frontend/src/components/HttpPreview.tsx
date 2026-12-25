/** 预览 HTTP 实际载荷，十六进制页仍展示整帧。 */
import { useState } from "react";
import { VeyButton, VeyTabs } from "@veydeck/react";
import { httpPreview } from "../httpEditor";
import { useLocale } from "../i18n";
import type { PacketPreviewResponse } from "../types";
import { HexDump } from "./HexDump";

/** 预览切换不改变草稿或导出数据。 */
export function HttpPreview({
  preview,
  loading,
}: {
  preview: PacketPreviewResponse;
  loading: boolean;
}) {
  const { dict } = useLocale();
  const l = dict.http;
  const [view, setView] = useState("http");
  const [copy, setCopy] = useState<{ text: string; ok: boolean } | null>(null);
  const text = httpPreview(preview);
  /** 只复制当前预览文本，不把二进制正文当作 UTF-8 处理。 */
  async function copyMessage() {
    try {
      await navigator.clipboard.writeText(text);
      setCopy({ text, ok: true });
    } catch {
      setCopy({ text, ok: false });
    }
  }
  return (
    <div className="packet-preview-block is-hex" data-ui="http-preview">
      <div className="http-section-title">
        <VeyTabs
          variant="inline"
          value={view}
          tabs={[
            { name: "http", label: l.message },
            { name: "hex", label: l.hex },
          ]}
          onChange={setView}
        />
        {view === "http" && (
          <VeyButton
            type="secondary"
            size="small"
            disabled={loading}
            onClick={() => void copyMessage()}
          >
            {copy?.text === text && copy.ok ? l.copied : dict.actions.copy}
          </VeyButton>
        )}
      </div>
      {view === "hex" ? (
        <HexDump hex={preview.hex} emptyText={dict.detail.noHex} />
      ) : (
        <>
          {copy?.text === text && !copy.ok ? (
            <span role="status">{l.copyFailed}</span>
          ) : null}
          {preview.http?.body_format === "hex" ? (
            <span className="packet-preview-label">{l.binary}</span>
          ) : null}
          <pre className="http-message" data-slot="http-message">
            {text}
          </pre>
        </>
      )}
    </div>
  );
}
