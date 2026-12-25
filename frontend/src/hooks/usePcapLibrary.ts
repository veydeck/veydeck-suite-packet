import {
  useCallback,
  useEffect,
  useEffectEvent,
  useRef,
  useState,
} from "react";
import { packetApi } from "../api";
import { useLocale } from "../i18n";
import type { PcapFile, PacketFilters, PacketListResponse } from "../types";
import type { useToasts } from "./useToasts";

type Notify = ReturnType<typeof useToasts>["addToast"];

/** 列表只保留选中 ID，解析进度更新不会改变数据包查询条件。 */
export function usePcapLibrary(addToast: Notify) {
  const { dict } = useLocale();
  const [pcaps, setPcaps] = useState<PcapFile[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const selectedPcap = pcaps.find((file) => file.id === selectedId) ?? null;
  const imported = useRef(
    new URLSearchParams(window.location.search).get("pcapId"),
  );
  const [loadingPcaps, setLoadingPcaps] = useState(true);
  const [listFailed, setListFailed] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [deletePcapId, setDeletePcapId] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState<PacketFilters>({
    protocol: "",
    srcIp: "",
    dstIp: "",
    port: "",
  });
  const current = useRef<AbortController | null>(null);
  const failed = useRef(false);

  /** 切换文件后从第一页开始，手动选择优先于入口参数。 */
  function selectPcap(file: PcapFile) {
    imported.current = null;
    setSelectedId(file.id);
    setPage(1);
  }

  /** 手动刷新替代旧请求，轮询失败直到下一次成功才重新提示。 */
  const fetchPcaps = useCallback(
    async (manual = true) => {
      if (current.current && !manual) return;
      current.current?.abort();
      const controller = new AbortController();
      current.current = controller;
      setLoadingPcaps(true);
      try {
        const data = await packetApi.listPcaps(controller.signal);
        if (controller.signal.aborted) return;
        setPcaps(data);
        setListFailed(false);
        failed.current = false;
        const target = data.find((file) => file.id === imported.current);
        imported.current = null;
        if (target) selectPcap(target);
        else
          setSelectedId((id) =>
            data.some((file) => file.id === id) ? id : null,
          );
      } catch (error) {
        if (controller.signal.aborted) return;
        setListFailed(true);
        if (manual || !failed.current)
          addToast(
            "error",
            dict.pcaps.listLoadFailed,
            (error as Error).message,
          );
        failed.current = true;
      } finally {
        if (current.current === controller) {
          current.current = null;
          setLoadingPcaps(false);
        }
      }
    },
    [addToast, dict.pcaps.listLoadFailed],
  );

  /** 复用已打开的工作区，刷新列表后按成品 ID 定位，避免旧筛选条件隐藏新数据。 */
  function openImported(id: string) {
    imported.current = id;
    if (selectedId !== id) {
      setFilters({ protocol: "", srcIp: "", dstIp: "", port: "" });
      setDeletePcapId(null);
    }
    void fetchPcaps();
  }

  const initialRead = useEffectEvent(() => void fetchPcaps(false));
  useEffect(() => {
    initialRead();
    return () => {
      current.current?.abort();
      current.current = null;
    };
  }, []);
  const parsing = pcaps.some(
    (file) => file.status === "queued" || file.status === "parsing",
  );
  useEffect(() => {
    if (!parsing || loadingPcaps) return;
    const timer = window.setTimeout(() => void fetchPcaps(false), 1000);
    return () => window.clearTimeout(timer);
  }, [fetchPcaps, parsing, loadingPcaps, pcaps]);

  /** 写操作完成后废弃更早的列表快照，防止文件消失或被重新插入。 */
  function invalidateRead() {
    current.current?.abort();
    current.current = null;
    setLoadingPcaps(false);
  }

  /** 上传后立即显示服务端返回的文件，再跟踪解析状态。 */
  async function uploadPcap(file: File) {
    if (file.size > 512 * 1024 * 1024) {
      addToast("error", dict.pcaps.uploadFailed, dict.pcaps.limit);
      return;
    }
    setUploading(true);
    try {
      const uploaded = await packetApi.uploadPcap(file);
      invalidateRead();
      setPcaps((files) => [
        uploaded,
        ...files.filter((item) => item.id !== uploaded.id),
      ]);
      selectPcap(uploaded);
      addToast("success", dict.pcaps.uploadedOk, dict.pcaps.uploadedMsg);
      void fetchPcaps(false);
    } catch (error) {
      addToast("error", dict.pcaps.uploadFailed, (error as Error).message);
    } finally {
      setUploading(false);
    }
  }

  /** 原位更新任务，避免轮询晚到覆盖取消或重试结果。 */
  async function changeTask(id: string, action: "cancel" | "retry") {
    try {
      const next = await packetApi.changeTask(id, action);
      invalidateRead();
      setPcaps((files) => files.map((file) => (file.id === id ? next : file)));
      if (action === "retry" && selectedId === id) setPage(1);
    } catch (error) {
      addToast("error", dict.pcaps.taskFailed, (error as Error).message);
    } finally {
      void fetchPcaps(false);
    }
  }

  /** 删除操作只影响对应文件，不清空已切换到的其他文件。 */
  async function confirmDeletePcap() {
    if (!deletePcapId) return;
    try {
      await packetApi.deletePcap(deletePcapId);
      invalidateRead();
      setPcaps((files) => files.filter((file) => file.id !== deletePcapId));
      setSelectedId((id) => (id === deletePcapId ? null : id));
      addToast("success", dict.pcaps.deleteOk, dict.pcaps.deleteMsg);
    } catch (error) {
      addToast("error", dict.pcaps.deleteTitle, (error as Error).message);
    } finally {
      setDeletePcapId(null);
    }
  }
  return {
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
  };
}

/** 查询已提交的数据包，取消被新筛选条件或翻页取代的请求。 */
export function usePacketPage(
  fileId: string | undefined,
  count: number,
  page: number,
  pageSize: number,
  filters: PacketFilters,
  addToast: Notify,
) {
  const { dict } = useLocale();
  const cursor = useRef<{ key: string; page: number; index: number } | null>(
    null,
  );
  const filtered = Boolean(
    filters.protocol || filters.srcIp || filters.dstIp || filters.port,
  );
  // 无筛选时已填满的页不用随进度重复取数。
  const revision = filtered ? count : Math.min(count, page * pageSize);
  const currentRevision = useEffectEvent(() => revision);
  const requestedRevision = useRef(0);
  const [result, setResult] = useState<{
    id: string;
    data: PacketListResponse;
  }>();
  const [loadingPackets, setLoading] = useState(false);
  const [pageFailed, setPageFailed] = useState(false);
  const [attempt, retry] = useState(0);
  const report = useEffectEvent((error: unknown) =>
    addToast("error", dict.pcaps.packetsFailed, (error as Error).message),
  );
  useEffect(() => {
    setPageFailed(false);
    if (!fileId) {
      cursor.current = null;
      setResult(undefined);
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    const { signal } = controller;
    setLoading(true);
    requestedRevision.current = currentRevision();
    const key = JSON.stringify([fileId, filters, pageSize]);
    const previous = cursor.current;
    const after =
      previous?.key === key && previous.page + 1 === page
        ? previous.index
        : undefined;
    void packetApi
      .listPackets(fileId, page, pageSize, filters, signal, after)
      .then((data) => {
        if (!signal.aborted) {
          const last = data.items.at(-1);
          cursor.current =
            last && data.items.length === pageSize
              ? { key, page, index: last.index }
              : null;
          setResult({ id: fileId, data });
        }
      })
      .catch((error) => {
        if (signal.aborted) return;
        setPageFailed(true);
        report(error);
      })
      .finally(() => {
        if (!signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [fileId, page, pageSize, filters, attempt]);

  // 解析进度变化时合并刷新，避免慢筛选被每秒一次的轮询反复取消。
  useEffect(() => {
    if (
      fileId &&
      !loadingPackets &&
      !pageFailed &&
      requestedRevision.current !== revision
    ) {
      retry((value) => value + 1);
    }
  }, [fileId, loadingPackets, pageFailed, revision]);
  const data = result?.id === fileId ? result?.data : undefined;
  return {
    packets: data?.items ?? [],
    totalPackets: filtered
      ? (data?.total ?? 0)
      : Math.max(count, data?.total ?? 0),
    loadingPackets,
    pageFailed,
    retryPage: () => retry((n) => n + 1),
  };
}
