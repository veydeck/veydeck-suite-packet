import { useEffect, useRef } from "react";
import * as echarts from "echarts";
import { suiteBridge } from "../suiteBridge";
import {
  VeyButton,
  VeyDialog,
  VeyLoading,
  VeyTable,
  type VeyTableColumn,
} from "@veydeck/react";
import type { StatsData } from "../types";

interface StatsDialogProps {
  visible: boolean;
  loading: boolean;
  stats: StatsData | null;
  labels: {
    title: string;
    loading: string;
    chartTitle: string;
    seriesName: string;
    topSrc: string;
    topDst: string;
    topPorts: string;
    total: string;
    ip: string;
    count: string;
    port: string;
    connections: string;

    retry: string;
    close: string;
  };
  onRetry: () => void;
  onClose: () => void;
}

export function StatsDialog({
  visible,
  loading,
  stats,
  labels,
  onRetry,
  onClose,
}: StatsDialogProps) {
  const chartRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!visible || loading || !stats || !chartRef.current) return;

    const chart = echarts.init(chartRef.current);
    chart.setOption({
      backgroundColor: "transparent",
      title: {
        text: labels.chartTitle,
        left: "center",
        textStyle: { fontSize: 15 },
      },
      tooltip: { trigger: "item" },
      legend: {
        orient: "horizontal",
        bottom: 0,
      },
      series: [
        {
          name: labels.seriesName,
          type: "pie",
          radius: "56%",
          center: ["50%", "46%"],
          data: Object.entries(stats.protocol_distribution).map(
            ([name, value]) => ({
              name,
              value,
            }),
          ),
        },
      ],
    });

    // SDK 订阅时立即回传当前主题，仅更新配色以保留图例选择和画布。
    const unsubscribe = suiteBridge.subscribeTheme(() => {
      const styles = getComputedStyle(chart.getDom());
      const token = (name: string) => styles.getPropertyValue(name).trim();
      const primary = token("--vdl-text-primary");
      const secondary = token("--vdl-text-secondary");
      chart.setOption({
        title: { textStyle: { color: primary } },
        legend: { textStyle: { color: secondary } },
        tooltip: {
          backgroundColor: token("--vdl-bg-panel"),
          borderColor: token("--vdl-border-default"),
          textStyle: { color: primary },
        },
        series: [{ type: "pie", label: { color: secondary } }],
      });
    });
    const resize = () => chart.resize();
    window.addEventListener("resize", resize);
    return () => {
      window.removeEventListener("resize", resize);
      unsubscribe();
      chart.dispose();
    };
  }, [labels.chartTitle, labels.seriesName, loading, stats, visible]);

  if (!visible) return null;

  const ipColumns: VeyTableColumn<{ ip: string; count: number }>[] = [
    { prop: "ip", label: labels.ip },
    { prop: "count", label: labels.count, width: 120, align: "right" },
  ];
  const portColumns: VeyTableColumn<{ port: number; count: number }>[] = [
    { prop: "port", label: labels.port },
    { prop: "count", label: labels.connections, width: 120, align: "right" },
  ];

  return (
    <VeyDialog
      visible={visible}
      title={labels.title}
      width="min(980px, calc(100vw - 48px))"
      data-ui="stats-dialog"
      onClose={onClose}
      footer={
        <div className="packet-actions">
          <VeyButton type="secondary" size="small" onClick={onClose}>
            {labels.close}
          </VeyButton>
        </div>
      }
    >
      <div className="packet-stats-body">
        {loading ? (
          <VeyLoading loading text={labels.loading} />
        ) : !stats ? (
          <div className="packet-empty-wrap">
            <VeyButton data-ui="retry-dialog" onClick={onRetry}>
              {labels.retry}
            </VeyButton>
          </div>
        ) : (
          <>
            <div className="packet-total-line">
              {labels.total} <strong>{stats.total_packets}</strong>
            </div>
            <div className="chart-container" ref={chartRef} />
            <div className="packet-stats-grid">
              <div className="packet-card">
                <h4>{labels.topSrc}</h4>
                <div className="packet-card-table">
                  <VeyTable
                    data={stats.top_src_ips}
                    columns={ipColumns}
                    border
                  />
                </div>
              </div>
              <div className="packet-card">
                <h4>{labels.topDst}</h4>
                <div className="packet-card-table">
                  <VeyTable
                    data={stats.top_dst_ips}
                    columns={ipColumns}
                    border
                  />
                </div>
              </div>
              <div className="packet-card">
                <h4>{labels.topPorts}</h4>
                <div className="packet-card-table">
                  <VeyTable
                    data={stats.top_dst_ports}
                    columns={portColumns}
                    border
                  />
                </div>
              </div>
            </div>
          </>
        )}
      </div>
    </VeyDialog>
  );
}
