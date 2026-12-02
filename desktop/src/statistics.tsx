import { useEffect, useRef, useState } from "react";
import { request } from "./api";
import { contextKey, type ViewInfo, type SourceContext } from "./types";
import { formatBytes } from "./timeline";
import { useT } from "./i18n";
interface Statistics {
  context: SourceContext;
  packets: string;
  visiblePackets: string;
  bytes: string;
  errors: string;
  protocols: {
    protocol: string;
    packets: string;
    visiblePackets: string;
    bytes: string;
    visibleBytes: string;
  }[];
}
export function StatisticsPanel({
  info,
  onError,
}: {
  info: ViewInfo;
  onError: (e: unknown) => void;
}) {
  const [data, setData] = useState<Statistics | null>(null),
    current = useRef(info),
    t = useT();
  current.current = info;
  const key = contextKey(info.context);
  useEffect(() => {
    let alive = true,
      pending = false,
      seen = "";
    setData(null);
    const update = async () => {
      const source = current.current;
      if (pending || seen === source.revision) return;
      pending = true;
      try {
        const result = await request<Statistics>("statistics", {
          context: source.context,
        });
        if (
          alive &&
          contextKey(result.context) === contextKey(current.current.context)
        ) {
          setData(result);
          seen = source.revision;
        }
      } catch (e) {
        if (alive) onError(e);
      } finally {
        pending = false;
      }
    };
    void update();
    const timer = setInterval(update, 1000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [key]);
  return (
    <div className="statistics">
      <div className="stat-summary">
        <div>
          <span>{t("已保留")}</span>
          <strong>{data?.packets ?? "—"}</strong>
        </div>
        <div>
          <span>{t("显示")}</span>
          <strong>{data?.visiblePackets ?? "—"}</strong>
        </div>
        <div>
          <span>{t("捕获字节")}</span>
          <strong>{formatBytes(Number(data?.bytes ?? 0))}</strong>
        </div>
      </div>
      <div className="stat-columns">
        <span>{t("协议")}</span>
        <span>
          {t("显示")} / {t("已保留")}
        </span>
      </div>
      {data?.protocols.map((row) => (
        <div
          className="stat-row"
          key={row.protocol}
          title={
            formatBytes(Number(row.visibleBytes)) +
            " / " +
            formatBytes(Number(row.bytes))
          }
        >
          <span>{row.protocol}</span>
          <meter
            value={Number(row.packets)}
            max={Math.max(1, Number(data.packets))}
          />
          <span>
            {row.visiblePackets} / {row.packets}
          </span>
        </div>
      ))}
    </div>
  );
}
