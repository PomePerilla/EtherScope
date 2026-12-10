import { useEffect, useRef, useState } from "react";
import { Button } from "@carbon/react";
import { Close, FolderOpen, Renew } from "@carbon/react/icons";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useT } from "./i18n";
import { ViewHeading } from "./workbench";

interface CaptureFile {
  path: string;
  name: string;
  size: number;
  modifiedMs: number;
}
interface RecordingDirectory {
  path: string;
  files: CaptureFile[];
  error: string | null;
}
export type CaptureFileError = { path: string; message: string };
const PAGE_SIZE = 25;

export function CaptureFiles({
  active,
  busy,
  directory,
  recordingRevision,
  error,
  onBrowse,
  onOpen,
  onRecording,
  onClearError,
}: {
  active: boolean;
  busy: boolean;
  directory: string;
  recordingRevision: string;
  error: CaptureFileError | null;
  onBrowse: () => void;
  onOpen: (path: string) => void;
  onRecording: (launcher: HTMLElement) => void;
  onClearError: () => void;
}) {
  const t = useT();
  const [recent, setRecent] = useState<CaptureFile[] | null>(null);
  const [recordings, setRecordings] = useState<RecordingDirectory | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [page, setPage] = useState(0);
  const [recentError, setRecentError] = useState("");
  const [directoryError, setDirectoryError] = useState("");
  const recentRequest = useRef(0);

  useEffect(() => {
    if (!active) return;
    const sequence = ++recentRequest.current;
    setRecentError("");
    void invoke<CaptureFile[]>("recent_captures")
      .then((entries) => {
        if (sequence === recentRequest.current) setRecent(entries);
      })
      .catch((cause) => {
        if (sequence === recentRequest.current) setRecentError(String(cause));
      });
    return () => {
      recentRequest.current++;
    };
  }, [active, refresh]);

  useEffect(() => {
    const listener = listen("preferences-changed", () =>
      setRefresh((value) => value + 1),
    );
    return () => {
      void listener.then((unlisten) => unlisten());
    };
  }, []);

  useEffect(() => {
    if (!active) return;
    let current = true;
    setDirectoryError("");
    void invoke<RecordingDirectory>("recording_directory")
      .then((entries) => {
        if (current) setRecordings(entries);
      })
      .catch((cause) => {
        if (current) setDirectoryError(String(cause));
      });
    return () => {
      current = false;
    };
  }, [active, directory, refresh, recordingRevision]);

  useEffect(() => setPage(0), [directory]);
  const forget = async (path: string) => {
    const sequence = ++recentRequest.current;
    try {
      const next = await invoke<CaptureFile[]>("forget_recent_capture", {
        path,
      });
      if (sequence === recentRequest.current) {
        setRecent(next);
        if (error?.path === path) onClearError();
      }
    } catch (cause) {
      if (sequence === recentRequest.current) setRecentError(String(cause));
    }
  };

  const files = recordings?.path === directory ? recordings.files : [];
  const pageCount = Math.ceil(files.length / PAGE_SIZE);
  const pageIndex = Math.min(page, Math.max(pageCount - 1, 0));
  const recordingRows = files.slice(
    pageIndex * PAGE_SIZE,
    (pageIndex + 1) * PAGE_SIZE,
  );
  const errorInRecent = recent?.some((entry) => entry.path === error?.path);
  const rows = (entries: CaptureFile[], history = false) => (
    <ul className="pm-file-list">
      {entries.map((entry) => (
        <li key={entry.path}>
          <div className="pm-file-row">
            <button
              type="button"
              disabled={busy}
              title={entry.path}
              className="pm-file-open"
              onClick={() => onOpen(entry.path)}
            >
              <span>{entry.name}</span>
              {history && (
                <small>{entry.path.slice(0, -entry.name.length)}</small>
              )}
            </button>
            <span className="pm-file-size">
              {entry.size >= 1048576
                ? (entry.size / 1048576).toFixed(1) + " MiB"
                : entry.size.toLocaleString(document.documentElement.lang) +
                  " B"}
            </span>
            {history && (
              <Button
                type="button"
                kind="ghost"
                size="sm"
                hasIconOnly
                renderIcon={Close}
                iconDescription={t("移除打开记录") + " · " + entry.name}
                onClick={() => void forget(entry.path)}
              />
            )}
          </div>
          {error?.path === entry.path && (history || !errorInRecent) && (
            <p className="pm-file-error" role="status">
              {t(error.message)}
            </p>
          )}
        </li>
      ))}
    </ul>
  );
  return (
    <section className="pm-page pm-files" hidden={!active}>
      <ViewHeading title={t("文件")}>
        <Button
          kind="primary"
          size="sm"
          renderIcon={FolderOpen}
          disabled={busy}
          onClick={onBrowse}
        >
          {t("打开抓包")}
        </Button>
      </ViewHeading>
      {error &&
        ![...(recent ?? []), ...recordingRows].some(
          (entry) => entry.path === error.path,
        ) && (
          <p className="pm-file-error pm-file-notice" role="status">
            {t(error.message)}
          </p>
        )}
      <div className="pm-file-sections">
        <section
          className="pm-file-group"
          aria-labelledby="pm-file-recent-title"
        >
          <header>
            <h2 id="pm-file-recent-title">{t("最近打开")}</h2>
          </header>
          {recentError ? (
            <p className="pm-file-error" role="status">
              {t(recentError)}
            </p>
          ) : recent?.length ? (
            rows(recent, true)
          ) : (
            <p className="pm-file-empty">
              {t(recent ? "暂无打开记录" : "正在读取文件")}
            </p>
          )}
        </section>
        <section
          className="pm-file-group"
          aria-labelledby="pm-file-directory-title"
        >
          <header>
            <div>
              <h2 id="pm-file-directory-title">{t("录制目录")}</h2>
              {directory && <p title={directory}>{directory}</p>}
            </div>
            {directory && (
              <Button
                kind="ghost"
                size="sm"
                hasIconOnly
                renderIcon={Renew}
                iconDescription={t("刷新录制目录")}
                onClick={() => setRefresh((value) => value + 1)}
              />
            )}
          </header>
          {directoryError ||
          (recordings?.path === directory && recordings.error) ? (
            <p
              className="pm-file-error"
              title={directoryError || recordings?.error || ""}
              role="status"
            >
              {t("录制目录无法读取")}
            </p>
          ) : !directory ? (
            <div className="pm-file-empty">
              <Button
                kind="ghost"
                size="sm"
                onClick={(event) => onRecording(event.currentTarget)}
              >
                {t("设置录制目录")}
              </Button>
            </div>
          ) : recordings?.path !== directory ? (
            <p className="pm-file-empty">{t("正在读取文件")}</p>
          ) : files.length ? (
            rows(
              files.slice(pageIndex * PAGE_SIZE, (pageIndex + 1) * PAGE_SIZE),
            )
          ) : (
            <p className="pm-file-empty">{t("暂无录制文件")}</p>
          )}
          {pageCount > 1 && (
            <div className="pm-file-pagination">
              <Button
                kind="ghost"
                size="sm"
                disabled={pageIndex === 0}
                onClick={() => setPage(pageIndex - 1)}
              >
                {t("上一页")}
              </Button>
              <span>
                {pageIndex + 1} / {pageCount}
              </span>
              <Button
                kind="ghost"
                size="sm"
                disabled={pageIndex + 1 >= pageCount}
                onClick={() => setPage(pageIndex + 1)}
              >
                {t("下一页")}
              </Button>
            </div>
          )}
        </section>
      </div>
    </section>
  );
}
