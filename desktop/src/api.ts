import { invoke, Channel } from "@tauri-apps/api/core";
import { contextKey, type SourceContext, type ViewInfo } from "./types";
let next = 0;
export async function request<T = void>(
  action: string,
  payload: unknown = {},
): Promise<T> {
  const requestId = String(++next);
  const reply = await invoke<{
    requestId: string;
    revision: string;
    result: T;
  }>("request", { requestId, action, payload });
  if (reply.requestId !== requestId) throw Error("Stale response");
  return reply.result;
}
export async function subscribe(onInfo: (info: ViewInfo) => void) {
  const channel = new Channel<ViewInfo>();
  channel.onmessage = (info) => {
    try {
      onInfo(info);
    } finally {
      void invoke("ack_events");
    }
  };
  await invoke("subscribe", { channel });
  return channel;
}
export const choose = (kind: string) =>
  invoke<string | null>("choose_path", { kind });

// The engine can change sources before the channel delivers its next revision.
export async function obsoleteSource(error: unknown, context: SourceContext) {
  if (!String(error).includes("Source generation changed")) return false;
  const current = await invoke<ViewInfo>("view_info").catch(() => null);
  return (
    current !== null && contextKey(current.context) !== contextKey(context)
  );
}
