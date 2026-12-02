import type { PacketSummary } from "./types";
export const packetColumns = [
  "id",
  "timestampNs",
  "source",
  "destination",
  "protocol",
  "length",
  "summary",
] as const;
export function packetClock(ns: string, valid = true) {
  if (!valid) return "—";
  const n = BigInt(ns),
    ms = n / 1000000n - (n < 0n && n % 1000000n ? 1n : 0n);
  const date = new Date(Number(ms)),
    pad = (v: number, length = 2) => String(v).padStart(length, "0");
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}.${pad(date.getMilliseconds(), 3)}`;
}
export function packetCell(
  packet: PacketSummary,
  column: string,
  t: (s: string) => string,
) {
  if (column === "timestampNs")
    return packetClock(packet.timestampNs, packet.timestampValid);
  const value = String(packet[column as keyof PacketSummary] ?? packet.summary);
  return column === "summary" || column === "protocol" ? t(value) : value;
}
export function addressExpression(
  address: string,
  direction: "src" | "dst",
): string | null {
  if (!/^[\da-fA-F:.]+$/.test(address)) return null;
  const protocol = /^[\da-fA-F]{2}(:[\da-fA-F]{2}){5}$/.test(address)
    ? "eth"
    : address.includes(":")
      ? "ipv6"
      : "ip";
  return `${protocol}.${direction} == ${JSON.stringify(address)}`;
}
