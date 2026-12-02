import { describe, expect, it } from "vitest";
import { addressExpression, packetClock, packetCell } from "./packet-display";
import type { PacketSummary } from "./types";
describe("packet readout and shortcuts", () => {
  it("uses the visible local clock for both cells and copied rows", () => {
    const timestampNs = (
      BigInt(new Date(2026, 0, 1, 12, 34, 56, 789).getTime()) * 1000000n
    ).toString();
    expect(packetClock(timestampNs)).toBe("12:34:56.789");
    expect(
      packetCell(
        { timestampNs, timestampValid: true } as PacketSummary,
        "timestampNs",
        (s) => s,
      ),
    ).toBe("12:34:56.789");
    expect(packetClock(timestampNs, false)).toBe("—");
    expect(packetClock("-1").slice(-3)).toBe("999");
  });
  it("maps MAC, IPv4 and IPv6 shortcuts to supported expression fields", () => {
    expect(addressExpression("02:00:00:00:00:01", "src")).toBe(
      'eth.src == "02:00:00:00:00:01"',
    );
    expect(addressExpression("2001:db8::1", "dst")).toBe(
      'ipv6.dst == "2001:db8::1"',
    );
    expect(addressExpression("192.0.2.1", "src")).toBe('ip.src == "192.0.2.1"');
    expect(addressExpression("", "dst")).toBeNull();
    expect(addressExpression('192.0.2.1" or tcp', "dst")).toBeNull();
  });
});
