import { describe, expect, it } from "vitest";
import { messages, translate } from "./i18n";
import legacy from "./legacy-messages.json";
describe("three-language catalog", () => {
  it("provides three nonempty variants with matching placeholders", () => {
    for (const row of [...legacy, ...messages]) {
      expect(row).toHaveLength(3);
      expect(row.every((value) => value.trim().length > 0)).toBe(true);
      const placeholders = (value: string) =>
        value.match(/%\d+|\{\d+\}/g)?.sort() ?? [];
      expect(placeholders(row[1])).toEqual(placeholders(row[0]));
      expect(placeholders(row[2])).toEqual(placeholders(row[0]));
    }
  });
  it("translates the new timeline and command entries", () => {
    expect(translate("流量时间轴", "en")).toBe("Traffic timeline");
    expect(translate("设置选区起点", "zh-TW")).toBe("設定選區起點");
    expect(translate("命令面板", "en")).toBe("Command palette");
    expect(translate("移动选区", "zh-TW")).toBe("移動選區");
  });
  it("normalizes legacy errors and keeps packet and analysis labels concise", () => {
    expect(translate("Error: 应用字段无效，请重新选择", "en")).toBe(
      "Invalid application field",
    );
    expect(translate("来源已重置，请重新分析", "zh-TW")).toBe("來源已重設");
    expect(translate("未捕获或无法确认，不作推断", "zh-CN")).toBe("未记录 FCS");
    expect(translate("未捕获或无法确认，不作推断", "en")).toBe(
      "FCS not recorded",
    );
    expect(translate("未捕获或无法确认，不作推断", "zh-TW")).toBe("未記錄 FCS");
    expect(translate("示例", "en")).toBe("Examples");
    expect(translate("快捷键", "zh-TW")).toBe("鍵盤快捷鍵");
  });
});
