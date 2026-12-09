import type { Incident } from "./types";
import { applyFilters, formatTime, kpis, levelOf, parseTime } from "./utils";

const rows = [
  { alert_id: "a", severity: 12, rule_desc: "Ransom", hostname: "h1", src_ip: "1.1.1.1", user: "bob", mitre_technique: "T1486" },
  { alert_id: "b", severity: 5, rule_desc: "sshd fail", hostname: "h2", src_ip: null, user: null, mitre_technique: "T1110.001" },
  { alert_id: "c", severity: null, rule_desc: "Info", hostname: "h2", src_ip: null, user: "amy", mitre_technique: null },
] as Incident[];

test("niveaux de gravité", () => {
  expect(levelOf(15).key).toBe("critical");
  expect(levelOf(12).key).toBe("critical");
  expect(levelOf(8).key).toBe("high");
  expect(levelOf(5).key).toBe("medium");
  expect(levelOf(0).key).toBe("low");
  expect(levelOf(null).key).toBe("low");
  expect(levelOf("abc").key).toBe("low");
});

test("dates Wazuh (+0000) lues correctement, valeurs invalides tolérées", () => {
  expect(parseTime("2026-11-11T20:48:33.136+0000")!.toISOString()).toBe("2026-11-11T20:48:33.136Z");
  expect(parseTime(null)).toBeNull();
  expect(parseTime("pas une date")).toBeNull();
  expect(formatTime(null)).toBe("—");
  expect(formatTime("pas une date")).toBe("pas une date");
});

test("filtres : recherche, gravité, technique, machine, valeurs nulles", () => {
  expect(applyFilters(rows, {}).length).toBe(3);
  expect(applyFilters(rows, { query: "SSHD" }).map((r) => r.alert_id)).toEqual(["b"]);
  expect(applyFilters(rows, { query: "amy" }).map((r) => r.alert_id)).toEqual(["c"]);
  expect(applyFilters(rows, { level: "critical" }).map((r) => r.alert_id)).toEqual(["a"]);
  expect(applyFilters(rows, { technique: "T1110.001" }).map((r) => r.alert_id)).toEqual(["b"]);
  expect(applyFilters(rows, { host: "h2" }).length).toBe(2);
  expect(applyFilters(rows, { host: "h2", level: "medium" }).map((r) => r.alert_id)).toEqual(["b"]);
});

test("indicateurs", () => {
  expect(kpis(rows)).toEqual({ total: 3, urgent: 1, hosts: 2, techniques: 2 });
  expect(kpis([])).toEqual({ total: 0, urgent: 0, hosts: 0, techniques: 0 });
});
