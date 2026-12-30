import { describe, expect, it } from "vitest";
import { errorMessage } from "./api";
import { duration, utcTime } from "./format";
import { layout, reach } from "./graph";
import { stages } from "./stages";
import type { Incident } from "./types";

const link = (parent_id: string, child_id: string) => ({ parent_id, child_id });
const demo = [link("A1", "A2"), link("A1", "A3"), link("A1", "A4"), link("A1", "A5"), link("A3", "A6"), link("A3", "A7"), link("A3", "A5")];

describe("graph", () => {
  it("follows delegation down and up, and survives cycles", () => {
    expect([...reach(demo, "A3", "down")].sort()).toEqual(["A5", "A6", "A7"]);
    expect([...reach(demo, "A6", "up")].sort()).toEqual(["A1", "A3"]);
    expect([...reach([link("A", "B"), link("B", "A")], "A", "down")]).toEqual(["B"]);
  });
  it("gives every agent its own position, with children below their parent", () => {
    const ids = ["A1", "A2", "A3", "A4", "A5", "A6", "A7"];
    const p = layout(ids, demo);
    expect(new Set(ids.map((id) => `${p[id].x},${p[id].y}`)).size).toBe(7);
    expect(p.A6.y).toBeGreaterThan(p.A3.y);
    expect((p.A6.x + p.A7.x) / 2).toBe(p.A3.x);
  });
  it("lays out a graph that has no root", () => {
    expect(Object.keys(layout(["A", "B"], [link("A", "B"), link("B", "A")]))).toHaveLength(2);
  });
});

describe("format", () => {
  it("formats durations and UTC times", () => {
    expect([duration(5000), duration(65_000), duration(3_660_000)]).toEqual(["5s", "1m 05s", "1h 01m"]);
    expect(utcTime("2026-12-30T04:05:06+00:00")).toBe("04:05:06");
  });
  it("turns API errors into readable text", () => {
    expect(errorMessage({ detail: "No." }, 409)).toBe("No.");
    expect(errorMessage({ detail: [{ loc: ["body", "max_depth"], msg: "too small" }] }, 422)).toBe("max depth: too small");
    expect(errorMessage(null, 502)).toContain("not responding");
  });
});

describe("stages", () => {
  const base = { analysis: null, actions_total: 0, actions_succeeded: 0, actions_failed: 0, tests_total: 0, tests_passed: 0, reports: [], state: "open" } as unknown as Incident;
  const by = (i: Partial<Incident>) => Object.fromEntries(stages({ ...base, ...i } as Incident).map((s) => [s.key, s.state]));
  it("never reports containment as done while an action failed", () => {
    expect(by({ state: "partial", actions_total: 5, actions_succeeded: 4, actions_failed: 1 }).contain).toBe("failed");
  });
  it("does not treat executed containment as verified", () => {
    const s = by({ state: "executed", actions_total: 5, actions_succeeded: 5 });
    expect([s.contain, s.challenge, s.prove, s.recover]).toEqual(["done", "ready", "waiting", "waiting"]);
  });
  it("offers recovery only once containment is verified", () => {
    expect(by({ state: "verification_failed" }).recover).toBe("waiting");
    expect(by({ state: "verified" }).recover).toBe("ready");
    expect(by({ state: "recovered" })).toMatchObject({ challenge: "done", recover: "done" });
  });
});
