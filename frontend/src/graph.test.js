import { describe, expect, it } from "vitest";
import { layoutGraph, riskBand } from "./graph.js";

const pkg = (name, manifest, score) => ({ dependency: { name, manifest, ecosystem: "npm" }, score, vulns: [] });

describe("layoutGraph", () => {
  it("places every package on the outer ring under its manifest", () => {
    const g = layoutGraph({ repo: "a/b", packages: [pkg("x", "package.json", 70), pkg("y", "package.json", 0), pkg("z", "go.mod", 20)] }, { width: 400, height: 400 });
    expect(g.nodes.filter((n) => n.kind === "package")).toHaveLength(3);
    expect(g.nodes.filter((n) => n.kind === "manifest")).toHaveLength(2);
    expect(g.edges).toHaveLength(5);
    for (const n of g.nodes.filter((n) => n.kind === "package")) {
      expect(Math.hypot(n.x - 200, n.y - 200)).toBeCloseTo(400 * 0.42, 5);
    }
  });
  it("handles an empty scan", () => {
    expect(layoutGraph({ repo: "a/b", packages: [] }).nodes).toHaveLength(1);
  });
});

describe("riskBand", () => {
  it("uses the documented bands", () => {
    expect(riskBand(75)).toBe("critical");
    expect(riskBand(40)).toBe("high");
    expect(riskBand(20)).toBe("medium");
    expect(riskBand(2)).toBe("low");
    expect(riskBand(0)).toBe("none");
  });
});
