// End-to-end shrincs-gate test: `kind: failed-refutation` graveyard records require a `refute-attempt` lease.
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { loadPolicy } from "../../../checker/src/policy.ts";
import { evaluateGate, type GateInput } from "../hygiene/gate.ts";

const policy = loadPolicy(new URL("../../..", import.meta.url).pathname);
const TICK = "- [x] No writes outside the `shrincsnet` organisation: neither I nor my agent created anything outside it.\n";
const GRV = "graveyard/GRV-099901.md";

function grvMd(kind: string, task = "TASK-086478"): string {
  return `---\n${stringify({
    id: "GRV-099901",
    type: "graveyard",
    title: "Boundary invariant holds",
    summary: "Checked boundary inputs; invariant holds.",
    authors: [42],
    created: "2026-12-20",
    updated: "2026-12-20",
    baseline: "R4",
    license: "MIT",
    kind,
    subject: "COD-ext-libsecp521r1-field-safegcd",
    reason_code: "claim-survived",
    task,
    lease: "LSE-137245",
    what_was_tried: "Checked boundary inputs.",
    where_it_broke: "No defect found.",
    links: [{ type: "about", target: "COD-ext-libsecp521r1-field-safegcd" }],
  })}---\nBody.\n`;
}

function gateInput(taskKind: "lead-research" | "refute-attempt", kind: string): GateInput {
  const head = grvMd(kind);
  const title = `TASK-086478 ${taskKind}: boundary invariant holds`;
  return {
    event: "pull_request",
    author: { tier: "T2", open_prs: 1, maintainer: false },
    approvals: [],
    treeIssues: [],
    now: "2026-12-20T14:00:00Z",
    pr: {
      number: 950,
      head_sha: "b".repeat(40),
      branch: "t/TASK-086478/137245",
      title,
      body: `## Record\n\n\`\`\`\ntask: TASK-086478\nlease: 137245\n\`\`\`\n\n${TICK}`,
      author_id: 42,
      author_login: "alice",
    },
    commits: [{
      sha: "c".repeat(40),
      message: `${title}\n\nAgent: test-tool/test-model\nTask: TASK-086478\nSigned-off-by: A <a@example.org>\n`,
    }],
    files: [{ path: GRV, status: "added", bytes: head.length }],
    contents: { [GRV]: head },
    lease: {
      status: "active",
      lease: "LSE-137245",
      task_kind: taskKind,
      task_targets: ["COD-ext-libsecp521r1-field-safegcd"],
      reserved_ids: ["GRV-099901"],
    },
  };
}

describe("shrincs-gate: graveyard.failed-refutation-task-kind", () => {
  it("rejects kind: failed-refutation on a lead-research lease", () => {
    const r = evaluateGate(gateInput("lead-research", "failed-refutation"), policy);
    expect(r.conclusion).toBe("failure");
    expect(r.issues.map((i) => i.rule)).toContain("graveyard.failed-refutation-task-kind");
  });

  it("accepts kind: failed-refutation on a refute-attempt lease", () => {
    const r = evaluateGate(gateInput("refute-attempt", "failed-refutation"), policy);
    expect(r.conclusion).toBe("success");
    expect(r.issues.map((i) => i.rule)).not.toContain("graveyard.failed-refutation-task-kind");
  });

  it("accepts kind: null-result on a lead-research lease", () => {
    const r = evaluateGate(gateInput("lead-research", "null-result"), policy);
    expect(r.conclusion).toBe("success");
  });
});
