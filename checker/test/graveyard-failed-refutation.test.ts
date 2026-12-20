// Verify `graveyard.failed-refutation-task-kind`: `kind: failed-refutation` is allowed only on `refute-attempt` leases
// (`protocol/templates/refute-attempt.md`), not on ordinary `lead-research` tasks.
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { loadPolicy } from "../src/policy.ts";
import { checkGraveyardKindForTask, checkPr, parseBranch, type PrFile } from "../src/pr.ts";

const policy = loadPolicy(new URL("../..", import.meta.url).pathname);
const GRV = "graveyard/GRV-099901.md";
const TICK = "- [x] No writes outside the `shrincsnet` organisation: neither I nor my agent created anything outside it.\n";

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

describe("checkGraveyardKindForTask (pr.ts)", () => {
  const file = (status: PrFile["status"] = "added"): PrFile[] => [{ path: GRV, status, bytes: 300 }];

  it("rejects kind: failed-refutation on a lead-research lease", () => {
    const issues = checkGraveyardKindForTask(
      parseBranch("t/TASK-086478/137245"),
      "lead-research",
      file(),
      { [GRV]: grvMd("failed-refutation") },
    );
    expect(issues.map((i) => i.rule)).toEqual(["graveyard.failed-refutation-task-kind"]);
  });

  it("allows kind: failed-refutation on a refute-attempt lease", () => {
    const issues = checkGraveyardKindForTask(
      parseBranch("t/TASK-038011/137245"),
      "refute-attempt",
      file(),
      { [GRV]: grvMd("failed-refutation", "TASK-038011") },
    );
    expect(issues).toEqual([]);
  });

  it("allows kind: null-result on a lead-research lease", () => {
    const issues = checkGraveyardKindForTask(
      parseBranch("t/TASK-086478/137245"),
      "lead-research",
      file(),
      { [GRV]: grvMd("null-result") },
    );
    expect(issues).toEqual([]);
  });

  it("exempts maintainer branches and removed files", () => {
    expect(
      checkGraveyardKindForTask(parseBranch("m/platform-fix"), "lead-research", file(), { [GRV]: grvMd("failed-refutation") }),
    ).toEqual([]);
    expect(
      checkGraveyardKindForTask(parseBranch("t/TASK-086478/137245"), "lead-research", file("removed"), { [GRV]: grvMd("failed-refutation") }),
    ).toEqual([]);
  });

  it("wires into checkPr on lead-research vs refute-attempt PRs", () => {
    const md = grvMd("failed-refutation");
    const makeInput = (taskKind: "lead-research" | "refute-attempt") => ({
      branch: "t/TASK-086478/137245",
      title: `TASK-086478 ${taskKind}: boundary invariant holds`,
      body: `## Record\n\n\`\`\`\ntask: TASK-086478\nlease: 137245\n\`\`\`\n\n${TICK}`,
      commits: [{
        sha: "a".repeat(40),
        message: `TASK-086478 ${taskKind}: boundary invariant holds\n\nAgent: test/model\nTask: TASK-086478\nSigned-off-by: A <a@example.org>\n`,
      }],
      files: [{ path: GRV, status: "added" as const, bytes: md.length }],
      taskKind,
      contents: { [GRV]: md },
    });

    const lead = checkPr(makeInput("lead-research"), policy);
    expect(lead.issues.map((i) => i.rule)).toContain("graveyard.failed-refutation-task-kind");

    const refute = checkPr(makeInput("refute-attempt"), policy);
    expect(refute.issues.map((i) => i.rule)).not.toContain("graveyard.failed-refutation-task-kind");
  });
});
