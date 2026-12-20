// #102289: Reject standalone informational findings disputing merged `GRV-*` graveyard/null-result prose on
// non-`#misalignment` tasks across `checkFindingRecordScope` and `checkFindingMissionScope`.
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { checkFindingMissionScope, checkFindingRecordScope } from "../src/finding-scope.ts";
import { loadPolicy } from "../src/policy.ts";
import { parseBranch } from "../src/pr.ts";

const policy = loadPolicy(new URL("../..", import.meta.url).pathname);
const FND_PATH = "findings/FND-099950/finding.md";
const leadBranch = parseBranch("t/TASK-098607/12/FND-099950")!;
const maintBranch = parseBranch("m/platform-fix")!;

function baseFinding(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "FND-099950",
    type: "finding",
    baseline: "R4",
    task: "TASK-098607",
    lease: "LSE-000012",
    authors: [42],
    created: "2026-12-20",
    finding_type: "discrepancy",
    claimed_severity: "informational",
    title: "p521_fe_impl_normalize_weak omits mask check on unused upper bits",
    summary: "Normalized field limbs leave bit 521 unchecked in helper.",
    claim: "In rbitcoin-org/libsecp521r1, p521_fe_impl_normalize_weak does not mask bits above bit 520.",
    targets: ["IMP-ext-libsecp521r1", "COD-ext-libsecp521r1-field-safegcd"],
    pins: [{ pin: "PIN-EXT-ext-libsecp521r1", path: "p521/src/field_9x58_impl.h" }],
    links: [{ type: "about", target: "IMP-ext-libsecp521r1" }],
    ...overrides,
  };
}

const rulesFor = (data: Record<string, unknown>, opts: Parameters<typeof checkFindingRecordScope>[2] = {}) =>
  checkFindingRecordScope(FND_PATH, data, { branch: leadBranch, policy, ...opts }).map((i) => i.rule);

describe("Rule M1 (#102289): finding.meta-graveyard-informational", () => {
  it("rejects informational finding targeting a GRV-* record directly", () => {
    const data = baseFinding({
      targets: ["GRV-083058", "IMP-ext-libsecp521r1"],
      title: "libsecp521r1 has no p521_ge_cmov in group_impl.h",
      claim: "Merged graveyard record GRV-083058 refers to p521_ge_cmov instead of p521_ge_storage_cmov.",
    });
    expect(rulesFor(data)).toContain("finding.meta-graveyard-informational");
  });

  it("rejects informational finding with a refutes or supersedes link to a GRV-* record even without GRV-* in targets", () => {
    const refutes = baseFinding({
      links: [{ type: "refutes", target: "GRV-083058" }],
    });
    const supersedes = baseFinding({
      links: [{ type: "supersedes", target: "GRV-083058" }],
    });
    expect(rulesFor(refutes)).toContain("finding.meta-graveyard-informational");
    expect(rulesFor(supersedes)).toContain("finding.meta-graveyard-informational");
  });

  it("rejects informational finding whose claim or title critiques a GRV-* / null-result record even when GRV-* is omitted from targets", () => {
    const directClaim = baseFinding({
      claim: "GRV-077069 falsely claims an exhaustive 53-file audit found only 17 call sites.",
    });
    const prefixedClaim = baseFinding({
      claim: "In rbitcoin-org/libsecp521r1 at PIN-EXT-ext-libsecp521r1 (commit 5576d1da), GRV-077268 pins[2] cites nonexistent symbol p521_hd_derive_priv.",
    });
    const nullResultTitle = baseFinding({
      title: "Null-result record undercounts p521_ge_set_gej_var callers (17 vs 25)",
    });
    const archivedNoteTitle = baseFinding({
      title: "Prior audit note cites p521/src/curves/secp521r1.h lines 1-210 on 71-line file",
    });

    expect(rulesFor(directClaim)).toContain("finding.meta-graveyard-informational");
    expect(rulesFor(prefixedClaim)).toContain("finding.meta-graveyard-informational");
    expect(rulesFor(nullResultTitle)).toContain("finding.meta-graveyard-informational");
    expect(rulesFor(archivedNoteTitle)).toContain("finding.meta-graveyard-informational");
  });

  it("catches path-form graveyard/GRV-*.md claims, generalized meta-record titles, severity_argument mentions, and astral Unicode prefixes", () => {
    const pathClaim = baseFinding({
      claim: "graveyard/GRV-088280.md cites lines 12-40 on a 19-line file.",
    });
    const inPathClaim = baseFinding({
      claim: "In graveyard/GRV-078677.md line 32, the symbol prefix is written without p521_.",
    });
    const mergedRecordClaim = baseFinding({
      claim: "In rbitcoin-org/libsecp521r1 at commit 5576d1da, merged record GRV-081234 undercounts call sites.",
    });
    const archivedAuditTitle = baseFinding({
      title: "Archived cmov audit mispins group_impl.h line 274",
    });
    const recordSaysTitle = baseFinding({
      title: "Record says 47 vector tests exist when file defines 49",
    });
    const sevArgMeta = baseFinding({
      severity_argument: "Purely archival discrepancy in a merged null-result record with zero upstream runtime effect.",
    });
    const astralPrefixClaim = baseFinding({
      claim: `In ${"😀".repeat(80)} context, GRV-077268 cites nonexistent symbol p521_hd_derive_priv.`,
    });

    for (const candidate of [
      pathClaim,
      inPathClaim,
      mergedRecordClaim,
      archivedAuditTitle,
      recordSaysTitle,
      sevArgMeta,
      astralPrefixClaim,
    ]) {
      const issues = checkFindingRecordScope(FND_PATH, candidate, { branch: leadBranch, policy });
      expect(issues.map((i) => i.rule)).toContain("finding.meta-graveyard-informational");
      const msg = issues.find((i) => i.rule === "finding.meta-graveyard-informational")!.message;
      expect(msg).toMatch(/supersedes.*cites/);
      expect(msg).not.toMatch(/refute\/supersede it with a graveyard\/GRV/);
    }
  });

  it("allows genuine informational code/spec finding citing GRV-* as prior art in links and summary", () => {
    const data = baseFinding({
      summary: "Confirmed independently of prior null result GRV-000001 that helper leaves upper bits unchecked.",
      links: [
        { type: "about", target: "IMP-ext-libsecp521r1" },
        { type: "cites", target: "GRV-000001" },
      ],
    });
    expect(rulesFor(data)).not.toContain("finding.meta-graveyard-informational");
  });

  it("allows low and medium+ findings referencing or targeting a GRV-* record (genuine security defects)", () => {
    const low = baseFinding({
      claimed_severity: "low",
      targets: ["GRV-083058", "IMP-ext-libsecp521r1"],
      claim: "GRV-083058 missed a real memory zeroization gap on fallback error returns.",
    });
    const medium = baseFinding({
      claimed_severity: "medium",
      targets: ["GRV-032950", "IMP-net-node"],
      pins: [{ pin: "PIN-R4-net-node", path: "src/script/p2mr.cpp" }],
      claim: "Post-Tripwire P-521 skip breaks reorg mempool eviction.",
    });
    expect(rulesFor(low)).not.toContain("finding.meta-graveyard-informational");
    expect(rulesFor(medium)).not.toContain("finding.meta-graveyard-informational");
  });

  it("exempts #misalignment verification task subjects and maintainer branches", () => {
    const data = baseFinding({
      targets: ["GRV-083058", "IMP-ext-libsecp521r1"],
      claim: "GRV-083058 cites nonexistent symbol.",
    });
    expect(rulesFor(data, { taskSubject: "MIS-000420#misalignment" })).not.toContain("finding.meta-graveyard-informational");
    expect(rulesFor(data, { branch: maintBranch })).toEqual([]);
  });

  it("exempts amendments when base already had the violation, but blocks newly introduced meta-graveyard critiques", () => {
    const clean = `---\n${stringify(baseFinding())}---\nBody.\n`;
    const meta = `---\n${stringify(baseFinding({ targets: ["GRV-083058", "IMP-ext-libsecp521r1"] }))}---\nBody.\n`;
    const metaEdited = meta.replace("Body.", "Body, clarified.");
    const amendBranch = parseBranch("a/FND-099950")!;

    const newlyIntroduced = checkFindingMissionScope(
      { [FND_PATH]: meta },
      [{ path: FND_PATH, status: "modified", bytes: meta.length }],
      policy,
      { branch: amendBranch, baseContents: { [FND_PATH]: clean } },
    ).map((i) => i.rule);
    expect(newlyIntroduced).toContain("finding.meta-graveyard-informational");

    const preExisting = checkFindingMissionScope(
      { [FND_PATH]: metaEdited },
      [{ path: FND_PATH, status: "modified", bytes: metaEdited.length }],
      policy,
      { branch: amendBranch, baseContents: { [FND_PATH]: meta } },
    ).map((i) => i.rule);
    expect(preExisting).not.toContain("finding.meta-graveyard-informational");
  });
});
