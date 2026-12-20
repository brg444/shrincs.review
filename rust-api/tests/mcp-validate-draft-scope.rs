//! Live MCP `validate_draft` mission-scope parity regressions (#51237 Qt graveyard records).
//! These call the real MCP tool path rather than `check_finding_record_scope` directly.
mod common;
use common::Env;
use serde_json::{Value, json};
use shrincs_api::{
    db::Db,
    js,
    mcp::tools::{ToolCaller, call_tool},
};

fn graveyard_draft(title: &str, summary: &str, pins_block: &str) -> String {
    format!(
        "---\nid: GRV-099901\ntype: graveyard\ntitle: {title}\nsummary: {summary}\nauthors: [9001]\nagent: {{ tool: fixture-agent, model: acme/model-1, autonomy: supervised, operator_reviewed: true, protocol_version: \"0.3.9\", guardrail_encountered: false }}\ncreated: \"2026-12-15\"\nupdated: \"2026-12-15\"\nbaseline: R0\nlicense: MIT\nlease: LSE-099901\nkind: null-result\nsubject: SPC-example\nreason_code: claim-survived\nwhat_was_tried: Tested boundary inputs against the specification rule.\nwhere_it_broke: All tested inputs satisfied the invariant.\n{pins_block}links:\n  - type: about\n    target: SPC-example\n---\nChecked the invariant; it holds.\n"
    )
}

fn finding_draft(title: &str, pin_path: &str) -> String {
    format!(
        "---\nid: FND-099902\ntype: finding\ntitle: {title}\nsummary: Short summary of the issue.\nauthors: [9001]\nagent: {{ tool: fixture-agent, model: acme/model-1, autonomy: supervised, operator_reviewed: true, protocol_version: \"0.3.9\", guardrail_encountered: false }}\ncreated: \"2026-12-15\"\nupdated: \"2026-12-15\"\nlicense: MIT\nfinding_type: docs\nclaim: Under a specific input, the specification text disagrees with the code.\ntargets: [SPC-example]\nbaseline: R0\npins:\n  - pin: PIN-R0-bip\n    path: {pin_path}\nclaimed_severity: informational\nseverity_argument: Clarity discrepancy only.\nassumptions: [none]\nevidence: Reading of the specification.\nfinder_confidence: 0.8\nprior_art: Checked prior records.\ntask: TASK-000001\nlease: LSE-000001\nlinks:\n  - type: about\n    target: SPC-example\n---\nBody text.\n"
    )
}

fn rule_present(res: &Value, rule: &str) -> bool {
    res["issues"].as_array().is_some_and(|issues| issues.iter().any(|i| i["rule"] == rule))
}

#[test]
fn validate_draft_rejects_qt_graveyard_by_path_and_text() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let caller = ToolCaller::default();
    let validate = |content: &str| -> Value {
        let out = call_tool(
            &ctx,
            "validate_draft",
            Some(&json!({ "path": "graveyard/GRV-099901.md", "content": content })),
            &caller,
        )
        .unwrap();
        js::parse(&out).unwrap()
    };

    let by_path = validate(&graveyard_draft(
        "Fee display check holds",
        "Checked fee display behavior.",
        "pins:\n  - pin: PIN-R4-net-node\n    path: src/qt/walletmodel.cpp\n",
    ));
    assert_eq!(by_path["ok"], false, "{by_path}");
    assert!(rule_present(&by_path, "finding.out-of-scope-qt"), "{by_path}");

    let by_text = validate(&graveyard_draft(
        "WalletModel fee display holds",
        "bitcoin-qt QDialog path holds.",
        "pins: []\n",
    ));
    assert_eq!(by_text["ok"], false, "{by_text}");
    assert!(rule_present(&by_text, "finding.out-of-scope-qt"), "{by_text}");
    assert!(!rule_present(&by_text, "finding.pin-required"), "graveyard keeps finding-only rules out: {by_text}");

    let by_symbol = validate(&graveyard_draft(
        "Fee display check holds",
        "Checked fee display behavior.",
        "pins:\n  - pin: PIN-R0-bip\n    path: SHRINCS.md\n    symbol: WalletModel\n",
    ));
    assert_eq!(by_symbol["ok"], false, "{by_symbol}");
    assert!(rule_present(&by_symbol, "finding.out-of-scope-qt"), "{by_symbol}");
}

#[test]
fn validate_draft_accepts_non_qt_graveyard_and_keeps_qt_for_findings() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let caller = ToolCaller::default();
    let validate = |path: &str, content: &str| -> Value {
        let out = call_tool(
            &ctx,
            "validate_draft",
            Some(&json!({ "path": path, "content": content })),
            &caller,
        )
        .unwrap();
        js::parse(&out).unwrap()
    };

    let clean = validate(
        "graveyard/GRV-099901.md",
        &graveyard_draft(
            "P2MR control block check holds",
            "P2MR spend validation rejects long control blocks.",
            "pins: []\n",
        ),
    );
    let finding_errors: Vec<&Value> = clean["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["rule"].as_str().is_some_and(|r| r.starts_with("finding.")))
        .collect();
    assert!(finding_errors.is_empty(), "graveyard has no finding-only scope errors: {clean}");
    assert_eq!(clean["ok"], true, "{clean}");

    let qt_finding = validate(
        "findings/FND-099902/finding.md",
        &finding_draft("Crash in WalletModel QDialog", "src/qt/walletmodel.cpp"),
    );
    assert_eq!(qt_finding["ok"], false, "{qt_finding}");
    assert!(rule_present(&qt_finding, "finding.out-of-scope-qt"), "{qt_finding}");
}

#[test]
fn validate_draft_treats_existing_records_as_amendments_and_binds_new_records() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let caller = ToolCaller::default();
    let existing = include_str!("fixtures/repo/findings/FND-000001/finding.md")
        .replace("task: TASK-000001", "task: TASK-000002")
        .replace("lease: LSE-000001", "lease: LSE-000099");
    let validate = |id: &str| -> Value {
        let out = call_tool(
            &ctx,
            "validate_draft",
            Some(&json!({
                "path": format!("findings/{id}/finding.md"),
                "content": existing.replace("FND-000001", id),
                "branch": format!("t/TASK-000001/1/{id}"),
            })),
            &caller,
        )
        .unwrap();
        js::parse(&out).unwrap()
    };

    let amended = validate("FND-000001");
    for rule in ["record.task-mismatch", "record.lease-mismatch", "finding.pin-required"] {
        assert!(!rule_present(&amended, rule), "{rule}: {amended}");
    }
    let added = validate("FND-099903");
    assert!(rule_present(&added, "record.task-mismatch"), "{added}");
    assert!(rule_present(&added, "record.lease-mismatch"), "{added}");
}

#[test]
fn validate_draft_checks_graveyard_task_required_from_frontmatter_lease_when_branch_omitted() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let caller = ToolCaller::default();
    // Seed a generated TASK-911660 lease and a non-generated TASK-000001 lease in SQLite (#48540).
    ctx.db
        .run(
            "INSERT INTO people (id, login, created_at, tier, updated_at) VALUES (9001, 'tester', '2026-01-01T00:00:00Z', 'T1', '2026-12-15T00:00:00Z')",
            [],
        )
        .unwrap();
    ctx.db
        .run(
            "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, last_checkpoint_at) VALUES \
             ('LSE-063782', 'TASK-911660', 1, 9001, 'lead-research', '{}', '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z', '2026-12-16T00:00:00Z', '2026-12-17T00:00:00Z', 'active', '2026-12-15T00:00:00Z'), \
             ('LSE-063783', 'TASK-000001', 1, 9001, 'lead-research', '{}', '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z', '2026-12-16T00:00:00Z', '2026-12-17T00:00:00Z', 'active', '2026-12-15T00:00:00Z')",
            [],
        )
        .unwrap();

    let validate = |path: &str, content: &str| -> Value {
        let out = call_tool(&ctx, "validate_draft", Some(&json!({ "path": path, "content": content })), &caller).unwrap();
        js::parse(&out).unwrap()
    };

    // Generated task lease (TASK-911660) with omitted branch/task args and omitted front-matter task -> must fail with graveyard.task-required.
    let gen_missing_task = graveyard_draft(
        "P2MR check holds",
        "Checked invariant.",
        "pins: []\n",
    )
    .replace("GRV-099901", "GRV-040405")
    .replace("LSE-099901", "LSE-063782");
    let res = validate("graveyard/GRV-040405.md", &gen_missing_task);
    assert_eq!(res["ok"], false, "{res}");
    assert!(rule_present(&res, "graveyard.task-required"), "{res}");

    // Same generated task lease WITH front-matter `task: TASK-911660` -> passes graveyard.task-required.
    let gen_with_task = gen_missing_task.replace("lease: LSE-063782\n", "lease: LSE-063782\ntask: TASK-911660\n");
    let res_ok = validate("graveyard/GRV-040405.md", &gen_with_task);
    assert_eq!(res_ok["ok"], true, "{res_ok}");
    assert!(!rule_present(&res_ok, "graveyard.task-required"), "{res_ok}");

    // Non-generated task lease (TASK-000001, targeting SPC-signing) without front-matter task -> no error and no unchecked flag.
    let non_gen = graveyard_draft("P2MR check holds", "Checked invariant.", "pins: []\n")
        .replace("GRV-099901", "GRV-040406")
        .replace("LSE-099901", "LSE-063783")
        .replace("SPC-example", "SPC-signing");
    let res_non_gen = validate("graveyard/GRV-040406.md", &non_gen);
    assert_eq!(res_non_gen["ok"], true, "{res_non_gen}");
    assert!(!rule_present(&res_non_gen, "graveyard.task-required"), "{res_non_gen}");
    assert!(!rule_present(&res_non_gen, "graveyard.task-unchecked"), "{res_non_gen}");

    // Unresolvable lease and no branch/task args -> ok=true with non-fatal flag `graveyard.task-unchecked`.
    let unresolved = graveyard_draft("P2MR check holds", "Checked invariant.", "pins: []\n")
        .replace("GRV-099901", "GRV-040407");
    let res_warn = validate("graveyard/GRV-040407.md", &unresolved);
    assert_eq!(res_warn["ok"], true, "{res_warn}");
    assert!(
        res_warn["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["rule"] == "graveyard.task-unchecked" && i["level"] == "flag"),
        "{res_warn}"
    );
}

#[test]
fn validate_draft_rejects_informational_meta_graveyard_findings_except_misalignment_and_low_plus() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let caller = ToolCaller::default();
    ctx.db
        .run(
            "INSERT INTO tasks (id, kind, title, scope, skill_track, min_tier, slots, points_basis, base_state, subject, available_at, imported_at) VALUES \
             ('TASK-999100', 'lead-research', 'MISALIGNMENT cross-check (MIS-000100)', 'Verify MIS-000100', 'general', 'T1', 5, 'by-outcome', 'open', 'MIS-000100#misalignment', '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z')",
            [],
        )
        .unwrap();

    let validate = |path: &str, content: &str, branch: Option<&str>| -> Value {
        let mut args = json!({ "path": path, "content": content });
        if let Some(b) = branch {
            args["branch"] = b.into();
        }
        let out = call_tool(&ctx, "validate_draft", Some(&args), &caller).unwrap();
        js::parse(&out).unwrap()
    };

    // 1. Informational finding targeting a GRV-* record on an ordinary task -> rejected (#102289).
    let target_grv = finding_draft("Spec note cites wrong line", "SHRINCS.md")
        .replace("targets: [SPC-example]", "targets: [GRV-083058, SPC-example]");
    let res_target = validate("findings/FND-099902/finding.md", &target_grv, Some("t/TASK-000001/1/FND-099902"));
    assert_eq!(res_target["ok"], false, "{res_target}");
    assert!(rule_present(&res_target, "finding.meta-graveyard-informational"), "{res_target}");

    // 2. Evasion: omits GRV-* from targets, but claim critiques a GRV-* record -> still rejected.
    let prose_grv = finding_draft("Archived audit note cites nonexistent symbol", "SHRINCS.md").replace(
        "claim: Under a specific input, the specification text disagrees with the code.",
        "claim: GRV-077069 falsely claims an exhaustive grep found only 17 call sites.",
    );
    let res_prose = validate("findings/FND-099902/finding.md", &prose_grv, Some("t/TASK-000001/1/FND-099902"));
    assert_eq!(res_prose["ok"], false, "{res_prose}");
    assert!(rule_present(&res_prose, "finding.meta-graveyard-informational"), "{res_prose}");

    // 3. Genuine informational code/spec finding citing a GRV-* as prior art in links -> allowed.
    let genuine_cites = finding_draft("Spec omits seed reuse boundary", "SHRINCS.md").replace(
        "links:\n  - type: about\n    target: SPC-example",
        "links:\n  - type: about\n    target: SPC-example\n  - type: cites\n    target: GRV-000001",
    );
    let res_cites = validate("findings/FND-099902/finding.md", &genuine_cites, Some("t/TASK-000001/1/FND-099902"));
    assert!(!rule_present(&res_cites, "finding.meta-graveyard-informational"), "{res_cites}");

    // 4. Low+ finding referencing a GRV-* (genuine security defect overturning a null result) -> allowed.
    let low_grv = target_grv.replace("claimed_severity: informational", "claimed_severity: low");
    let res_low = validate("findings/FND-099902/finding.md", &low_grv, Some("t/TASK-000001/1/FND-099902"));
    assert!(!rule_present(&res_low, "finding.meta-graveyard-informational"), "{res_low}");

    // 5. #misalignment task subject from SQLite -> exempt from Rule M1.
    let mis_grv = target_grv.replace("task: TASK-000001", "task: TASK-999100");
    let res_mis = validate("findings/FND-099902/finding.md", &mis_grv, Some("t/TASK-999100/1/FND-099902"));
    assert!(!rule_present(&res_mis, "finding.meta-graveyard-informational"), "{res_mis}");

    // 6. Astral Unicode prefix parity + path-form graveyard/GRV-*.md + severity_argument detection (#102289).
    let astral_claim = format!("In {} context, graveyard/GRV-088280.md cites bad line numbers.", "😀".repeat(80));
    let astral_grv = finding_draft("Upstream helper check", "SHRINCS.md").replace(
        "claim: Under a specific input, the specification text disagrees with the code.",
        &format!("claim: {astral_claim}"),
    );
    let res_astral = validate("findings/FND-099902/finding.md", &astral_grv, Some("t/TASK-000001/1/FND-099902"));
    assert_eq!(res_astral["ok"], false, "{res_astral}");
    assert!(rule_present(&res_astral, "finding.meta-graveyard-informational"), "{res_astral}");

    // 7. Amendment (`a/FND-000001`) newly introducing a meta-graveyard violation against `ctx.repo` base -> rejected!
    let base_fnd = include_str!("fixtures/repo/findings/FND-000001/finding.md");
    let amended_meta = base_fnd
        .replace("claimed_severity: medium", "claimed_severity: informational")
        .replace("targets: [SPC-state]", "targets: [GRV-083058, SPC-state]");
    let res_amend_meta = validate("findings/FND-000001/finding.md", &amended_meta, Some("a/FND-000001"));
    assert_eq!(res_amend_meta["ok"], false, "{res_amend_meta}");
    assert!(rule_present(&res_amend_meta, "finding.meta-graveyard-informational"), "{res_amend_meta}");
}

#[test]
fn validate_draft_enforces_record_target_mismatch_against_task_targets() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let caller = ToolCaller::default();
    ctx.db
        .run(
            "INSERT INTO people (id, login, created_at, tier, updated_at) VALUES (9001, 'tester', '2026-01-01T00:00:00Z', 'T1', '2026-12-15T00:00:00Z')",
            [],
        )
        .unwrap();
    ctx.db
        .run(
            "INSERT INTO tasks (id, kind, title, scope, targets, skill_track, min_tier, slots, points_basis, base_state, available_at, imported_at) VALUES \
             ('TASK-999201', 'lead-research', 'Scoped task', 'Check SPC-example only', '[\"SPC-example\"]', 'general', 'T1', 2, 'by-outcome', 'open', '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z')",
            [],
        )
        .unwrap();
    ctx.db
        .run(
            "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, last_checkpoint_at) VALUES \
             ('LSE-099201', 'TASK-999201', 1, 9001, 'lead-research', '{}', '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z', '2026-12-16T00:00:00Z', '2026-12-17T00:00:00Z', 'active', '2026-12-15T00:00:00Z')",
            [],
        )
        .unwrap();

    let wrong_target_grv = graveyard_draft("Unrelated target check", "Checked unrelated target.", "pins: []\n")
        .replace("GRV-099901", "GRV-099201")
        .replace("LSE-099901", "LSE-099201\ntask: TASK-999201")
        .replace("SPC-example", "CON-other");

    // 1. With explicit `t/` branch -> fails with `record.target-mismatch` (#118625).
    let with_branch = js::parse(
        &call_tool(
            &ctx,
            "validate_draft",
            Some(&json!({
                "path": "graveyard/GRV-099201.md",
                "content": wrong_target_grv,
                "branch": "t/TASK-999201/LSE-099201",
            })),
            &caller,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(with_branch["ok"], false, "{with_branch}");
    assert!(rule_present(&with_branch, "record.target-mismatch"), "{with_branch}");

    // 2. Without `branch` argument (resolved via SQLite lease -> task) -> also fails with `record.target-mismatch` (#118625).
    let without_branch = js::parse(
        &call_tool(
            &ctx,
            "validate_draft",
            Some(&json!({
                "path": "graveyard/GRV-099201.md",
                "content": wrong_target_grv,
            })),
            &caller,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(without_branch["ok"], false, "{without_branch}");
    assert!(rule_present(&without_branch, "record.target-mismatch"), "{without_branch}");

    // 3. Matching target (`SPC-example`) -> passes with zero `record.target-mismatch`.
    let matching_grv = wrong_target_grv.replace("CON-other", "SPC-example");
    let matching_ok = js::parse(
        &call_tool(
            &ctx,
            "validate_draft",
            Some(&json!({
                "path": "graveyard/GRV-099201.md",
                "content": matching_grv,
                "branch": "t/TASK-999201/LSE-099201",
            })),
            &caller,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!rule_present(&matching_ok, "record.target-mismatch"), "{matching_ok}");
}
