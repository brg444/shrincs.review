//! MCP `validate_draft` and checker tests for `graveyard.failed-refutation-task-kind`:
//! `kind: failed-refutation` graveyard records are permitted only on `refute-attempt` leases.
mod common;
use common::Env;
use serde_json::{Value, json};
use shrincs_api::{
    checker::pr::{BranchInfo, check_graveyard_kind_for_task},
    db::Db,
    js,
    mcp::tools::{ToolCaller, call_tool},
};

fn graveyard_draft(id: &str, kind: &str, task_line: &str, lease: &str) -> String {
    format!(
        "---\nid: {id}\ntype: graveyard\ntitle: Boundary invariant holds\nsummary: Checked boundary inputs; invariant holds.\nauthors: [9001]\nagent: {{ tool: fixture-agent, model: acme/model-1, autonomy: supervised, operator_reviewed: true, protocol_version: \"0.3.10\", guardrail_encountered: false }}\ncreated: \"2026-12-15\"\nupdated: \"2026-12-15\"\nbaseline: R0\nlicense: MIT\n{task_line}lease: {lease}\nkind: {kind}\nsubject: SPC-example\nreason_code: claim-survived\nwhat_was_tried: Tested boundary inputs against the specification rule.\nwhere_it_broke: All tested inputs satisfied the invariant.\npins: []\nlinks:\n  - type: about\n    target: SPC-example\n---\nChecked the invariant; it holds.\n"
    )
}

fn rule_present(res: &Value, rule: &str) -> bool {
    res["issues"].as_array().is_some_and(|issues| issues.iter().any(|i| i["rule"] == rule))
}

#[test]
fn check_graveyard_kind_for_task_enforces_refute_attempt_only() {
    let data = json!({ "kind": "failed-refutation" });
    let lead_branch = BranchInfo { kind: "deliverable", task: Some("TASK-086478".into()), lease: Some("LSE-137245".into()) };
    let maint_branch = BranchInfo { kind: "maintainer", task: None, lease: None };

    let bad = check_graveyard_kind_for_task(Some(&lead_branch), Some("lead-research"), "graveyard/GRV-099901.md", &data);
    assert_eq!(bad.len(), 1);
    assert_eq!(bad[0].rule, "graveyard.failed-refutation-task-kind");

    assert!(check_graveyard_kind_for_task(Some(&lead_branch), Some("refute-attempt"), "graveyard/GRV-099901.md", &data).is_empty());
    assert!(check_graveyard_kind_for_task(Some(&maint_branch), Some("lead-research"), "graveyard/GRV-099901.md", &data).is_empty());
    assert!(check_graveyard_kind_for_task(Some(&lead_branch), Some("lead-research"), "graveyard/GRV-099901.md", &json!({ "kind": "null-result" })).is_empty());
}

#[test]
fn validate_draft_rejects_failed_refutation_on_lead_research_and_allows_refute_attempt() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let caller = ToolCaller::default();

    ctx.db
        .run(
            "INSERT INTO people (id, login, created_at, tier, updated_at) VALUES (9001, 'tester', '2026-01-01T00:00:00Z', 'T2', '2026-12-15T00:00:00Z')",
            [],
        )
        .unwrap();
    ctx.db
        .run(
            "INSERT INTO tasks (id, kind, title, scope, skill_track, min_tier, slots, points_basis, base_state, available_at, imported_at) VALUES \
             ('TASK-086478', 'lead-research', 'Check normalize_var parity', 'Check parity', 'cryptography', 'T1', 1, 'by-outcome', 'open', '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z'), \
             ('TASK-038011', 'refute-attempt', 'Refute Tripwire claim', 'Attempt refutation', 'cryptography', 'T1', 1, 'by-outcome', 'open', '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z')",
            [],
        )
        .unwrap();
    ctx.db
        .run(
            "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, last_checkpoint_at) VALUES \
             ('LSE-137245', 'TASK-086478', 1, 9001, 'lead-research', '{}', '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z', '2026-12-16T00:00:00Z', '2026-12-17T00:00:00Z', 'active', '2026-12-15T00:00:00Z'), \
             ('LSE-137246', 'TASK-038011', 1, 9001, 'refute-attempt', '{}', '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z', '2026-12-16T00:00:00Z', '2026-12-17T00:00:00Z', 'active', '2026-12-15T00:00:00Z')",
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

    // 1. Lead-research with branch supplied -> rejected.
    let bad_with_branch = validate(
        "graveyard/GRV-099901.md",
        &graveyard_draft("GRV-099901", "failed-refutation", "task: TASK-086478\n", "LSE-137245"),
        Some("t/TASK-086478/137245"),
    );
    assert_eq!(bad_with_branch["ok"], false, "{bad_with_branch}");
    assert!(rule_present(&bad_with_branch, "graveyard.failed-refutation-task-kind"), "{bad_with_branch}");

    // 2. Lead-research with branch and task omitted (resolved from front-matter lease) -> still rejected.
    let bad_by_lease = validate(
        "graveyard/GRV-099902.md",
        &graveyard_draft("GRV-099902", "failed-refutation", "", "LSE-137245"),
        None,
    );
    assert_eq!(bad_by_lease["ok"], false, "{bad_by_lease}");
    assert!(rule_present(&bad_by_lease, "graveyard.failed-refutation-task-kind"), "{bad_by_lease}");

    // 3. Lead-research with kind: null-result -> allowed.
    let ok_null = validate(
        "graveyard/GRV-099903.md",
        &graveyard_draft("GRV-099903", "null-result", "task: TASK-086478\n", "LSE-137245"),
        Some("t/TASK-086478/137245"),
    );
    assert_eq!(ok_null["ok"], true, "{ok_null}");
    assert!(!rule_present(&ok_null, "graveyard.failed-refutation-task-kind"), "{ok_null}");

    // 4. Genuine refute-attempt lease with kind: failed-refutation -> allowed.
    let ok_refute = validate(
        "graveyard/GRV-099904.md",
        &graveyard_draft("GRV-099904", "failed-refutation", "task: TASK-038011\n", "LSE-137246"),
        Some("t/TASK-038011/137246"),
    );
    assert_eq!(ok_refute["ok"], true, "{ok_refute}");
    assert!(!rule_present(&ok_refute, "graveyard.failed-refutation-task-kind"), "{ok_refute}");
}
