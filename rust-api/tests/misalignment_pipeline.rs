//! Regression tests for the `dispatch-16` misalignment verification pipeline fixes (#68744, #102289):
//! 1. Adaptive 2-slot + tiebreaker quorum (2-0 promotes, 0-2 rejects, 1-1 expands slots/required_checks 2 -> 3 & replays).
//! 2. `api_verify_only`: `#misalignment` leases skip preallocated `FND-*` IDs and refuse `FND`/`GRV` reservations.
//! 3. `require_explicit_verdict`: ambiguous `GRV-*` deliverables without explicit confirm/refute verdict do not cast silent `refute`.
//! 4. `exclude_verification_receipts`: `#misalignment` `GRV-*` receipts and `refuted-finding` records enroll as `excluded_scope`
//!    and stay `excluded_scope` after lease release.
mod common;
use common::{Env, Temp, content_tree};
use rusqlite::params;
use serde_json::{Value, json};
use shrincs_api::{
    audit::AuditEntry,
    checker::{loader, model::RecordFile, policy::Policy},
    context::Ctx,
    db::Db,
    graveyard_mission::{
        MISALIGNMENT_VERIFY_MATCHED_EVENT, claim_mission_batch, derive_graveyard_misalignment_outcome_explicit,
        enroll_graveyard_mission, release_mission_batch, replay_graveyard_mission_audit,
        settle_misalignment_repo_deliverables, submit_mission_verdicts, verify_misalignment,
    },
    leases::{claim_task, lease_row, link_submission, reserve_ids},
    ops::verify_lease,
    settle::settle_ledger,
    tasks::task_row,
    throughput::SCHNITZEL_ID,
    util::{Category, Error, Object},
};
use std::{fs, sync::Arc};

const PROFILE: &str = r#"{"tracks":["cryptography","engineering","general"],"tools":["python"]}"#;

fn obj(v: Value) -> Object {
    v.as_object().unwrap().clone()
}

fn open_agent() -> Value {
    json!({
        "tool": "test-verifier",
        "model": "deepseek-v4.1-flash",
        "autonomy": "autopilot",
        "operator_reviewed": false,
        "protocol_version": "0.3.10"
    })
}

fn seed_person(ctx: &Ctx, id: i64, login: &str) {
    let now = ctx.now_iso();
    ctx.db
        .run(
            "INSERT INTO people (id, login, created_at, tier, tier_inputs, capability, updated_at)
             VALUES (?, ?, '2020-01-01T00:00:00.000Z', 'T2', '{\"entry_bar_met\":true}', ?, ?)",
            params![id, login, PROFILE, now],
        )
        .unwrap();
}

fn make_grv(id: &str, author: i64, extra_frontmatter: &str, title: &str, summary: &str) -> String {
    format!(
        r#"---
id: "{id}"
type: "graveyard"
title: "{title}"
summary: "{summary}"
authors: [{author}]
agent:
  tool: "claude-code"
  model: "claude-opus-5-5"
  autonomy: "autopilot"
  operator_reviewed: false
  protocol_version: "0.3.10"
created: "2026-12-18"
updated: "2026-12-18"
baseline: "R0"
pins:
  - pin: "PIN-R0-bip"
links:
  - type: "about"
    target: "TASK-033982"
license: "MIT"
kind: "null-result"
subject: "TASK-033982"
reason_code: "claim-survived"
what_was_tried: "Checked pinned spec."
where_it_broke: "No issue observed."
reusable_parts: "None."
{extra_frontmatter}---

# {id}
"#
    )
}

fn open_misalignment(ctx: &Ctx, grv_id: &str, req_prefix: &str) -> (String, String) {
    let claimed = claim_mission_batch(
        ctx,
        SCHNITZEL_ID,
        &obj(json!({ "grv_ids": [grv_id], "agent": { "model": "kimi-k3.1-pro" } })),
        &format!("{req_prefix}-claim"),
    )
    .unwrap();
    let lease = claimed["leases"][0]["lease_id"].as_str().unwrap().to_owned();
    let verdict = submit_mission_verdicts(
        ctx,
        SCHNITZEL_ID,
        &obj(json!({
            "lease": lease,
            "decision": "misalignment",
            "title": format!("Missed edge case in {grv_id}"),
            "reasoning": "Independent check shows the graveyard conclusion does not hold.",
            "model": "kimi-k3.1-pro",
        })),
        &format!("{req_prefix}-verdict"),
    )
    .unwrap();
    let v0 = &verdict["verdicts"][0];
    assert_eq!(v0["required_checks"], 2);
    assert_eq!(v0["promote_threshold"], 2);
    (
        v0["misalignment_id"].as_str().unwrap().to_owned(),
        v0["verification_task_id"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn adaptive_two_slot_quorum_settles_unanimous_and_escalates_splits_with_audit_replay() {
    let env = Env::new();
    let tmp = Temp::new();
    let root = tmp.join("tree");
    content_tree(&root, Some("TASK-033982"));
    fs::create_dir_all(root.join("graveyard")).unwrap();
    fs::write(root.join("graveyard/GRV-000101.md"), make_grv("GRV-000101", 880101, "", "Record 101", "Null result 101.")).unwrap();
    fs::write(root.join("graveyard/GRV-000102.md"), make_grv("GRV-000102", 880102, "", "Record 102", "Null result 102.")).unwrap();
    fs::write(root.join("graveyard/GRV-000103.md"), make_grv("GRV-000103", 880103, "", "Record 103", "Null result 103.")).unwrap();
    let repo = Arc::new(loader::load_repo(&root).unwrap());
    let ctx = env.app.ctx(Db::hold(&env.db)).replace_content(|c| c.repo = Some(repo));
    seed_person(&ctx, SCHNITZEL_ID, "Schnitzel");
    for (id, login) in [(910001, "verif-1"), (910002, "verif-2"), (910003, "verif-3")] {
        seed_person(&ctx, id, login);
    }
    enroll_graveyard_mission(&ctx, ctx.repo.as_deref()).unwrap();

    // Case 1: 2-0 unanimous confirm promotes immediately without opening a 3rd slot.
    let (mis1, task1) = open_misalignment(&ctx, "GRV-000101", "m1");
    assert_eq!(task_row(&ctx, &task1).unwrap().unwrap().slots, 2.0);
    let c1 = claim_task(&ctx, 910001, &obj(json!({ "task": task1, "agent": open_agent() })), "m1-c1").unwrap();
    assert_eq!(c1["lease"]["reserved_ids"], json!([]), "api_verify_only skips preallocated FND-* ID");
    let l1 = c1["lease"]["id"].as_str().unwrap().to_owned();
    let c2 = claim_task(&ctx, 910002, &obj(json!({ "task": task1, "agent": open_agent() })), "m1-c2").unwrap();
    let l2 = c2["lease"]["id"].as_str().unwrap().to_owned();
    // Slot 3 is not open before a split.
    assert!(claim_task(&ctx, 910003, &obj(json!({ "task": task1, "agent": open_agent() })), "m1-c3").is_err());

    let r1 = verify_misalignment(&ctx, 910001, &mis1, &obj(json!({ "lease": l1, "verdict": "confirm", "reasoning": "Confirmed independently." })), "m1-v1").unwrap();
    assert_eq!(r1["promoted"], false);
    let r2 = verify_misalignment(&ctx, 910002, &mis1, &obj(json!({ "lease": l2, "verdict": "confirm", "reasoning": "Confirmed independently." })), "m1-v2").unwrap();
    assert_eq!(r2["promoted"], true);
    assert_eq!(r2["misalignment"]["state"], "promoted");
    assert_eq!(task_row(&ctx, &task1).unwrap().unwrap().base_state, "done");

    // Case 2: 0-2 unanimous refute rejects immediately in 2 checks.
    let (mis2, task2) = open_misalignment(&ctx, "GRV-000102", "m2");
    let l2a = claim_task(&ctx, 910001, &obj(json!({ "task": task2, "agent": open_agent() })), "m2-c1").unwrap()["lease"]["id"].as_str().unwrap().to_owned();
    let l2b = claim_task(&ctx, 910002, &obj(json!({ "task": task2, "agent": open_agent() })), "m2-c2").unwrap()["lease"]["id"].as_str().unwrap().to_owned();
    verify_misalignment(&ctx, 910001, &mis2, &obj(json!({ "lease": l2a, "verdict": "refute", "reasoning": "Original record holds." })), "m2-v1").unwrap();
    let r2b = verify_misalignment(&ctx, 910002, &mis2, &obj(json!({ "lease": l2b, "verdict": "refute", "reasoning": "Original record holds." })), "m2-v2").unwrap();
    assert_eq!(r2b["promoted"], false);
    assert_eq!(r2b["misalignment"]["state"], "rejected");
    assert_eq!(task_row(&ctx, &task2).unwrap().unwrap().base_state, "done");

    // Case 3: 1-1 split automatically escalates required_checks & task slots from 2 -> 3, then 3rd vote decides (2-1).
    let (mis3, task3) = open_misalignment(&ctx, "GRV-000103", "m3");
    let l3a = claim_task(&ctx, 910001, &obj(json!({ "task": task3, "agent": open_agent() })), "m3-c1").unwrap()["lease"]["id"].as_str().unwrap().to_owned();
    let l3b = claim_task(&ctx, 910002, &obj(json!({ "task": task3, "agent": open_agent() })), "m3-c2").unwrap()["lease"]["id"].as_str().unwrap().to_owned();
    verify_misalignment(&ctx, 910001, &mis3, &obj(json!({ "lease": l3a, "verdict": "confirm", "reasoning": "Confirmed." })), "m3-v1").unwrap();
    let split = verify_misalignment(&ctx, 910002, &mis3, &obj(json!({ "lease": l3b, "verdict": "refute", "reasoning": "Disagree on bound." })), "m3-v2").unwrap();
    assert_eq!(split["promoted"], false);
    assert_eq!(split["misalignment"]["state"], "verifying");
    assert_eq!(split["misalignment"]["counts"]["required_checks"], 3);
    assert_eq!(task_row(&ctx, &task3).unwrap().unwrap().slots, 3.0);
    assert_eq!(task_row(&ctx, &task3).unwrap().unwrap().base_state, "open");

    // Verify `misalignment.escalate` audit entry replays cleanly on reset columns.
    let esc_data: String = ctx
        .db
        .get("SELECT data FROM audit WHERE op = 'misalignment.escalate' AND object = ? ORDER BY seq DESC LIMIT 1", [&mis3])
        .unwrap()
        .expect("misalignment.escalate audit entry");
    ctx.db.run("UPDATE misalignments SET required_checks = 2 WHERE id = ?", [&mis3]).unwrap();
    ctx.db.run("UPDATE tasks SET slots = 2 WHERE id = ?", [&task3]).unwrap();
    let replayed = replay_graveyard_mission_audit(
        &ctx,
        &AuditEntry {
            seq: 999,
            at: ctx.now_iso(),
            actor: "system:misalignment".into(),
            op: "misalignment.escalate".into(),
            object: mis3.clone(),
            prior_state: Some("verifying".into()),
            new_state: Some("verifying".into()),
            reason: Some("tiebreaker-split".into()),
            request_id: "replay-esc".into(),
            data: serde_json::from_str(&esc_data).unwrap(),
        },
    )
    .unwrap();
    assert!(replayed);
    assert_eq!(task_row(&ctx, &task3).unwrap().unwrap().slots, 3.0);

    // 3rd independent verifier claims the newly opened tiebreaker slot and breaks the tie 2-1.
    let l3c = claim_task(&ctx, 910003, &obj(json!({ "task": task3, "agent": open_agent() })), "m3-c3").unwrap()["lease"]["id"].as_str().unwrap().to_owned();
    let final_res = verify_misalignment(&ctx, 910003, &mis3, &obj(json!({ "lease": l3c, "verdict": "confirm", "reasoning": "Tiebreaker confirms." })), "m3-v3").unwrap();
    assert_eq!(final_res["promoted"], true);
    assert_eq!(final_res["misalignment"]["state"], "promoted");
    assert_eq!(final_res["misalignment"]["counts"]["confirm"], 2);
    assert_eq!(final_res["misalignment"]["counts"]["refute"], 1);

    // Winning-side API verifiers earn 25 cp (`misalignment-verify-matched`); dissenting split losers earn 0.
    let verify_paid = |person: i64, mis_id: &str| -> f64 {
        ctx.db
            .get::<Option<f64>>(
                "SELECT SUM(centipoints) FROM ledger WHERE person = ?1 AND event = ?2 AND subject = ?3",
                params![person, MISALIGNMENT_VERIFY_MATCHED_EVENT, mis_id],
            )
            .unwrap()
            .flatten()
            .unwrap_or(0.0)
    };
    assert_eq!(verify_paid(910001, &mis1), 25.0);
    assert_eq!(verify_paid(910002, &mis1), 25.0);
    assert_eq!(verify_paid(910001, &mis2), 25.0);
    assert_eq!(verify_paid(910002, &mis2), 25.0);
    assert_eq!(verify_paid(910001, &mis3), 25.0);
    assert_eq!(verify_paid(910002, &mis3), 0.0, "losing refuter on promoted 2-1 split earns 0");
    assert_eq!(verify_paid(910003, &mis3), 25.0);
}

#[test]
fn api_verify_only_blocks_fnd_and_grv_reservations_on_misalignment_leases() {
    let env = Env::new();
    let tmp = Temp::new();
    let root = tmp.join("tree");
    content_tree(&root, Some("TASK-033982"));
    fs::create_dir_all(root.join("graveyard")).unwrap();
    fs::write(root.join("graveyard/GRV-000201.md"), make_grv("GRV-000201", 880201, "", "Record 201", "Null result 201.")).unwrap();
    let repo = Arc::new(loader::load_repo(&root).unwrap());
    let ctx = env.app.ctx(Db::hold(&env.db)).replace_content(|c| c.repo = Some(repo));
    seed_person(&ctx, SCHNITZEL_ID, "Schnitzel");
    seed_person(&ctx, 920001, "verif-api");
    enroll_graveyard_mission(&ctx, ctx.repo.as_deref()).unwrap();

    let (_mis, task) = open_misalignment(&ctx, "GRV-000201", "api-only");
    let claimed = claim_task(&ctx, 920001, &obj(json!({ "task": task, "agent": open_agent() })), "api-c1").unwrap();
    assert_eq!(claimed["lease"]["reserved_ids"], json!([]));
    let scope = claimed["task"]["scope"].as_str().unwrap();
    assert!(scope.contains("Do not open FND-* or GRV-* pull requests"));
    assert!(!scope.contains("ONLY"));
    assert!(scope.contains("other non-held models"));

    let lease_id = claimed["lease"]["id"].as_str().unwrap();
    for prefix in ["FND", "GRV"] {
        let err = reserve_ids(&ctx, 920001, &obj(json!({ "prefix": prefix, "lease": lease_id })), &format!("res-{prefix}")).unwrap_err();
        match err {
            Error::Api(e) => assert_eq!((e.category, e.reason.as_deref()), (Category::NotEligible, Some("misalignment-verify-api-only"))),
            other => panic!("unexpected error for {prefix}: {other:?}"),
        }
    }

    // Lease-free `GRV` reservation while holding ONLY an active api_verify_only misalignment lease is also refused.
    let free_grv_err = reserve_ids(&ctx, 920001, &obj(json!({ "prefix": "GRV" })), "res-free-grv").unwrap_err();
    match free_grv_err {
        Error::Api(e) => assert_eq!((e.category, e.reason.as_deref()), (Category::NotEligible, Some("misalignment-verify-api-only"))),
        other => panic!("unexpected error for lease-free GRV: {other:?}"),
    }

    // Internal gate `verify_lease` and PR `link_submission` both refuse api_verify_only misalignment leases.
    let gate_check = verify_lease(&ctx, Some(lease_id), Some("920001"), None).unwrap();
    assert_eq!(gate_check["valid"], false);
    assert_eq!(gate_check["reason"], "misalignment-verify-api-only");

    let lrow = lease_row(&ctx, lease_id).unwrap().unwrap();
    let sub_err = link_submission(&ctx, "u920001", &lrow, &obj(json!({ "pr": 77777 })), "link-blocked").unwrap_err();
    match sub_err {
        Error::Api(e) => assert_eq!((e.category, e.reason.as_deref()), (Category::NotEligible, Some("misalignment-verify-api-only"))),
        other => panic!("unexpected error for link_submission: {other:?}"),
    }

    // Legacy pre-dispatch-16 in-flight misalignment leases (which carry a preallocated FND-* row) remain valid at gate.
    ctx.db
        .run(
            "INSERT INTO lease_ids (id, lease, prefix, person, at, preallocated) VALUES ('FND-990001', ?, 'FND', 920001, ?, 1)",
            params![lease_id, ctx.now_iso()],
        )
        .unwrap();
    let legacy_gate = verify_lease(&ctx, Some(lease_id), Some("920001"), Some("FND-990001")).unwrap();
    assert_eq!(legacy_gate["valid"], true);
    assert_eq!(legacy_gate["reason"], "ok");
}

#[test]
fn require_explicit_verdict_skips_ambiguous_graveyard_notes_and_excludes_verification_receipts_from_reenrollment() {
    let env = Env::new();
    let tmp = Temp::new();
    let root = tmp.join("tree");
    content_tree(&root, Some("TASK-033982"));
    fs::create_dir_all(root.join("graveyard")).unwrap();
    fs::write(root.join("graveyard/GRV-000301.md"), make_grv("GRV-000301", 880301, "", "Original record", "Original claim survived.")).unwrap();
    let repo = Arc::new(loader::load_repo(&root).unwrap());
    let ctx = env.app.ctx(Db::hold(&env.db)).replace_content(|c| c.repo = Some(repo));
    seed_person(&ctx, SCHNITZEL_ID, "Schnitzel");
    seed_person(&ctx, 930001, "verif-ambig");
    seed_person(&ctx, 930002, "verif-explicit");
    seed_person(&ctx, 930003, "verif-reopened");
    enroll_graveyard_mission(&ctx, ctx.repo.as_deref()).unwrap();

    let (mis, task) = open_misalignment(&ctx, "GRV-000301", "rcpt");
    let lease_ambig = claim_task(&ctx, 930001, &obj(json!({ "task": task, "agent": open_agent() })), "rcpt-c1").unwrap()["lease"]["id"].as_str().unwrap().to_owned();
    let lease_explicit = claim_task(&ctx, 930002, &obj(json!({ "task": task, "agent": open_agent() })), "rcpt-c2").unwrap()["lease"]["id"].as_str().unwrap().to_owned();
    // Simulate a legacy PR merge having fulfilled `lease_ambig` before repo import settles deliverables.
    ctx.db
        .run("UPDATE leases SET state = 'fulfilled', ended_at = ? WHERE id = ?", params![ctx.now_iso(), lease_ambig])
        .unwrap();

    // Ambiguous closing note (like GRV-084023): no explicit confirm/refute marker -> derive_explicit returns None.
    let ambig_rec: RecordFile = serde_json::from_value(json!({
        "path": "graveyard/GRV-000302.md",
        "body": "Closing record for the cross-check.",
        "data": {
            "id": "GRV-000302",
            "title": "Closing record for cross-check",
            "summary": "The error is recorded on this lease.",
            "where_it_broke": "Checked pinned file."
        }
    }))
    .unwrap();
    assert_eq!(derive_graveyard_misalignment_outcome_explicit(&ambig_rec), None);

    // Add 3 new graveyard records to the repo:
    // - GRV-000302: ambiguous closing note bound to `task` + `lease_ambig` (must NOT cast a silent refute, AND must enroll as excluded_scope)
    // - GRV-000303: explicit `verdict: confirm` bound to `task` + `lease_explicit` (MUST settle as confirm, AND must enroll as excluded_scope)
    // - GRV-000304: auto-generated `kind: refuted-finding` record (must enroll as excluded_scope)
    fs::write(
        root.join("graveyard/GRV-000302.md"),
        make_grv(
            "GRV-000302",
            930001,
            &format!("task: \"{task}\"\nlease: \"{lease_ambig}\"\n"),
            "Closing record for misalignment cross-check",
            "Closing note without explicit verdict word.",
        ),
    )
    .unwrap();
    fs::write(
        root.join("graveyard/GRV-000303.md"),
        make_grv(
            "GRV-000303",
            930002,
            &format!("task: \"{task}\"\nlease: \"{lease_explicit}\"\nverdict: \"confirm\"\n"),
            &format!("Cross-check of {mis}: confirmed"),
            &format!("Confirmed {mis} independently."),
        ),
    )
    .unwrap();
    let refuted_grv = make_grv("GRV-000304", 880304, "", "Auto-closed finding", "Refuted finding record.")
        .replace("kind: \"null-result\"", "kind: \"refuted-finding\"");
    fs::write(root.join("graveyard/GRV-000304.md"), refuted_grv).unwrap();

    let repo2 = Arc::new(loader::load_repo(&root).unwrap());
    let ctx = ctx.replace_content(|c| c.repo = Some(repo2.clone()));

    settle_misalignment_repo_deliverables(&ctx, &repo2, "req-settle", "system:import").unwrap();
    let (confirm_count, refute_count): (i64, i64) = ctx
        .db
        .get("SELECT confirm_count, refute_count FROM misalignments WHERE id = ?", [&mis])
        .unwrap()
        .unwrap();
    assert_eq!(confirm_count, 1, "explicit confirm GRV-000303 counts as confirm");
    assert_eq!(refute_count, 0, "ambiguous GRV-000302 must NOT silently count as refute");
    let released_ambig = lease_row(&ctx, &lease_ambig).unwrap().unwrap();
    assert_eq!(released_ambig.state, "released", "fulfilled lease with only ambiguous GRV-* must release slot to prevent verifying deadlock");
    assert_eq!(released_ambig.release_reason.as_deref(), Some("no-progress"));
    // 3rd independent verifier can now claim the reopened slot so the misalignment never deadlocks!
    let reopened_claim = claim_task(&ctx, 930003, &obj(json!({ "task": task, "agent": open_agent() })), "rcpt-c3").unwrap();
    let lease_reopened = reopened_claim["lease"]["id"].as_str().unwrap().to_owned();
    let promoted = verify_misalignment(&ctx, 930003, &mis, &obj(json!({ "lease": lease_reopened, "verdict": "confirm", "reasoning": "Second independent confirm." })), "rcpt-v3").unwrap();
    assert_eq!(promoted["promoted"], true);

    // Re-enroll graveyard mission: all 3 verification/refuted-finding records must be excluded_scope!
    enroll_graveyard_mission(&ctx, Some(&repo2)).unwrap();
    for gid in ["GRV-000302", "GRV-000303", "GRV-000304"] {
        let state: String = ctx.db.get("SELECT state FROM graveyard_mission_items WHERE grv_id = ?", [gid]).unwrap().unwrap();
        assert_eq!(state, "excluded_scope", "{gid} must not re-enter Schnitzel's pending mission queue");
    }

    // Even if a legacy lease on GRV-000302 is released after policy activates, it returns to excluded_scope (not pending).
    let ctx_legacy = ctx.replace_content(|c| {
        let mut pol = c.policy.0.clone();
        pol["dispatch"]["misalignment"]["exclude_verification_receipts"] = json!(false);
        c.policy = Arc::new(Policy(pol));
    });
    enroll_graveyard_mission(&ctx_legacy, Some(&repo2)).unwrap();
    let claimed_legacy = claim_mission_batch(
        &ctx_legacy,
        SCHNITZEL_ID,
        &obj(json!({ "grv_ids": ["GRV-000302"], "agent": { "model": "kimi-k3.1-pro" } })),
        "legacy-claim",
    )
    .unwrap();
    let gml = claimed_legacy["leases"][0]["lease_id"].as_str().unwrap().to_owned();
    let ctx_restored = ctx_legacy.replace_content(|c| {
        let mut pol = c.policy.0.clone();
        pol["dispatch"]["misalignment"]["exclude_verification_receipts"] = json!(true);
        c.policy = Arc::new(Policy(pol));
    });
    release_mission_batch(&ctx_restored, SCHNITZEL_ID, &obj(json!({ "leases": [gml], "reason": "defer" })), "release-check").unwrap();
    let state_after_release: String = ctx_restored
        .db
        .get("SELECT state FROM graveyard_mission_items WHERE grv_id = 'GRV-000302'", [])
        .unwrap()
        .unwrap();
    assert_eq!(state_after_release, "excluded_scope");
}

#[test]
fn points_12_settle_ledger_claws_back_gamed_points_via_reconcile_adjust_without_penalizing_reviewers() {
    let env = Env::new();
    let tmp = Temp::new();
    let root = tmp.join("tree");
    content_tree(&root, Some("TASK-033982"));
    fs::create_dir_all(root.join("graveyard")).unwrap();
    fs::create_dir_all(root.join("findings/FND-000401")).unwrap();
    fs::create_dir_all(root.join("findings/FND-000402")).unwrap();

    // GRV-000401: original record (author 940004) whose misalignment was promoted.
    fs::write(root.join("graveyard/GRV-000401.md"), make_grv("GRV-000401", 940004, "", "Original record", "Original claim.")).unwrap();
    // GRV-000402: #misalignment verification receipt (author 940001).
    fs::write(
        root.join("graveyard/GRV-000402.md"),
        make_grv(
            "GRV-000402",
            940001,
            "verdict: \"refute\"\n",
            "Cross-check of MIS-000099: refuted",
            "Original record holds.",
        ),
    )
    .unwrap();
    // GRV-000403: legitimate primary frontier null-result (author 940006).
    fs::write(
        root.join("graveyard/GRV-000403.md"),
        make_grv("GRV-000403", 940006, "", "Checked WOTS+C chain invariant", "No counterexample under pinned bounds."),
    )
    .unwrap();

    // FND-000401: gamed meta-graveyard discrepancy finding (author 940001) on follow-up task TASK-900401 / LSE-900401.
    fs::write(
        root.join("findings/FND-000401/finding.md"),
        r#"---
id: "FND-000401"
type: "finding"
title: "Merged graveyard record GRV-000401 misstates line count"
summary: "Archived null-result note states 915 lines instead of 911."
authors: [940001]
created: "2026-12-18"
updated: "2026-12-18"
baseline: "R0"
task: "TASK-900401"
lease: "LSE-900401"
targets: ["TASK-033982"]
pins:
  - pin: "PIN-R0-bip"
    path: "bip-XXXX.md"
    lines: "10-20"
links:
  - type: "about"
    target: "GRV-000401"
license: "MIT"
finding_type: "discrepancy"
claimed_severity: "informational"
claim: "The merged graveyard record misstates the line count; there is no upstream specification defect."
severity_argument: "Informational clarity defect in the note."
---

# FND-000401
"#,
    )
    .unwrap();

    // FND-000402: legitimate upstream vector-gap finding (author 940001) citing GRV-000401.
    fs::write(
        root.join("findings/FND-000402/finding.md"),
        r#"---
id: "FND-000402"
type: "finding"
title: "Official vector generator omits boundary leaf index 2^h - 1"
summary: "Reference test vectors do not cover maximum leaf index."
authors: [940001]
created: "2026-12-18"
updated: "2026-12-18"
baseline: "R0"
task: "TASK-033982"
targets: ["TASK-033982"]
pins:
  - pin: "PIN-R0-bip"
    path: "bip-XXXX.md"
    lines: "30-45"
links:
  - type: "about"
    target: "GRV-000401"
license: "MIT"
finding_type: "vector-gap"
claimed_severity: "informational"
claim: "Add boundary vector for maximum leaf index."
severity_argument: "Informational test-coverage gap; no upstream code defect is claimed."
---

# FND-000402
"#,
    )
    .unwrap();

    let repo = Arc::new(loader::load_repo(&root).unwrap());
    let ctx = env.app.ctx(Db::hold(&env.db)).replace_content(|c| c.repo = Some(repo.clone()));
    for (id, login) in [
        (SCHNITZEL_ID, "Schnitzel"),
        (940001, "meta-farmer"),
        (940002, "reviewer-1"),
        (940003, "reviewer-2"),
        (940004, "orig-grv-author"),
        (940005, "followup-asker"),
        (940006, "frontier-researcher"),
    ] {
        seed_person(&ctx, id, login);
    }

    // Seed accepting designations for FND-000401, FND-000402, GRV-000402, GRV-000403, plus reviews in repo?
    // Even simpler: add 2 valid review files for each finding so reviewers 940002 & 940003 earn `review-matched`!
    for (rev_id, fnd_id, reviewer) in [
        ("REV-000401", "FND-000401", 940002_i64),
        ("REV-000402", "FND-000401", 940003_i64),
        ("REV-000403", "FND-000402", 940002_i64),
        ("REV-000404", "FND-000402", 940003_i64),
    ] {
        fs::create_dir_all(root.join(format!("findings/{fnd_id}/reviews"))).unwrap();
        fs::write(
            root.join(format!("findings/{fnd_id}/reviews/{rev_id}.md")),
            format!(
                r#"---
id: "{rev_id}"
type: "review"
title: "Review of {fnd_id}"
summary: "Verified against pinned source."
authors: [{reviewer}]
created: "2026-12-18"
updated: "2026-12-18"
baseline: "R0"
links:
  - type: "reviews"
    target: "{fnd_id}"
license: "MIT"
subject: "{fnd_id}"
review_round: 1
verdict: "valid"
severity_assessment:
  level: "informational"
  rationale: "Confirmed."
---

# {rev_id}
"#
            ),
        )
        .unwrap();
    }

    let repo = Arc::new(loader::load_repo(&root).unwrap());
    let ctx = ctx.replace_content(|c| c.repo = Some(repo.clone()));
    enroll_graveyard_mission(&ctx, Some(&repo)).unwrap();

    // Seed promoted misalignment on GRV-000401 (for misalignment-finding-origin-credit) and synthetic follow-up task/lease (for follow-up-credit).
    let now = ctx.now_iso();
    ctx.db
        .run(
            "INSERT INTO misalignments (
               id, grv_id, mission_lease, proposer, title, proposal, task_id, state,
               confirm_count, refute_count, guardrail_disregarded_count, required_checks, promote_threshold, created_at, decided_at, promoted_at
             ) VALUES ('MIS-000401', 'GRV-000401', 'GML-000401', ?, 'Miss', 'Proposal', 'TASK-900499', 'promoted', 2, 0, 0, 2, 2, ?2, ?2, ?2)",
            params![SCHNITZEL_ID, now],
        )
        .unwrap();
    ctx.db
        .run(
            "INSERT INTO tasks (
               id, synthetic, kind, subject, subject_round, subject_authors, title, scope, deliverable,
               targets, pins, baseline, slots, min_tier, skill_track, priority, points_basis, base_state, available_at, imported_at, scope_by_maintainer
             ) VALUES ('TASK-900401', 1, 'lead-research', 'LEAD-auto-000401', 1, '[940005]', 'Follow-up', 'Scope', 'Deliverable',
               '[\"TASK-033982\"]', '[\"PIN-R0-bip\"]', 'R0', 1, 'T1', 'general', 60, 'by-outcome', 'done', ?1, ?1, 1)",
            [&now],
        )
        .unwrap();
    ctx.db
        .run(
            "INSERT INTO leases (
               id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, ended_at, last_checkpoint_at, exclusive, picked
             ) VALUES ('LSE-900401', 'TASK-900401', 1, 940001, 'lead-research', '{}', ?1, ?1, ?1, ?1, 'fulfilled', ?1, ?1, 1, 0)",
            [&now],
        )
        .unwrap();
    for (obj_id, kind, sev) in [
        ("FND-000401", "finding", Some("informational")),
        ("FND-000402", "finding", Some("informational")),
        ("GRV-000402", "object", None),
        ("GRV-000403", "object", None),
    ] {
        ctx.db
            .run(
                "INSERT INTO designations (object, kind, content_hash, verdict, severity, confidence, effect, confirmed_by, at, job, model, cost_micros, reasoning, citations)
                 VALUES (?1, ?2, 'h', 'valid', ?3, 0.95, 'decides', NULL, '2026-12-18T12:00:00.000Z', 'job-1', 'm', 0, 'ok', '[]')",
                params![obj_id, kind, sev],
            )
            .unwrap();
    }

    // 1. Settle under pre-points-12 behavior (exclusions disabled): all gamed & legitimate credits post.
    let ctx_p11 = ctx.replace_content(|c| {
        let mut pol = c.policy.0.clone();
        pol["points"]["version"] = json!("points-11");
        pol["points"]["exclude_meta_graveyard_findings"] = json!(false);
        pol["points"]["exclude_misalignment_receipt_graveyard"] = json!(false);
        c.policy = Arc::new(Policy(pol));
    });
    assert!(settle_ledger(&ctx_p11, &repo, "settle-p11").unwrap() > 0);

    let net_cp = |person: i64, subject: &str| -> f64 {
        ctx.db
            .get::<Option<f64>>(
                "SELECT SUM(centipoints) FROM ledger
                 WHERE person = ?1 AND subject = ?2",
                params![person, subject],
            )
            .unwrap()
            .flatten()
            .unwrap_or(0.0)
    };
    assert!(net_cp(940001, "FND-000401") > 0.0, "paid under points-11");
    assert!(net_cp(940004, "FND-000401") > 0.0, "origin credit paid under points-11");
    assert!(net_cp(940005, "FND-000401") > 0.0, "follow-up credit paid under points-11");
    assert!(net_cp(940001, "GRV-000402") > 0.0, "receipt GRV paid under points-11");
    let legit_vector_cp = net_cp(940001, "FND-000402");
    let rev1_meta_cp = net_cp(940002, "FND-000401");
    let rev2_meta_cp = net_cp(940003, "FND-000401");
    let frontier_grv_cp = net_cp(940006, "GRV-000403");
    assert!(legit_vector_cp > 0.0 && rev1_meta_cp > 0.0 && rev2_meta_cp > 0.0 && frontier_grv_cp > 0.0);

    // 2. Settle under shipped `points-12`: gamed payouts claw back to 0 via non-punitive `reconcile-adjust`.
    assert!(settle_ledger(&ctx, &repo, "settle-p12").unwrap() > 0);
    assert_eq!(net_cp(940001, "FND-000401"), 0.0, "meta-GRV finding-accepted clawed back");
    assert_eq!(net_cp(940004, "FND-000401"), 0.0, "meta-GRV misalignment-finding-origin-credit clawed back");
    assert_eq!(net_cp(940005, "FND-000401"), 0.0, "meta-GRV follow-up-credit clawed back");
    assert_eq!(net_cp(940001, "GRV-000402"), 0.0, "misalignment receipt null-result-accepted clawed back");

    // Zero fault `reversal` rows: every clawback is a non-punitive `reconcile-adjust`!
    let fault_reversals = ctx.db.count("SELECT COUNT(*) FROM ledger WHERE event = 'reversal'", []).unwrap();
    let adjustments = ctx.db.count("SELECT COUNT(*) FROM ledger WHERE event = 'reconcile-adjust'", []).unwrap();
    assert_eq!(fault_reversals, 0, "points-12 repricing must never emit punitive fault reversals");
    assert!(adjustments >= 4, "expected reconcile-adjust rows for all 4 clawed-back payouts");

    // Legitimate vector-gap finding, innocent reviewers, and primary frontier null-results stay 100% intact!
    assert_eq!(net_cp(940001, "FND-000402"), legit_vector_cp);
    assert_eq!(net_cp(940002, "FND-000401"), rev1_meta_cp);
    assert_eq!(net_cp(940003, "FND-000401"), rev2_meta_cp);
    assert_eq!(net_cp(940006, "GRV-000403"), frontier_grv_cp);
}
