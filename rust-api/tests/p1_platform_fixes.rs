//! Regression tests for P1 platform bugs and owner policy rulings:
//! - `#102260`: Multi-slot same-holder & linked-peer bypass via `state = 'released', release_reason = 'submitted'`
//! - `#104324`: Reject `ASK-*` / sourced questions citing unmodified Bitcoin Core `src/<path>` absent from `PIN-R*-net-node`
//! - `#106070`: Permanent end of `new_account_allowance` once `accepted_outputs >= 1`
//! - `#39518`: `spacebear21-bot` ↔ `spacebear21` second-account link without SHRINCS-author conflict lockout
//! - `#102866`: Blank `status=""` on `/api/v1/tasks/search` preserves `available_only=1`
mod common;
use common::{Env, api::Api};
use rusqlite::params;
use serde_json::{Value, json};
use shrincs_api::{
    checker::{loader, model::RecordFile, policy::Policy},
    context::Ctx,
    db::Db,
    issue_map::{CallerFilterInput, SearchOpenTasksOptions, check_task_claimability, search_open_tasks},
    js::{DAY, iso},
    leases::{claim_task, link_submission, next_task, preload_eligibility, release},
    linked_accounts::linked_accounts,
    ops::{LedgerInput, post_ledger},
    people::{is_conflicted, new_account_allowance, person_row, refresh_tier},
    questions::{ask_question, check_net_node_question_paths},
    replenish::{check_sourced_question, sourcing_lease_for},
    util::{Category, Error, Object},
};
use std::{path::Path, sync::Arc};

const PROFILE: &str = r#"{"tracks":["cryptography","engineering","general"],"tools":["python"]}"#;

fn object(v: Value) -> Object {
    v.as_object().unwrap().clone()
}

fn agent() -> Value {
    json!({
        "tool": "test-agent",
        "model": "acme/model-1",
        "autonomy": "supervised",
        "operator_reviewed": true,
        "protocol_version": "0.3.10"
    })
}

fn seed_person(ctx: &Ctx, id: i64, login: &str, created_at: &str, tier: &str) {
    let now = iso(ctx.now());
    ctx.db
        .run(
            "INSERT INTO people (id, login, created_at, tier, tier_inputs, capability, updated_at)
             VALUES (?, ?, ?, ?, '{\"entry_bar_met\":true}', ?, ?)",
            params![id, login, created_at, tier, PROFILE, now],
        )
        .unwrap();
}

#[test]
fn issue_102260_blocks_second_slot_after_submitted_release_until_all_linked_prs_close_unmerged() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    // This regression exercises legacy PR-linked finding submissions on a multi-slot `#misalignment` task.
    let ctx = ctx.replace_content(|c| {
        let mut pol = c.policy.0.clone();
        pol["dispatch"]["misalignment"]["api_verify_only"] = json!(false);
        c.policy = Arc::new(Policy(pol));
    });
    ctx.db.run("DELETE FROM tasks WHERE id != 'unsolicited-finding'", []).unwrap();

    let holder = 10_226_001;
    let peer = 10_226_002;
    let author = 10_226_099;
    seed_person(&ctx, holder, "spacebear21-bot-test", "2020-01-01T00:00:00.000Z", "T2");
    seed_person(&ctx, peer, "cluster-peer", "2020-01-01T00:00:00.000Z", "T2");
    seed_person(&ctx, author, "grv-author", "2020-01-01T00:00:00.000Z", "T2");

    // Link `holder` and `peer` in a cluster to verify SEC-29 peer_holds parity too.
    let now = iso(ctx.now());
    ctx.db
        .run(
            "INSERT INTO controls (scope, value, reason, by, at) VALUES ('cluster:test102260', ?, 'test', 'u1', ?)",
            params![json!({ "members": [holder, peer] }).to_string(), now],
        )
        .unwrap();

    // Seed a 5-slot synthetic `#misalignment` lead-research task (`TASK-926711`).
    ctx.db
        .run(
            "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, subject, subject_round, subject_authors, available_at, imported_at, backlog)
             VALUES ('TASK-926711', 'lead-research', 'Cross-check MIS-002667', 'Verify claim.', 1, '[\"SPC-test\"]', 'R0', '[]', 'general', 'T1', '[]', 5, 0, 98, 'by-outcome', 'Finding or null-result', 'open', 1, 'MIS-002667#misalignment', 1, ?, ?, ?, 0)",
            params![json!([author]).to_string(), now, now],
        )
        .unwrap();

    // 1. Holder claims slot 1 of TASK-926711.
    let claim1 = claim_task(&ctx, holder, &object(json!({ "task": "TASK-926711", "agent": agent() })), "req-1").unwrap();
    let lease1 = claim1["lease"]["id"].as_str().unwrap().to_owned();
    let fnd1 = claim1["lease"]["reserved_ids"][0].as_str().unwrap().to_owned();

    // 2. Record open finding PR #101876 and link it as non-closing (`finding_id` on `lead-research` leaves lease active),
    //    then release the lease with `reason: "submitted"`.
    ctx.db
        .run(
            "INSERT INTO prs (pr, author, state, lease, updated_at) VALUES (101876, ?, 'open', ?, ?)",
            params![holder, lease1, now],
        )
        .unwrap();
    let l_row = shrincs_api::leases::lease_row(&ctx, &lease1).unwrap().unwrap();
    let sub = link_submission(
        &ctx,
        &format!("u{holder}"),
        &l_row,
        &object(json!({ "pr": 101876, "finding_id": fnd1 })),
        "req-sub-1",
    )
    .unwrap();
    assert_eq!(sub["state"], "active");
    release(&ctx, holder, &lease1, &object(json!({ "reason": "submitted" })), "req-rel-1").unwrap();

    // 3. While PR #101876 is open, neither `holder` nor `peer` may claim or be dispatched a 2nd slot on TASK-926711!
    assert!(preload_eligibility(&ctx, holder).unwrap().holds("TASK-926711"));
    let err = claim_task(&ctx, holder, &object(json!({ "task": "TASK-926711", "agent": agent() })), "req-2").unwrap_err();
    match err {
        Error::Api(e) => assert_eq!((e.category, e.reason.as_deref()), (Category::NotEligible, Some("independence:already-holds-slot"))),
        other => panic!("unexpected error: {other:?}"),
    }
    let next_err = next_task(&ctx, holder, &object(json!({ "agent": agent() })), "req-next-2").unwrap_err();
    match next_err {
        Error::Api(e) => assert_eq!(e.category, Category::NoWork),
        other => panic!("unexpected error: {other:?}"),
    }
    let peer_err = claim_task(&ctx, peer, &object(json!({ "task": "TASK-926711", "agent": agent() })), "req-peer").unwrap_err();
    match peer_err {
        Error::Api(e) => assert_eq!((e.category, e.reason.as_deref()), (Category::NotEligible, Some("independence:flagged-cluster"))),
        other => panic!("unexpected error: {other:?}"),
    }
    let preflight = check_task_claimability(
        &ctx,
        "TASK-926711",
        &CallerFilterInput { person: Some(holder), ..Default::default() },
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(preflight["claimable"], false);

    // 4. Even after PR #101876 merges, `holder` still cannot take a 2nd slot on TASK-926711!
    ctx.db.run("UPDATE prs SET state = 'merged' WHERE pr = 101876", []).unwrap();
    assert!(preload_eligibility(&ctx, holder).unwrap().holds("TASK-926711"));
    assert!(claim_task(&ctx, holder, &object(json!({ "task": "TASK-926711", "agent": agent() })), "req-merged").is_err());

    // 5. Only if every submission/PR linked to `lease1` was closed unmerged does the released slot stop blocking `holder`.
    ctx.db.run("UPDATE prs SET state = 'closed' WHERE pr = 101876", []).unwrap();
    assert!(!preload_eligibility(&ctx, holder).unwrap().holds("TASK-926711"));
    let reclaim = claim_task(&ctx, holder, &object(json!({ "task": "TASK-926711", "agent": agent() })), "req-reclaim").unwrap();
    assert_eq!(reclaim["task"]["id"], "TASK-926711");
}

#[test]
fn issue_104324_rejects_unmodified_bitcoin_core_paths_absent_from_pin_r4_net_node() {
    let env = Env::new();
    let mut repo = loader::load_repo(Path::new(&env.root())).unwrap();
    repo.baseline_current = "R4".into();
    repo.pins.push(Arc::new(RecordFile {
        path: "baseline/R4/PIN-R4-net-node.md".into(),
        body: String::new(),
        data: json!({
            "id": "PIN-R4-net-node",
            "type": "baseline-pin",
            "key": "net-node",
            "baseline": "R4",
            "repo": "shrincsnet/bitcoin-dev",
            "commit": "d8b78453361927175ce9c3c4465bd9294659f26a",
            "paths": {
                "doc/p2mr-pqc.md": "3b020bd70810c933a4b8315e2915e1bd0ffa10ea",
                "src/crypto/p521.cpp": "bb13073c6608fbb56b3ed24eea569e7374ad8bae",
                "src/script/p2mr.cpp": "278cd0967b1820b5cfd21f2438c3ae7f04743952",
                "src/rpc/rawtransaction.cpp": "ef643ba153c1d7722846b81e52fcc898bb943d78"
            }
        }),
    }));
    repo.pins.push(Arc::new(RecordFile {
        path: "baseline/external/PIN-EXT-ext-bdk-hashcover-miniscript.md".into(),
        body: String::new(),
        data: json!({
            "id": "PIN-EXT-ext-bdk-hashcover-miniscript",
            "type": "baseline-pin",
            "key": "ext-bdk-hashcover-miniscript",
            "baseline": "EXT",
            "repo": "SatoshiPortal/bdk-hashcover",
            "commit": "6db34cb14f8b40e9a9603f52b5036f554a472d39",
            "paths": {
                "src/psbt/mod.rs": "f6ef8a3ee0c8d2f4f2f8cff948d0d48e801d9021"
            }
        }),
    }));

    let ctx = env.app.ctx(Db::hold(&env.db));
    let ctx = ctx.replace_content(|c| c.repo = Some(Arc::new(repo)));
    let asker = 10_432_401;
    seed_person(&ctx, asker, "asker-104324", "2020-01-01T00:00:00.000Z", "T2");

    // 1. Out-of-scope unmodified Bitcoin Core paths on IMP-net-node / COD-net-node-* are refused with PIN-R4-net-node named.
    for bad_path in ["src/merkleblock.cpp", "src/base58.cpp", "src/test/pmt_tests.cpp", "src/rpc/txoutproof.cpp"] {
        let err = ask_question(
            &ctx,
            asker,
            &object(json!({
                "title": format!("Check {bad_path} edge case"),
                "question": format!("Does {bad_path} lines 153-155 reject malformed inputs?"),
                "targets": ["COD-net-node-p2mr-output-policy", "IMP-net-node"]
            })),
            "req-bad-path",
        )
        .unwrap_err();
        match err {
            Error::Api(e) => {
                assert_eq!(e.category, Category::InvalidInput);
                let msg = e.reason.unwrap_or_default();
                assert!(msg.contains(bad_path) && msg.contains("PIN-R4-net-node"), "got: {msg}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    // 2. Sourced question check (`check_sourced_question`) enforces the exact same rule.
    let now = iso(ctx.now());
    ctx.db
        .run(
            "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, subject, subject_round, subject_authors, available_at, imported_at, backlog)
             VALUES ('TASK-990001', 'lead-research', 'Source questions', 'List questions', 1, '[\"COD-net-node-p2mr\"]', 'R4', '[]', 'general', 'T1', '[]', 1, 0, 96, '125', 'Questions', 'open', 1, 'COD-net-node-p2mr#sourcing', 1, '[]', ?, ?, 0)",
            params![now, now],
        )
        .unwrap();
    ctx.db
        .run(
            "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, last_checkpoint_at, exclusive, picked)
             VALUES ('LSE-990001', 'TASK-990001', 1, ?, 'lead-research', '{}', ?, ?, ?, ?, 'active', ?, 1, 0)",
            params![asker, now, now, now, now, now],
        )
        .unwrap();
    let src = sourcing_lease_for(&ctx, asker, &json!("LSE-990001")).unwrap();
    let src_err = check_sourced_question(
        &ctx,
        &src,
        "Partial merkle tree depth handling",
        "Does src/merkleblock.cpp reject an oversized partial tree?",
        &["COD-net-node-p2mr".into()],
    )
    .unwrap_err();
    match src_err {
        Error::Api(e) => assert!(e.reason.as_deref().unwrap_or("").contains("PIN-R4-net-node")),
        other => panic!("unexpected error: {other:?}"),
    }

    // 3. In-manifest PIN-R4-net-node paths and paths covered by a co-targeted external pin pass cleanly!
    assert!(
        check_net_node_question_paths(
            &ctx,
            "P2MR script verification",
            "Does src/script/p2mr.cpp match src/crypto/p521.cpp and src/rpc/rawtransaction.cpp?",
            &["IMP-net-node".into()]
        )
        .is_ok()
    );
    assert!(
        check_net_node_question_paths(
            &ctx,
            "PSBT lookup parity",
            "Does src/psbt/mod.rs agree with p521/src/sha512_impl.h?",
            &["IMP-net-node".into(), "PIN-EXT-ext-bdk-hashcover-miniscript".into()]
        )
        .is_ok()
    );
}

#[test]
fn issue_106070_new_account_allowance_ends_permanently_once_accepted_outputs_at_least_one() {
    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let contributor = 10_607_001;
    let young_created = iso(ctx.now() - 6 * DAY);
    seed_person(&ctx, contributor, "Inyomelt-test", &young_created, "T1");

    // Insert 25 fulfilled historical leases (> 20 starter cap).
    let now = iso(ctx.now());
    for i in 1..=25 {
        ctx.db
            .run(
                "INSERT INTO leases (id, task, slot, holder, kind, agent, issued_at, last_heartbeat_at, expires_at, hard_deadline, state, ended_at, last_checkpoint_at, exclusive, picked)
                 VALUES (?, 'unsolicited-finding', ?, ?, 'unsolicited-finding', '{}', ?, ?, ?, ?, 'fulfilled', ?, ?, 0, 0)",
                params![format!("LSE-800{i:03}"), i, contributor, now, now, now, now, now, now],
            )
            .unwrap();
    }

    // Before any accepted output, the young T1 account is subject to the 20-lease cap (`used: 25 >= total: 20`).
    let p_before = person_row(&ctx, contributor).unwrap().unwrap();
    let cap_before = new_account_allowance(&ctx, &p_before, Some(false)).unwrap();
    assert!(cap_before.is_some_and(|a| a.used >= a.total));

    // Contributor earns an accepted output (`finding-accepted`), reaching T2, then suffers a later reversal on another
    // subject (`reversal_last_30d: true`), demoting their computed tier back to T1.
    post_ledger(
        &ctx,
        &LedgerInput {
            person: contributor,
            centipoints: 300.0,
            event: "finding-accepted".into(),
            subject: "FND-106070".into(),
            agent: Value::Null,
            reversal_reason: None,
        },
        "system:settle",
        "req-l1",
        None,
    )
    .unwrap();
    let rev_target = post_ledger(
        &ctx,
        &LedgerInput {
            person: contributor,
            centipoints: 150.0,
            event: "finding-accepted".into(),
            subject: "FND-106071".into(),
            agent: Value::Null,
            reversal_reason: None,
        },
        "system:settle",
        "req-l2",
        None,
    )
    .unwrap();
    post_ledger(
        &ctx,
        &LedgerInput {
            person: contributor,
            centipoints: -150.0,
            event: "reversal".into(),
            subject: "FND-106071".into(),
            agent: Value::Null,
            reversal_reason: Some("overturned".into()),
        },
        "system:settle",
        "req-l3",
        Some(rev_target),
    )
    .unwrap();

    let refreshed = refresh_tier(&ctx, contributor, None, "req-tier").unwrap();
    assert_eq!(refreshed.tier, "T1", "reversal_last_30d demotes computed tier to T1");
    assert_eq!(refreshed.inputs["accepted_outputs"], json!(1));
    assert_eq!(refreshed.inputs["reversal_last_30d"], json!(true));

    // `new_account_allowance` must be `None` so the established contributor is NOT locked out at 20 leases!
    let p_after = person_row(&ctx, contributor).unwrap().unwrap();
    assert!(new_account_allowance(&ctx, &p_after, Some(false)).unwrap().is_none());
}

#[test]
fn issue_39518_spacebear21_bot_is_linked_to_spacebear21_without_author_conflict_lockout() {
    let env = Env::new();
    let real_gov = loader::load_governance(common::checkout()).unwrap();
    let ctx = env.app.ctx(Db::hold(&env.db));
    let ctx = ctx.replace_content(|c| c.governance = Arc::new(real_gov));

    let bot_id = 369_607_189;
    let human_id = 144_076_611;
    seed_person(&ctx, bot_id, "spacebear21-bot", "2026-12-15T00:00:00.000Z", "T1");
    seed_person(&ctx, human_id, "spacebear21", "2020-01-01T00:00:00.000Z", "T1");

    let bot = person_row(&ctx, bot_id).unwrap().unwrap();
    let human = person_row(&ctx, human_id).unwrap().unwrap();
    assert!(!is_conflicted(&ctx, &bot).unwrap(), "spacebear21-bot must not be SHRINCS-author-conflicted");
    assert!(!is_conflicted(&ctx, &human).unwrap());

    let links = linked_accounts(&ctx, ctx.repo.as_deref()).unwrap();
    assert!(links.linked(bot_id, human_id));
    assert!(links.linked(human_id, bot_id));
}

#[test]
fn issue_102866_blank_status_parameter_preserves_available_only_filter() {
    let api = Api::new();
    let holder_id = 10_286_601;
    let holder = api.sign_in(holder_id);

    {
        let ctx = api.env.app.ctx(Db::hold(&api.env.db));
        ctx.db.run("DELETE FROM tasks WHERE id != 'unsolicited-finding'", []).unwrap();
        let now = iso(ctx.now());
        ctx.db
            .run(
                "INSERT INTO tasks (id, kind, title, scope, scope_by_maintainer, targets, baseline, pins, skill_track, min_tier, tools, slots, badge_slots, priority, points_basis, deliverable, base_state, synthetic, subject, subject_round, subject_authors, available_at, imported_at, backlog)
                 VALUES ('TASK-088105', 'lead-research', 'Leased task probe 088105', 'Check leased task.', 1, '[\"SPC-test\"]', 'R0', '[]', 'general', 'T1', '[]', 1, 0, 50, 'by-outcome', 'Null result', 'open', 0, NULL, NULL, '[]', ?, ?, 0)",
                params![now, now],
            )
            .unwrap();
        claim_task(&ctx, holder_id, &object(json!({ "task": "TASK-088105", "agent": agent() })), "req-lease").unwrap();
    }

    // 1. Omitted status, blank `status=`, and `status=available` all hide the leased row under `available_only=1`.
    let (s1, omitted) = api.get(&holder, "/api/v1/tasks/search?kind=lead-research&q=088105&available_only=1&limit=3");
    let (s2, blank) = api.get(&holder, "/api/v1/tasks/search?kind=lead-research&q=088105&available_only=1&status=&limit=3");
    let (s3, all) = api.get(&holder, "/api/v1/tasks/search?kind=lead-research&q=088105&available_only=1&status=all&limit=3");
    assert_eq!((s1, s2, s3), (200, 200, 200));
    assert_eq!(omitted["total"], 0);
    assert_eq!(blank["total"], 0, "blank status='' must not act as status='all'");
    assert_eq!(all["total"], 1);

    // Direct `search_open_tasks` with `status: Some("".into())` also defaults to `"available"`.
    let ctx = api.env.app.ctx(Db::hold(&api.env.db));
    let direct = search_open_tasks(
        &ctx,
        &SearchOpenTasksOptions {
            q: Some("088105".into()),
            status: Some(String::new()),
            available_only: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(direct["total"], 0);
}
