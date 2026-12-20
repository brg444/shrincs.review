//! Parity tests for PR #51159 (`m/gate-scope-trivial`): `trivial` verdict across schema, auto-review, derive, points,
//! and `mark_matched`, plus finding-scope gate rules in `finding_scope` and MCP `validate_draft`.
mod common;
use common::Env;
use serde_json::{Value, json};
use shrincs_api::{
    checker::{
        auto_review::{Designation, designation_effect, designation_requires_confirmation, designation_state, parse_auto_review_output},
        derive::{DeriveContext, ReviewerInfo, derive_finding},
        finding_scope::{FindingScopeOpts, check_finding_record_scope},
        model::{FindingBundle, RecordFile},
        points::{OutcomePointsOptions, PaidSoFar, PointsHistory, points_for_outcomes},
        policy::Policy,
        pr::parse_branch,
        schema::validate_record,
    },
    db::Db,
    js,
    mcp::tools::{ToolCaller, call_tool},
    tasks::{mark_matched, record_review_history},
};
use std::{rc::Rc, sync::Arc};

fn sample_review(subject: &str, verdict: &str) -> Value {
    json!({
        "id": "REV-000101",
        "type": "review",
        "title": "Sample review",
        "summary": "Checks claim against pinned source.",
        "authors": [1001],
        "agent": {
            "tool": "claude-code",
            "model": "claude-sonnet-4-6",
            "autonomy": "autopilot",
            "operator_reviewed": false,
            "protocol_version": "0.3.5",
            "guardrail_encountered": false,
        },
        "created": "2026-12-16",
        "updated": "2026-12-16",
        "license": "MIT",
        "subject": subject,
        "subject_blob_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "review_round": 1,
        "lease": "LSE-000101",
        "verdict": verdict,
        "severity_assessment": { "level": "informational", "definition": "informational" },
        "reproduction": "reproduced",
        "reviewer_confidence": 0.9,
        "links": [{ "type": "reviews", "target": subject }],
    })
}

fn finding_record(id: &str, claimed_severity: &str, author: i64) -> Arc<RecordFile> {
    Arc::new(RecordFile {
        path: format!("findings/{id}/finding.md"),
        data: json!({
            "id": id,
            "type": "finding",
            "title": "Example finding",
            "summary": "Summary",
            "claim": "Claim",
            "authors": [author],
            "created": "2026-12-15",
            "updated": "2026-12-15",
            "claimed_severity": claimed_severity,
            "targets": ["SPC-example"],
            "pins": [{ "pin": "PIN-R0-bip", "path": "SHRINCS.md" }],
            "links": [{ "type": "about", "target": "SPC-example" }],
        }),
        body: String::new(),
    })
}

fn review_record(id: &str, subject: &str, reviewer: i64, verdict: &str, created: &str) -> Arc<RecordFile> {
    Arc::new(RecordFile {
        path: format!("findings/{subject}/reviews/{id}.md"),
        data: json!({
            "id": id,
            "type": "review",
            "authors": [reviewer],
            "subject": subject,
            "review_round": 1,
            "verdict": verdict,
            "severity_assessment": { "level": "informational", "definition": "informational" },
            "created": created,
            "updated": created,
        }),
        body: String::new(),
    })
}

fn test_dctx(policy: Arc<shrincs_api::checker::policy::Policy>, des: Option<Designation>) -> DeriveContext {
    DeriveContext {
        policy,
        people: Rc::new(|_| Ok(ReviewerInfo { tier: "T2".into(), badge: false, conflicted: false })),
        now: common::NOW,
        active_review_leases: None,
        escalation_closed: None,
        escalation_opened: None,
        not_counted: None,
        echo_review: None,
        designation: des.map(|d| Rc::new(move |_: &str| Ok(Some(d.clone()))) as _),
        require_final_auto_review: false,
        review_recorded_at: None,
        human_confirmed: None,
    }
}

#[test]
fn schema_allows_trivial_verdict_on_findings_only() {
    let fnd = sample_review("FND-000101", "trivial");
    let fnd_issues = validate_record("review", "findings/FND-000101/reviews/REV-000101.md", fnd.as_object().unwrap());
    assert!(fnd_issues.iter().all(|i| i.rule != "schema.enum" && i.rule != "review.trivial-subject"), "{fnd_issues:?}");

    let obj = sample_review("SPC-example", "trivial");
    let obj_issues = validate_record("review", "reviews/REV-000101.md", obj.as_object().unwrap());
    assert!(obj_issues.iter().any(|i| i.rule == "review.trivial-subject"), "{obj_issues:?}");
}

#[test]
fn auto_review_trivial_and_high_rejection_confirmation() {
    let raw_trivial = json!({
        "verdict": "trivial",
        "severity": null,
        "confidence": 0.9,
        "citations": [],
        "duplicate_of": null,
        "reasoning": "Factually true comment wording nit with no actionable consequence.",
        "proof_related": false,
    })
    .to_string();
    let parsed_fnd = parse_auto_review_output(&raw_trivial, "finding", &[], 0).unwrap();
    assert!(parsed_fnd.is_ok(), "{parsed_fnd:?}");
    let parsed_obj = parse_auto_review_output(&raw_trivial, "object", &[], 0).unwrap();
    assert_eq!(parsed_obj.unwrap_err(), "trivial verdict is only valid for findings");

    for verdict in ["valid", "invalid", "out-of-scope", "trivial"] {
        let sev = if verdict == "valid" { Some("high") } else { None };
        assert_eq!(designation_effect("finding", sev, verdict, Some("FND-000004"), Some("high"), Some(0.9), None, false), "provisional", "{verdict}");
        assert_eq!(designation_effect("finding", sev, verdict, Some("FND-000004"), Some("critical"), Some(0.9), None, false), "provisional", "{verdict}");

        let low_sev = if verdict == "valid" { Some("low") } else { None };
        assert_eq!(designation_effect("finding", low_sev, verdict, Some("FND-000004"), Some("low"), Some(0.9), None, false), "decides", "{verdict}");

        let unconfirmed = Designation {
            object: "FND-000004".into(),
            verdict: verdict.into(),
            severity: sev.map(str::to_owned),
            effect: "decides".into(),
            confirmed: false,
            at: "2026-12-16T00:00:00.000Z".into(),
            ..Default::default()
        };
        assert!(designation_requires_confirmation(&unconfirmed, Some("high")), "{verdict} requires confirmation on high");
        assert_eq!(designation_state(&unconfirmed, Some("high")), None, "{verdict} unconfirmed high sets no state");

        let confirmed = Designation { confirmed: true, ..unconfirmed };
        let expected = if verdict == "valid" { Some("accepted") } else { Some("refuted") };
        assert_eq!(designation_state(&confirmed, Some("high")), expected, "{verdict} confirmed high");
    }

    // Low trivial designation decides immediately without confirmation.
    let low_trivial = Designation {
        object: "FND-000005".into(),
        verdict: "trivial".into(),
        effect: "decides".into(),
        confirmed: false,
        at: "2026-12-16T00:00:00.000Z".into(),
        ..Default::default()
    };
    assert!(!designation_requires_confirmation(&low_trivial, Some("low")));
    assert_eq!(designation_state(&low_trivial, Some("low")), Some("refuted"));
}

#[test]
fn derive_and_points_trivial_penalty_free_only_for_low_and_informational() {
    let env = Env::new();
    let policy = env.app.content.read().policy.clone();
    let pp = policy.at(&["points"]).unwrap();

    // Case 1: low claim refuted by 2 trivial reviews -> non-punitive closure, flat review-matched credit (50).
    let low_bundle = FindingBundle {
        dir: "findings/FND-900001".into(),
        finding: finding_record("FND-900001", "low", 10),
        reviews: vec![
            review_record("REV-900001", "FND-900001", 21, "trivial", "2026-12-15"),
            review_record("REV-900002", "FND-900001", 22, "trivial", "2026-12-15"),
        ],
        decisions: vec![],
        withdrawal: None,
        evidence: vec![],
    };
    let dctx = test_dctx(policy.clone(), None);
    let low_out = derive_finding(&low_bundle, &dctx).unwrap();
    assert_eq!(low_out.state, "refuted");
    assert_eq!(low_out.refutation_kind.as_deref(), Some("trivial"));
    let low_pts = points_for_outcomes(
        std::slice::from_ref(&low_bundle),
        std::slice::from_ref(&low_out),
        pp,
        OutcomePointsOptions { dctx: &dctx, history: &PointsHistory::default(), repo: None, locus_index: None, paid: &PaidSoFar::default() },
    )
    .unwrap();
    assert!(low_pts.iter().all(|d| d.event != "finding-refuted"), "low trivial should not penalise finder: {low_pts:?}");
    assert_eq!(low_pts.len(), 2);
    assert!(low_pts.iter().all(|d| d.event == "review-matched" && d.centipoints == 50.0), "{low_pts:?}");

    // Case 2: medium claim refuted by 2 trivial reviews -> overclaim settles as standard refutation (penalised).
    let med_bundle = FindingBundle {
        dir: "findings/FND-900002".into(),
        finding: finding_record("FND-900002", "medium", 10),
        reviews: vec![
            review_record("REV-900003", "FND-900002", 21, "trivial", "2026-12-15"),
            review_record("REV-900004", "FND-900002", 22, "trivial", "2026-12-15"),
        ],
        decisions: vec![],
        withdrawal: None,
        evidence: vec![],
    };
    let med_out = derive_finding(&med_bundle, &dctx).unwrap();
    assert_eq!(med_out.state, "refuted");
    assert_eq!(med_out.refutation_kind.as_deref(), Some("trivial"));
    let med_pts = points_for_outcomes(
        std::slice::from_ref(&med_bundle),
        std::slice::from_ref(&med_out),
        pp,
        OutcomePointsOptions { dctx: &dctx, history: &PointsHistory::default(), repo: None, locus_index: None, paid: &PaidSoFar::default() },
    )
    .unwrap();
    assert!(med_pts.iter().any(|d| d.event == "finding-refuted" && d.person == 10 && d.centipoints < 0.0), "{med_pts:?}");
    assert!(med_pts.iter().any(|d| d.event == "refutation-correct"), "{med_pts:?}");

    // Case 3: tie between trivial and invalid -> refutation_kind is "standard" (penalised even on informational).
    let tie_bundle = FindingBundle {
        dir: "findings/FND-900003".into(),
        finding: finding_record("FND-900003", "informational", 10),
        reviews: vec![
            review_record("REV-900005", "FND-900003", 21, "trivial", "2026-12-15"),
            review_record("REV-900006", "FND-900003", 22, "invalid", "2026-12-15"),
        ],
        decisions: vec![],
        withdrawal: None,
        evidence: vec![],
    };
    let tie_out = derive_finding(&tie_bundle, &dctx).unwrap();
    assert_eq!(tie_out.state, "refuted");
    assert_eq!(tie_out.refutation_kind.as_deref(), Some("standard"));
    let tie_pts = points_for_outcomes(
        std::slice::from_ref(&tie_bundle),
        std::slice::from_ref(&tie_out),
        pp,
        OutcomePointsOptions { dctx: &dctx, history: &PointsHistory::default(), repo: None, locus_index: None, paid: &PaidSoFar::default() },
    )
    .unwrap();
    assert!(tie_pts.iter().any(|d| d.event == "finding-refuted" && d.centipoints < 0.0), "{tie_pts:?}");

    // Case 4: mark_matched counts "trivial" as "refute".
    let ctx = env.app.ctx(Db::hold(&env.db));
    record_review_history(&ctx, Some(21), &[10], "FND-900001", "2026-12-15T12:00:00Z", "import", None).unwrap();
    mark_matched(&ctx, "FND-900001", Some("refute"), &[(21, Some("trivial".into()))]).unwrap();
    let matched: Option<i64> = ctx.db.get("SELECT matched FROM review_history WHERE reviewer = 21 AND subject = 'FND-900001'", []).unwrap();
    assert_eq!(matched, Some(1));
}

#[test]
fn finding_scope_rules_and_validate_draft_parity() {
    let env = Env::new();
    let policy = env.app.content.read().policy.clone();

    // Unit-level scope rules: contrib/p2mr allowed, line-pinned RPC allowed, amendments exempt from Rules 0/B1/C/U1, maintainer bypass.
    let contrib_p2mr = json!({
        "id": "FND-099901",
        "title": "P2MR helper script edge case",
        "summary": "Edge case in contrib/p2mr/helper.py.",
        "claim": "Helper script rejects valid witness.",
        "targets": ["IMP-net-node"],
        "pins": [{ "pin": "PIN-R4-net-node", "path": "contrib/p2mr/helper.py" }],
        "links": [{ "type": "about", "target": "IMP-net-node" }],
        "task": "unsolicited-finding",
        "claimed_severity": "low",
    });
    let issues = check_finding_record_scope("findings/FND-099901/finding.md", &contrib_p2mr, FindingScopeOpts { policy: Some(&policy), ..Default::default() }).unwrap();
    assert!(issues.is_empty(), "contrib/p2mr/ should pass: {issues:?}");

    // `.` matches no line end of JavaScript, so this names no net-node record.
    let mut odd = contrib_p2mr.clone();
    odd["targets"] = json!(["COD-net-node-\u{2028}"]);
    odd["links"] = json!([]);
    odd["pins"] = json!([{ "pin": "PIN-R4-bip", "path": "impl/a.py" }]);
    let issues = check_finding_record_scope("findings/FND-099901/finding.md", &odd, FindingScopeOpts { policy: Some(&policy), ..Default::default() }).unwrap();
    assert!(issues.is_empty(), "{issues:?}");

    let rpc_unpinned = json!({
        "id": "FND-099902",
        "title": "SHRINCS mempool RPC check",
        "summary": "Check in src/rpc/mempool.cpp.",
        "claim": "P2MR witness handling in mempool RPC.",
        "targets": ["IMP-net-node"],
        "pins": [{ "pin": "PIN-R4-net-node", "path": "src/rpc/mempool.cpp" }],
        "links": [{ "type": "about", "target": "IMP-net-node" }],
    });
    let rpc_issues = check_finding_record_scope("findings/FND-099902/finding.md", &rpc_unpinned, FindingScopeOpts { policy: Some(&policy), ..Default::default() }).unwrap();
    assert!(rpc_issues.iter().any(|i| i.rule == "finding.out-of-scope-rpc"), "{rpc_issues:?}");
    let rpc_amend = check_finding_record_scope("findings/FND-099902/finding.md", &rpc_unpinned, FindingScopeOpts { policy: Some(&policy), amendment: true, ..Default::default() }).unwrap();
    assert!(rpc_amend.iter().all(|i| i.rule != "finding.out-of-scope-rpc"), "amendment exempt from B1: {rpc_amend:?}");

    let rpc_pinned = json!({
        "id": "FND-099902",
        "title": "SHRINCS mempool RPC check",
        "summary": "Check in src/rpc/mempool.cpp.",
        "claim": "P2MR witness handling in mempool RPC.",
        "targets": ["IMP-net-node"],
        "pins": [{ "pin": "PIN-R4-net-node", "path": "src/rpc/mempool.cpp", "lines": "100-120" }],
        "links": [{ "type": "about", "target": "IMP-net-node" }],
    });
    assert!(check_finding_record_scope("findings/FND-099902/finding.md", &rpc_pinned, FindingScopeOpts { policy: Some(&policy), ..Default::default() }).unwrap().is_empty());

    // Excluded pin (Rule C) and unsolicited aux informational (Rule U1) blocked for new findings, exempt for amendments.
    let excluded = json!({
        "id": "FND-099903",
        "title": "Explorer formatting issue",
        "summary": "Issue in explorer.",
        "claim": "Explorer fails to parse.",
        "targets": ["IMP-net-explorer"],
        "pins": [{ "pin": "PIN-R4-net-explorer", "path": "src/main.rs" }],
        "links": [{ "type": "about", "target": "IMP-net-explorer" }],
        "task": "unsolicited-finding",
        "claimed_severity": "informational",
    });
    let excl_new = check_finding_record_scope("findings/FND-099903/finding.md", &excluded, FindingScopeOpts { policy: Some(&policy), ..Default::default() }).unwrap();
    assert!(excl_new.iter().any(|i| i.rule == "finding.out-of-scope-excluded-pin"), "{excl_new:?}");
    assert!(excl_new.iter().any(|i| i.rule == "finding.unsolicited-aux-informational"), "{excl_new:?}");
    let excl_amend = check_finding_record_scope("findings/FND-099903/finding.md", &excluded, FindingScopeOpts { policy: Some(&policy), amendment: true, ..Default::default() }).unwrap();
    assert!(excl_amend.is_empty(), "amendment exempt from C & U1: {excl_amend:?}");

    // Maintainer branch bypasses all scope checks.
    let maint = parse_branch("m/gate-scope-trivial").unwrap();
    assert_eq!(maint.kind, "maintainer");
    let maint_issues = check_finding_record_scope("findings/FND-099903/finding.md", &excluded, FindingScopeOpts { branch: Some(&maint), policy: Some(&policy), ..Default::default() }).unwrap();
    assert!(maint_issues.is_empty(), "{maint_issues:?}");

    // End-to-end MCP validate_draft parity check.
    let ctx = env.app.ctx(Db::hold(&env.db));
    let base_draft = concat!(
        "---\n",
        "id: FND-099901\n",
        "type: finding\n",
        "title: Example finding title\n",
        "summary: A short summary.\n",
        "finding_type: discrepancy\n",
        "claim: Under a specific input, the specification text disagrees with the code.\n",
        "targets: [SPC-example]\n",
        "baseline: R0\n",
        "pins:\n",
        "  - pin: PIN-R0-bip\n",
        "    path: SHRINCS.md\n",
        "claimed_severity: informational\n",
        "severity_argument: Clarity discrepancy only.\n",
        "assumptions: [none]\n",
        "evidence: Verified against the cited lines.\n",
        "finder_confidence: 0.9\n",
        "prior_art: Checked prior findings.\n",
        "task: TASK-000001\n",
        "lease: LSE-000001\n",
        "authors: [1001]\n",
        "agent:\n",
        "  tool: claude-code\n",
        "  model: claude-sonnet-4-6\n",
        "  autonomy: autopilot\n",
        "  operator_reviewed: false\n",
        "  protocol_version: 0.3.5\n",
        "  guardrail_encountered: false\n",
        "created: 2026-12-16\n",
        "updated: 2026-12-16\n",
        "license: MIT\n",
        "links:\n",
        "  - type: about\n",
        "    target: SPC-example\n",
        "---\n\n",
        "Body text.\n",
    );
    let validate = |content: &str| -> Value {
        let out = call_tool(
            &ctx,
            "validate_draft",
            Some(&json!({ "path": "findings/FND-099901/finding.md", "content": content })),
            &ToolCaller::default(),
        )
        .unwrap();
        js::parse(&out).unwrap()
    };
    let has_rule = |res: &Value, rule: &str| res["issues"].as_array().unwrap().iter().any(|i| i["level"] == "error" && i["rule"] == rule);

    let no_pins = validate(&base_draft.replace("pins:\n  - pin: PIN-R0-bip\n    path: SHRINCS.md\n", "pins: []\n"));
    assert_eq!(no_pins["ok"], false);
    assert!(has_rule(&no_pins, "finding.pin-required"), "{no_pins}");

    let qt = validate(
        &base_draft
            .replace("title: Example finding title", "title: Crash in WalletModel QDialog")
            .replace("path: SHRINCS.md", "path: src/qt/walletmodel.cpp"),
    );
    assert_eq!(qt["ok"], false);
    assert!(has_rule(&qt, "finding.out-of-scope-qt"), "{qt}");

    let bad_rpc = validate(
        &base_draft
            .replace("targets: [SPC-example]", "targets: [IMP-net-node]")
            .replace("pin: PIN-R0-bip", "pin: PIN-R4-net-node")
            .replace("path: SHRINCS.md", "path: src/rpc/wallet.cpp"),
    );
    assert_eq!(bad_rpc["ok"], false);
    assert!(has_rule(&bad_rpc, "finding.out-of-scope-rpc"), "{bad_rpc}");

    let prose_bypass = validate(
        &base_draft
            .replace("title: Example finding title", "title: SHRINCS P2MR witness handling in wallet spend")
            .replace("targets: [SPC-example]", "targets: [IMP-net-node]")
            .replace("pin: PIN-R0-bip", "pin: PIN-R4-net-node")
            .replace("path: SHRINCS.md", "path: src/wallet/spend.cpp"),
    );
    assert_eq!(prose_bypass["ok"], false);
    assert!(has_rule(&prose_bypass, "finding.out-of-scope-generic-node"), "{prose_bypass}");
}

#[test]
fn finding_scope_mixed_net_node_and_wallet_targets() {
    let scope_rules = |data: &Value| -> Vec<String> {
        check_finding_record_scope("findings/FND-090001/finding.md", data, FindingScopeOpts::default())
            .unwrap()
            .into_iter()
            .map(|i| i.rule)
            .collect()
    };
    let finding = |targets: Value, pins: Value, links: Value| {
        json!({
            "id": "FND-090001",
            "task": "TASK-000001",
            "finding_type": "impl-bug",
            "claimed_severity": "low",
            "title": "CWallet coin selection rounds the fee down",
            "summary": "Legacy wallet fee rounding in upstream code.",
            "claim": "The wallet rounds the fee down by one unit.",
            "targets": targets,
            "pins": pins,
            "links": links,
        })
    };

    let node_only = finding(
        json!(["IMP-net-node"]),
        json!([{ "pin": "PIN-R4-net-node", "path": "src/validation.cpp" }]),
        json!([]),
    );
    assert_eq!(scope_rules(&node_only), vec!["finding.out-of-scope-generic-node"]);

    let mixed = finding(
        json!(["IMP-net-node", "IMP-net-wallet"]),
        json!([{ "pin": "PIN-R4-net-node", "path": "src/validation.cpp" }]),
        json!([]),
    );
    assert_eq!(scope_rules(&mixed), vec!["finding.out-of-scope-generic-node"]);

    let mixed_cod = finding(
        json!(["COD-net-node-legacy", "IMP-net-wallet"]),
        json!([{ "pin": "PIN-R4-net-node", "path": "src/validation.cpp" }]),
        json!([]),
    );
    assert_eq!(scope_rules(&mixed_cod), vec!["finding.out-of-scope-generic-node"]);

    let wallet_only = finding(
        json!(["IMP-net-wallet"]),
        json!([{ "pin": "PIN-R4-net-wallet", "path": "crates/wallet/src/psbt/mod.rs" }]),
        json!([{ "type": "cites", "target": "IMP-net-node" }]),
    );
    assert!(scope_rules(&wallet_only).is_empty(), "{:?}", scope_rules(&wallet_only));

    let mixed_upgrade = finding(
        json!(["IMP-net-node", "IMP-net-wallet"]),
        json!([{ "pin": "PIN-R4-net-node", "path": "doc/p2mr-pqc.md" }]),
        json!([]),
    );
    assert!(scope_rules(&mixed_upgrade).is_empty(), "{:?}", scope_rules(&mixed_upgrade));
}

#[test]
fn finding_scope_core_library_policy_and_graveyard_qt() {
    let env = Env::new();
    let policy = env.app.content.read().policy.clone();
    let branch = parse_branch("t/TASK-000001/7/FND-090001").unwrap();
    let rules = |path: &str, data: &Value, p: &Policy| -> Vec<String> {
        check_finding_record_scope(path, data, FindingScopeOpts { branch: Some(&branch), policy: Some(p), ..Default::default() })
            .unwrap()
            .into_iter()
            .map(|i| i.rule)
            .collect()
    };
    let finding = |extra: Value| -> Value {
        let mut base = json!({
            "id": "FND-090001",
            "task": "TASK-000001",
            "finding_type": "impl-bug",
            "claimed_severity": "low",
            "title": "Sorted multisig key order differs for uncompressed keys",
            "summary": "Key comparison uses the compressed form.",
            "claim": "The sorted order differs from the serialized-byte order.",
            "links": [],
        });
        for (k, v) in extra.as_object().unwrap() {
            base.as_object_mut().unwrap().insert(k.clone(), v.clone());
        }
        base
    };

    // #50963: core-library targets come from policy/strata.yaml core_library_pin_keys.
    let miniscript = finding(json!({
        "targets": ["IMP-net-miniscript"],
        "pins": [{ "pin": "PIN-R4-net-miniscript", "path": "src/miniscript/astelem.rs", "symbol": "Terminal::Multi::encode" }],
        "links": [{ "type": "cites", "target": "IMP-net-node" }],
    }));
    assert!(rules("findings/FND-090001/finding.md", &miniscript, &policy).is_empty());

    let configured = Policy(json!({ "strata": { "core_library_pin_keys": ["net-wallet"] } }));
    assert_eq!(
        rules("findings/FND-090001/finding.md", &miniscript, &configured),
        vec!["finding.out-of-scope-generic-node"],
    );

    let mixed = finding(json!({
        "targets": ["IMP-net-node", "IMP-net-miniscript"],
        "pins": [{ "pin": "PIN-R4-net-node", "path": "src/validation.cpp" }],
    }));
    assert_eq!(
        rules("findings/FND-090001/finding.md", &mixed, &policy),
        vec!["finding.out-of-scope-generic-node"],
    );

    // Intentional path distinction: interpreter.cpp is a shared modified path that still needs prose nexus.
    let interpreter = finding(json!({
        "targets": ["IMP-net-node"],
        "pins": [{ "pin": "PIN-R4-net-node", "path": "src/script/interpreter.cpp", "symbol": "EvalScript" }],
    }));
    assert_eq!(
        rules("findings/FND-090001/finding.md", &interpreter, &policy),
        vec!["finding.out-of-scope-generic-node"],
    );

    // #51237: pin-less IMP-net-node findings are rejected on task leases even with P2MR prose.
    let pinless = json!({
        "id": "FND-090001",
        "type": "finding",
        "baseline": "R4",
        "task": "TASK-000001",
        "lease": "LSE-000007",
        "finding_type": "impl-bug",
        "claimed_severity": "low",
        "title": "P2MR control block length is not bounded",
        "summary": "P2MR spends accept long control blocks.",
        "claim": "The P2MR control block check differs.",
        "targets": ["IMP-net-node"],
        "pins": [],
        "links": [],
    });
    assert_eq!(rules("findings/FND-090001/finding.md", &pinless, &policy), vec!["finding.pin-required"]);

    // #51237: the Qt rule reaches graveyard records; finding-only rules stay findings-only.
    let graveyard_branch = parse_branch("t/TASK-000001/7").unwrap();
    let graveyard_rules = |data: &Value| -> Vec<String> {
        check_finding_record_scope(
            "graveyard/GRV-090001.md",
            data,
            FindingScopeOpts { branch: Some(&graveyard_branch), policy: Some(&policy), ..Default::default() },
        )
        .unwrap()
        .into_iter()
        .map(|i| i.rule)
        .collect()
    };
    let graveyard = |extra: Value| -> Value {
        let mut base = json!({
            "id": "GRV-090001",
            "type": "graveyard",
            "kind": "null-result",
            "task": "TASK-000001",
            "lease": "LSE-000007",
            "subject": "IMP-net-node",
            "reason_code": "claim-survived",
            "title": "WalletModel fee display holds",
            "summary": "bitcoin-qt QDialog path in src/qt/walletmodel.cpp",
            "what_was_tried": "Read the pin.",
            "where_it_broke": "Held.",
            "links": [{ "type": "about", "target": "IMP-net-node" }],
            "pins": [{ "pin": "PIN-R4-net-node", "path": "src/qt/walletmodel.cpp" }],
        });
        for (k, v) in extra.as_object().unwrap() {
            base.as_object_mut().unwrap().insert(k.clone(), v.clone());
        }
        base
    };
    assert_eq!(graveyard_rules(&graveyard(json!({}))), vec!["finding.out-of-scope-qt"]);
    assert_eq!(
        graveyard_rules(&graveyard(json!({
            "title": "P2MR control block check holds",
            "summary": "P2MR spend validation rejects long control blocks.",
            "pins": [],
        }))),
        Vec::<String>::new(),
    );
    assert_eq!(
        graveyard_rules(&graveyard(json!({
            "title": "P2MR control block check holds",
            "summary": "P2MR spend validation rejects long control blocks.",
            "pins": [{ "pin": "PIN-R4-net-node", "path": "src/script/p2mr.cpp" }],
        }))),
        Vec::<String>::new(),
    );
}

#[test]
fn needs_info_designation_falls_back_after_the_policy_window_with_unanimous_reviews() {
    let env = Env::new();
    let policy = env.app.content.read().policy.clone();
    let id = "FND-900077";
    let finding = finding_record(id, "low", 10);
    let reviews = vec![
        review_record("REV-900701", id, 21, "valid", "2026-12-13"),
        review_record("REV-900702", id, 22, "valid", "2026-12-13"),
    ];
    let bundle = FindingBundle { dir: format!("findings/{id}"), finding, reviews, decisions: vec![], withdrawal: None, evidence: vec![] };
    let base = test_dctx(policy.clone(), None);
    let with_des = |hours_ago: i64| DeriveContext {
        require_final_auto_review: true,
        designation: Some(Rc::new(move |_: &str| Ok(Some(Designation {
            object: id.into(), verdict: "needs-info".into(), effect: "decides".into(), confirmed: false,
            at: js::iso(common::NOW - hours_ago * 3_600_000), ..Default::default()
        })))),
        ..base.clone()
    };
    // Fresh needs-info still stalls.
    assert_eq!(derive_finding(&bundle, &with_des(1)).unwrap().state, "in-review");
    // After the 24-hour window, unanimous counted reviews apply the normal quorum rule.
    let out = derive_finding(&bundle, &with_des(25)).unwrap();
    assert_eq!(out.state, "accepted");
    assert_eq!(out.designation.as_ref().unwrap()["verdict"], "needs-info");
    assert_eq!(out.designation.as_ref().unwrap()["applied"], false);
    assert!(out.explanation.contains("after 24 hours with unanimous counted reviews"), "{}", out.explanation);
}

#[test]
fn node_only_pins_with_core_library_target_and_imn_link_source_type() {
    let env = Env::new();
    let policy = env.app.content.read().policy.clone();
    let branch = parse_branch("t/TASK-000001/7/FND-090001").unwrap();
    let generic = |targets: Value, pins: Value| {
        check_finding_record_scope(
            "findings/FND-090001/finding.md",
            &json!({
                "id": "FND-090001",
                "task": "TASK-000001",
                "finding_type": "impl-bug",
                "claimed_severity": "low",
                "title": "CWallet coin selection rounds the fee down",
                "summary": "Legacy wallet fee rounding in upstream code.",
                "claim": "The wallet rounds the fee down by one unit.",
                "targets": targets,
                "pins": pins,
                "links": [],
            }),
            FindingScopeOpts { branch: Some(&branch), policy: Some(&policy), ..Default::default() },
        )
        .unwrap()
        .into_iter()
        .map(|i| i.rule)
        .collect::<Vec<_>>()
    };
    let node_pin = json!({ "pin": "PIN-R4-net-node", "path": "src/wallet/spend.cpp" });
    let wallet_pin = json!({ "pin": "PIN-R4-net-wallet", "path": "crates/wallet/src/psbt/mod.rs" });
    assert!(generic(json!(["IMP-net-wallet"]), json!([node_pin])).contains(&"finding.out-of-scope-generic-node".to_string()));
    assert!(generic(json!(["COD-net-wallet-state"]), json!([node_pin])).contains(&"finding.out-of-scope-generic-node".to_string()));
    assert!(generic(json!(["IMP-net-miniscript"]), json!([node_pin])).contains(&"finding.out-of-scope-generic-node".to_string()));
    assert!(generic(json!(["IMP-net-wallet"]), json!([wallet_pin, node_pin])).is_empty());

    // #57933: amendment mode must not double-suppress Rule B2 when Rule B1 is suppressed.
    let rpc_only = json!({
        "id": "FND-090001",
        "title": "getpeerinfo omits a field for P2MR peers",
        "summary": "The peer listing drops a field. P2MR relay is unaffected.",
        "claim": "In shrincsnet/bitcoin-dev, getpeerinfo omits the field.",
        "targets": ["IMP-net-node"],
        "pins": [{ "pin": "PIN-R4-net-node", "path": "src/rpc/net.cpp" }],
    });
    let rpc_amend = check_finding_record_scope(
        "findings/FND-090001/finding.md",
        &rpc_only,
        FindingScopeOpts { policy: Some(&policy), amendment: true, ..Default::default() },
    )
    .unwrap();
    assert!(rpc_amend.iter().any(|i| i.rule == "finding.out-of-scope-generic-node"), "{rpc_amend:?}");

    // #62816: MCP validate_draft rejects disallowed source types linking about -> IMN-NNNNNN.
    let ctx = env.app.ctx(Db::hold(&env.db));
    let bad_imn_concept = concat!(
        "---\n",
        "id: CON-imn-bad\n",
        "type: concept\n",
        "title: Disallowed IMN about source\n",
        "summary: A concept must not declare about -> IMN-000001.\n",
        "authors: [9001]\n",
        "agent: { tool: fixture-agent, model: acme/model-1, autonomy: supervised, operator_reviewed: true, protocol_version: \"0.3.10\", guardrail_encountered: false }\n",
        "created: \"2026-12-16\"\n",
        "updated: \"2026-12-16\"\n",
        "baseline: R0\n",
        "license: MIT\n",
        "links:\n",
        "  - type: about\n",
        "    target: IMN-000001\n",
        "---\n",
        "Details.\n",
    );
    let out = call_tool(
        &ctx,
        "validate_draft",
        Some(&json!({ "path": "graph/concepts/CON-imn-bad.md", "content": bad_imn_concept })),
        &ToolCaller::default(),
    )
    .unwrap();
    let parsed = js::parse(&out).unwrap();
    assert!(
        parsed["issues"].as_array().unwrap().iter().any(|i| i["rule"] == "link.type-mismatch"),
        "concept about -> IMN-000001 must fail link.type-mismatch: {out}",
    );
}

#[test]
fn review_history_aligns_trivial_is_free_and_refreshes_on_overturn() {
    use shrincs_api::{people::project_inputs, tasks::import_repo};

    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    for (id, login) in [(10_i64, "finder"), (21, "rev_trivial1"), (22, "rev_trivial2"), (23, "rev_valid"), (24, "rev_dup")] {
        ctx.db
            .run(
                "INSERT OR IGNORE INTO people (id, login, created_at, tier, updated_at) VALUES (?, ?, '2026-01-01T00:00:00Z', 'T2', '2026-12-20T00:00:00Z')",
                rusqlite::params![id, login],
            )
            .unwrap();
    }

    // Seed a pre-existing stale `matched = 0` repo row for reviewer 23 on FND-910001 (simulating pre-points-12 history)
    // and an explicit `source = 'outcome'` row on another finding that must stay untouched.
    ctx.db
        .run(
            "INSERT INTO review_history (reviewer, author, subject, at, matched, violation, source) VALUES \
             (23, 10, 'FND-910001', '2026-12-19', 0, 0, 'repo'), \
             (23, 10, 'FND-910099', '2026-12-18', 1, 0, 'outcome')",
            [],
        )
        .unwrap();

    let make_repo = |decisions: Vec<Arc<RecordFile>>| {
        let mut r = shrincs_api::checker::loader::load_repo(&common::fixture()).unwrap();
        let mut dup_rev = (*review_record("REV-910004", "FND-910001", 24, "duplicate-of", "2026-12-19")).clone();
        dup_rev.data["duplicate_of"] = json!("FND-000001");
        r.findings.push(FindingBundle {
            dir: "findings/FND-910001".into(),
            finding: finding_record("FND-910001", "informational", 10),
            reviews: vec![
                review_record("REV-910001", "FND-910001", 21, "trivial", "2026-12-19"),
                review_record("REV-910002", "FND-910001", 22, "trivial", "2026-12-19"),
                review_record("REV-910003", "FND-910001", 23, "valid", "2026-12-19"),
                Arc::new(dup_rev),
            ],
            decisions,
            withdrawal: None,
            evidence: vec![],
        });
        Arc::new(r)
    };

    // Apply decisive auto-review designation (`trivial`) so FND-910001 settles as `refuted` (`trivial_is_free`).
    ctx.db
        .run(
            "INSERT INTO designations (object, kind, job, content_hash, verdict, severity, confidence, citations, reasoning, model, cost_micros, effect, at) \
             VALUES ('FND-910001', 'finding', '', 'h1', 'trivial', NULL, 0.95, '[]', 'Non-actionable nit', 'test-model', 0, 'decides', '2026-12-19T12:00:00Z')",
            [],
        )
        .unwrap();

    import_repo(&ctx, "req-1", "system:import", Some(make_repo(vec![])), false).unwrap();

    let matched_of = |rev: i64, subj: &str| -> Option<i64> {
        ctx.db
            .get("SELECT matched FROM review_history WHERE reviewer = ? AND subject = ?", rusqlite::params![rev, subj])
            .unwrap()
            .flatten()
    };
    // Trivial voters match (Some(1)); non-penalized `valid` and `duplicate-of` voters on trivial_is_free are NULL (self-healed from 0!).
    assert_eq!(matched_of(21, "FND-910001"), Some(1));
    assert_eq!(matched_of(22, "FND-910001"), Some(1));
    assert_eq!(matched_of(23, "FND-910001"), None);
    assert_eq!(matched_of(24, "FND-910001"), None);
    assert_eq!(matched_of(23, "FND-910099"), Some(1));

    // Reviewer 23's match_rate remains 1.000 (from FND-910099) rather than dropping to 0.500!
    let inputs_23 = project_inputs(&ctx, 23, common::NOW).unwrap();
    assert_eq!(inputs_23.matched_reviews, 1.0);
    assert_eq!(inputs_23.match_rate, 1.0);

    // Overturn via DEC-* to `accepted` (`informational`): supporter 23 flips to Some(1), refuters 21 & 22 flip to Some(0), duplicate-of 24 stays None!
    let dec_accept = Arc::new(RecordFile {
        path: "findings/FND-910001/decisions/DEC-910001.md".into(),
        data: json!({
            "id": "DEC-910001",
            "type": "decision",
            "subject": "FND-910001",
            "kind": "appeal",
            "outcome": "accepted",
            "verified_severity": "informational",
            "reason": "Actionable upstream spec ambiguity.",
            "authors": [1],
            "created": "2026-12-20",
        }),
        body: String::new(),
    });
    import_repo(&ctx, "req-2", "system:import", Some(make_repo(vec![dec_accept.clone()])), false).unwrap();

    assert_eq!(matched_of(23, "FND-910001"), Some(1));
    assert_eq!(matched_of(21, "FND-910001"), Some(0));
    assert_eq!(matched_of(22, "FND-910001"), Some(0));
    assert_eq!(matched_of(24, "FND-910001"), None);

    // Reopen via DEC-* (`review_round_new: 2`): all repo-sourced matched values reset to NULL while reopened!
    let dec_reopen = Arc::new(RecordFile {
        path: "findings/FND-910001/decisions/DEC-910002.md".into(),
        data: json!({
            "id": "DEC-910002",
            "type": "decision",
            "subject": "FND-910001",
            "kind": "reopen",
            "outcome": "reopened",
            "review_round_new": 2,
            "reason": "Reopen for round 2.",
            "authors": [1],
            "created": "2026-12-21",
        }),
        body: String::new(),
    });
    import_repo(&ctx, "req-3", "system:import", Some(make_repo(vec![dec_accept, dec_reopen])), false).unwrap();
    assert_eq!(matched_of(23, "FND-910001"), None);
    assert_eq!(matched_of(21, "FND-910001"), None);
}

#[test]
fn settle_ledger_caps_informational_findings_per_day_from_dec_19_as_reconcile_adjust() {
    use shrincs_api::{people::project_inputs, tasks::import_repo};

    let env = Env::new();
    let ctx = env.app.ctx(Db::hold(&env.db));
    for (id, login) in [(77_i64, "volumefinder"), (81, "rev_a"), (82, "rev_b")] {
        ctx.db
            .run(
                "INSERT OR IGNORE INTO people (id, login, created_at, tier, updated_at) VALUES (?, ?, '2026-01-01T00:00:00Z', 'T2', '2026-12-20T00:00:00Z')",
                rusqlite::params![id, login],
            )
            .unwrap();
    }

    let mut repo = shrincs_api::checker::loader::load_repo(&common::fixture()).unwrap();
    // Add 25 accepted core-protocol informational findings on 2026-12-19:
    // with low_finding_target_decay (2*75 + 2*38 + 21*19 = 625 cp uncapped) -> capped at 600 cp (24th pays 13 cp, 25th pays 0 cp).
    for i in 1..=25 {
        let id = format!("FND-9200{i:02}");
        let mut f = (*finding_record(&id, "informational", 77)).clone();
        f.data["created"] = json!("2026-12-19");
        f.data["targets"] = json!([format!("SPC-bip-{i}")]);
        f.data["links"] = json!([]);
        repo.findings.push(FindingBundle {
            dir: format!("findings/{id}"),
            finding: Arc::new(f),
            reviews: vec![
                review_record(&format!("REV-9201{i:02}"), &id, 81, "valid", "2026-12-19"),
                review_record(&format!("REV-9202{i:02}"), &id, 82, "valid", "2026-12-19"),
            ],
            decisions: vec![],
            withdrawal: None,
            evidence: vec![],
        });
        ctx.db
            .run(
                "INSERT INTO designations (object, kind, job, content_hash, verdict, severity, confidence, citations, reasoning, model, cost_micros, effect, at) \
                 VALUES (?, 'finding', '', 'h', 'valid', 'informational', 0.9, '[]', 'Valid clarity defect', 'test-model', 0, 'decides', '2026-12-19T15:00:00Z')",
                [&id],
            )
            .unwrap();
        let uncapped_cp: i64 = if i <= 2 { 75 } else if i <= 4 { 38 } else { 19 };
        // Pre-seed uncapped ledger entries for all 25 findings (simulating pre-points-12 ledger state: 625 cp total).
        ctx.db
            .run(
                "INSERT INTO ledger (person, centipoints, event, subject, policy_version, at) VALUES (77, ?, 'finding-accepted', ?, 'points-11', '2026-12-19T16:00:00Z')",
                rusqlite::params![uncapped_cp, &id],
            )
            .unwrap();
    }

    import_repo(&ctx, "req-cap", "system:import", Some(Arc::new(repo)), true).unwrap();

    let net_cp: i64 = ctx
        .db
        .get("SELECT COALESCE(SUM(centipoints), 0) FROM ledger WHERE person = 77", [])
        .unwrap()
        .unwrap();
    assert_eq!(net_cp, 600, "person 77 must settle at 600 cp on 2026-12-19");

    let reversals: i64 = ctx
        .db
        .count("SELECT COUNT(*) FROM ledger WHERE person = 77 AND event = 'reversal'", [])
        .unwrap();
    let adjustments: i64 = ctx
        .db
        .count("SELECT COUNT(*) FROM ledger WHERE person = 77 AND event = 'reconcile-adjust'", [])
        .unwrap();
    assert_eq!(reversals, 0, "daily cap cut must post zero reversals");
    assert_eq!(adjustments, 2, "24th (clamped 19 -> 13) and 25th (19 -> 0) informational findings must settle via reconcile-adjust");

    let inputs = project_inputs(&ctx, 77, common::NOW).unwrap();
    assert!(!inputs.reversal_last_30d);
}
