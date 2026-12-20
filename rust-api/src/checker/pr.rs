//! Pull request rules that the MCP tool `validate_draft` uses. Mirrors parts of checker/src/pr.ts.
//! Not ported: everything else of the gate. `files` is the one new file that a draft is.
use super::{
    issues::{Issue, err},
    lint_notify::lint_notifications,
    schema::{FINDING_TYPES, TASK_KINDS, VERDICTS},
};
use crate::js;
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

/// What a PR head branch says (§7.2). Only `kind`, `task` and the normalized branch `lease` are used here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchInfo {
    pub kind: &'static str,
    pub task: Option<String>,
    /// Lease number as written in the branch (digits), normalised to `LSE-` form. None on lease-free branches
    /// and on task-only draft context.
    pub lease: Option<String>,
}

/// A branch's numeric lease, normalised to `LSE-` form with at least six digits (mirrors checker/src/pr.ts).
fn lease_id(n: &str) -> String {
    format!("LSE-{n:0>6}")
}

/// Embedded lease ID of a `COV-<digits>` or `COV-LSE-<digits>` coverage identifier, normalised to `LSE-` form.
fn cov_lease(s: &str) -> Option<String> {
    static COV_LEASE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^COV-(?:LSE-)?([0-9]+)$").unwrap());
    COV_LEASE.captures(s).map(|m| lease_id(&m[1]))
}

/// Full parsed branch details (preserving `BranchInfo`'s 3-field struct layout for existing callers).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedBranch {
    pub info: BranchInfo,
    pub finding: Option<String>,
    pub review: Option<String>,
    pub run: Option<String>,
}

/// Parse a PR head branch per the §7.2 naming table, including `finding`, `review`, and `run` IDs.
pub fn parse_branch_full(branch: &str) -> Option<ParsedBranch> {
    static FINDING: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^t/(TASK-[0-9]{6,}|unsolicited-finding)/(?:LSE-)?([0-9]+)/(FND-[0-9]{6,})$").unwrap());
    static DELIVERABLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^t/(TASK-[0-9]{6,})/(?:LSE-)?([0-9]+)$").unwrap());
    static REVIEW: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^r/(REV-[0-9]{6,})$").unwrap());
    static WITHDRAWAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^w/(FND-[0-9]{6,})$").unwrap());
    static AMENDMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^a/(FND-[0-9]{6,})$").unwrap());
    static PROPOSAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^p/[a-z0-9]+(?:-[a-z0-9]+)*$").unwrap());
    static ORCHESTRATOR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^orchestrator/([A-Za-z0-9._-]+)/[0-9]+$").unwrap());
    static MAINTAINER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^m/[a-z0-9]+(?:-[a-z0-9]+)*$").unwrap());

    if let Some(m) = FINDING.captures(branch) {
        return Some(ParsedBranch {
            info: BranchInfo { kind: "finding", task: Some(m[1].to_owned()), lease: Some(lease_id(&m[2])) },
            finding: Some(m[3].to_owned()),
            review: None,
            run: None,
        });
    }
    if let Some(m) = DELIVERABLE.captures(branch) {
        return Some(ParsedBranch {
            info: BranchInfo { kind: "deliverable", task: Some(m[1].to_owned()), lease: Some(lease_id(&m[2])) },
            finding: None,
            review: None,
            run: None,
        });
    }
    if let Some(m) = REVIEW.captures(branch) {
        return Some(ParsedBranch {
            info: BranchInfo { kind: "review", task: None, lease: None },
            finding: None,
            review: Some(m[1].to_owned()),
            run: None,
        });
    }
    if let Some(m) = WITHDRAWAL.captures(branch) {
        return Some(ParsedBranch {
            info: BranchInfo { kind: "withdrawal", task: None, lease: None },
            finding: Some(m[1].to_owned()),
            review: None,
            run: None,
        });
    }
    if let Some(m) = AMENDMENT.captures(branch) {
        return Some(ParsedBranch {
            info: BranchInfo { kind: "amendment", task: None, lease: None },
            finding: Some(m[1].to_owned()),
            review: None,
            run: None,
        });
    }
    if PROPOSAL.is_match(branch) {
        return Some(ParsedBranch { info: BranchInfo { kind: "proposal", task: None, lease: None }, finding: None, review: None, run: None });
    }
    if let Some(m) = ORCHESTRATOR.captures(branch) {
        return Some(ParsedBranch {
            info: BranchInfo { kind: "orchestrator", task: None, lease: None },
            finding: None,
            review: None,
            run: Some(m[1].to_owned()),
        });
    }
    if MAINTAINER.is_match(branch) {
        return Some(ParsedBranch { info: BranchInfo { kind: "maintainer", task: None, lease: None }, finding: None, review: None, run: None });
    }
    None
}

/// Parse a PR head branch per the §7.2 naming table. None when it matches no row.
pub fn parse_branch(branch: &str) -> Option<BranchInfo> {
    parse_branch_full(branch).map(|b| b.info)
}

/// A task that the API made (cross-checks, re-asks, follow-ups).
fn is_generated(task: &str) -> bool {
    task.strip_prefix("TASK-9").is_some_and(|n| n.len() >= 5 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Issue #36245: a graveyard record added or modified on a branch targeting a generated task (`TASK-900000+`) must carry
/// front-matter `task:` matching that task ID.
pub fn check_graveyard_task_required(branch: &BranchInfo, path: &str, data: &Value) -> Vec<Issue> {
    static GRAVEYARD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^graveyard/GRV-[0-9]+\.md$").unwrap());
    let Some(task) = branch.task.as_deref().filter(|t| is_generated(t) && GRAVEYARD.is_match(path)) else { return vec![] };
    if data.get("task").and_then(Value::as_str) == Some(task) {
        return vec![];
    }
    vec![err(path, "graveyard.task-required", format!("graveyard record for generated task {task} must set front-matter `task: {task}`"))]
}

/// A graveyard record with `kind: failed-refutation` is allowed only on `refute-attempt` leases
/// (`protocol/templates/refute-attempt.md`). Ordinary `lead-research` dead-ends must use `kind: null-result`.
pub fn check_graveyard_kind_for_task(branch: Option<&BranchInfo>, task_kind: Option<&str>, path: &str, data: &Value) -> Vec<Issue> {
    static GRAVEYARD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^graveyard/GRV-[0-9]+\.md$").unwrap());
    if branch.is_some_and(|b| b.kind == "maintainer") || !GRAVEYARD.is_match(path) {
        return vec![];
    }
    let Some(kind) = task_kind.filter(|k| !k.is_empty() && *k != "refute-attempt") else { return vec![] };
    if data.get("kind").and_then(Value::as_str) != Some("failed-refutation") {
        return vec![];
    }
    vec![err(
        path,
        "graveyard.failed-refutation-task-kind",
        format!(
            "graveyard record with `kind: failed-refutation` is allowed only on `refute-attempt` leases (this lease is `{kind}`); use `kind: null-result` for {kind} dead-ends"
        ),
    )]
}

/// A new finding, coverage, graveyard or dossier record answers the task and lease of the branch it comes on. Its
/// front-matter `task` (and a graveyard `subject` naming a task) must be that task: settlement pays follow-up credit
/// to the task's asker and marks single-answer tasks answered from these fields, so pointing them at any other open
/// task would retire it or mint credit for it. When the record also names a `lease`, that must be the branch's lease:
/// the prior-work citation check exempts records of the same lease, so naming an earlier record's lease would switch
/// that requirement off. The `lease` field is optional on graveyard and dossier records, so an omitted value is left
/// to the schema; task-only draft context has no branch lease to bind against.
fn record_references_any_target(data: &Value, task_targets: &indexmap::IndexSet<&str>) -> bool {
    if data.get("subject").and_then(Value::as_str).is_some_and(|s| task_targets.contains(s)) {
        return true;
    }
    if data.get("targets").and_then(Value::as_array).is_some_and(|arr| arr.iter().filter_map(Value::as_str).any(|t| task_targets.contains(t))) {
        return true;
    }
    if data.get("links").and_then(Value::as_array).is_some_and(|arr| {
        arr.iter().filter_map(|l| l.as_object()?.get("target")?.as_str()).any(|t| task_targets.contains(t))
    }) {
        return true;
    }
    if data.get("pins").and_then(Value::as_array).is_some_and(|arr| {
        arr.iter().filter_map(|p| p.as_object()?.get("pin")?.as_str()).any(|p| task_targets.contains(p))
    }) {
        return true;
    }
    false
}

pub fn check_record_task_binding(branch: &BranchInfo, path: &str, data: &Value) -> Vec<Issue> {
    check_record_task_binding_with_targets(branch, path, data, &[])
}

pub fn check_record_task_binding_with_targets(branch: &BranchInfo, path: &str, data: &Value, task_targets: &[String]) -> Vec<Issue> {
    static TASK_BOUND: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:findings/FND-[^/]+/finding\.md|findings/coverage/COV-[^/]+\.md|graveyard/GRV-[^/]+\.md|web/dossiers/DOS-[^/]+\.md)$").unwrap());
    let Some(task) = branch.task.as_deref().filter(|_| TASK_BOUND.is_match(path)) else { return vec![] };
    let given = |key: &str| data.get(key).filter(|v| !v.is_null() && v.as_str() != Some("")).map(|v| js::string_of(Some(v)));
    let (own, subject) = (given("task"), given("subject").filter(|s| path.starts_with("graveyard/") && s.starts_with("TASK-")));
    let mut out = vec![];
    // A generated task (cross-checks, re-asks) legitimately records the older task it is about as the graveyard `subject`, so
    // only `task` is bound on those branches. There, a record whose `subject` names another task must say which task it
    // answers: the API counts such a record for its `task` only, and with no `task` it would count for the subject, a task
    // this branch has no lease on.
    if is_generated(task) && own.is_none() && let Some(s) = subject.as_ref().filter(|s| *s != task) {
        out.push(err(path, "record.task-mismatch", format!("this record's subject names task {s}, so it must also carry task: {task}, the task of this branch")));
    }
    for named in own.into_iter().chain(subject.filter(|_| !is_generated(task))).filter(|n| n != task) {
        out.push(err(path, "record.task-mismatch", format!("this record names task {named}, but the branch is for {task}")));
    }
    if let Some(branch_lease) = branch.lease.as_deref() {
        if let Some(record_lease) = data.get("lease").and_then(Value::as_str).filter(|s| !s.is_empty())
            && record_lease != branch_lease
        {
            out.push(err(path, "record.lease-mismatch", format!("this record names lease {record_lease}, but the branch is for {branch_lease}")));
        }
        // #58386: bind newly added coverage record filename and front-matter `id` (`COV-<digits>` or `COV-LSE-<digits>`)
        // to the PR branch's lease so two deliverable PRs cannot collide on the same `findings/coverage/COV-*.md` path.
        if let Some(stem) = path.strip_prefix("findings/coverage/").and_then(|s| s.strip_suffix(".md")) {
            let path_lease = cov_lease(stem);
            let cov_id = data.get("id").and_then(Value::as_str);
            let id_lease = cov_id.and_then(cov_lease);
            let path_bad = path_lease.as_deref().is_some_and(|l| l != branch_lease);
            let id_bad = id_lease.as_deref().is_some_and(|l| l != branch_lease);
            if path_bad && id_bad && cov_id == Some(stem) {
                let lease = path_lease.as_deref().unwrap();
                out.push(err(path, "record.lease-mismatch", format!("coverage record {stem} names lease {lease}, but the branch is for {branch_lease}")));
            } else {
                if path_bad {
                    let lease = path_lease.as_deref().unwrap();
                    out.push(err(path, "record.lease-mismatch", format!("coverage filename {stem}.md names lease {lease}, but the branch is for {branch_lease}")));
                }
                if id_bad {
                    let id = cov_id.unwrap();
                    let lease = id_lease.as_deref().unwrap();
                    out.push(err(path, "record.lease-mismatch", format!("coverage id {id} names lease {lease}, but the branch is for {branch_lease}")));
                }
            }
        }
    }
    if task != "unsolicited-finding" && !path.starts_with("web/dossiers/") {
        let target_set: indexmap::IndexSet<&str> = task_targets.iter().map(String::as_str).filter(|t| !t.is_empty()).collect();
        if !target_set.is_empty() && !record_references_any_target(data, &target_set) {
            let joined = target_set.iter().copied().collect::<Vec<_>>().join(", ");
            out.push(err(path, "record.target-mismatch", format!("this record shares no target, subject, link or pin with task {task} targets ({joined})")));
        }
    }
    out
}

// ---- PR form, title, and F4/F5 checks (mirrors checker/src/pr.ts) ---------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrForm {
    pub task: Option<String>,
    pub lease: Option<String>,
    pub finding: Option<String>,
    pub review: Option<String>,
    pub subject: Option<String>,
}

/// Parse the PR form from a PR body (mirrors `checker/src/pr.ts:parsePrForm`):
/// fenced `key: value` blocks win over `- key: value` list items, which win over bare `key: value` lines.
pub fn parse_pr_form(raw: &str) -> PrForm {
    static FENCE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)```[^\n]*\n(.*?)```").unwrap());
    static FENCED_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*([a-z_]+)\s*:\s*(\S*)\s*$").unwrap());
    static LISTED_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[ \t]*[-*][ \t]+([a-z_]+)[ \t]*:[ \t]*`?([^\s`]+)`?[ \t]*$").unwrap());
    static BARE_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^([a-z_]+)[ \t]*:[ \t]*["'`]?([^\s"'`]+)["'`]?[ \t]*$"#).unwrap());

    let body = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut fenced = PrForm::default();
    let mut listed = PrForm::default();
    let mut bare = PrForm::default();

    let take = |into: &mut PrForm, caps: Option<regex::Captures>| {
        let Some(m) = caps else { return };
        let k = &m[1];
        let v = &m[2];
        if v.is_empty() || v == "none" {
            return;
        }
        match k {
            "task" => into.task = Some(v.to_owned()),
            "lease" => into.lease = Some(v.to_owned()),
            "finding" => into.finding = Some(v.to_owned()),
            "review" => into.review = Some(v.to_owned()),
            "subject" => into.subject = Some(v.to_owned()),
            _ => {}
        }
    };

    for block in FENCE_RE.captures_iter(&body) {
        for ln in block[1].split('\n') {
            take(&mut fenced, FENCED_LINE.captures(ln));
        }
    }
    let unfenced = FENCE_RE.replace_all(&body, "");
    for ln in unfenced.split('\n') {
        take(&mut listed, LISTED_LINE.captures(ln));
        take(&mut bare, BARE_LINE.captures(ln));
    }

    PrForm {
        task: fenced.task.or(listed.task).or(bare.task),
        lease: fenced.lease.or(listed.lease).or(bare.lease),
        finding: fenced.finding.or(listed.finding).or(bare.finding),
        review: fenced.review.or(listed.review).or(bare.review),
        subject: fenced.subject.or(listed.subject).or(bare.subject),
    }
}

/// Protocol F4 / ADR 0018: contributor PR bodies must tick `- [x] No writes outside the \`shrincsnet\` organisation`.
pub fn check_org_only_tick(body: &str, branch: Option<&BranchInfo>) -> Vec<Issue> {
    static ORG_ONLY_TICK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)^[ \t]*[-*][ \t]+\[[xX]\][ \t]+No writes outside the `?shrincsnet`? organisation\b").unwrap()
    });
    if branch.is_some_and(|b| matches!(b.kind, "orchestrator" | "maintainer")) {
        return vec![];
    }
    if ORG_ONLY_TICK.is_match(body) {
        return vec![];
    }
    vec![err("PR body", "pr.org-only-tick", "tick the hard-rule box \"No writes outside the `shrincsnet` organisation\" (protocol F4)")]
}

/// Check PR title format, 70-char summary cap, and ID agreement against `branch` (mirrors `checker/src/pr.ts:checkTitle`).
pub fn check_title(title: &str, b: &ParsedBranch, task_kind: Option<&str>, subject: Option<&str>) -> Vec<Issue> {
    static DELIVERABLE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(TASK-[0-9]{6,}) ([a-z-]+): (.+)$").unwrap());
    static FINDING_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(FND-[0-9]{6,}) ([a-z-]+): (.+)$").unwrap());
    static REVIEW_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(REV-[0-9]{6,}) review of (\S+): (.+)$").unwrap());
    static DUP_VERDICT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^duplicate-of\s+FND-[0-9]{6,}$").unwrap());
    static WITHDRAW_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(FND-[0-9]{6,}) withdraw: ([a-z0-9]+(?:-[a-z0-9]+)*)$").unwrap());
    static AMEND_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(FND-[0-9]{6,}) amend: (.+)$").unwrap());
    static PROPOSAL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^proposal: \S").unwrap());
    static ORCHESTRATOR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^orchestrator (\S+): \S").unwrap());

    let mut out = vec![];
    let bad = |out: &mut Vec<Issue>, msg: String| out.push(err("PR title", "pr.title", msg));
    let summary = |out: &mut Vec<Issue>, s: &str| {
        if s.chars().count() > 70 {
            bad(out, "summary must be at most 70 characters".into());
        }
    };
    let check_id = |out: &mut Vec<Issue>, want: Option<&str>, got: &str| {
        if let Some(w) = want && w != got {
            out.push(err("PR title", "pr.id-mismatch", format!("title names {got} but the branch names {w} (REQ-711)")));
        }
    };
    match b.info.kind {
        "deliverable" => {
            let Some(m) = DELIVERABLE_RE.captures(title) else {
                bad(&mut out, "expected `<TASK-id> <kind>: <summary>`".into());
                return out;
            };
            check_id(&mut out, b.info.task.as_deref(), &m[1]);
            if !TASK_KINDS.contains(&&m[2]) {
                bad(&mut out, format!("unknown task kind {}", &m[2]));
            }
            if let Some(tk) = task_kind && tk != &m[2] {
                bad(&mut out, format!("kind {} does not match the task's kind {tk}", &m[2]));
            }
            summary(&mut out, &m[3]);
        }
        "finding" => {
            let Some(m) = FINDING_RE.captures(title) else {
                bad(&mut out, "expected `<FND-id> <type>: <claim summary>`".into());
                return out;
            };
            check_id(&mut out, b.finding.as_deref(), &m[1]);
            if !FINDING_TYPES.contains(&&m[2]) {
                bad(&mut out, format!("unknown finding type {}", &m[2]));
            }
            summary(&mut out, &m[3]);
        }
        "review" => {
            let Some(m) = REVIEW_RE.captures(title) else {
                bad(&mut out, "expected `<REV-id> review of <subject-id>: <verdict>`".into());
                return out;
            };
            check_id(&mut out, b.review.as_deref(), &m[1]);
            let raw_verdict = &m[3];
            let verdict = if DUP_VERDICT_RE.is_match(raw_verdict) { "duplicate-of" } else { raw_verdict };
            if !VERDICTS.contains(&verdict) {
                bad(&mut out, format!("unknown verdict {raw_verdict}"));
            }
            if let Some(subj) = subject && subj != &m[2] {
                out.push(err("PR title", "pr.id-mismatch", format!("title names subject {} but the review is of {subj}", &m[2])));
            }
        }
        "withdrawal" => {
            let Some(m) = WITHDRAW_RE.captures(title) else {
                bad(&mut out, "expected `<FND-id> withdraw: <reason_code>`".into());
                return out;
            };
            check_id(&mut out, b.finding.as_deref(), &m[1]);
        }
        "amendment" => {
            let Some(m) = AMEND_RE.captures(title) else {
                bad(&mut out, "expected `<FND-id> amend: <summary>`".into());
                return out;
            };
            check_id(&mut out, b.finding.as_deref(), &m[1]);
            summary(&mut out, &m[2]);
        }
        "proposal" => {
            if !PROPOSAL_RE.is_match(title) {
                bad(&mut out, "expected `proposal: <summary>`".into());
            }
        }
        "orchestrator" => {
            let Some(m) = ORCHESTRATOR_RE.captures(title) else {
                bad(&mut out, "expected `orchestrator <run-id>: <action> <object-ids>`".into());
                return out;
            };
            if b.run.as_deref() != Some(&m[1]) {
                out.push(err("PR title", "pr.id-mismatch", format!("title names run {} but the branch names {}", &m[1], b.run.as_deref().unwrap_or(""))));
            }
        }
        _ => {}
    }
    out
}

/// Pre-check optional `pr_title` and `pr_body` in MCP `validate_draft`:
/// - F5 `lint_notifications` on title and body
/// - F4 `pr.org-only-tick` on body
/// - Title format + 70-char summary cap (when branch is supplied or title matches a standard §7.2 prefix)
/// - `parse_pr_form` ID agreement against branch/task (REQ-711)
pub fn check_pr_title_and_form(
    parsed_branch: Option<&ParsedBranch>,
    branch_info: Option<&BranchInfo>,
    title: Option<&str>,
    body: Option<&str>,
    upstream_orgs: &[String],
    task_kind: Option<&str>,
) -> Vec<Issue> {
    static FORM_LEASE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:LSE-)?([0-9]+)$").unwrap());
    let mut out = vec![];
    let form = body.map(parse_pr_form);
    if let Some(t) = title {
        out.extend(lint_notifications(t, "PR title", upstream_orgs));
        if let Some(pb) = parsed_branch {
            out.extend(check_title(t, pb, task_kind, form.as_ref().and_then(|f| f.subject.as_deref())));
        } else if let Some(inferred_kind) = if t.starts_with("TASK-") {
            Some("deliverable")
        } else if t.starts_with("FND-") && t.contains(" withdraw:") {
            Some("withdrawal")
        } else if t.starts_with("FND-") && t.contains(" amend:") {
            Some("amendment")
        } else if t.starts_with("FND-") {
            Some("finding")
        } else if t.starts_with("REV-") {
            Some("review")
        } else if t.starts_with("proposal:") {
            Some("proposal")
        } else {
            None
        } {
            let synthetic = ParsedBranch {
                info: BranchInfo {
                    kind: inferred_kind,
                    task: branch_info.and_then(|b| b.task.clone()),
                    lease: branch_info.and_then(|b| b.lease.clone()),
                },
                finding: None,
                review: None,
                run: None,
            };
            out.extend(check_title(t, &synthetic, task_kind, form.as_ref().and_then(|f| f.subject.as_deref())));
        }
    }
    if let Some(b) = body {
        out.extend(lint_notifications(b, "PR body", upstream_orgs));
        out.extend(check_org_only_tick(b, branch_info));
        if let Some(form) = &form {
            let want_lease = parsed_branch.and_then(|pb| pb.info.lease.as_deref()).or_else(|| branch_info.and_then(|bi| bi.lease.as_deref()));
            if let (Some(raw_lease), Some(w)) = (form.lease.as_deref(), want_lease) {
                let norm = FORM_LEASE_RE.captures(raw_lease).map(|m| lease_id(&m[1])).unwrap_or_else(|| raw_lease.to_owned());
                if norm != w {
                    out.push(err("form.lease", "pr.id-mismatch", format!("form says {raw_lease} but the branch says {w} (REQ-711)")));
                }
            }
            let mut cmp = |field: &str, got: Option<&str>, want: Option<&str>| {
                if let (Some(g), Some(w)) = (got, want) && g != w {
                    out.push(err(&format!("form.{field}"), "pr.id-mismatch", format!("form says {g} but the branch says {w} (REQ-711)")));
                }
            };
            let want_task = parsed_branch.and_then(|pb| pb.info.task.as_deref()).or_else(|| branch_info.and_then(|bi| bi.task.as_deref()));
            cmp("task", form.task.as_deref(), want_task);
            if let Some(pb) = parsed_branch {
                cmp("finding", form.finding.as_deref(), pb.finding.as_deref());
                cmp("review", form.review.as_deref(), pb.review.as_deref());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cov_record_id_and_filename_bind_to_branch_lease() {
        for branch_name in ["t/TASK-000789/789", "t/TASK-000789/LSE-000789"] {
            let branch = parse_branch(branch_name).unwrap();
            assert!(check_record_task_binding(
                &branch,
                "findings/coverage/COV-000789.md",
                &json!({ "id": "COV-000789", "task": "TASK-000789", "lease": "LSE-000789" }),
            ).is_empty());
            assert!(check_record_task_binding(
                &branch,
                "findings/coverage/COV-LSE-000789.md",
                &json!({ "id": "COV-LSE-000789", "task": "TASK-000789", "lease": "LSE-000789" }),
            ).is_empty());
        }

        let long_branch = parse_branch("t/TASK-000789/1234567").unwrap();
        assert!(check_record_task_binding(
            &long_branch,
            "findings/coverage/COV-LSE-1234567.md",
            &json!({ "id": "COV-LSE-1234567", "task": "TASK-000789", "lease": "LSE-1234567" }),
        ).is_empty());

        let branch = parse_branch("t/TASK-000789/789").unwrap();

        let both_lse = check_record_task_binding(
            &branch,
            "findings/coverage/COV-LSE-000456.md",
            &json!({ "id": "COV-LSE-000456", "task": "TASK-000789", "lease": "LSE-000789" }),
        );
        assert_eq!(both_lse.len(), 1);
        assert_eq!(both_lse[0].rule, "record.lease-mismatch");
        assert_eq!(both_lse[0].message, "coverage record COV-LSE-000456 names lease LSE-000456, but the branch is for LSE-000789");

        let both_bare = check_record_task_binding(
            &branch,
            "findings/coverage/COV-000456.md",
            &json!({ "id": "COV-000456", "task": "TASK-000789", "lease": "LSE-000789" }),
        );
        assert_eq!(both_bare.len(), 1);
        assert_eq!(both_bare[0].rule, "record.lease-mismatch");
        assert_eq!(both_bare[0].message, "coverage record COV-000456 names lease LSE-000456, but the branch is for LSE-000789");

        let file_only = check_record_task_binding(
            &branch,
            "findings/coverage/COV-000456.md",
            &json!({ "id": "COV-000789", "task": "TASK-000789", "lease": "LSE-000789" }),
        );
        assert_eq!(file_only.len(), 1);
        assert_eq!(file_only[0].rule, "record.lease-mismatch");
        assert_eq!(file_only[0].message, "coverage filename COV-000456.md names lease LSE-000456, but the branch is for LSE-000789");

        let id_only = check_record_task_binding(
            &branch,
            "findings/coverage/COV-000789.md",
            &json!({ "id": "COV-LSE-000456", "task": "TASK-000789", "lease": "LSE-000789" }),
        );
        assert_eq!(id_only.len(), 1);
        assert_eq!(id_only[0].rule, "record.lease-mismatch");
        assert_eq!(id_only[0].message, "coverage id COV-LSE-000456 names lease LSE-000456, but the branch is for LSE-000789");

        let distinct = check_record_task_binding(
            &branch,
            "findings/coverage/COV-LSE-000456.md",
            &json!({ "id": "COV-000999", "task": "TASK-000789", "lease": "LSE-000789" }),
        );
        assert_eq!(distinct.iter().map(|i| i.rule.as_str()).collect::<Vec<_>>(), vec!["record.lease-mismatch", "record.lease-mismatch"]);

        let extra_zero = check_record_task_binding(
            &branch,
            "findings/coverage/COV-0000789.md",
            &json!({ "id": "COV-0000789", "task": "TASK-000789", "lease": "LSE-000789" }),
        );
        assert_eq!(extra_zero.iter().map(|i| i.rule.as_str()).collect::<Vec<_>>(), vec!["record.lease-mismatch"]);

        // Task-only draft context and lease-free branches have no branch lease to bind against.
        let task_only = BranchInfo { kind: "deliverable", task: Some("TASK-000789".into()), lease: None };
        assert!(check_record_task_binding(
            &task_only,
            "findings/coverage/COV-LSE-000456.md",
            &json!({ "id": "COV-LSE-000456", "task": "TASK-000789", "lease": "LSE-000789" }),
        ).is_empty());
        let lease_free = parse_branch("m/fix").unwrap();
        assert!(check_record_task_binding(
            &lease_free,
            "findings/coverage/COV-LSE-000456.md",
            &json!({ "id": "COV-LSE-000456", "task": "TASK-000789", "lease": "LSE-000789" }),
        ).is_empty());
    }
}
