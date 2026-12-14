//! Positive and negative tests for structured human (non-`--json`) terminal renderers.
#![forbid(unsafe_code)]
use haligward_shell::human::{format_preset, format_profile_list, format_seat_list, format_up};
use haligward_wire::agentquery;
use serde_json::json;

#[test]
fn seat_list_table_empty_missing_and_sanitization() {
    assert_eq!(format_seat_list(&json!({"ok":true,"seats":[]})), "(none)");
    let empty_preset = format_seat_list(&json!({
        "ok": true, "preset": "alpha", "seats": [], "missing_seats": ["ghost-1", "ghost\x1b[31m2"]
    }));
    assert_eq!(empty_preset, "Preset: alpha\n(none)\nMissing seats: ghost-1, ghost\u{FFFD}[31m2");
    assert!(!empty_preset.contains('\x1b'));

    let rendered = format_seat_list(&json!({
        "ok": true,
        "preset": "core",
        "seats": [
            {"seat":"alpha","environment":"eng\nteam","harness":"codex_cli","mode":"headless","cwd":"/tmp/a\u{202e}b"},
            {"seat":"beta-long","environment":null,"harness":"antigravity","mode":null,"cwd":null}
        ],
        "missing_seats": ["gamma"]
    }));
    let lines: Vec<&str> = rendered.lines().collect();
    assert_eq!(lines[0], "Preset: core");
    assert_eq!(lines[1], "SEAT       ENV       HARNESS      MODE      CWD");
    assert_eq!(lines[2], "alpha      eng\u{FFFD}team  codex_cli    headless  /tmp/a\u{FFFD}b");
    assert_eq!(lines[3], "beta-long  -         antigravity  -         -");
    assert_eq!(lines[4], "Missing seats: gamma");
    assert!(lines.iter().all(|l| !l.ends_with(' ')));
    assert!(!rendered.contains(['\x1b', '\u{202e}', '\u{200b}', '\r', '\t']));
}

#[test]
fn preset_list_get_set_unset_human_blocks() -> Result<(), Box<dyn std::error::Error>> {
    let q_list = agentquery::parse("presets()")?;
    assert_eq!(format_preset(&q_list, &json!({})), "(none)");
    let list = format_preset(&q_list, &json!({
        "alpha": {"seats": ["s1", "s2"], "description": "Primary\x1b[31m"},
        "beta-long": {"seats": ["s3"]}
    }));
    let lines: Vec<&str> = list.lines().collect();
    assert_eq!(lines, [
        "PRESET     SEATS  DESCRIPTION",
        "alpha      2      Primary\u{FFFD}[31m",
        "beta-long  1      -",
    ]);
    assert!(!list.contains('\x1b'));

    let q_get = agentquery::parse(r#"get_preset(name="alpha")"#)?;
    let got = format_preset(&q_get, &json!({"seats":["seat-b","seat-a"],"description":"Core\u{200b}set"}));
    assert_eq!(got, "Preset: alpha\nDescription: Core\u{FFFD}set\nSeats (2):\n  1. seat-b\n  2. seat-a");
    let got_no_desc = format_preset(&q_get, &json!({"seats":["only"]}));
    assert_eq!(got_no_desc, "Preset: alpha\nSeats (1):\n  1. only");

    let q_set = agentquery::parse(r#"set_preset(name="alpha",seats=["a","b"],description="Desc")"#)?;
    assert_eq!(
        format_preset(&q_set, &json!({"ok":true,"dry_run":false,"path":"/tmp/cfg.json"})),
        "Preset alpha set (2 seats) in /tmp/cfg.json\nDescription: Desc"
    );
    assert_eq!(
        format_preset(&q_set, &json!({"ok":true,"dry_run":true,"path":"/tmp/cfg.json"})),
        "Would set preset alpha (2 seats) in /tmp/cfg.json (dry-run)\nDescription: Desc"
    );

    let q_unset = agentquery::parse(r#"unset_preset(name="alpha")"#)?;
    assert_eq!(
        format_preset(&q_unset, &json!({"ok":true,"dry_run":false,"path":"/tmp/cfg.json"})),
        "Preset alpha removed from /tmp/cfg.json"
    );
    assert_eq!(
        format_preset(&q_unset, &json!({"ok":true,"dry_run":true,"path":"/tmp/cfg.json"})),
        "Would remove preset alpha from /tmp/cfg.json (dry-run)"
    );
    Ok(())
}

#[test]
fn up_and_profile_list_human_tables_never_dump_raw_args() {
    let up = format_up(&json!({
        "ok": false,
        "preset": "alpha",
        "dry_run": true,
        "truncated": true,
        "seats": [
            {
                "seat": "seat-a",
                "mode": "headless",
                "ok": true,
                "action": "dry_run",
                "message": "start --detach --huge-sanctuary-cmd",
                "sanctuary_args": ["start", "--detach"],
                "haligward_args": ["run", "codex"]
            },
            {
                "seat": "seat-b",
                "mode": "headless",
                "ok": false,
                "action": "error",
                "code": "headless_plan_not_found",
                "message": "missing\nplan.json\x1b[31m"
            },
            {
                "seat": "seat-c",
                "mode": "interactive",
                "ok": true,
                "status": "started",
                "pid": 4242
            },
            {
                "seat": "seat-d",
                "ok": true,
                "status": "already_running",
                "quarantine_skipped": {"conversation_id": "conv-1"}
            }
        ]
    }));
    assert!(!up.contains("sanctuary_args"));
    assert!(!up.contains("haligward_args"));
    assert!(!up.contains("--huge-sanctuary-cmd"));
    assert!(!up.contains('\x1b'));
    let lines: Vec<&str> = up.lines().collect();
    assert_eq!(lines[0], "Preset: alpha (4 seats, dry-run)");
    assert_eq!(lines[1], "SEAT    MODE         STATUS  ACTION           DETAIL");
    assert_eq!(lines[2], "seat-a  headless     ok      dry_run          -");
    assert_eq!(lines[3], "seat-b  headless     error   error            headless_plan_not_found: missing\u{FFFD}plan.json\u{FFFD}[31m");
    assert_eq!(lines[4], "seat-c  interactive  ok      started          pid 4242");
    assert_eq!(lines[5], "seat-d  -            ok      already_running  quarantine skipped");
    assert_eq!(lines[6], "(output compacted)");

    assert_eq!(
        format_up(&json!({"ok":true,"exit_code":0,"attached":"desk\x1b[0m","up":{"seats":[]}})),
        "Detached from desk\u{FFFD}[0m (exit 0)"
    );
    assert_eq!(format_profile_list(&json!([])), "(none)");
    assert_eq!(format_profile_list(&json!(["alpha", "be\nta"])), "alpha\nbe\u{FFFD}ta");
}
