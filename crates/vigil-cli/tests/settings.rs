// SPDX-License-Identifier: Apache-2.0
//! `vigil settings apply`: the GUI's one way to change rules, mode, profile
//! and ceiling (run as root through pkexec).
use std::collections::BTreeMap;
use std::path::PathBuf;
use vigil_cli::settings::*;
use vigil_proto::ipc::*;

fn info(id: &str, state: &str, source: &str) -> RuleInfo {
    RuleInfo {
        id: id.into(),
        title: id.into(),
        title_tr: id.into(),
        severity: "high".into(),
        on: "exec".into(),
        respond: vec!["freeze".into()],
        state: state.into(),
        source: source.into(),
    }
}

fn known() -> Vec<RuleInfo> {
    vec![
        info("a", "default", "/etc/vigil/rules.toml"),
        info("b", "default", "/etc/vigil/rules.toml"),
        info("c", "off", "/etc/vigil/rules.d/10-local.toml"),
    ]
}

fn choices(pairs: &[(&str, RuleChoice)]) -> BTreeMap<String, RuleChoice> {
    pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

fn lists(text: &str) -> (Vec<String>, Vec<String>) {
    #[derive(serde::Deserialize)]
    struct F {
        #[serde(default)]
        disable: Vec<String>,
        #[serde(default)]
        notify_only: Vec<String>,
    }
    let f: F = toml::from_str(text).unwrap();
    (f.disable, f.notify_only)
}

#[test]
fn input_over_64_kib_is_refused() {
    let big = format!("{{\"rules\":{{}}}}{}", " ".repeat(70_000));
    let e = parse_change(big.as_bytes()).unwrap_err().to_string();
    assert!(e.contains("64 KiB"), "{e}");
    assert!(parse_change(&b"{\"rules\":{\"a\":\"off\"}}"[..]).is_ok());
}

#[test]
fn an_unknown_field_is_refused() {
    assert!(parse_change(&b"{\"rulez\":{}}"[..]).is_err());
    assert!(parse_change(&b"{\"rules\":{\"a\":\"kill\"}}"[..]).is_err(), "only default, notify_only and off");
}

#[test]
fn an_unknown_rule_id_is_refused() {
    let e = gui_file("", &known(), &choices(&[("nosuch", RuleChoice::Off)])).unwrap_err().to_string();
    assert!(e.contains("nosuch"), "{e}");
}

#[test]
fn the_gui_file_round_trips() {
    let out = gui_file("", &known(), &choices(&[("b", RuleChoice::Off), ("a", RuleChoice::NotifyOnly)])).unwrap();
    assert!(out.starts_with('#') && out.lines().next().unwrap().contains("vigil-gui"), "{out}");
    assert_eq!(lists(&out), (vec!["b".to_string()], vec!["a".to_string()]));
    assert_eq!(gui_file(&out, &known(), &BTreeMap::new()).unwrap(), out, "no change keeps the file");
}

#[test]
fn default_removes_the_rule_from_the_gui_file() {
    let out = gui_file("notify_only = [\"a\"]\ndisable = [\"b\"]\n", &known(), &choices(&[("a", RuleChoice::Default)])).unwrap();
    assert_eq!(lists(&out), (vec!["b".to_string()], vec![]));
}

#[test]
fn default_leaves_rules_set_by_other_files() {
    let ch = choices(&[("c", RuleChoice::Default)]);
    let out = gui_file("", &known(), &ch).unwrap();
    assert_eq!(lists(&out), (vec![], vec![]));
    let n = mismatches(&known(), &ch).join("\n");
    assert!(n.contains("c") && n.contains("10-local.toml"), "{n}");
}

#[test]
fn a_choice_a_later_file_overrides_is_reported() {
    // Review I4: 95-mine.toml disables x after 90-gui.toml asked for notify
    // only; the apply said "changed" and x stayed off.
    let after = vec![info("x", "off", "/etc/vigil/rules.d/95-mine.toml"), info("y", "notify_only", "/etc/vigil/rules.d/90-gui.toml")];
    let n = mismatches(&after, &choices(&[("x", RuleChoice::NotifyOnly), ("y", RuleChoice::NotifyOnly)]));
    assert_eq!(n.len(), 1, "{n:?}");
    assert!(n[0].starts_with("warning:") && n[0].contains("x") && n[0].contains("95-mine.toml"), "{n:?}");
}

#[test]
fn apply_checks_the_rules_after_the_reload() {
    let etc = Etc::new("verify");
    let mut sent = Vec::new();
    let mut send = |req: ToCore| -> anyhow::Result<Vec<FromCore>> {
        let reloaded = sent.contains(&ToCore::ReloadRules);
        sent.push(req.clone());
        Ok(match req {
            ToCore::Rules if reloaded => vec![FromCore::Rules { rules: vec![info("a", "off", "/etc/vigil/rules.d/95-mine.toml"), info("b", "default", "r"), info("c", "off", "x")] }],
            ToCore::Rules => vec![FromCore::Rules { rules: known() }],
            _ => vec![FromCore::Ok],
        })
    };
    let out = apply(&mut send, &etc.0, &SettingsChange { rules: choices(&[("a", RuleChoice::NotifyOnly)]), ..Default::default() }).unwrap();
    assert!(out.iter().any(|l| l.starts_with("warning:") && l.contains("95-mine.toml")), "{out:?}");
}

struct Etc(PathBuf);

impl Etc {
    fn new(name: &str) -> Etc {
        let d = std::env::temp_dir().join(format!("vigil-settings-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("rules.d")).unwrap();
        Etc(d)
    }
    fn gui(&self) -> PathBuf {
        self.0.join("rules.d/90-gui.toml")
    }
}

impl Drop for Etc {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A fake core: answers Rules with `known()`, ReloadRules with `reload`, and
/// Ok to everything else; records what it was sent.
fn fake(reload: FromCore, sent: &mut Vec<ToCore>) -> impl FnMut(ToCore) -> anyhow::Result<Vec<FromCore>> + '_ {
    move |req| {
        sent.push(req.clone());
        Ok(match req {
            ToCore::Rules => vec![FromCore::Rules { rules: known() }],
            ToCore::ReloadRules => vec![reload.clone()],
            _ => vec![FromCore::Ok],
        })
    }
}

#[test]
fn apply_sends_each_change_and_reloads() {
    let etc = Etc::new("ok");
    let mut sent = Vec::new();
    let change = SettingsChange { mode: Some("enforce".into()), ceiling: Some("contain".into()), rules: choices(&[("a", RuleChoice::NotifyOnly)]), ..Default::default() };
    apply(&mut fake(FromCore::Ok, &mut sent), &etc.0, &change).unwrap();
    assert_eq!(lists(&std::fs::read_to_string(etc.gui()).unwrap()), (vec![], vec!["a".to_string()]));
    assert!(sent.contains(&ToCore::SetMode { mode: Mode::Enforce }), "{sent:?}");
    assert!(sent.contains(&ToCore::SetCeiling { ceiling: "contain".into() }), "{sent:?}");
    assert_eq!(sent[sent.len() - 2..], [ToCore::ReloadRules, ToCore::Rules], "reload, then read the rules back");
}

#[test]
fn a_failed_reload_restores_the_previous_file() {
    let etc = Etc::new("restore");
    std::fs::write(etc.gui(), "notify_only = [\"a\"]\n").unwrap();
    let mut sent = Vec::new();
    let change = SettingsChange { rules: choices(&[("b", RuleChoice::Off)]), ..Default::default() };
    let e = apply(&mut fake(FromCore::Error { message: "bad".into() }, &mut sent), &etc.0, &change).unwrap_err();
    assert!(format!("{e:#}").contains("bad"), "{e:#}");
    assert_eq!(std::fs::read_to_string(etc.gui()).unwrap(), "notify_only = [\"a\"]\n");
    // Without an earlier file, a failed reload leaves none.
    std::fs::remove_file(etc.gui()).unwrap();
    let mut sent = Vec::new();
    assert!(apply(&mut fake(FromCore::Error { message: "bad".into() }, &mut sent), &etc.0, &change).is_err());
    assert!(!etc.gui().exists());
}

#[test]
fn every_rule_back_to_default_removes_the_file() {
    let etc = Etc::new("empty");
    std::fs::write(etc.gui(), "notify_only = [\"a\"]\n").unwrap();
    let mut sent = Vec::new();
    apply(&mut fake(FromCore::Ok, &mut sent), &etc.0, &SettingsChange { rules: choices(&[("a", RuleChoice::Default)]), ..Default::default() }).unwrap();
    assert!(!etc.gui().exists());
}

#[test]
fn the_gui_file_is_never_written_through_a_symlink() {
    let etc = Etc::new("link");
    let elsewhere = etc.0.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::remove_dir(etc.0.join("rules.d")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, etc.0.join("rules.d")).unwrap();
    let mut sent = Vec::new();
    assert!(apply(&mut fake(FromCore::Ok, &mut sent), &etc.0, &SettingsChange { rules: choices(&[("a", RuleChoice::Off)]), ..Default::default() }).is_err());
    assert!(!elsewhere.join("90-gui.toml").exists());
    assert!(!sent.contains(&ToCore::ReloadRules));
}

#[test]
fn a_core_error_stops_the_apply() {
    let etc = Etc::new("modeerr");
    let mut sent = Vec::new();
    let mut send = |req: ToCore| -> anyhow::Result<Vec<FromCore>> {
        sent.push(req.clone());
        Ok(match req {
            ToCore::SetProfile { .. } => vec![FromCore::Error { message: "unknown profile".into() }],
            ToCore::Rules => vec![FromCore::Rules { rules: known() }],
            _ => vec![FromCore::Ok],
        })
    };
    let change = SettingsChange { profile: Some("laptop".into()), rules: choices(&[("a", RuleChoice::Off)]), ..Default::default() };
    let e = apply(&mut send, &etc.0, &change).unwrap_err();
    assert!(format!("{e:#}").contains("unknown profile"));
    assert!(!etc.gui().exists(), "nothing after the failed step");
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

#[test]
fn a_change_travels_as_readable_arguments() {
    let ch = SettingsChange { mode: Some("shadow".into()), ceiling: Some("notify".into()), rules: choices(&[("a", RuleChoice::Off), ("b", RuleChoice::Default)]), ..Default::default() };
    let a = to_args(&ch);
    assert_eq!(a, ["mode=shadow", "ceiling=notify", "rule:a=off", "rule:b=default"]);
    assert_eq!(from_args(&a).unwrap(), ch);
}

#[test]
fn unclear_arguments_are_refused() {
    for bad in [&["mode"][..], &["rulez:a=off"], &["rule:a=maybe"], &["rule:a=default", "rule:a=off"], &["mode=enforce", "mode=shadow"]] {
        assert!(from_args(&args(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn an_oversized_gui_file_is_an_error_not_a_cut() {
    let etc = Etc::new("oversized");
    std::fs::create_dir_all(etc.gui().parent().unwrap()).unwrap();
    let text = format!("disable = [\"a\"]\n#{}\n", "x".repeat(MAX_INPUT));
    std::fs::write(etc.gui(), &text).unwrap();
    let mut sent = Vec::new();
    let e = apply(&mut fake(FromCore::Ok, &mut sent), &etc.0, &SettingsChange { rules: choices(&[("b", RuleChoice::Off)]), ..Default::default() }).unwrap_err();
    assert!(e.to_string().contains("64 KiB"), "{e:#}");
    assert_eq!(std::fs::read_to_string(etc.gui()).unwrap(), text, "left as it was");
}

#[test]
fn options_travel_as_arguments_and_reach_core() {
    let args = ["listed_hash=notify".to_string(), "login_block_minutes=0".to_string()];
    let change = from_args(&args).unwrap();
    assert_eq!(to_args(&change), args);
    assert!(from_args(&["listed_hash=notify".into(), "listed_hash=contain".into()]).is_err());
    let etc = Etc::new("options");
    let mut sent = Vec::new();
    apply(&mut fake(FromCore::Ok, &mut sent), &etc.0, &change).unwrap();
    assert_eq!(sent, [("listed_hash", "notify"), ("login_block_minutes", "0")].map(|(n, v)| ToCore::SetOption { name: n.into(), value: v.into() }));
}
