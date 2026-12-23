// SPDX-License-Identifier: Apache-2.0
use std::path::PathBuf;
use std::process::Command;
use vigil_core::config::Config;
use vigil_core::rules::dsl::check::RuleSet;

fn etc(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vigil-config-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("rules.d")).unwrap();
    d
}

const LOCAL: &str = r#"
disable = ["memfd_exec"]
[lists]
terminals = ["/opt/my/term"]
[[rule]]
id = "local_rule"
title = "Local"
title_tr = "Yerel"
on = "exec"
severity = "low"
when = 'exe == "/opt/x"'
respond = ["notify"]
"#;

#[test]
fn rules_d_files_extend_the_shipped_rules_in_name_order() {
    let d = etc("ok");
    std::fs::write(d.join("rules.d/20-b.toml"), "disable = [\"local_rule\"]").unwrap();
    std::fs::write(d.join("rules.d/10-a.toml"), LOCAL).unwrap();
    std::fs::write(d.join("rules.d/README"), "not a rule file").unwrap();
    let c = Config::load(&d).unwrap();
    let shipped = RuleSet::default();
    let ids: Vec<&str> = c.rules.rules().iter().map(|r| r.id).collect();
    assert_eq!(ids.len(), shipped.rules().len() - 1);
    assert!(!ids.contains(&"memfd_exec") && !ids.contains(&"local_rule"));
    assert!(c.rules.list("terminals").unwrap().iter().any(|t| t == "/opt/my/term"));
}

#[test]
fn a_broken_local_file_fails_the_load_with_its_name() {
    let d = etc("broken");
    std::fs::write(d.join("rules.d/50-bad.toml"), "[[rule]]\nid = \"x\"\n").unwrap();
    let e = format!("{:#}", Config::load(&d).unwrap_err());
    assert!(e.contains("50-bad.toml"), "{e}");
}

#[test]
fn check_config_reports_rules_and_fails_on_errors() {
    let d = etc("check");
    let bin = env!("CARGO_BIN_EXE_vigil-core");
    let out = Command::new(bin).args(["--check-config", "--etc"]).arg(&d).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains(&format!("{} rules", RuleSet::default().rules().len())), "{text}");
    std::fs::write(d.join("rules.d/50-bad.toml"), "[[rule]]\nid = \"x\"\n").unwrap();
    let out = Command::new(bin).args(["--check-config", "--etc"]).arg(&d).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("50-bad.toml"));
}

#[test]
fn watch_patterns_come_from_watch_toml() {
    let d = etc("watch");
    let c = Config::load(&d).unwrap();
    assert!(c.watch.iter().any(|p| p.class == "browser_secrets" && p.pattern == ".mozilla/firefox/*/cookies.sqlite" && !p.dir));
    assert!(c.watch.iter().any(|p| p.class == "keyrings" && p.pattern == ".local/share/keyrings" && p.dir));
    // XDG profile locations (Firefox 147+, Zen) and Helium (test host, 2026-12-09).
    for pat in [".config/mozilla/firefox/*/cookies.sqlite", ".config/zen/*/logins.json", ".config/net.imput.helium/*/Login Data"] {
        assert!(c.watch.iter().any(|p| p.class == "browser_secrets" && p.pattern == pat), "{pat}");
    }
    std::fs::write(d.join("watch.toml"), "[[watch]]\nclass = \"mine\"\ndir = false\npatterns = [\"secret.txt\"]\n").unwrap();
    let c = Config::load(&d).unwrap();
    assert_eq!(c.watch.len(), 1);
    std::fs::write(d.join("watch.toml"), "[[watch]]\nclass = \"x\"\npatterns = [\"../etc/shadow\"]\n").unwrap();
    assert!(format!("{:#}", Config::load(&d).unwrap_err()).contains(".."));
}

#[test]
fn disk_budgets_default_and_parse() {
    let d = etc("disk");
    let c = Config::load(&d).unwrap();
    assert_eq!((c.decision_log_max_mb, c.decision_log_reserve_mb, c.record_max_mb), (500, 64, 5120));
    std::fs::write(d.join("vigil.toml"), "decision_log_max_mb = 100\ndecision_log_reserve_mb = 0\nrecord_max_mb = 1024\n").unwrap();
    let c = Config::load(&d).unwrap();
    assert_eq!((c.decision_log_max_mb, c.decision_log_reserve_mb, c.record_max_mb), (100, 0, 1024));
    for bad in ["decision_log_max_mb = 0", "record_max_mb = 0", "decision_log_max_mb = -1"] {
        std::fs::write(d.join("vigil.toml"), bad).unwrap();
        assert!(Config::load(&d).is_err(), "{bad}");
    }
}

#[test]
fn shipped_vigil_toml_loads_with_its_commented_examples_enabled() {
    let d = etc("shipped");
    let text = include_str!("../../../packaging/etc/vigil.toml");
    let enabled: String = text.lines().map(|l| l.strip_prefix("# ").filter(|x| x.contains(" = ")).unwrap_or(l)).collect::<Vec<_>>().join("\n");
    std::fs::write(d.join("vigil.toml"), &enabled).unwrap();
    let c = Config::load(&d).unwrap();
    assert_eq!((c.decision_log_max_mb, c.decision_log_reserve_mb, c.record_max_mb), (500, 64, 5120), "{enabled}");
}
