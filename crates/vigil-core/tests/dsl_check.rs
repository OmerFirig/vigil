// SPDX-License-Identifier: Apache-2.0
use vigil_core::rules::dsl::check::{On, Resp, RuleSet, RuleState, DEFAULT_RULES_TOML};

const LISTS: &str = r#"
[lists]
shells = ["/bin/sh"]
busybox_paths = ["/bin/busybox"]
busybox_shell_applets = ["sh"]
temp = ["/tmp"]
terminals = ["/usr/bin/kitty"]
[macros]
# Uses every list above (unused lists are errors).
uses_lists = 'exe under @temp or trusted_exe ~ @terminals'
"#;

fn rule(on: &str, when: &str, respond: &str) -> String {
    format!(
        "[[rule]]\nid = \"r\"\ntitle = \"T\"\ntitle_tr = \"T\"\non = \"{on}\"\nseverity = \"high\"\nwhen = '{when}'\nrespond = [{respond}]\n"
    )
}

fn compile(files: &[&str]) -> Result<RuleSet, String> {
    let v: Vec<(String, String)> = files.iter().enumerate().map(|(i, t)| (format!("f{i}.toml"), t.to_string())).collect();
    RuleSet::compile(&v).map_err(|e| format!("{e:#}"))
}

fn one(on: &str, when: &str, respond: &str) -> Result<RuleSet, String> {
    compile(&[&format!("{LISTS}\n{}", rule(on, when, respond))])
}

fn err(on: &str, when: &str, respond: &str) -> String {
    one(on, when, respond).map(|_| ()).expect_err(when)
}

#[test]
fn a_valid_rule_compiles() {
    let s = one("exec", "shell and exe under @temp and not ancestors.trusted_exe ~ @terminals", "\"freeze\", \"kill\"").unwrap();
    assert_eq!(s.rules().len(), 1);
    let r = &s.rules()[0];
    assert_eq!((r.id, r.on, r.respond.clone()), ("r", On::Exec, vec![Resp::Freeze, Resp::Kill]));
    assert_eq!(r.title, ("T".to_string(), "T".to_string()));
}

#[test]
fn unknown_names_are_errors() {
    assert!(err("exec", "nosuch == 1", "\"notify\"").contains("unknown field nosuch"));
    assert!(err("exec", "exe ~ @nosuch", "\"notify\"").contains("unknown list nosuch"));
    assert!(err("exec", "$nosuch", "\"notify\"").contains("unknown macro nosuch"));
    assert!(err("exec", "parent.remote.port == 1", "\"notify\"").contains("parent.remote.port"));
}

#[test]
fn type_errors() {
    assert!(err("exec", "uid ~ \"/x\"", "\"notify\"").contains("uid"));
    assert!(err("exec", "exe == 3", "\"notify\"").contains("exe"));
    assert!(err("exec", "shell == \"yes\"", "\"notify\"").contains("shell"));
    assert!(err("exec", "uid", "\"notify\"").contains("not a boolean"));
    assert!(err("exec", "exe in \"/x\"", "\"notify\"").contains("list"));
    assert!(err("exec", "argc in [1, \"a\"]", "\"notify\"").contains("argc"));
    assert!(err("exec", "cmdline matches @temp", "\"notify\"").contains("matches"));
}

#[test]
fn bad_regex_is_an_error() {
    assert!(err("exec", "cmdline matches \"(\"", "\"notify\"").contains("regular expression"));
}

#[test]
fn macro_cycles_and_parse_errors() {
    let r = rule("exec", "$a", "\"notify\"");
    assert!(compile(&[LISTS, &format!("[macros]\na = \"$b\"\nb = \"$a\"\n{r}")]).unwrap_err().contains("recursive macro"));
    assert!(compile(&[LISTS, &format!("[macros]\na = \"shell and\"\n{r}")]).unwrap_err().contains("macro a"));
    assert!(err("exec", "shell and", "\"notify\"").contains("rule r"));
}

#[test]
fn duplicate_ids_and_missing_titles() {
    let r = rule("exec", "shell", "\"notify\"");
    assert!(compile(&[&format!("{LISTS}\n{r}\n{r}")]).unwrap_err().contains("duplicate rule id r"));
    let t = format!("{LISTS}\n{}", r.replace("title_tr = \"T\"", "title_tr = \"\""));
    assert!(compile(&[&t]).unwrap_err().contains("title"));
    let t = format!("{LISTS}\n{}", r.replace("id = \"r\"", "id = \"R x\""));
    assert!(compile(&[&t]).unwrap_err().contains("id"));
    assert!(err("exec", "shell", "").contains("respond"));
}

#[test]
fn exemptions_must_use_trusted_paths() {
    for when in ["shell and not parent.exe ~ @terminals", "shell and parent.exe != \"/usr/bin/kitty\"", "not (shell or program under @temp)", "not not not exe ~ @temp"] {
        assert!(err("exec", when, "\"notify\"").contains("trusted_exe"), "{when}");
    }
    one("exec", "shell and not parent.trusted_exe ~ @terminals and not prior.root_exe ~ @terminals", "\"notify\"").unwrap();
    one("exec", "not not exe ~ @temp", "\"notify\"").unwrap();
}

#[test]
fn fields_and_responses_depend_on_the_event() {
    assert!(err("exec", "shell", "\"deny_bind\"").contains("deny_bind"));
    assert!(err("connect", "shell", "\"deny_exec\"").contains("deny_exec"));
    assert!(err("connect", "prior.exe ~ @temp", "\"notify\"").contains("prior"));
    assert!(err("bind", "remote.public", "\"notify\"").contains("remote.public"));
    assert!(err("connect", "local.port == 1", "\"notify\"").contains("local.port"));
    assert!(err("exec", "proto == \"tcp\"", "\"notify\"").contains("proto"));
    assert!(err("listen", "reexec", "\"notify\"").contains("reexec"));
    one("bind", "local.port == 1 and proto == \"tcp\" and not local.loopback", "\"deny_bind\", \"freeze\"").unwrap();
    one("connect", "remote.public and remote.port in [1, 2]", "\"freeze\"").unwrap();
    one("exec", "reexec and exe.deleted and not exe.memfd and argc == 0", "\"notify\"").unwrap();
}

#[test]
fn with_ancestor_needs_an_ancestor() {
    let r = |when: &str| compile(&[&format!("{LISTS}\n{}\nwith_ancestor = true", rule("exec", when, "\"freeze\""))]);
    assert!(r("ancestors.exe ~ @temp or exe ~ @temp").unwrap().rules()[0].with_ancestor);
    assert!(r("exe ~ @temp").unwrap_err().contains("with_ancestor"));
}

#[test]
fn shell_needs_its_lists() {
    let t = rule("exec", "shell", "\"notify\"");
    assert!(compile(&[&t]).unwrap_err().contains("shells"));
}

#[test]
fn later_files_extend_lists_add_rules_and_disable() {
    let base = format!("{LISTS}\n{}", rule("exec", "exe under @temp", "\"notify\""));
    let local = r#"
disable = ["r"]
[lists]
temp = ["/var/tmp"]
[[rule]]
id = "mine"
title = "M"
title_tr = "M"
on = "exec"
severity = "low"
when = "exe under @temp"
respond = ["notify"]
respond_desktop = ["notify"]
second_signal = true
"#;
    let s = compile(&[&base, local]).unwrap();
    let ids: Vec<&str> = s.rules().iter().map(|r| r.id).collect();
    assert_eq!(ids, ["mine"]);
    assert_eq!(s.list("temp").unwrap(), ["/tmp", "/var/tmp"]);
    assert!(s.rules()[0].second_signal);
    assert!(compile(&[&base, "disable = [\"nosuch\"]"]).unwrap_err().contains("nosuch"));
    assert!(compile(&[&base, "bogus = 1"]).unwrap_err().contains("f1.toml"));
}

#[test]
fn shipped_rules_compile() {
    let s = RuleSet::compile(&[("rules.toml".into(), DEFAULT_RULES_TOML.into())]).unwrap();
    assert!(!s.rules().is_empty());
    assert_eq!(RuleSet::default().rules().len(), s.rules().len());
}

#[test]
fn review_fixes_in_the_checker() {
    // I9: `disable` after a table header becomes a list; unused lists are typos.
    let base = format!("{LISTS}\n{}", rule("exec", "shell and exe under @temp", "\"notify\""));
    let e = compile(&[&base, "[lists]\nterminals = [\"/x\"]\ndisable = [\"r\"]\n"]).unwrap_err();
    assert!(e.contains("disable"), "{e}");
    let e = compile(&[&base, "[lists]\nterminal = [\"/x\"]\n"]).unwrap_err();
    assert!(e.contains("terminal") && e.contains("not used"), "{e}");
    // M4: attacker-controlled fields cannot exempt.
    for when in ["shell and not argv0 == \"x\"", "shell and not cmdline startswith \"x\"", "shell and not argv contains \"x\""] {
        assert!(err("exec", when, "\"notify\"").contains("attacker"), "{when}");
    }
    // M6: deep nesting is an error, not a crash.
    let deep = format!("{}shell{}", "(".repeat(5000), ")".repeat(5000));
    assert!(err("exec", &deep, "\"notify\"").contains("nest"));
    // M7: globs with many stars backtrack; they are capped.
    assert!(err("exec", "cmdline ~ \"*a*a*a*a*a*a*a*a*a*b\"", "\"notify\"").contains("*"));
}

#[test]
fn file_fields_belong_to_file_access_rules() {
    one("file_access", "file.class == \"ssh_keys\" and file.path startswith \"/home/\" and file.write", "\"freeze\"").unwrap();
    assert!(err("exec", "file.class == \"x\"", "\"notify\"").contains("file.class"));
    assert!(err("file_access", "remote.public", "\"notify\"").contains("remote.public"));
    assert!(err("file_access", "shell", "\"deny_exec\"").contains("deny_exec"));
}

#[test]
fn net_suppressed_is_a_connect_field() {
    one("connect", "net.suppressed > 0", "\"notify\"").unwrap();
    one("connect", "net.rate_limited", "\"notify\"").unwrap();
    one("bind", "net.rate_limited", "\"notify\"").unwrap();
    assert!(err("exec", "net.rate_limited", "\"notify\"").contains("net.rate_limited"));
    assert!(err("bind", "net.suppressed > 0", "\"notify\"").contains("net.suppressed"));
    assert!(err("connect", "net.suppressed", "\"notify\"").contains("not a boolean"));
}

#[test]
fn name_fields_belong_to_their_events() {
    one("dns", "dns.name endswith \".example\" and dns.type == 1 and remote.port == 53", "\"notify\"").unwrap();
    one("tls", "tls.sni == \"a\" and tls.alpn == \"h2\" and tls.ja4 startswith \"t13\" and remote.public", "\"freeze\"").unwrap();
    assert!(err("tls", "dns.name == \"a\"", "\"notify\"").contains("dns.name"));
    assert!(err("dns", "tls.sni == \"a\"", "\"notify\"").contains("tls.sni"));
    assert!(err("connect", "tls.ja4 == \"a\"", "\"notify\"").contains("tls.ja4"));
    assert!(err("dns", "local.port == 1", "\"notify\"").contains("local.port"));
}

#[test]
fn at_start_is_an_exec_rule_attribute() {
    let s = one("exec", "shell", "\"notify\"").unwrap();
    assert!(s.rules()[0].at_start, "default");
    let t = format!("{LISTS}\n{}at_start = false\n", rule("exec", "shell", "\"notify\""));
    assert!(!compile(&[&t]).unwrap().rules()[0].at_start);
    let t = format!("{LISTS}\n{}at_start = false\n", rule("connect", "shell", "\"notify\""));
    assert!(compile(&[&t]).unwrap_err().contains("at_start"), "only exec rules");
}

#[test]
fn block_remote_needs_a_remote_address() {
    one("connect", "shell", "\"block_remote\"").unwrap();
    // TLS events carry no network-namespace flag (review 2A I3): connect only.
    assert!(err("tls", "tls.sni == \"x\"", "\"block_remote\"").contains("block_remote"));
    assert!(err("exec", "shell", "\"block_remote\"").contains("block_remote"));
    assert!(err("bind", "shell", "\"block_remote\"").contains("block_remote"));
}

#[test]
fn shipped_rules_block_addresses_only_on_servers_and_only_for_two_rules() {
    // Phase 2D: with expiry and protected addresses, servers block the
    // remote end of a shell or temp binary connecting out; desktops never.
    let s = RuleSet::default();
    let blocking: Vec<&str> = s.rules().iter().filter(|r| r.respond.contains(&Resp::BlockRemote)).map(|r| r.id).collect();
    assert_eq!(blocking, vec!["shell_connects_out", "temp_binary_connects_out"]);
    for r in s.rules().iter().filter(|r| r.respond.contains(&Resp::BlockRemote)) {
        assert!(r.respond_desktop.as_ref().is_some_and(|d| !d.contains(&Resp::BlockRemote)), "{} would block on desktops", r.id);
    }
}

fn shipped_plus(files: &[(&str, &str)]) -> Result<RuleSet, String> {
    let mut v = vec![("rules.toml".to_string(), DEFAULT_RULES_TOML.to_string())];
    v.extend(files.iter().map(|(n, t)| (n.to_string(), t.to_string())));
    RuleSet::compile(&v).map_err(|e| format!("{e:#}"))
}

fn state_of<'a>(s: &'a RuleSet, id: &str) -> (&'a RuleState, &'a str) {
    let r = s.all_rules().iter().find(|r| r.id == id).expect(id);
    (&r.state, r.source.as_str())
}

#[test]
fn notify_only_keeps_the_rule_and_marks_it() {
    let s = shipped_plus(&[("90-gui.toml", "notify_only = [\"server_spawns_shell\"]")]).unwrap();
    assert!(s.rules().iter().any(|r| r.id == "server_spawns_shell"));
    assert_eq!(state_of(&s, "server_spawns_shell"), (&RuleState::NotifyOnly, "90-gui.toml"));
    assert_eq!(state_of(&s, "app_server_spawns_shell"), (&RuleState::Default, "rules.toml"));
    assert_eq!(s.all_rules().len(), RuleSet::default().rules().len());
}

#[test]
fn notify_only_names_an_unknown_rule_is_an_error() {
    let e = shipped_plus(&[("50-mine.toml", "notify_only = [\"nosuch\"]")]).unwrap_err();
    assert!(e.contains("notify_only names an unknown rule nosuch") && e.contains("50-mine.toml"), "{e}");
}

#[test]
fn the_later_file_wins_between_disable_and_notify_only() {
    let s = shipped_plus(&[("10-a.toml", "disable = [\"server_spawns_shell\"]"), ("90-gui.toml", "notify_only = [\"server_spawns_shell\"]")]).unwrap();
    assert_eq!(state_of(&s, "server_spawns_shell"), (&RuleState::NotifyOnly, "90-gui.toml"));
    let s = shipped_plus(&[("10-a.toml", "notify_only = [\"server_spawns_shell\"]"), ("90-gui.toml", "disable = [\"server_spawns_shell\"]")]).unwrap();
    assert_eq!(state_of(&s, "server_spawns_shell"), (&RuleState::Off, "90-gui.toml"));
    assert!(!s.rules().iter().any(|r| r.id == "server_spawns_shell"));
    assert!(s.titles().contains_key("server_spawns_shell"), "an off rule keeps its title for old cases");
}

#[test]
fn one_file_cannot_both_disable_and_notify_only_a_rule() {
    let e = shipped_plus(&[("90-gui.toml", "disable = [\"server_spawns_shell\"]\nnotify_only = [\"server_spawns_shell\"]")]).unwrap_err();
    assert!(e.contains("both") && e.contains("server_spawns_shell"), "{e}");
}

#[test]
fn a_list_named_notify_only_is_an_error() {
    let e = shipped_plus(&[("90-gui.toml", "[lists]\nshells = [\"/x\"]\nnotify_only = [\"server_spawns_shell\"]\n")]).unwrap_err();
    assert!(e.contains("notify_only"), "{e}");
}

#[test]
fn an_unknown_id_in_the_gui_file_does_not_stop_core() {
    // Review M4: a rule from the owner's own file, set to notify only in the
    // app, then that file deleted: core refused to start (no protection).
    let s = shipped_plus(&[("/etc/vigil/rules.d/90-gui.toml", "notify_only = [\"gone\", \"server_spawns_shell\"]\ndisable = [\"gone2\"]")]).unwrap();
    assert_eq!(state_of(&s, "server_spawns_shell").0, &RuleState::NotifyOnly);
    let w = s.warnings().join("\n");
    assert!(w.contains("gone") && w.contains("gone2"), "{w}");
    // Other files stay strict: a typo there is an error.
    assert!(shipped_plus(&[("/etc/vigil/rules.d/50-mine.toml", "notify_only = [\"gone\"]")]).is_err());
}

const GUARD: &str = r#"
[lists]
owners = ["/usr/bin/owner", "/usr/lib/x/*"]
backups = ["/usr/bin/backup"]
"#;

fn guard(when: &str, respond: &str) -> Result<RuleSet, String> {
    compile(&[&format!("{GUARD}\n[macros]\nuses = 'exe ~ @owners or exe ~ @backups'\n{}", rule("file_access", when, respond))])
}

#[test]
fn refuse_takes_its_readers_from_the_condition() {
    let s = guard("file.class == \"keys\" and not trusted_exe ~ @owners and not ancestors(3).trusted_exe ~ @owners and not trusted_exe ~ @backups", "\"refuse\", \"freeze\"").unwrap();
    let r = s.rules()[0].refusal.clone().unwrap();
    assert_eq!(r.class, "keys");
    assert_eq!(r.readers, ["/usr/bin/owner", "/usr/lib/x/*", "/usr/bin/backup"]);
    assert_eq!(r.above, ["/usr/bin/owner", "/usr/lib/x/*"]);
    let s = guard("file.class == \"keys\" and not trusted_exe ~ @owners", "\"freeze\"").unwrap();
    assert!(s.rules()[0].refusal.is_none());
}

#[test]
fn refuse_only_where_the_kernel_can_judge_like_the_rule() {
    // The kernel would refuse what the rule lets pass, or the other way round.
    for when in [
        "file.class == \"keys\"  and not trusted_exe ~ @owners and uid == 0",
        "file.class == \"keys\" and not trusted_exe ~ @owners and not ancestors(2).trusted_exe ~ @owners",
        "file.class == \"keys\" and not trusted_exe ~ @owners and not parent.trusted_exe ~ @owners",
        "file.class in [\"keys\", \"x\"] and not trusted_exe ~ @owners",
        "file.class == \"keys\" and not (trusted_exe ~ @owners and service)",
        "file.class == \"keys\" or not trusted_exe ~ @owners",
        "not trusted_exe ~ @owners",
        // Nobody at all could open the file.
        "file.class == \"keys\"",
    ] {
        assert!(guard(when, "\"refuse\"").map(|_| ()).expect_err(when).contains("refuse"), "{when}");
    }
    assert!(err("exec", "uid == 0", "\"refuse\"").contains("refuse"));
}

#[test]
fn one_class_has_one_refusing_rule() {
    let two = format!("{}\n{}", rule("file_access", "file.class == \"k\" and not trusted_exe ~ @terminals", "\"refuse\""), rule("file_access", "file.class == \"k\" and not trusted_exe ~ @temp", "\"refuse\"").replace("id = \"r\"", "id = \"s\""));
    assert!(compile(&[&format!("{LISTS}\n{two}")]).map(|_| ()).expect_err("two").contains("already refuses"));
}

#[test]
fn the_shipped_rules_refuse_saved_secrets() {
    let s = RuleSet::default();
    let mut v: Vec<(&str, &str, bool)> = s.rules().iter().filter_map(|r| r.refusal.as_ref().map(|g| (r.id, g.class.as_str(), r.respond_desktop.is_some()))).collect();
    v.sort();
    assert_eq!(v, [("browser_secrets_read", "browser_secrets", false), ("keyring_read", "keyrings", false), ("ssh_key_read", "ssh_keys", true), ("wallet_read", "wallets", false)]);
}
