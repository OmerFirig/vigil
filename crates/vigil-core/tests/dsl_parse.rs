// SPDX-License-Identifier: Apache-2.0
use vigil_core::rules::dsl::parse::{parse, Expr, FieldRef, Op, Scope, Value};

fn f(scope: Scope, name: &str) -> FieldRef {
    FieldRef { scope, name: name.into() }
}

fn cmp(field: FieldRef, op: Op, value: Value) -> Expr {
    Expr::Cmp { field, op, value }
}

fn s(x: &str) -> Value {
    Value::Str(x.into())
}

#[test]
fn precedence_and_binds_tighter_than_or() {
    let e = parse("shell and service or not exe.memfd").unwrap();
    assert_eq!(
        e,
        Expr::Or(vec![
            Expr::And(vec![Expr::Bool(f(Scope::Subject, "shell")), Expr::Bool(f(Scope::Subject, "service"))]),
            Expr::Not(Box::new(Expr::Bool(f(Scope::Subject, "exe.memfd")))),
        ])
    );
}

#[test]
fn parentheses_group() {
    let e = parse("shell and (service or $server_near)").unwrap();
    assert_eq!(
        e,
        Expr::And(vec![
            Expr::Bool(f(Scope::Subject, "shell")),
            Expr::Or(vec![Expr::Bool(f(Scope::Subject, "service")), Expr::Macro("server_near".into())]),
        ])
    );
}

#[test]
fn every_operator() {
    let cases = [
        ("uid == 0", Op::Eq, Value::Int(0)),
        ("uid != 0", Op::Ne, Value::Int(0)),
        ("uid < 5", Op::Lt, Value::Int(5)),
        ("uid <= 5", Op::Le, Value::Int(5)),
        ("uid > 5", Op::Gt, Value::Int(5)),
        ("uid >= 5", Op::Ge, Value::Int(5)),
    ];
    for (src, op, v) in cases {
        assert_eq!(parse(src).unwrap(), cmp(f(Scope::Subject, "uid"), op, v), "{src}");
    }
    let cases = [
        ("exe in @shells", Op::In, Value::ListRef("shells".into())),
        ("exe ~ \"/usr/bin/*\"", Op::Glob, s("/usr/bin/*")),
        ("exe under @temp_dirs", Op::Under, Value::ListRef("temp_dirs".into())),
        ("exe startswith \"/tmp/\"", Op::StartsWith, s("/tmp/")),
        ("exe endswith \".so\"", Op::EndsWith, s(".so")),
        ("exe contains \"x\"", Op::Contains, s("x")),
        ("exe icontains \"X\"", Op::IContains, s("X")),
        ("exe matches \"^a+$\"", Op::Matches, s("^a+$")),
    ];
    for (src, op, v) in cases {
        assert_eq!(parse(src).unwrap(), cmp(f(Scope::Subject, "exe"), op, v), "{src}");
    }
}

#[test]
fn values() {
    assert_eq!(
        parse(r#"cmdline contains "a \"q\" \\ b""#).unwrap(),
        cmp(f(Scope::Subject, "cmdline"), Op::Contains, s(r#"a "q" \ b"#))
    );
    assert_eq!(
        parse(r#"argv0 in ["sh", "bash"]"#).unwrap(),
        cmp(f(Scope::Subject, "argv0"), Op::In, Value::List(vec![s("sh"), s("bash")]))
    );
    assert_eq!(parse("exe.foreign == true").unwrap(), cmp(f(Scope::Subject, "exe.foreign"), Op::Eq, Value::Bool(true)));
    assert_eq!(parse("argc == 0").unwrap(), cmp(f(Scope::Subject, "argc"), Op::Eq, Value::Int(0)));
}

#[test]
fn scopes() {
    assert_eq!(parse("parent.exe ~ @x").unwrap(), cmp(f(Scope::Parent, "exe"), Op::Glob, Value::ListRef("x".into())));
    assert_eq!(parse("prior.root_exe ~ @x").unwrap(), cmp(f(Scope::Prior, "root_exe"), Op::Glob, Value::ListRef("x".into())));
    assert_eq!(parse("ancestors(3).exe ~ @x").unwrap(), cmp(f(Scope::Ancestors(3), "exe"), Op::Glob, Value::ListRef("x".into())));
    assert_eq!(parse("ancestors.trusted_exe ~ @x").unwrap(), cmp(f(Scope::Ancestors(16), "trusted_exe"), Op::Glob, Value::ListRef("x".into())));
    assert_eq!(parse("parent.exe.memfd").unwrap(), Expr::Bool(f(Scope::Parent, "exe.memfd")));
    assert_eq!(parse("remote.public").unwrap(), Expr::Bool(f(Scope::Subject, "remote.public")));
}

#[test]
fn errors_carry_a_position() {
    for (src, pos) in [
        ("exe ~ \"abc", 6),
        ("shell shell", 6),
        ("ancestors(0).exe ~ @x", 10),
        ("shell and", 9),
        ("(shell", 6),
        ("exe ~", 5),
        ("exe ~ [\"a\",]", 11),
        ("uid == 99999999999999999999", 7),
        ("exe % x", 4),
    ] {
        let e = parse(src).expect_err(src);
        assert_eq!(e.pos, pos, "{src}: {e}");
    }
}

#[test]
fn unknown_escapes_stay_for_regular_expressions() {
    assert_eq!(parse(r#"cmdline matches "\|\s*sh""#).unwrap(), cmp(f(Scope::Subject, "cmdline"), Op::Matches, s(r"\|\s*sh")));
}

#[test]
fn hash_starts_a_comment_outside_strings() {
    assert_eq!(parse("shell # a comment\n and service").unwrap(), parse("shell and service").unwrap());
    assert_eq!(parse("cmdline contains \"#x\"").unwrap(), cmp(f(Scope::Subject, "cmdline"), Op::Contains, s("#x")));
}
