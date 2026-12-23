// SPDX-License-Identifier: Apache-2.0
//! `yara_scan RULES_DIR FILE_LIST`: one line "file<TAB>rule" for every match,
//! to compare with another YARA. Skipped rules and times go to stderr.
use std::time::Instant;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mut names: Vec<_> = std::fs::read_dir(&a[0]).unwrap().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "yar")).collect();
    names.sort();
    let texts: Vec<String> = names.iter().map(|p| String::from_utf8_lossy(&std::fs::read(p).unwrap()).into_owned()).collect();
    let t = Instant::now();
    let (rules, skipped) = vigil_yara::Rules::new(texts.iter().map(String::as_str), &|r| std::env::var_os("ALL").is_some() || !vigil_yara::windows_only(&r.condition)).unwrap();
    for s in &skipped {
        eprintln!("SKIP\t{}\t{}", s.rule, s.reason);
    }
    eprintln!("{} rules, {} skipped, {:?}, cost {:?}", rules.len(), skipped.len(), t.elapsed(), rules.cost());
    let t = Instant::now();
    let mut bytes = 0;
    for f in std::fs::read_to_string(&a[1]).unwrap().lines() {
        let Ok(d) = std::fs::read(f) else { continue };
        bytes += d.len();
        let one = Instant::now();
        for r in rules.scan(&d, d.len() as u64, &Default::default()) {
            println!("{f}\t{}\t{:?}", r.name, r.int("score").or(r.int("severity")));
        }
        if one.elapsed().as_millis() > 1000 {
            eprintln!("SLOW {f} {} bytes {:?}", d.len(), one.elapsed());
        }
    }
    eprintln!("{} MB in {:?}", bytes >> 20, t.elapsed());
}
