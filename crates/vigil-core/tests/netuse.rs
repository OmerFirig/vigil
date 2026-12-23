// SPDX-License-Identifier: Apache-2.0
mod common;
use common::*;
use vigil_core::netuse::NetUse;

fn connect(addr: &str, port: u16) -> Event {
    let addr: IpAddr = addr.parse().unwrap();
    ev(k(5), USER_CG, EventKind::Connect(NetEvent { family: Family::Inet, addr, port, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false, suppressed: 0, rate_limited: false }))
}

fn hello(addr: &str, name: &str) -> Event {
    ev(k(5), USER_CG, EventKind::Tls(TlsEvent { sni: Some(name.into()), alpn: None, ja4: None, addr: addr.parse().unwrap(), port: 443, truncated: false }))
}

#[test]
fn connections_are_counted_under_the_name_they_asked_for() {
    let mut n = NetUse::default();
    let img = image("/usr/bin/app", 5);
    let mut see = |e: Event, t| n.on_event(&e, Some(&img), None, t);
    see(connect("93.184.216.34", 443), 1);
    see(hello("93.184.216.34", "example.com"), 1);
    see(connect("93.184.216.34", 443), 2);
    see(connect("::ffff:192.168.1.4", 22), 3);
    see(connect("127.0.0.1", 80), 4);
    see(connect("9.9.9.9", 0), 4);
    let l = n.list(&["/opt/blocked".into()]);
    assert_eq!((l[0].program.as_str(), l[0].connections, l[0].last), ("/usr/bin/app", 3, 3));
    let p: Vec<_> = l[0].places.iter().map(|p| (p.name.as_str(), p.port, p.count)).collect();
    assert_eq!(p, [("192.168.1.4", 22, 1), ("example.com", 443, 2)]);
    assert!(l[1].blocked && l[1].program == "/opt/blocked" && l[1].places.is_empty());
    assert_eq!(n.file_of("/usr/bin/app"), Some(img.file.clone()));
}

#[test]
fn a_script_is_named_with_what_runs_it_and_everything_is_bounded() {
    let mut n = NetUse::default();
    n.on_event(&connect("9.9.9.9", 443), Some(&image("/usr/bin/script", 5)), Some(&image("/usr/bin/python3", 6)), 1);
    assert_eq!(n.list(&[])[0].runs_as, "/usr/bin/python3");
    assert_eq!(n.file_of("/usr/bin/script"), None, "a block would hit every script");
    for i in 0..2000u32 {
        n.on_event(&connect(&format!("9.9.{}.{}", i / 250, i % 250 + 1), 443), Some(&image(&format!("/opt/{i}"), 5)), None, 10 + u64::from(i));
        n.on_event(&connect(&format!("9.8.{}.{}", i / 250, i % 250 + 1), 443), Some(&image("/opt/busy", 5)), None, 10 + u64::from(i));
    }
    let l = n.list(&[]);
    assert!(l.len() == 300 && l.iter().all(|p| p.places.len() <= 60));
    assert!(l.iter().any(|p| p.program == "/opt/busy" && p.places[0].name == "9.8.7.250"));
}
