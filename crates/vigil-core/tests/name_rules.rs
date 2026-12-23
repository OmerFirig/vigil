// SPDX-License-Identifier: Apache-2.0
//! Phase 1E: rules on DNS names and TLS server names.
mod common;
use common::*;
use ActionKind::{FreezeProcess as F, Notify as N};

fn tls(w: &mut World, pid: u32, sni: &str) -> Vec<Finding> {
    let t = TlsEvent { sni: Some(sni.into()), alpn: Some("h2".into()), ja4: Some("t13d1516h2_8daaf6152771_e5627efa2ab1".into()), addr: "198.51.100.7".parse().unwrap(), port: 443, truncated: false };
    w.run(ev(k(pid), USER_CG, EventKind::Tls(t)))
}

fn dns(w: &mut World, pid: u32, name: &str) -> Vec<Finding> {
    let d = DnsEvent { name: name.into(), qtype: 1, server: "127.0.0.53".parse().unwrap(), port: 53 };
    w.run(ev(k(pid), USER_CG, EventKind::Dns(d)))
}

fn world(profile: Profile, exe: &str) -> World {
    let mut w = World::new(profile);
    snap(&mut w, 30, 1, exe, &["x"], USER_CG);
    w
}

#[track_caller]
fn acts(f: &[Finding], id: &str) -> Vec<ActionKind> {
    actions(rule(f, id).unwrap_or_else(|| panic!("{id} did not fire; got {:?}", f.iter().map(|x| x.rule_id).collect::<Vec<_>>())))
}

#[test]
fn programs_talking_to_tunnel_services_are_reported() {
    let mut w = world(Profile::Desktop, "/home/u/.cache/x/agent");
    let f = tls(&mut w, 30, "abcd-1234.ngrok-free.app");
    assert_eq!(acts(&f, "tunnel_service"), [N]);
    assert!(rule(&f, "tunnel_service").unwrap().second_signal);
    let mut w = world(Profile::Server, "/usr/bin/python3.12");
    assert_eq!(acts(&tls(&mut w, 30, "x.trycloudflare.com"), "tunnel_service"), [N]);
    // Browsers visit such links; the tunnel tools themselves own them.
    for exe in ["/usr/lib/firefox/firefox", "/usr/bin/cloudflared", "/usr/local/bin/ngrok"] {
        let mut w = world(Profile::Desktop, exe);
        assert!(rule(&tls(&mut w, 30, "x.trycloudflare.com"), "tunnel_service").is_none(), "{exe}");
    }
    // A name that only ends with the same letters is not the service.
    let mut w = world(Profile::Desktop, "/usr/bin/python3.12");
    assert!(rule(&tls(&mut w, 30, "myngrok.io"), "tunnel_service").is_none());
}

#[test]
fn file_drops_and_bot_apis_from_non_browsers_are_reported() {
    for host in ["api.telegram.org", "transfer.sh", "store9.gofile.io", "litterbox.catbox.moe", "pastebin.com"] {
        let mut w = world(Profile::Desktop, "/usr/bin/python3.12");
        assert_eq!(acts(&tls(&mut w, 30, host), "exfil_service"), [N], "{host}");
    }
    for exe in ["/usr/lib/firefox/firefox", "/usr/bin/telegram-desktop", "/opt/telegram/Telegram"] {
        let mut w = world(Profile::Desktop, exe);
        assert!(rule(&tls(&mut w, 30, "api.telegram.org"), "exfil_service").is_none(), "{exe}");
    }
    let mut w = world(Profile::Desktop, "/usr/bin/python3.12");
    assert!(rule(&tls(&mut w, 30, "profile.io"), "exfil_service").is_none(), "not file.io");
}

#[test]
fn mining_pool_lookups_are_contained_on_servers() {
    let mut w = world(Profile::Server, "/tmp/.x/kworker");
    assert_eq!(acts(&dns(&mut w, 30, "pool.supportxmr.com"), "mining_pool"), [F]);
    let mut w = world(Profile::Desktop, "/home/u/xmrig/xmrig");
    assert_eq!(acts(&dns(&mut w, 30, "gulf.moneroocean.stream"), "mining_pool"), [N]);
    // Resolvers ask on behalf of others.
    for exe in ["/usr/lib/systemd/systemd-resolved", "/usr/sbin/dnsmasq", "/usr/sbin/unbound"] {
        let mut w = world(Profile::Server, exe);
        assert!(rule(&dns(&mut w, 30, "pool.supportxmr.com"), "mining_pool").is_none(), "{exe}");
    }
    let mut w = world(Profile::Server, "/usr/bin/curl");
    assert!(dns(&mut w, 30, "supportxmr.com.example.org").is_empty());
}

#[test]
fn sandboxed_programs_get_a_low_finding_that_does_not_escalate() {
    // Review 1E I2: a Snap or Flatpak browser runs in its own mount
    // namespace; its path cannot be trusted, so it is not exempt, but it
    // must not escalate a case either.
    let mut w = World::new(Profile::Desktop);
    snap_as(&mut w, 30, 1, foreign(image("/usr/lib/firefox/firefox", 30)), &["firefox"], USER_CG, 1000);
    let f = tls(&mut w, 30, "files.catbox.moe");
    assert!(rule(&f, "exfil_service").is_none());
    let r = rule(&f, "exfil_service_sandboxed").expect("sandboxed variant");
    assert_eq!((actions(r), r.second_signal, r.severity), (vec![N], false, Severity::Low));
    let f = tls(&mut w, 30, "x.trycloudflare.com");
    assert!(rule(&f, "tunnel_service").is_none());
    assert!(!rule(&f, "tunnel_service_sandboxed").expect("sandboxed variant").second_signal);
}

#[test]
fn mining_pools_over_tls_and_browsers_visiting_pool_sites() {
    // Review 1E I5: nss-resolve hosts send no DNS packet from the miner.
    let mut w = world(Profile::Server, "/tmp/.x/kworker");
    assert_eq!(acts(&tls(&mut w, 30, "gulf.moneroocean.stream"), "mining_pool_tls"), [F]);
    // M8: exchange and statistics sites are visited in browsers.
    let mut w = world(Profile::Server, "/usr/lib/firefox/firefox");
    assert!(rule(&dns(&mut w, 30, "nicehash.com"), "mining_pool").is_none());
    assert!(rule(&tls(&mut w, 30, "nicehash.com"), "mining_pool_tls").is_none());
}

#[test]
fn a_file_sent_in_dns_names_is_told_once_until_it_doubles() {
    let mut w = world(Profile::Server, "/usr/bin/bash");
    // A script starts `dig` for every piece.
    let mut told = Vec::new();
    for i in 0..15 {
        snap(&mut w, 100 + i, 30, "/usr/bin/dig", &["dig"], USER_CG);
        let f = dns(&mut w, 100 + i, &format!("{i:063x}.{i:040x}.evil.example"));
        told.extend(rule(&f, "dns_tunnel").map(|f| (i, actions(f), f.evidence.iter().any(|e| e.1.contains("1030")))));
    }
    assert_eq!(told, [(9, vec![N], true)]);
    // Asked of a service that works this way.
    let mut w = world(Profile::Server, "/usr/bin/rspamd");
    assert!((0..200).all(|i| dns(&mut w, 30, &format!("{i:063x}.{i:040x}.sophosxl.net")).is_empty()));
}
