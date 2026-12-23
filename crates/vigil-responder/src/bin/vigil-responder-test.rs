// SPDX-License-Identifier: Apache-2.0
//! Test helper for the VM suite: drives `Quarantine` directly. Not installed.
//!
//! vigil-responder-test <base> freeze <case> <pid>...
//! vigil-responder-test <base> freeze-key <case> <pid> <start_ns>
//! vigil-responder-test <base> thaw <case>
//! vigil-responder-test <base> kill <case>
//! vigil-responder-test <base> thaw-all [keep-case]...

use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use vigil_proto::ProcessKey;
use vigil_responder::cgroup::{FrozenState, Quarantine};
use vigil_responder::pids::{clk_tck, read_start_ticks};

const STATE_DIR: &str = "/tmp/vigil-rt";

fn state_path(case: u64) -> PathBuf {
    PathBuf::from(STATE_DIR).join(format!("{case}.json"))
}

fn load(case: u64) -> Result<FrozenState> {
    Ok(serde_json::from_slice(&std::fs::read(state_path(case)).context("no saved state")?)?)
}

fn save(st: &FrozenState) -> Result<()> {
    std::fs::create_dir_all(STATE_DIR)?;
    std::fs::write(state_path(st.case), serde_json::to_vec(st)?)?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        bail!("usage: vigil-responder-test <base> <command> ...");
    }
    let q = Quarantine::with_root(PathBuf::from(&args[0]));
    std::fs::create_dir_all(q.base())?;
    let num = |i: usize| -> Result<u64> { args.get(i).context("missing argument")?.parse::<u64>().context("not a number") };
    match args[1].as_str() {
        "freeze" => {
            let case = num(2)?;
            let tick_ns = 1_000_000_000 / clk_tck();
            let mut keys = Vec::new();
            for a in &args[3..] {
                let pid: u32 = a.parse()?;
                keys.push(ProcessKey { pid, start_time_ns: read_start_ticks(pid)? * tick_ns });
            }
            let st = q.freeze(case, &keys, &[])?;
            println!("moved {}", st.moved.len());
            save(&st)
        }
        "freeze-key" => {
            let st = q.freeze(num(2)?, &[ProcessKey { pid: num(3)? as u32, start_time_ns: num(4)? }], &[])?;
            println!("moved {}", st.moved.len());
            save(&st)
        }
        "thaw" => q.thaw(&load(num(2)?)?),
        "kill" => q.kill(num(2)?),
        "thaw-all" => {
            let keep: Vec<u64> = args[2..].iter().map(|a| a.parse()).collect::<Result<_, _>>()?;
            let known: Vec<FrozenState> = std::fs::read_dir(STATE_DIR)
                .map(|rd| rd.flatten().filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok()).collect())
                .unwrap_or_default();
            let thawed = q.thaw_all(&keep, &known)?;
            println!("thawed {thawed:?}");
            Ok(())
        }
        "fw-block" | "fw-unblock" => {
            use vigil_responder::nft::{Firewall, Nft};
            let proto = match args.get(2).map(String::as_str) {
                Some("tcp") => vigil_proto::Proto::Tcp,
                Some("udp") => vigil_proto::Proto::Udp,
                _ => bail!("want tcp or udp"),
            };
            let port: u16 = args.get(3).context("missing port")?.parse()?;
            if args[1] == "fw-block" { Nft.block(proto, port) } else { Nft.unblock(proto, port) }
        }
        "fw-remove" => {
            use vigil_responder::nft::{Firewall, Nft};
            Nft.remove_all()
        }
        other => bail!("unknown command {other}"),
    }
}
