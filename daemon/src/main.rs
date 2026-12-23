//! `xes2rayd` runs Xray and leads the phone's traffic into it.

mod android;
mod bpf;
mod bridge;
mod ctl;
mod daemon;
mod diag;
mod engine;
mod firewall;
mod kernel;
mod log;
mod names;
mod netlink;
mod network;
mod plan;
mod private_dns;
mod probe;
mod process;
mod root;
mod route;
mod server;
mod state;
mod sys;
mod tether;
mod vpn;
mod xray;

use std::process::ExitCode;

fn main() -> ExitCode {
    let result = match std::env::args().nth(1).as_deref() {
        Some("ctl") => ctl::relay(),
        Some("boot") => ctl::boot(),
        Some("stop") => ctl::stop(),
        Some("run") => daemon::guard(),
        Some("work") => daemon::work(),
        Some("vpn") => daemon::vpn(),
        _ => Err(anyhow::anyhow!("usage: xes2rayd ctl | boot | stop | vpn")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e:#}");
            ExitCode::FAILURE
        }
    }
}
