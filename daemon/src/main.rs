//! `xes2rayd` runs the core and leads the phone's traffic into it.

mod android;
mod bpf;
mod bridge;
mod core;
mod ctl;
mod daemon;
mod diag;
mod engine;
mod firewall;
mod journal;
mod kernel;
mod names;
mod netlink;
mod network;
mod other_vpn;
mod permission;
mod plan;
mod private_dns;
mod probe;
mod process;
mod push;
mod report;
mod root;
mod route;
mod server;
mod sim;
mod state;
mod sys;
mod tether;
mod tun;
mod vpn;
mod wifi;

use std::process::ExitCode;

fn main() -> ExitCode {
    journal::open();
    let result = match std::env::args().nth(1).as_deref() {
        Some("ctl") => ctl::relay(),
        Some("boot") => ctl::boot(),
        Some("start") => ctl::start(),
        Some("stop") => ctl::stop(),
        Some("toggle") => ctl::toggle(),
        Some("run") => daemon::guard(),
        Some("work") => daemon::work(std::env::args().nth(2)),
        Some("vpn") => daemon::vpn(),
        Some("report") => report::write(std::env::args().skip(2)),
        Some("forget") => private_dns::forget(),
        Some("remember") => private_dns::remember(std::env::args().nth(2)),
        _ => Err(anyhow::anyhow!("usage: xes2rayd ctl | boot | start | stop | toggle | vpn | report")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e:#}");
            ExitCode::FAILURE
        }
    }
}
