//! XES2Ray Core: VLESS over TLS or REALITY, with XTLS Vision, XHTTP over HTTP/1.1 to HTTP/3, gRPC, WebSocket,
//! HTTPUpgrade, mKCP or Hysteria. Its configuration is written in the language of Xray, and it says so if there
//! is something that it does not know.

mod agent;
mod api;
mod ask;
mod blake2;
mod blake3;
mod browsers;
mod cache;
mod config;
mod conn;
mod core;
mod crypt;
mod cut;
mod device;
mod dns;
mod doh;
mod download;
mod ech;
mod fake;
mod flow;
mod group;
mod grpc;
mod h1;
mod h2;
mod h3;
mod handshake;
mod hello;
mod hpack;
mod ip;
mod kcp;
mod keep;
mod keys;
mod line;
mod log;
mod mask;
mod mimic;
mod mux;
mod names;
#[cfg(test)]
mod nonsense;
mod old;
mod pace;
mod pipe;
mod qpack;
mod quic;
mod rescue;
mod route;
mod security;
mod session;
mod side;
mod signs;
mod slab;
mod sniff;
mod sudoku;
mod sys;
mod tables;
mod tcp;
mod tls;
mod upload;
mod veil;
mod vision;
mod words;
mod ws;

use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};

pub const NAME: &str = "XES2Ray Core";

fn run(arguments: &[String]) -> Result<()> {
    let at = arguments
        .iter()
        .position(|argument| argument == "-c" || argument == "-config")
        .context("there is no config")?;
    let mut text = Vec::new();
    match arguments.get(at + 1).map(String::as_str) {
        Some("stdin:") => io::stdin().read_to_end(&mut text).map(drop)?,
        Some(path) => text = fs::read(path).with_context(|| path.to_owned())?,
        None => bail!("there is no config"),
    }
    let config = config::read(&text)?;
    if arguments.iter().any(|argument| argument == "-test") {
        println!("Configuration OK.");
        return Ok(());
    }
    drop(text);
    log::prepare();
    log::set(config.level, config.access);
    for complaint in &config.complaints {
        note!(Warning, "{complaint:#}, so it cannot stand in for others");
    }
    rescue::watch();
    sys::allow_many_files();
    core::Core::new(config)?.run()
}

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let result = match arguments.first().map(String::as_str) {
        Some("run") => run(&arguments[1..]),
        Some("api") => api::call(&arguments[1..]),
        Some("version") => {
            println!("{NAME} {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => Err(anyhow::anyhow!(
            "usage: xes2ray-core run [-test] -c <file|stdin:> | api <command> -s unix:<socket> | version"
        )),
    };
    log::flush();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Failed to start: {error:#}");
            ExitCode::FAILURE
        }
    }
}
