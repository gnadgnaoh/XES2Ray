//! The process that stays: a worker that does everything, and with root a guard that starts it again
//! should it ever crash.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use log::{debug, error, info, warn};

use crate::android::{self, PackageWatch};
use crate::engine::{self, Engine, Way};
use crate::netlink::Netlink;
use crate::private_dns;
use crate::root::{self, Root};
use crate::route;
use crate::server::{self, Server};
use crate::state::{self, State};
use crate::sys::{self, Poll, check};
use crate::vpn::Vpn;

/// What the worker says once it can be reached.
pub const READY: &str = "ready";

const SIGNALS: u64 = 2;
const NETWORK: u64 = 3;
const PACKAGES: u64 = 4;

/// With the proxy off and nobody connected there is nothing to stay for.
const IDLE: Duration = Duration::from_secs(5);

/// Runs the worker until it is done.
pub fn guard() -> Result<()> {
    /// A worker that crashes sooner than this gets a break before the next one.
    const SHORT: Duration = Duration::from_secs(10);

    android::leave_app();
    let mut last = None;
    loop {
        let started = Instant::now();
        let mut worker = Command::new("/proc/self/exe").arg("work").args(&last).stdin(Stdio::null()).spawn()?;
        // Whoever started us listens to the worker's first words until all copies are closed.
        let _ = silence();
        let end = worker.wait()?;
        if end.code().is_some() {
            return Ok(());
        }
        last = Some(end.to_string());
        std::thread::sleep(SHORT.saturating_sub(started.elapsed()));
    }
}

/// The worker that has root, and works for the whole phone. If there was one before that has crashed,
/// `last` tells how.
pub fn work(last: Option<String>) -> Result<()> {
    android::end_with_parent()?;
    if let Some(end) = last {
        error!("the last daemon has crashed: {end}");
    }
    fs::DirBuilder::new().recursive(true).mode(0o700).create(state::DIRECTORY)?;
    env::set_current_dir(state::DIRECTORY)?;
    let lock = lock()?;
    if lock.try_lock().is_err() {
        bail!("another daemon is running");
    }
    private_dns::put_back();

    let poll = Rc::new(Poll::new()?);
    let network = Netlink::listen(&route::CHANGES)?;
    let packages = PackageWatch::new()?;
    poll.add(&network, NETWORK)?;
    poll.add(&packages, PACKAGES)?;
    let way = Way::Root(Box::new(Root::new(poll.clone(), &programs()?)?));
    serve(poll, way, State::load(), None, |number, engine| {
        match number {
            NETWORK => {
                network.news()?;
                engine.hear_network();
            }
            PACKAGES => {
                debug!("apps were installed or removed");
                packages.follow();
                if !engine.hear_packages() {
                    engine.vanish()?;
                    return Ok(false);
                }
            }
            root::PRIVATE_DNS => engine.hear_private_dns(),
            _ => {}
        }
        Ok(true)
    })
}

/// The worker of an app that has a VPN instead of root. It works in the current directory. The part of
/// the app that has started it is a client over standard input and output, and both end together.
pub fn vpn() -> Result<()> {
    // The one from before may need a moment to end.
    let lock = lock()?;
    lock.lock()?;

    let app = (io::stdin().as_fd().try_clone_to_owned()?, io::stdout().as_fd().try_clone_to_owned()?);
    let way = Way::Vpn(Vpn::default());
    serve(Rc::new(Poll::new()?), way, State::default(), Some(app), |_, _| Ok(true))
}

/// The directory with all programs of the app.
fn programs() -> Result<PathBuf> {
    let me = env::current_exe()?;
    Ok(me.parent().context("no directory")?.to_owned())
}

/// Does what clients ask for until there is nothing left to do. `hear` gets the numbers that only one
/// kind of worker knows, and returns whether to go on.
fn serve(
    poll: Rc<Poll>,
    way: Way,
    state: State,
    owner: Option<(OwnedFd, OwnedFd)>,
    mut hear: impl FnMut(u64, &mut Engine) -> Result<bool>,
) -> Result<()> {
    let signals = sys::signal_fd(&[libc::SIGTERM, libc::SIGINT, libc::SIGHUP])?;
    poll.add(&signals, SIGNALS)?;
    info!("xes2rayd {} starts. {}", option_env!("XES_VERSION").unwrap_or("of nobody"), android::describe());
    let mut engine = Engine::new(poll.clone(), &programs()?, way, state)?;
    let mut server = Server::new(poll.clone(), Path::new("ctl.sock"))?;
    match owner {
        Some((input, output)) => server.accept_owner(input, output)?,
        None => println!("{READY}"),
    }
    silence()?;
    engine.resume();
    server.tell(&mut engine);

    let mut busy = Instant::now();
    let mut last_sleep = sleep_ms();
    loop {
        let idle = server.is_idle() && !engine.is_on();
        if !idle {
            busy = Instant::now();
        } else if busy.elapsed() > IDLE {
            info!("there is nothing left to do");
            return Ok(());
        }
        let leave = idle.then(|| busy + IDLE);
        for number in poll.wait(engine.deadline().into_iter().chain(leave).min())? {
            let now_sleep = sleep_ms();
            if now_sleep.saturating_sub(last_sleep) > 600_000 {
                engine.hear_wake();
            }
            last_sleep = now_sleep;
            match number {
                SIGNALS => {
                    let signals = sys::signals(&signals);
                    if !signals.is_empty() {
                        info!("the daemon has to end, because of the signals {signals:?}");
                        engine.leave();
                        return Ok(());
                    }
                }
                engine::CORE => engine.hear_core(),
                engine::OLD_CORE => engine.hear_old_core(),
                engine::BRIDGE => engine.hear_bridge(),
                engine::PUSH_EVENTS => engine.hear_push(),
                engine::PUSH_ALARM => engine.hear_push_alarm(),
                server::DOOR => {
                    if let Err(e) = server.accept() {
                        warn!("cannot take a client: {e}");
                    }
                }
                client if client > server::DOOR => server.hear(client, &mut engine),
                other => {
                    if !hear(other, &mut engine)? {
                        return Ok(());
                    }
                }
            }
            server.tell(&mut engine);
        }
        engine.work();
        server.tell(&mut engine);
        if server.is_abandoned() {
            info!("the app has gone");
            engine.leave();
            return Ok(());
        }
    }
}

/// Whoever locks this file is the only worker in this directory.
fn lock() -> io::Result<File> {
    OpenOptions::new().write(true).create(true).truncate(false).open("lock")
}

/// Milliseconds spent suspended (`CLOCK_BOOTTIME - CLOCK_MONOTONIC`).
fn sleep_ms() -> u64 {
    let read = |clock| {
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_gettime(clock, &mut ts) };
        (ts.tv_sec as u64).saturating_mul(1000).saturating_add(ts.tv_nsec as u64 / 1_000_000)
    };
    read(libc::CLOCK_BOOTTIME).saturating_sub(read(libc::CLOCK_MONOTONIC))
}

/// Closes the way back to whoever started this process.
fn silence() -> Result<()> {
    io::stdout().flush()?;
    let nowhere = OpenOptions::new().write(true).open("/dev/null")?;
    for output in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        check(unsafe { libc::dup2(nowhere.as_raw_fd(), output) })?;
    }
    Ok(())
}
