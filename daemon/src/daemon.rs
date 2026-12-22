//! The process that stays: a worker that does everything, and a guard that starts it again should it
//! ever crash.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::DirBuilderExt;
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::android::{self, PackageWatch};
use crate::engine::{self, Engine};
use crate::netlink::Netlink;
use crate::route;
use crate::server::{self, Server};
use crate::state;
use crate::sys::{self, Poll, check};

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
    loop {
        let started = Instant::now();
        let mut worker = Command::new("/proc/self/exe").arg("work").stdin(Stdio::null()).spawn()?;
        // Whoever started us listens to the worker's first words until all copies are closed.
        let _ = silence();
        if worker.wait()?.code().is_some() {
            return Ok(());
        }
        std::thread::sleep(SHORT.saturating_sub(started.elapsed()));
    }
}

pub fn work() -> Result<()> {
    android::end_with_parent()?;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(state::DIRECTORY)?;
    let _lock = lock()?;

    let poll = Rc::new(Poll::new()?);
    let signals = sys::signal_fd(&[libc::SIGTERM, libc::SIGINT, libc::SIGHUP])?;
    let network = Netlink::listen(&route::CHANGES)?;
    let packages = PackageWatch::new()?;
    poll.add(&signals, SIGNALS)?;
    poll.add(&network, NETWORK)?;
    poll.add(&packages, PACKAGES)?;

    let me = std::env::current_exe()?;
    let mut engine = Engine::new(poll.clone(), me.parent().context("no directory")?)?;
    let mut server = Server::new(poll.clone(), &state::path("ctl.sock"))?;
    println!("{READY}");
    silence()?;
    engine.resume();
    server.tell(&mut engine);

    let mut busy = Instant::now();
    loop {
        let idle = server.is_idle() && !engine.is_on();
        if !idle {
            busy = Instant::now();
        } else if busy.elapsed() > IDLE {
            return Ok(());
        }
        let leave = idle.then(|| busy + IDLE);
        for number in poll.wait(engine.deadline().into_iter().chain(leave).min())? {
            match number {
                SIGNALS => {
                    if !sys::signals(&signals).is_empty() {
                        engine.leave();
                        return Ok(());
                    }
                }
                NETWORK => {
                    network.news()?;
                    engine.hear_network();
                }
                PACKAGES => {
                    packages.follow();
                    if !engine.hear_packages() {
                        return engine.vanish().context("cannot clean up");
                    }
                }
                engine::XRAY => engine.hear_xray(),
                engine::BRIDGE => engine.hear_bridge(),
                server::DOOR => {
                    if let Err(e) = server.accept() {
                        engine.log.say("Warning", format!("cannot take a client: {e}"));
                    }
                }
                client => server.hear(client, &mut engine),
            }
            server.tell(&mut engine);
        }
        engine.work();
        server.tell(&mut engine);
    }
}

/// Makes sure that there is only one worker.
fn lock() -> Result<File> {
    let file = OpenOptions::new().write(true).create(true).truncate(false).open(state::path("lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(_) => bail!("another daemon is running"),
    }
}

/// Closes the way back to whoever started this process.
fn silence() -> Result<()> {
    std::io::stdout().flush()?;
    let nowhere = OpenOptions::new().write(true).open("/dev/null")?;
    for output in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        check(unsafe { libc::dup2(nowhere.as_raw_fd(), output) })?;
    }
    Ok(())
}
