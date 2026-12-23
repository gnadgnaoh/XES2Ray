//! The process that stays: a worker that does everything, and with root a guard that starts it again
//! should it ever crash.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::android::{self, PackageWatch};
use crate::engine::{self, Engine, Way};
use crate::netlink::Netlink;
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
const OWNER: u64 = 6;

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

/// The worker that has root, and works for the whole phone.
pub fn work() -> Result<()> {
    android::end_with_parent()?;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(state::DIRECTORY)?;
    env::set_current_dir(state::DIRECTORY)?;
    let lock = lock()?;
    if lock.try_lock().is_err() {
        bail!("another daemon is running");
    }

    let poll = Rc::new(Poll::new()?);
    let network = Netlink::listen(&route::CHANGES)?;
    let packages = PackageWatch::new()?;
    poll.add(&network, NETWORK)?;
    poll.add(&packages, PACKAGES)?;
    let way = Way::Root(Box::new(Root::new(poll.clone(), &programs()?)?));
    serve(poll, way, State::load(), |number, engine| {
        match number {
            NETWORK => {
                network.news()?;
                engine.hear_network();
            }
            PACKAGES => {
                packages.follow();
                if !engine.hear_packages() {
                    engine.vanish()?;
                    return Ok(false);
                }
            }
            root::BRIDGE => engine.hear_bridge(),
            _ => {}
        }
        Ok(true)
    })
}

/// The worker of an app that has a VPN instead of root. It works in the current directory, and ends
/// when nobody holds its input any more.
pub fn vpn() -> Result<()> {
    // The one from before may need a moment to end.
    let lock = lock()?;
    lock.lock()?;

    let poll = Rc::new(Poll::new()?);
    poll.add(&io::stdin(), OWNER)?;
    serve(poll, Way::Vpn(Vpn::default()), State::default(), |number, engine| {
        if number == OWNER {
            engine.leave();
        }
        Ok(number != OWNER)
    })
}

/// The directory with all programs of the app.
fn programs() -> Result<PathBuf> {
    let me = env::current_exe()?;
    Ok(me.parent().context("no directory")?.to_owned())
}

/// Does what clients ask for until there is nothing left to do. `hear` gets the numbers that only one
/// kind of worker knows, and returns whether to go on.
fn serve(poll: Rc<Poll>, way: Way, state: State, mut hear: impl FnMut(u64, &mut Engine) -> Result<bool>) -> Result<()> {
    let signals = sys::signal_fd(&[libc::SIGTERM, libc::SIGINT, libc::SIGHUP])?;
    poll.add(&signals, SIGNALS)?;
    let mut engine = Engine::new(poll.clone(), &programs()?, way, state)?;
    let mut server = Server::new(poll.clone(), Path::new("ctl.sock"))?;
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
                engine::XRAY => engine.hear_xray(),
                server::DOOR => {
                    if let Err(e) = server.accept() {
                        engine.log.say("Warning", format!("cannot take a client: {e}"));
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
    }
}

/// Whoever locks this file is the only worker in this directory.
fn lock() -> io::Result<File> {
    OpenOptions::new().write(true).create(true).truncate(false).open("lock")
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
