//! What the app runs with `su`: finds or starts the daemon, and passes messages on.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::android;
use crate::daemon::READY;
use crate::private_dns;
use crate::server::{frame, take_message};
use crate::state::{self, State};
use crate::sys::{Poll, check};

const LIMIT: Duration = Duration::from_secs(15);

/// Connects standard input and output with the daemon until one of them ends.
pub fn relay() -> Result<()> {
    const INPUT: u64 = 0;

    let (mut input, mut output) = (io::stdin().lock(), io::stdout().lock());
    let mut socket = match connect() {
        Ok(socket) => socket,
        // On the other output nobody could tell our words from those of `su`.
        Err(e) => return Ok(output.write_all(&frame(&json!({ "event": "failure", "data": format!("{e:#}") })))?),
    };
    let poll = Poll::new()?;
    poll.add(&input, INPUT)?;
    poll.add(&socket, 1)?;
    let mut chunk = vec![0; 64 * 1024];
    loop {
        for number in poll.wait(None)? {
            let count = if number == INPUT { input.read(&mut chunk)? } else { socket.read(&mut chunk)? };
            if count == 0 {
                return Ok(());
            }
            if number == INPUT {
                socket.write_all(&chunk[..count])?;
            } else {
                output.write_all(&chunk[..count])?;
                output.flush()?;
            }
        }
    }
}

/// Starts the daemon if the proxy was on when the phone was switched off, or replaces an old one
/// after an update.
pub fn boot() -> Result<()> {
    private_dns::put_back();
    if State::load().resumes() { connect().map(drop) } else { Ok(()) }
}

/// Switches the proxy on without the app, the way it was the last time.
pub fn start() -> Result<()> {
    let plan = State::load().plan.context("nothing is set up yet, so the app has to do it the first time")?;
    ask("start", json!(plan))
}

/// Switches the proxy off without the app.
pub fn stop() -> Result<()> {
    ask("stop", Value::Null)
}

/// For a single button, like the one that managers of modules have.
pub fn toggle() -> Result<()> {
    let is_on = State::load().is_on();
    if is_on {
        stop()?
    } else {
        start()?
    }
    println!("XES2Ray: {}", if is_on { "off" } else { "on" });
    Ok(())
}

/// Has the daemon do something. The app does not know about it by itself.
fn ask(method: &str, params: Value) -> Result<()> {
    let result = request(method, params);
    android::wake_app();
    result
}

fn request(method: &str, params: Value) -> Result<()> {
    let mut socket = connect()?;
    socket.write_all(&frame(&json!({ "id": 0, "method": method, "params": params })))?;
    let mut input = Vec::new();
    loop {
        while let Some(message) = take_message(&mut input)? {
            let message: Value = serde_json::from_slice(&message)?;
            if let Some(problem) = message["error"].as_str() {
                bail!("{problem}");
            }
            if message.get("id").is_some() {
                return Ok(());
            }
        }
        let mut chunk = [0; 4096];
        match socket.read(&mut chunk)? {
            0 => bail!("the daemon has gone"),
            count => input.extend_from_slice(&chunk[..count]),
        }
    }
}

/// Connects to a daemon of the same version as this program.
fn connect() -> Result<UnixStream> {
    let started = Instant::now();
    let mut problem = String::new();
    while started.elapsed() < LIMIT {
        if let Ok(socket) = UnixStream::connect(state::path("ctl.sock")) {
            let daemon = peer(&socket)?;
            if is_same_program(daemon) {
                // It greets everyone, unless it was about to end.
                if socket.peek_one()? {
                    return Ok(socket);
                }
            } else {
                dismiss(daemon)?;
            }
        }
        match launch() {
            Ok(()) => {}
            // Someone else may have been faster.
            Err(e) => {
                problem = format!("{e:#}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    bail!("cannot start the daemon: {problem}")
}

trait Peek {
    /// Waits for a byte without taking it. False if there will not be one.
    fn peek_one(&self) -> io::Result<bool>;
}

impl Peek for UnixStream {
    fn peek_one(&self) -> io::Result<bool> {
        let mut byte = 0u8;
        let count = unsafe { libc::recv(self.as_raw_fd(), (&raw mut byte).cast(), 1, libc::MSG_PEEK) };
        if count < 0 { Err(io::Error::last_os_error()) } else { Ok(count > 0) }
    }
}

/// Process at the other end of `socket`.
fn peer(socket: &UnixStream) -> io::Result<i32> {
    let mut who = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut size = size_of_val(&who) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut who).cast(), &mut size)
    };
    check(result).map(|_| who.pid)
}

fn is_same_program(process: i32) -> bool {
    let file = |path: String| fs::metadata(path).map(|data| (data.dev(), data.ino())).ok();
    file(format!("/proc/{process}/exe")) == file("/proc/self/exe".into())
}

/// Has a daemon end in good order.
fn dismiss(process: i32) -> Result<()> {
    let asked = Instant::now();
    check(unsafe { libc::kill(process, libc::SIGTERM) })?;
    while unsafe { libc::kill(process, 0) } == 0 {
        if asked.elapsed() > LIMIT {
            bail!("the old daemon does not end");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

fn launch() -> Result<()> {
    let mut daemon = Command::new("/proc/self/exe")
        .arg("run")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot run it")?;
    let mut answer = String::new();
    BufReader::new(daemon.stdout.take().unwrap()).read_line(&mut answer)?;
    if answer.trim_end() == READY {
        return Ok(());
    }
    daemon.stderr.take().unwrap().read_to_string(&mut answer)?;
    bail!("{}", answer.trim())
}
