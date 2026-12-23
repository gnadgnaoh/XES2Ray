//! Helps Android's private DNS over the time before the proxy.
//!
//! When the phone joins a network, Android looks whether the provider for private DNS answers. If not, it
//! waits for a minute before it tries again, then for two, and in the end for an hour. Until then apps
//! find no names at all. That is how the phone is where nothing but the proxy gets through, and Android
//! does not notice when the proxy is there. It only starts over once private DNS has been off. So if apps
//! find no names, although the DNS servers of the network have an answer, it is switched off and on.

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use crate::names::{Kind, Source, ask, is_found};
use crate::{android, sys};

const MODE: &str = "private_dns_mode";
const PROVIDER: &str = "private_dns_specifier";

/// For a mode with a provider that the user has chosen. Otherwise Android tries what the network has, and
/// does without if there is nothing.
const STRICT: &str = "hostname";
const OFF: &str = "off";

/// Whatever happens to us, private DNS has to come back. So this does not depend on us. If the user has
/// changed something in between, that stays.
const START_OVER: &str = "
mode() { cmd settings get global private_dns_mode; }
before=$(mode)
case $before in
    hostname | opportunistic) back=\"put global private_dns_mode $before\" ;;
    null) back='delete global private_dns_mode' ;;
    *) exit ;;
esac
cmd settings put global private_dns_mode off || exit
sleep 0.5
until now=$(mode) && [ \"$now\" != off ]; do cmd settings $back || sleep 1; done";

/// How long a question may take, and how much longer if the DNS servers of the network have an answer.
const PATIENCE: Duration = Duration::from_secs(5);
const HEAD_START: Duration = Duration::from_secs(2);

const FIRST_BREAK: Duration = Duration::from_secs(10);
const LONGEST_BREAK: Duration = Duration::from_secs(600);

/// Looks whether apps find names through the proxy, until they do.
pub struct Watch {
    /// Leads to the thread that does this. It takes its time, as it may have to wait for answers.
    thread: UnixStream,
    /// The provider that does not answer although the proxy works.
    pub silent: Option<String>,
}

impl Watch {
    pub fn start() -> io::Result<Self> {
        let (ours, theirs) = UnixStream::pair()?;
        ours.set_nonblocking(true)?;
        thread::Builder::new().name("private-dns".into()).spawn(move || watch(theirs))?;
        Ok(Self { thread: ours, silent: None })
    }

    /// Looks again now, as something has changed.
    pub fn hurry(&mut self) {
        let _ = self.thread.write_all(b"!");
    }

    /// The thread has said something. Returns false if it is done.
    pub fn hear(&mut self) -> bool {
        let mut provider = Vec::new();
        let goes_on = sys::read_available(&self.thread, &mut provider).is_ok_and(|count| count > 0);
        if goes_on {
            self.silent = Some(String::from_utf8_lossy(&provider).into_owned());
        }
        goes_on
    }
}

impl AsRawFd for Watch {
    fn as_raw_fd(&self) -> RawFd {
        self.thread.as_raw_fd()
    }
}

/// The proxy has gone before the provider has answered. Has Android start over without waiting for it.
pub fn start_over() {
    let is_strict = format!("[ \"$(cmd settings get global {MODE})\" = {STRICT} ]");
    let script = format!("({is_strict} || exit\n{START_OVER}\n) < /dev/null > /dev/null 2>&1 &");
    let _ = sys::run(Command::new("sh").args(["-c", &script]), &[], Duration::from_secs(2));
}

fn watch(mut engine: UnixStream) {
    let mut pause = FIRST_BREAK;
    let mut told = false;
    loop {
        // Without an answer there is nothing to switch off and on.
        let Ok(mode) = android::setting(MODE) else { return };
        if mode == OFF && is_off_for_long() || apps_find_names(&mode, &mut engine, &mut told) {
            return;
        }
        let _ = engine.set_read_timeout(Some(pause));
        match engine.read(&mut [0]) {
            // Nobody wants to know any more.
            Ok(0) => return,
            Ok(_) => pause = FIRST_BREAK,
            Err(_) => pause = LONGEST_BREAK.min(pause * 2),
        }
    }
}

/// An earlier watch, or the end of the proxy, may be about to switch it on again.
fn is_off_for_long() -> bool {
    thread::sleep(Duration::from_secs(1));
    android::setting(MODE).is_ok_and(|mode| mode == OFF)
}

/// Does something about it if they do not.
fn apps_find_names(mode: &str, engine: &mut UnixStream, told: &mut bool) -> bool {
    // They have names of their own, or Android would let one wait for the other.
    let [usual, network] = [Source::Usual, Source::Network].map(question);
    let answers = network.is_some_and(|android| is_found(android, Instant::now() + PATIENCE));
    if usual.is_some_and(|android| is_found(android, Instant::now() + HEAD_START)) {
        return true;
    }
    if !answers {
        // It is not about private DNS, but nothing gets through.
        return false;
    }
    let _ = Command::new("sh").args(["-c", START_OVER]).status();
    // By then the change has arrived everywhere.
    thread::sleep(Duration::from_secs(1));
    let finds = || question(Source::Usual).is_some_and(|android| is_found(android, Instant::now() + PATIENCE));
    if finds() || finds() {
        return true;
    }
    if mode == STRICT
        && !*told
        && let Ok(provider) = android::setting(PROVIDER)
    {
        *told = engine.write_all(provider.as_bytes()).is_ok();
    }
    false
}

/// Asks for a name that nobody has asked for before. Android uses such names for the same purpose, so
/// every provider has an answer.
fn question(source: Source) -> Option<UnixStream> {
    let random = fs::read_to_string("/proc/sys/kernel/random/uuid").ok()?;
    ask(&format!("{}-dnsotls-ds.metric.gstatic.com", random.get(..8)?), Kind::V4, source).ok()
}
