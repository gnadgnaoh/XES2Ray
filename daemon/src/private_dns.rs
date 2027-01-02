//! Helps Android over the time before the proxy.
//!
//! When the phone joins a network, Android looks whether there is a way to the internet, and whether the
//! provider for private DNS answers. If not, it takes longer and longer breaks between its tries, up to
//! an hour. Until then apps hear that there is no internet, and with private DNS they find no names at
//! all. That is how the phone is where nothing but the proxy gets through, and Android does not notice
//! when the proxy is there. So it has to look again. That is not enough for private DNS, with which it
//! only starts over once it has been off. So if apps find no names, although the DNS servers of the
//! network have an answer, it is switched off and on.

use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};
use std::{env, thread};

use anyhow::{Context, Result};
use log::{debug, info, warn};
use socket2::{Domain, Socket, Type};

use crate::core::USER;
use crate::diag::{self, Connection};
use crate::firewall::PROTECTED;
use crate::names::{Kind, Source, ask, found};
use crate::route::EXPLICIT;
use crate::{android, state, sys};

const MODE: &str = "private_dns_mode";
const PROVIDER: &str = "private_dns_specifier";

/// For a mode with a provider that the user has chosen. Otherwise Android tries what the network has, and
/// does without if there is nothing.
const STRICT: &str = "hostname";
const OFF: &str = "off";

/// This file tells what the mode was while it is off for a moment, as the phone may stop right then.
const BEFORE: &str = "private_dns";

/// What the scripts have in common. For having Android look again at the network there is a program in our
/// app. Up to Android 9 a program compiles the package that it is from, unless somebody has done so. That
/// must not be root, or the result does what is forbidden to apps, and then ours crashes. Android 8 only
/// tells where our app is with `pm`.
const TOOLS: &str = "
mode() { cmd settings get global private_dns_mode; }
recheck() {
    app=$(pm path io.github.gnadgnaoh.xes2ray)
    [ \"$(getprop ro.build.version.sdk)\" -lt 29 ] && option=-Xnodex2oat
    CLASSPATH=${app#package:} app_process $option / io.github.gnadgnaoh.xes2ray.system.Recheck $1
}
";

const RECHECK: &str = "recheck";

/// Whatever happens to us, private DNS has to come back. So this does not depend on us, not even on
/// somebody who reads what it prints. If the user has changed something in between, that stays. Android
/// only finds out again where the provider is after it has looked at the network, also if it thinks that this
/// works. It takes the shortest time to do that while private DNS is off. That is also when it forgets about
/// a try that fails. One that still hangs would do so later, and then it would count more than the answer to
/// the next one.
const START_OVER: &str = "
trap '' PIPE
before=$(mode)
case $before in
    hostname | opportunistic) back=\"put global private_dns_mode $before\" ;;
    null) back='delete global private_dns_mode' ;;
    *) exit ;;
esac
\"$XES2RAYD\" remember $before
cmd settings put global private_dns_mode off || exit
recheck anyway
sleep 0.5
\"$XES2RAYD\" forget
tries=0
limit=${XES_PDNS_TRIES:-600}
until now=$(mode) && [ \"$now\" != off ]; do
    # The next daemon finds the file and goes on with this.
    [ $((tries += 1)) -gt \"$limit\" ] && exit
    cmd settings $back || sleep 1
done
rm \"$BEFORE\"
";

/// How long the scripts need between these two. Android may be busy.
const MOMENT: Duration = Duration::from_secs(5);

/// How long an answer may take. If one gets lost Android asks again after five seconds.
const PATIENCE: Duration = Duration::from_secs(8);

/// How long Android may need to start over. If it has only just begun to look at the network, it does not
/// let itself be disturbed.
const NEW_START: Duration = Duration::from_secs(20);

/// Time between two looks, and between two new starts, which disturb apps. It doubles each time.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const FIRST_BREAK: Duration = Duration::from_secs(10);
const LONGEST: Duration = Duration::from_secs(600);

/// Marker sent over the watch pipe when names work again through the proxy.
const CLEAR: &str = "OK";

/// The port of a provider.
const DNS_OVER_TLS: u16 = 853;

/// The users that own Android's sockets for that, depending on its version.
const RESOLVER: [u32; 2] = [0, 1051];

/// Something is different now.
enum News {
    Network,
    Plan,
}

/// Looks whether apps find names through the proxy, until they do. Then Android gets to know that the
/// network works.
pub struct Watch {
    news: Sender<News>,
    /// Leads to the thread that does this. It takes its time, as it may have to wait for answers.
    thread: UnixStream,
    /// The provider that does not answer although the proxy works.
    pub silent: Option<String>,
}

impl Watch {
    pub fn start() -> io::Result<Self> {
        let (thread, engine) = UnixStream::pair()?;
        thread.set_nonblocking(true)?;
        let (news, heard) = channel();
        thread::Builder::new().name("private-dns".into()).spawn(move || watch(&heard, engine))?;
        Ok(Self { news, thread, silent: None })
    }

    /// The phone is on another network. Returns false if nobody looks any more.
    pub fn follow(&self) -> bool {
        self.news.send(News::Network).is_ok()
    }

    /// The user has changed something. What did not work before may do so now. Returns false like above.
    pub fn hurry(&self) -> bool {
        self.news.send(News::Plan).is_ok()
    }

    /// The thread has said something. Returns false if it is done.
    pub fn hear(&mut self) -> bool {
        let mut lines = Vec::new();
        let goes_on = match sys::read_available(&self.thread, &mut lines) {
            Ok(count) => count > 0,
            // This was about the one before.
            Err(e) => e.kind() == io::ErrorKind::WouldBlock,
        };
        if let Some(provider) = String::from_utf8_lossy(&lines).lines().rfind(|line| !line.is_empty()) {
            self.silent = if provider == CLEAR { None } else { Some(provider.to_owned()) };
        }
        goes_on
    }
}

impl AsRawFd for Watch {
    fn as_raw_fd(&self) -> RawFd {
        self.thread.as_raw_fd()
    }
}

/// Whether Android asks the provider in it, or finds out whether that answers. What the core has is its own.
pub fn is_try(connection: &Connection) -> bool {
    connection.port == DNS_OVER_TLS && connection.uid != USER && !connection.source.is_loopback()
}

/// Ends all tries of Android. What this prints gets into the log.
pub fn forget() -> Result<()> {
    const OWN: u32 = EXPLICIT | PROTECTED;
    // With bpf2socks they lead to that, but they still have the mark of Android's own sockets.
    let is_own = |connection: &Connection| {
        RESOLVER.contains(&connection.uid) && connection.mark.is_some_and(|mark| mark & OWN == OWN)
    };
    let count = diag::close(|connection| is_try(connection) || is_own(connection))?;
    println!("{count} tries end");
    Ok(())
}

/// Keeps the mode from before it is off, also if the phone stops in the next moment.
pub fn remember(mode: Option<String>) -> Result<()> {
    let mut file = File::create(state::path(BEFORE))?;
    file.write_all(mode.context("which mode?")?.as_bytes())?;
    Ok(file.sync_all()?)
}

/// Switches private DNS on again if the phone has stopped while it was off.
pub fn put_back() {
    let file = state::path(BEFORE);
    let Ok(before) = fs::read_to_string(&file) else { return };
    let result = android::setting(MODE).and_then(|mode| {
        if mode != OFF {
            // It has come back in time, or the user has done something about it.
            return Ok(());
        }
        info!("private DNS is still off, and now it is {before} again");
        android::change_setting(MODE, &before).map(drop)
    });
    match result {
        Ok(()) => drop(fs::remove_file(file)),
        Err(e) => warn!("nobody knows whether private DNS is still off: {e:#}"),
    }
}

/// The proxy has gone before the provider has answered. Has Android start over without waiting for it.
pub fn start_over() {
    info!("Android starts over with private DNS, now without the proxy");
    let script = format!("([ \"$(mode)\" = {STRICT} ] || exit\n{START_OVER}) < /dev/null > /dev/null 2>&1 &");
    let _ = sys::run(&mut shell(&script), &[], Duration::from_secs(2));
}

fn run(script: &str) {
    let result = shell(script).output();
    debug!("{script}: {result:?}");
}

fn shell(script: &str) -> Command {
    let mut command = Command::new("sh");
    command.args(["-c", &format!("{TOOLS}{script}")]);
    command.env("XES2RAYD", env::current_exe().unwrap_or_default()).env("BEFORE", state::path(BEFORE));
    command
}

fn watch(news: &Receiver<News>, mut engine: UnixStream) {
    loop {
        look(news, &mut engine);
        // Something may have changed right at the end.
        if news.try_recv().is_err() {
            return;
        }
    }
}

fn look(news: &Receiver<News>, engine: &mut UnixStream) {
    let (mut pause, mut rest) = (FIRST_PAUSE, FIRST_BREAK);
    // Another network does not end the break.
    let mut next = Instant::now();
    loop {
        let (apps, network) = who_finds_names();
        info!("apps find names: {apps}, and without private DNS: {network}");
        if apps {
            let _ = engine.write_all(format!("{CLEAR}\n").as_bytes());
            if !network {
                run(RECHECK);
            }
            if comes_back() {
                continue;
            }
            return;
        }
        // Otherwise nothing gets through, and it is not about private DNS.
        if network && android::has_private_dns() {
            let provider = provider();
            if Instant::now() >= next && provider.as_deref().is_none_or(answers_us) {
                info!("private DNS starts over, with the provider {provider:?}");
                run(START_OVER);
                if apps_find_names() {
                    info!("apps find names now");
                    return;
                }
                next = Instant::now() + rest;
                rest = LONGEST.min(rest * 2);
            }
            if let Some(provider) = provider {
                warn!("the provider {provider} does not answer");
                // All at once, or the other side would hear a part of it.
                let _ = engine.write_all(format!("{provider}\n").as_bytes());
            }
        }
        match news.recv_timeout(pause) {
            Ok(News::Network) => pause = FIRST_PAUSE,
            Ok(News::Plan) => (pause, rest, next) = (FIRST_PAUSE, FIRST_BREAK, Instant::now()),
            Err(RecvTimeoutError::Timeout) => pause = LONGEST.min(pause * 2),
            // Nobody wants to know any more.
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Whether private DNS is only off for a moment. An earlier watch, or the end of the proxy, may be about to
/// switch it on again.
fn comes_back() -> bool {
    let is_off = || android::setting(MODE).is_ok_and(|mode| mode == OFF);
    is_off() && {
        thread::sleep(MOMENT);
        !is_off()
    }
}

/// Whether apps do, and whether they would without private DNS. The proxy works if they would, so then
/// Android looks at the network again. It may have been told that one has to log in there.
fn who_finds_names() -> (bool, bool) {
    let started = Instant::now();
    let (answers, heard) = channel();
    for source in [Source::Usual, Source::Network] {
        let answers = answers.clone();
        thread::spawn(move || answers.send((source, finds_names(source))));
    }
    drop(answers);
    let mut network = false;
    let mut end = Instant::now() + PATIENCE;
    while let Ok((source, found)) = heard.recv_timeout(end.saturating_duration_since(Instant::now())) {
        match source {
            _ if !found => {}
            Source::Usual => return (true, network),
            Source::Network => {
                thread::spawn(|| run(RECHECK));
                let head = started.elapsed().saturating_mul(3).clamp(Duration::from_secs(3), Duration::from_secs(8));
                (network, end) = (true, Instant::now() + head);
            }
        }
    }
    (false, network)
}

/// Whether apps do so soon.
fn apps_find_names() -> bool {
    let end = Instant::now() + NEW_START;
    while Instant::now() < end {
        let next = Instant::now() + Duration::from_secs(1);
        if finds_names(Source::Usual) {
            return true;
        }
        thread::sleep(next.saturating_duration_since(Instant::now()));
    }
    false
}

/// Asks for a name that nobody has asked for before, or Android would let one question wait for the other.
/// It uses such names for the same purpose, so every provider has an answer.
fn finds_names(source: Source) -> bool {
    let random = fs::read_to_string("/proc/sys/kernel/random/uuid").unwrap_or_default();
    let name = format!("{}-dnsotls-ds.metric.gstatic.com", random.get(..8).unwrap_or_default());
    ask(&name, Kind::V4, source).is_ok_and(|android| !found(&android, Instant::now() + PATIENCE).is_empty())
}

/// The one that the user has chosen for private DNS.
fn provider() -> Option<String> {
    let is_strict = android::setting(MODE).is_ok_and(|mode| mode == STRICT);
    is_strict.then(|| android::setting(PROVIDER).ok())?
}

/// Whether `provider` says anything if it is asked past Android, which does not tell how things are.
fn answers_us(provider: &str) -> bool {
    let address = [Kind::V4, Kind::V6].into_iter().find_map(|kind| {
        let android = ask(provider, kind, Source::Network).ok()?;
        found(&android, Instant::now() + PATIENCE).first().copied()
    });
    address.is_some_and(|address| greet(provider, address).is_ok_and(|count| count > 0))
}

/// Begins a conversation the way Android does it, and returns the length of the answer.
fn greet(provider: &str, address: IpAddr) -> io::Result<usize> {
    let address = SocketAddr::new(address, DNS_OVER_TLS);
    let mut socket = Socket::new(Domain::for_address(address), Type::STREAM, None)?;
    socket.set_mark(PROTECTED)?;
    socket.connect_timeout(&address.into(), PATIENCE)?;
    socket.write_all(&hello(provider))?;
    sys::read_until(&socket, &mut [0; 16], Instant::now() + PATIENCE)
}

/// The first message of TLS 1.2. A server that wants something else says so.
fn hello(name: &str) -> Vec<u8> {
    /// The usual ones with elliptic curves.
    const CIPHERS: [u8; 8] = [0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8];
    const CURVES: [u8; 4] = [0, 29, 0, 23];
    const SIGNATURES: [u8; 12] = [4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1];

    /// Puts the length before, which has `size` bytes.
    fn sized(size: usize, content: &[u8]) -> Vec<u8> {
        [&(content.len() as u32).to_be_bytes()[4 - size..], content].concat()
    }
    let extension = |kind: u8, content: &[u8]| [&[0, kind][..], &sized(2, &sized(2, content))].concat();
    let extensions = [
        extension(0, &[&[0][..], &sized(2, name.as_bytes())].concat()),
        extension(10, &CURVES),
        extension(13, &SIGNATURES),
    ];
    let random = [7; 32];
    let hello =
        [&[3, 3][..], &random, &[0], &sized(2, &CIPHERS), &sized(1, &[0]), &sized(2, &extensions.concat())].concat();
    [&[22, 3, 1][..], &sized(2, &[&[1][..], &sized(3, &hello)].concat())].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn run_start_over(fail_count: u32, limit: u32) -> (String, bool) {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let dir = env::temp_dir().join(format!("xes_pdns_test_{}_{}", std::process::id(), nonce));
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let mode_file = dir.join("mode");
        let count_file = dir.join("count");
        let before_file = dir.join("private_dns");
        fs::write(&mode_file, "hostname").unwrap();
        fs::write(&count_file, "0").unwrap();
        fs::write(&before_file, "hostname").unwrap();

        let make_exec = |path: &std::path::Path, body: &str| {
            fs::write(path, body).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        };

        let cmd_script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = settings ] && [ \"$2\" = get ]; then cat \"{mode}\"; exit 0; fi\n\
             if [ \"$1\" = settings ] && [ \"$2\" = put ] && [ \"$5\" = off ]; then\n\
                 printf off > \"{mode}\"; exit 0\n\
             fi\n\
             n=$(cat \"{count}\"); n=$((n + 1)); printf \"%s\" \"$n\" > \"{count}\"\n\
             if [ \"$n\" -le {fail_count} ]; then exit 1; fi\n\
             printf \"%s\" \"$5\" > \"{mode}\"\n",
            mode = mode_file.display(),
            count = count_file.display(),
        );
        make_exec(&bin.join("cmd"), &cmd_script);
        make_exec(&bin.join("pm"), "#!/bin/sh\necho package:/app.apk\n");
        make_exec(&bin.join("getprop"), "#!/bin/sh\necho 34\n");
        make_exec(&bin.join("app_process"), "#!/bin/sh\nexit 0\n");
        make_exec(&bin.join("sleep"), "#!/bin/sh\nexit 0\n");
        let xes_stub = bin.join("xes2rayd");
        make_exec(&xes_stub, "#!/bin/sh\nexit 0\n");

        let script = format!("{TOOLS}\n{START_OVER}");
        let path = format!("{}:{}", bin.display(), env::var("PATH").unwrap_or_default());
        let status = Command::new("sh")
            .args(["-c", &script])
            .env("PATH", path)
            .env("XES2RAYD", &xes_stub)
            .env("BEFORE", &before_file)
            .env("XES_PDNS_TRIES", limit.to_string())
            .status()
            .unwrap();
        assert!(status.success());

        let final_mode = fs::read_to_string(&mode_file).unwrap();
        let before_exists = before_file.exists();
        let _ = fs::remove_dir_all(&dir);
        (final_mode, before_exists)
    }

    #[test]
    fn start_over_restores_private_dns_after_transient_failures() {
        let (mode, before_exists) = run_start_over(20, 30);
        assert_eq!(mode, "hostname");
        assert!(!before_exists);
    }

    #[test]
    fn start_over_keeps_marker_when_android_stays_unresponsive() {
        let (mode, before_exists) = run_start_over(100, 3);
        assert_eq!(mode, "off");
        assert!(before_exists);
    }
}
