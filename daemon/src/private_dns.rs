//! Helps Android over the time before the proxy.
//!
//! When the phone joins a network, Android looks whether there is a way to the internet, and whether the
//! provider for private DNS answers. If not, it takes longer and longer breaks between its tries, up to
//! an hour. Until then apps hear that there is no internet, and with private DNS they find no names at
//! all. That is how the phone is where nothing but the proxy gets through, and Android does not notice
//! when the proxy is there. So it has to look again. That is not enough for private DNS, with which it
//! only starts over once it has been off. So if apps find no names, although the DNS servers of the
//! network have an answer, it is switched off and on.

use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Socket, Type};

use crate::firewall::PROTECTED;
use crate::names::{Kind, Source, ask, found};
use crate::{android, sys};

const MODE: &str = "private_dns_mode";
const PROVIDER: &str = "private_dns_specifier";

/// For a mode with a provider that the user has chosen. Otherwise Android tries what the network has, and
/// does without if there is nothing.
const STRICT: &str = "hostname";
const OFF: &str = "off";

/// What the scripts have in common. For having Android look again at its networks there is a program in
/// our app.
const TOOLS: &str = "
mode() { cmd settings get global private_dns_mode; }
recheck() {
    app=$(cmd package path io.github.gnadgnaoh.xes2ray)
    CLASSPATH=${app#package:} app_process / io.github.gnadgnaoh.xes2ray.system.Recheck
}
";

const RECHECK: &str = "recheck";

/// Whatever happens to us, private DNS has to come back. So this does not depend on us. If the user has
/// changed something in between, that stays. Android only finds out again where the provider is after it
/// has looked at the network, and it takes the shortest time to do that while private DNS is off.
const START_OVER: &str = "
before=$(mode)
case $before in
    hostname | opportunistic) back=\"put global private_dns_mode $before\" ;;
    null) back='delete global private_dns_mode' ;;
    *) exit ;;
esac
cmd settings put global private_dns_mode off || exit
recheck
sleep 0.5
until now=$(mode) && [ \"$now\" != off ]; do cmd settings $back || sleep 1; done
";

/// How long the scripts need between these two. Android may be busy.
const MOMENT: Duration = Duration::from_secs(5);

/// How long an answer may take, and how much longer if the DNS servers of the network have one.
const PATIENCE: Duration = Duration::from_secs(5);
const HEAD_START: Duration = Duration::from_secs(2);

/// How long Android may need to start over. If it has only just begun to look at the network, it does not
/// let itself be disturbed.
const NEW_START: Duration = Duration::from_secs(20);

const FIRST_BREAK: Duration = Duration::from_secs(10);
const LONGEST_BREAK: Duration = Duration::from_secs(600);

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

    /// The phone is on another network.
    pub fn follow(&self) {
        let _ = self.news.send(News::Network);
    }

    /// The user has changed something. What did not work before may do so now.
    pub fn hurry(&self) {
        let _ = self.news.send(News::Plan);
    }

    /// The thread has said something. Returns false if it is done.
    pub fn hear(&mut self) -> bool {
        let mut lines = Vec::new();
        let goes_on = sys::read_available(&self.thread, &mut lines).is_ok_and(|count| count > 0);
        if let Some(provider) = String::from_utf8_lossy(&lines).lines().last() {
            self.silent = Some(provider.to_owned());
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
    let script = format!("{TOOLS}([ \"$(mode)\" = {STRICT} ] || exit\n{START_OVER}) < /dev/null > /dev/null 2>&1 &");
    let _ = sys::run(Command::new("sh").args(["-c", &script]), &[], Duration::from_secs(2));
}

fn run(script: &str) {
    let _ = Command::new("sh").args(["-c", &format!("{TOOLS}{script}")]).status();
}

fn watch(news: &Receiver<News>, mut engine: UnixStream) {
    // Starting over disturbs apps, so it has breaks of its own, which another network does not end.
    let (mut pause, mut long_pause) = (FIRST_BREAK, FIRST_BREAK);
    let mut next = Instant::now();
    loop {
        // They have names of their own, or Android would let one wait for the other.
        let [usual, network] = [Source::Usual, Source::Network].map(question);
        let answers = network.is_some_and(|android| has_found(&android, PATIENCE));
        if usual.is_some_and(|android| has_found(&android, HEAD_START)) {
            run(RECHECK);
            if comes_back() {
                continue;
            }
            return;
        }
        // Otherwise nothing gets through, and it is not about private DNS.
        if answers && android::has_private_dns() {
            let provider = provider();
            if Instant::now() >= next && provider.as_deref().is_none_or(answers_us) {
                run(START_OVER);
                if apps_find_names() {
                    return;
                }
                next = Instant::now() + long_pause;
                long_pause = LONGEST_BREAK.min(long_pause * 2);
            }
            if let Some(provider) = provider {
                let _ = writeln!(engine, "{provider}");
            }
        }
        match news.recv_timeout(pause) {
            Ok(News::Network) => pause = FIRST_BREAK,
            Ok(News::Plan) => (pause, long_pause, next) = (FIRST_BREAK, FIRST_BREAK, Instant::now()),
            Err(RecvTimeoutError::Timeout) => pause = LONGEST_BREAK.min(pause * 2),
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

/// Whether they do so soon.
fn apps_find_names() -> bool {
    let end = Instant::now() + NEW_START;
    while Instant::now() < end {
        let next = Instant::now() + Duration::from_secs(1);
        if question(Source::Usual).is_some_and(|android| has_found(&android, PATIENCE)) {
            return true;
        }
        thread::sleep(next.saturating_duration_since(Instant::now()));
    }
    false
}

/// Asks for a name that nobody has asked for before. Android uses such names for the same purpose, so
/// every provider has an answer.
fn question(source: Source) -> Option<UnixStream> {
    let random = fs::read_to_string("/proc/sys/kernel/random/uuid").ok()?;
    ask(&format!("{}-dnsotls-ds.metric.gstatic.com", random.get(..8)?), Kind::V4, source).ok()
}

fn has_found(android: &UnixStream, patience: Duration) -> bool {
    !found(android, Instant::now() + patience).is_empty()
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
    const DNS_OVER_TLS: u16 = 853;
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
