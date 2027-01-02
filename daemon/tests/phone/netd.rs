//! How Android finds names, with private DNS and the settings for it.
//!
//! The real one asks the provider only after it has once answered. If it has not, there is a long wait
//! before the next try, which never ends here. It only starts over if private DNS was off, and if it has
//! looked at the network again in the meantime.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use std::{fs, thread};

use socket2::{Socket, Type};

use crate::app::{ADDRESS, App, describe_address, question_about};
use crate::daemon::processes;
use crate::other;
use crate::world::{SERVER_NAME, current_network, find, name_of, run};
use crate::{DIRECT, EXPLICIT, HOST, LATER, MOBILE, PROTECTED, WIFI};

/// Programs that only Android has.
pub const PROGRAMS: &str = "/data/bin";

/// Where the settings of the phone are.
const SETTINGS: &str = "/data/settings";

/// Reads and writes them for whoever has the rights of root.
const CMD: &str = "#!/bin/sh
file=/data/settings/$4
case \"$1 $2 $3\" in
    'settings get global') cat $file 2> /dev/null || echo null ;;
    'settings put global') echo $5 > $file.new && mv $file.new $file ;;
    'settings delete global') rm -f $file ;;
    'activity broadcast -a') case \"$*\" in *MCS_HEARTBEAT*) echo >> /data/sim/beats ;; esac ;;
    *) exit 1 ;;
esac
";

/// Knows where our app is.
const PM: &str = "#!/bin/sh
[ \"$*\" = 'path io.github.gnadgnaoh.xes2ray' ] && echo package:/data/app/base.apk
";

/// The last version in which programs compile the package that they are from, if they may.
const GETPROP: &str = "#!/bin/sh
case \"$*\" in
    ro.build.version.sdk) echo 28 ;;
    gsm.sim.operator.numeric) [ -e /data/sim/unready ] && echo , || echo 45202,45204 ;;
esac
";

/// Only one of the two SIM cards is for data, and at first it is not the one in the first slot. The mobile network may
/// get another number.
const DUMPSYS: &str = "#!/bin/sh
if [ \"$*\" = '-t 4 activity broadcasts' ]; then
    echo '        com.google.android.intent.action.MCS_HEARTBEAT:'
    echo '          BroadcastFilter{1a 10212/u0 ReceiverList{82 5350 com.google.android.gms/10212/u0 remote:2f}}'
    exit
fi
while [ -e /data/sim/hangs ]; do sleep 0.05; done
[ -e /data/sim/unready ] && echo \"Can't find service: connectivity\" >&2 && exit 20
echo '  NetworkRequest [ LISTEN id=3, [ Capabilities: INTERNET Specifier: <TelephonyNetworkSpecifier [mSubId = 1]>] ]'
for number in MOBILE LATER; do
    echo \"  NetworkAgentInfo{network{$number}  ni{MOBILE[LTE]}  nc{[ Transports: CELLULAR Specifier: <TelephonyNetworkSpecifier [mSubId = $(cat /data/sim/card)]> ]}}\"
done
echo '  NetworkAgentInfo{network{WIFI}  ni{ETHERNET}  nc{[ Transports: ETHERNET Capabilities: INTERNET ]}}'
";

/// Knows where the SIM cards are.
const CONTENT: &str = "#!/bin/sh
[ -e /data/sim/unready ] && echo 'No result found.' && exit
echo 'Row: 0 _id=1, sim_id=0'
echo 'Row: 1 _id=3, sim_id=-1'
echo 'Row: 2 _id=7, sim_id=1'
";

/// Android's number for the SIM card in the first slot, which is of another carrier, and for the other one.
pub const FIRST_CARD: u32 = 1;
pub const SECOND_CARD: u32 = 7;

/// The user chooses this one for mobile data.
pub fn use_card(card: u32) {
    fs::write("/data/sim/card", card.to_string()).unwrap();
}

/// Android tells nothing about networks for as long as it hangs.
pub fn hangs(hangs: bool) {
    let file = "/data/sim/hangs";
    if hangs { fs::write(file, "").unwrap() } else { fs::remove_file(file).unwrap() }
}

/// Whether Android has started so far that it knows its SIM cards.
pub fn knows_cards(ready: bool) {
    let file = "/data/sim/unready";
    if ready { fs::remove_file(file).unwrap() } else { fs::write(file, "").unwrap() }
}

/// The program in our app claims that the network works, and maybe also the opposite. Then it crashes, about
/// which the shell complains.
const APP_PROCESS: &str = "#!/bin/sh
program='-Xnodex2oat / io.github.gnadgnaoh.xes2ray.system.Recheck'
case \"$CLASSPATH $*\" in
    \"/data/app/base.apk $program\" | \"/data/app/base.apk $program anyway\")
        echo $4 > /data/claim.new && mv /data/claim.new /data/claim ;;
esac
sleep 0.2
kill -ABRT $$
";

const CLAIM: &str = "/data/claim";

const MODE: &str = "private_dns_mode";
const PROVIDER: &str = "private_dns_specifier";
const STRICT: &str = "hostname";

/// Providers for private DNS on the internet. The second one never says anything.
pub const FRIENDLY: &str = "dns.example.org";
pub const SILENT: &str = "silent.example.org";

pub const DNS_OVER_TLS: u16 = 853;

/// Added to the number of a network it leads past private DNS.
const PAST_PRIVATE_DNS: u32 = 1 << 31;

/// Android waits longer, but that is all the same here.
const PATIENCE: Duration = Duration::from_secs(1);

/// Whether the provider has answered, if there is one.
static VALIDATED: Mutex<Option<bool>> = Mutex::new(None);

/// The one that did not answer, until the network gets another look.
static GIVEN_UP: Mutex<Option<String>> = Mutex::new(None);

/// How often it was asked whether it is there.
static TRIES: AtomicUsize = AtomicUsize::new(0);

pub fn tries() -> usize {
    TRIES.load(Ordering::Relaxed)
}

/// Whether Android thinks that the network works.
static WORKS: AtomicBool = AtomicBool::new(true);

pub fn works() -> bool {
    WORKS.load(Ordering::Relaxed)
}

/// Android has looked at the network while the proxy was not there.
pub fn doubts() {
    WORKS.store(false, Ordering::Relaxed);
}

/// The provider was away for a while. Android has found that out, but not that it is back. It still thinks that
/// the network works.
pub fn loses_provider() {
    *GIVEN_UP.lock().unwrap() = setting(PROVIDER);
    *VALIDATED.lock().unwrap() = Some(false);
}

pub fn setting(name: &str) -> Option<String> {
    Some(fs::read_to_string(format!("{SETTINGS}/{name}")).ok()?.trim().to_owned())
}

/// Where the daemon keeps what private DNS was while it is off.
const KEPT: &str = "/data/adb/xes2ray/private_dns";

pub fn is_kept() -> bool {
    fs::exists(KEPT).unwrap()
}

/// The phone has stopped while the daemon had private DNS off, although the user wants the automatic mode.
pub fn stops_without() {
    fs::write(KEPT, "null").unwrap();
    fs::write(format!("{SETTINGS}/{MODE}"), "off").unwrap();
}

/// Whether nobody has chosen any mode, so that it is the automatic one.
pub fn is_automatic() -> bool {
    setting(MODE).is_none()
}

/// Whether private DNS is the way the user wants it.
pub fn is_strict() -> bool {
    setting(MODE).as_deref() == Some(STRICT)
}

/// The user has chosen this provider, or the automatic mode. Returns once Android knows whether there is
/// an answer.
pub fn use_provider(provider: Option<&str>) {
    // The daemon may have begun to switch private DNS off and on.
    while !processes(MODE).is_empty() {
        thread::sleep(Duration::from_millis(5));
    }
    let put = |name: &str, value: &str| fs::write(format!("{SETTINGS}/{name}"), value).unwrap();
    let _ = fs::remove_file(format!("{SETTINGS}/{MODE}"));
    let _ = fs::remove_file(format!("{SETTINGS}/{PROVIDER}"));
    while VALIDATED.lock().unwrap().is_some() {
        thread::sleep(Duration::from_millis(5));
    }
    if let Some(provider) = provider {
        put(PROVIDER, provider);
        put(MODE, STRICT);
        while VALIDATED.lock().unwrap().is_none() {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

/// How often Play services were asked to say something to their server.
pub fn beats() -> usize {
    fs::read_to_string("/data/sim/beats").unwrap_or_default().lines().count()
}

/// Starts what Android has for names.
pub fn serve() {
    for directory in [PROGRAMS, SETTINGS, "/data/sim", "/dev/socket"] {
        fs::create_dir_all(directory).unwrap();
    }
    use_card(SECOND_CARD);
    let mut dumpsys = DUMPSYS.to_owned();
    for (name, number) in [("MOBILE LATER", format!("{MOBILE} {LATER}")), ("{WIFI}", format!("{{{WIFI}}}"))] {
        dumpsys = dumpsys.replace(name, &number);
    }
    let programs = [("cmd", CMD), ("pm", PM), ("getprop", GETPROP), ("app_process", APP_PROCESS)];
    for (name, script) in programs.into_iter().chain([("dumpsys", &*dumpsys), ("content", CONTENT)]) {
        let program = format!("{PROGRAMS}/{name}");
        fs::write(&program, script).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    }
    // The daemon only looks whether there is one.
    if !fs::exists("/system/bin/cmd").unwrap() {
        fs::create_dir_all("/system/bin").unwrap();
        fs::write("/system/bin/cmd", "").unwrap();
    }
    run("mount -t tmpfs phone /dev/socket");
    let door = UnixListener::bind("/dev/socket/dnsproxyd").unwrap();
    thread::spawn(move || {
        for client in door.incoming().flatten() {
            thread::spawn(|| answer(client));
        }
    });
    thread::spawn(look_at_networks);
}

fn look_at_networks() {
    loop {
        // Android only looks again if somebody claims something else than it thinks.
        let claim = fs::read_to_string(CLAIM).inspect(|_| fs::remove_file(CLAIM).unwrap());
        if claim.is_ok_and(|claim| !works() || !claim.trim().is_empty()) {
            *GIVEN_UP.lock().unwrap() = None;
            WORKS.store(*VALIDATED.lock().unwrap() != Some(false), Ordering::Relaxed);
        }
        let provider = setting(PROVIDER).filter(|_| is_strict());
        let known = *VALIDATED.lock().unwrap();
        if provider.is_some() != known.is_some() {
            let answers = provider.map(|provider| {
                if GIVEN_UP.lock().unwrap().as_ref() == Some(&provider) {
                    return false;
                }
                TRIES.fetch_add(1, Ordering::Relaxed);
                let answers = call(&provider).is_ok();
                *GIVEN_UP.lock().unwrap() = (!answers).then_some(provider);
                answers
            });
            *VALIDATED.lock().unwrap() = answers;
            // Without a provider it takes another look to find out.
            WORKS.store(answers.unwrap_or_else(works), Ordering::Relaxed);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// Netd itself asks on behalf of apps. Its sockets belong to a network.
fn netd(network: u32) -> App {
    App { mark: EXPLICIT | PROTECTED | network, ..App::of(0) }
}

/// Whether answers about the name of the proxy server get lost. Then Android asks again after a while.
pub static LOSES_ANSWERS: AtomicBool = AtomicBool::new(false);

/// What an app hears from Android about a name: which way the question went, or the address.
pub fn finds(name: &str) -> String {
    let ask = || -> io::Result<String> {
        let mut android = UnixStream::connect("/dev/socket/dnsproxyd")?;
        android.write_all(format!("getaddrinfo {name} ^ 0 2 1 6 0\0").as_bytes())?;
        let mut answer = Vec::new();
        android.read_to_end(&mut answer)?;
        // After a few numbers and the port there is the address.
        Ok(answer.get(32..36).map_or("nothing".into(), |address| describe_address(address.try_into().unwrap())))
    };
    ask().unwrap()
}

/// Like the real one it wants to have the whole question at once.
fn answer(mut client: UnixStream) -> io::Result<()> {
    let mut question = [0; 512];
    let count = client.read(&mut question)?;
    let words = question[..count].strip_suffix(b"\0").and_then(|text| str::from_utf8(text).ok());
    let words: Vec<_> = words.unwrap_or_default().split(' ').collect();
    let ["getaddrinfo", name, "^", "0", family, "1", "6", network] = words[..] else {
        return client.write_all(b"501 Invalid arguments\0");
    };
    if LOSES_ANSWERS.load(Ordering::Relaxed) && name == SERVER_NAME {
        thread::sleep(Duration::from_secs(5));
    }
    let network: u32 = network.parse().unwrap();
    let past_private_dns = network & PAST_PRIVATE_DNS != 0;
    // Whoever does not name a network and may use a VPN gets the DNS server of that one.
    let in_vpn = network & !PAST_PRIVATE_DNS == 0 && other::is_there();
    let found = match family {
        "2" if in_vpn => netd(other::NETWORK)
            .asks_dns(&question_about(name, ADDRESS), HOST.parse().unwrap())
            .ok()
            .and_then(|answer| answer.last_chunk::<4>().map(|&address| address.into())),
        "2" => look_up(name, past_private_dns),
        _ => None,
    };
    let Some(address) = found else {
        // Nobody has this name, or nobody has answered. Some versions do not tell the difference.
        return client.write_all(&[&b"401\0\0\0\0\x04"[..], &7i32.to_ne_bytes()].concat());
    };
    let numbers = [1, 0, 2, 1, 6, 16].map(u32::to_be_bytes).concat();
    let place = [&2u16.to_ne_bytes()[..], &[0; 2], &address.octets(), &[0; 8]].concat();
    client.write_all(&[&b"222\0"[..], &numbers, &place, &[0; 8]].concat())
}

fn look_up(name: &str, past_private_dns: bool) -> Option<Ipv4Addr> {
    let question = question_about(name, ADDRESS);
    let (network, server) = current_network();
    let answer = if past_private_dns || !is_strict() {
        netd(network).asks_dns(&question, server).ok()?
    } else if *VALIDATED.lock().unwrap() == Some(true) {
        let mut provider = call(&setting(PROVIDER)?).ok()?;
        provider.write_all(&[&(question.len() as u16).to_be_bytes(), &question[..]].concat()).ok()?;
        let mut answer = vec![0; 512];
        let count = provider.read(&mut answer).ok()?;
        answer.truncate(count);
        answer
    } else {
        thread::sleep(PATIENCE);
        return None;
    };
    answer.last_chunk::<4>().map(|&address| address.into())
}

/// Opens a connection to the provider for private DNS.
fn call(provider: &str) -> io::Result<Socket> {
    let mut socket =
        netd(current_network().0).socket(SocketAddr::new(HOST.parse().unwrap(), DNS_OVER_TLS), Type::STREAM)?;
    socket.set_read_timeout(Some(PATIENCE))?;
    socket.write_all(&hello(provider))?;
    socket.read_exact(&mut [0])?;
    Ok(socket)
}

/// The first message of TLS, as far as the core looks at it. What follows is not encrypted here.
pub fn hello(name: &str) -> Vec<u8> {
    fn sized(size: usize, content: &[u8]) -> Vec<u8> {
        [&(content.len() as u32).to_be_bytes()[4 - size..], content].concat()
    }
    let names = sized(2, &[&[0][..], &sized(2, name.as_bytes())].concat());
    let extensions = sized(2, &[&[0, 0][..], &sized(2, &names)].concat());
    let hello = [&[3, 3][..], &[7; 32], &[0], &sized(2, &[0x13, 1]), &sized(1, &[0]), &extensions].concat();
    let handshake = [&[1][..], &sized(3, &hello)].concat();
    [&[22, 3, 1][..], &sized(2, &handshake)].concat()
}

/// The provider. Only the proxy server gets through to it.
pub fn answer_for_provider(mut client: TcpStream) -> io::Result<()> {
    let from = client.peer_addr()?.ip();
    let mut head = [0; 5];
    if client.read_exact(&mut head).is_err() {
        // It takes its time to say goodbye.
        thread::sleep(Duration::from_secs(10));
        return Ok(());
    }
    let mut hello = vec![0; u16::from_be_bytes([head[3], head[4]]).into()];
    client.read_exact(&mut hello)?;
    if name_of(from).trim() == DIRECT || hello.windows(SILENT.len()).any(|part| part == SILENT.as_bytes()) {
        // The other side gives up at some time.
        return client.read_exact(&mut [0]);
    }
    client.write_all(&[0])?;
    answer_questions(client)
}

/// Questions about names in a connection come with their length.
pub fn answer_questions(mut client: TcpStream) -> io::Result<()> {
    let from = client.peer_addr()?.ip();
    let mut length = [0; 2];
    loop {
        client.read_exact(&mut length)?;
        let mut question = vec![0; u16::from_be_bytes(length).into()];
        client.read_exact(&mut question)?;
        let answer = find(&question, from);
        client.write_all(&[&(answer.len() as u16).to_be_bytes(), &answer[..]].concat())?;
    }
}

/// The port at which the daemon answers the questions of the core about names.
pub fn hidden_port() -> Option<u16> {
    // The bytes of 127.86.0.1 are in the order of the computer.
    let place = format!("{:08X}:", u32::from_ne_bytes([127, 86, 0, 1]));
    // A socket may be missing in this list if others close while it is written.
    (0..20).find_map(|_| {
        thread::sleep(Duration::from_millis(10));
        let list = fs::read_to_string("/proc/net/udp").unwrap();
        let port = list.lines().find_map(|line| line.split_whitespace().nth(1)?.strip_prefix(&place))?;
        u16::from_str_radix(port, 16).ok()
    })
}
