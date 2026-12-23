//! The app's side of the daemon.

use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::ops::{Deref, DerefMut};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::world::{NETWORKS, run};
use crate::{OURS, eventually, in_vpn, netd, vpn};

/// What the app has started, and the screens' way to talk with the daemon.
pub struct Daemon {
    pub process: Child,
    screens: Talk,
    /// The service that has started the daemon of a VPN.
    pub service: Option<Talk>,
}

/// A conversation.
pub struct Talk {
    input: Box<dyn Write>,
    messages: Receiver<Value>,
    status: Value,
    events: Vec<Value>,
    calls: u64,
}

/// The other side hears when we hang up, although someone still listens here.
struct Socket(UnixStream);

impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

impl Deref for Daemon {
    type Target = Talk;

    fn deref(&self) -> &Talk {
        &self.screens
    }
}

impl DerefMut for Daemon {
    fn deref_mut(&mut self) -> &mut Talk {
        &mut self.screens
    }
}

impl Daemon {
    pub fn connect() -> Self {
        let mut daemon = Self::connect_without_network();
        if in_vpn() {
            daemon.use_network("rmnet0");
        }
        daemon
    }

    /// With root `ctl` passes messages on. In a VPN there is a socket for the screens.
    pub fn connect_without_network() -> Self {
        let mut command = Command::new(program("xes2rayd", daemon()));
        program("xray", xray());
        program("xes2ray-core", ours());
        program("bpf2socks", bpf2socks());
        program("hev", hev());
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        command.env("PATH", format!("{}:{}", netd::PROGRAMS, std::env::var("PATH").unwrap()));
        if in_vpn() {
            command.arg("vpn").current_dir(vpn::HOME).uid(OURS).gid(OURS);
        } else {
            command.arg("ctl");
        }
        let mut process = command.spawn().unwrap();
        let first = Talk::over(process.stdin.take().unwrap(), process.stdout.take().unwrap());
        if !in_vpn() {
            return Self { process, screens: first, service: None };
        }
        let socket = UnixStream::connect(Path::new(vpn::HOME).join("ctl.sock")).unwrap();
        let screens = Talk::over(Socket(socket.try_clone().unwrap()), socket);
        Self { process, screens, service: Some(first) }
    }

    /// Without root the daemon only knows from the app which network there is.
    pub fn use_network(&mut self, name: &str) {
        self.hears_from_android(name, &[], None);
    }

    /// The same with what matters for private DNS: the DNS servers of the network, and the provider if it
    /// does not answer in the VPN.
    pub fn hears_from_android(&mut self, name: &str, dns: &[&str], silent: Option<&str>) {
        let (_, id, ..) = NETWORKS.iter().find(|network| network.0 == name).unwrap();
        let kind = if name == "rmnet0" { "mobile" } else { "wifi" };
        let network = json!({ "interface": name, "kind": kind, "id": id, "dns": dns, "silent": silent });
        self.service.as_mut().unwrap().call("network", network).unwrap();
    }

    /// The user leaves the app.
    pub fn close_screens(&mut self) {
        self.screens.input = Box::new(io::sink());
        let _ = self.service.is_none().then(|| self.process.kill());
    }
}

impl Talk {
    fn over(input: impl Write + 'static, mut output: impl Read + Send + 'static) -> Self {
        let (sender, messages) = mpsc::channel();
        thread::spawn(move || {
            let mut length = [0; 4];
            while output.read_exact(&mut length).is_ok() {
                let mut message = vec![0; u32::from_be_bytes(length) as usize];
                output.read_exact(&mut message).unwrap();
                if sender.send(serde_json::from_slice(&message).unwrap()).is_err() {
                    return;
                }
            }
        });
        let input = Box::new(input);
        let mut talk = Self { input, messages, status: Value::Null, events: Vec::new(), calls: 0 };
        while talk.status.is_null() {
            talk.hear(Duration::from_secs(20)).expect("no word from the daemon");
        }
        talk
    }

    pub fn hear(&mut self, limit: Duration) -> Option<Value> {
        let message = self.messages.recv_timeout(limit).ok()?;
        if message["event"] == "status" {
            self.status = message["data"].clone();
        } else if !message["event"].is_null() {
            self.events.push(message.clone());
        }
        Some(message)
    }

    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.calls += 1;
        let call = json!({ "id": self.calls, "method": method, "params": params });
        self.input.write_all(&frame(&call)).unwrap();
        loop {
            let mut message = self.hear(Duration::from_secs(60)).ok_or("no answer")?;
            if message["id"] == self.calls {
                return match message["error"].as_str() {
                    Some(error) => Err(error.into()),
                    None => Ok(message["result"].take()),
                };
            }
        }
    }

    pub fn start(&mut self, plan: Value) -> Result<Value, String> {
        self.call("start", plan)
    }

    /// It does one thing after the other. So with an answer to this it has told what came of the last one.
    pub fn status(&mut self) -> Value {
        let _ = self.call("traffic", Value::Null);
        while self.hear(Duration::from_millis(20)).is_some() {}
        self.status.clone()
    }

    /// How often `text` has been in the log since we follow it.
    pub fn hears(&mut self, text: &str) -> usize {
        while self.hear(Duration::from_millis(20)).is_some() {}
        self.events.iter().filter(|event| event["data"].as_str().is_some_and(|data| data.contains(text))).count()
    }

    /// Returns the status once `holds` is true.
    pub fn wait_for(&mut self, mut holds: impl FnMut(&mut Self) -> bool) -> Value {
        eventually(|| holds(self));
        self.catch_up();
        self.status()
    }

    /// It looks around once nothing has happened for a while, and does one thing after the other. So
    /// with an answer to this it is done with everything before.
    pub fn catch_up(&mut self) {
        std::thread::sleep(Duration::from_millis(120));
        let _ = self.call("traffic", Value::Null);
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Makes the program at `path` one of the app, where also those can use it who cannot see the original.
fn program(name: &str, path: PathBuf) -> PathBuf {
    let program = Path::new("/data/app/lib").join(format!("lib{name}.so"));
    if !program.exists() {
        fs::create_dir_all(program.parent().unwrap()).unwrap();
        fs::write(&program, []).unwrap();
        run(&format!("mount --bind {} {}", path.canonicalize().unwrap().display(), program.display()));
    }
    program
}

pub fn daemon() -> PathBuf {
    std::env::var_os("XES2RAYD").map_or_else(|| env!("CARGO_BIN_EXE_xes2rayd").into(), PathBuf::from)
}

pub fn xray() -> PathBuf {
    std::env::var_os("XRAY")
        .map_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/../xray/out/host/xray").into(), PathBuf::from)
}

pub fn ours() -> PathBuf {
    std::env::var_os("XES2RAY_CORE").map_or_else(
        || concat!(env!("CARGO_MANIFEST_DIR"), "/../xes2ray-core/out/host/xes2ray-core").into(),
        PathBuf::from,
    )
}

pub fn bpf2socks() -> PathBuf {
    std::env::var_os("BPF2SOCKS")
        .map_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/../bpf2socks/out/host/bpf2socks").into(), PathBuf::from)
}

pub fn hev() -> PathBuf {
    std::env::var_os("HEV")
        .map_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/../hev/out/host/hev").into(), PathBuf::from)
}

pub fn frame(message: &Value) -> Vec<u8> {
    let text = message.to_string();
    [&(text.len() as u32).to_be_bytes(), text.as_bytes()].concat()
}

/// Processes with `name` in their command line, but not those of the "internet".
pub fn processes(name: &str) -> Vec<u32> {
    let real_xray = xray().canonicalize().unwrap();
    let mut found: Vec<u32> = fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| entry.unwrap().file_name().to_str()?.parse().ok())
        .filter(|process: &u32| {
            let exe = fs::read_link(format!("/proc/{process}/exe")).unwrap_or_default();
            let line = fs::read(format!("/proc/{process}/cmdline")).unwrap_or_default();
            let line = String::from_utf8_lossy(&line).replace('\0', " ");
            // Xray calls itself just that, and the daemon runs through a link.
            let program = if exe == real_xray { "libxray.so".as_ref() } else { exe.file_name().unwrap_or_default() };
            let arguments = line.split_once(' ').map_or("", |(_, rest)| rest);
            let called = format!("{} {arguments}", program.to_string_lossy());
            called.contains(name) && !line.starts_with(xray().to_str().unwrap())
        })
        .collect();
    found.sort_unstable();
    found
}
