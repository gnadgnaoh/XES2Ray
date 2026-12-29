//! Programs and tables inside of the kernel, by way of the `bpf` system call.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

use crate::sys;

const BPF_MAP_LOOKUP_ELEM: libc::c_int = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_int = 2;
const BPF_MAP_DELETE_ELEM: libc::c_int = 3;
const BPF_PROG_LOAD: libc::c_int = 5;
const BPF_OBJ_GET: libc::c_int = 7;

/// Only change what is there.
const BPF_EXIST: u64 = 2;

/// What the kernel asks a program when there is a packet.
pub enum Question {
    /// Which of the sockets at a port gets it.
    Socket = 1,
    /// What to do with it at an interface.
    Traffic = 3,
}

/// Each command reads the members of `union bpf_attr` that belong to it.
fn call<T>(command: libc::c_int, attributes: &T) -> libc::c_int {
    unsafe { libc::syscall(libc::SYS_bpf, command, attributes, size_of::<T>()) as libc::c_int }
}

/// Loads a program that always gives the same answer.
pub fn always(question: Question, answer: u32) -> io::Result<OwnedFd> {
    #[repr(C)]
    struct Attributes {
        kind: u32,
        count: u32,
        instructions: u64,
        license: u64,
        log: [u64; 2],
        version: u64,
    }
    // Before Linux 5.11 all that root has loaded counts together, and Android alone needs more than
    // the usual limit.
    let unlimited = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &unlimited) };

    // r0 = answer; exit
    let instructions = [u64::from(answer) << 32 | 0xb7, 0x95];
    let attributes = Attributes {
        kind: question as u32,
        count: instructions.len() as u32,
        instructions: instructions.as_ptr() as u64,
        license: c"GPL".as_ptr() as u64,
        log: [0; 2],
        version: 0,
    };
    sys::owned(call(BPF_PROG_LOAD, &attributes))
}

/// Opens a program or a table that has a name in the file system.
pub fn open(path: &Path) -> io::Result<OwnedFd> {
    #[repr(C)]
    struct Attributes {
        path: u64,
        unused: u64,
    }
    let path = CString::new(path.as_os_str().as_encoded_bytes())?;
    sys::owned(call(BPF_OBJ_GET, &Attributes { path: path.as_ptr() as u64, unused: 0 }))
}

#[repr(C)]
struct Element {
    table: u64,
    key: u64,
    value: u64,
    flags: u64,
}

/// Copies what the table has for `key`. Without anything there `value` stays as it is.
pub fn look(table: &OwnedFd, key: &[u8], value: &mut [u8]) -> io::Result<()> {
    // The kernel does not ask how much room there is.
    let sizes = sizes(table)?;
    if sizes != [key.len(), value.len()] {
        return Err(io::Error::other(format!("its keys and values have other sizes: {sizes:?}")));
    }
    let element = Element { table: file(table), key: key.as_ptr() as u64, value: value.as_mut_ptr() as u64, flags: 0 };
    match sys::check(call(BPF_MAP_LOOKUP_ELEM, &element)) {
        Err(e) if e.raw_os_error() != Some(libc::ENOENT) => Err(e),
        _ => Ok(()),
    }
}

/// How long the keys of a table are, and its values. Older kernels only tell it this way.
fn sizes(table: &OwnedFd) -> io::Result<[usize; 2]> {
    let text = fs::read_to_string(format!("/proc/self/fdinfo/{}", table.as_raw_fd()))?;
    let find = |name| text.lines().find_map(|line| line.strip_prefix(name)?.trim().parse().ok());
    Ok(["key_size:", "value_size:"].map(|name| find(name).unwrap_or_default()))
}

pub fn insert(table: &OwnedFd, key: &[u8], value: &[u8]) -> io::Result<()> {
    let element = Element { table: file(table), key: key.as_ptr() as u64, value: value.as_ptr() as u64, flags: 0 };
    sys::check(call(BPF_MAP_UPDATE_ELEM, &element)).map(drop)
}

/// Changes the value of a key that is there. It never adds one.
pub fn replace(table: &OwnedFd, key: &[u8], value: &[u8]) -> io::Result<()> {
    let flags = BPF_EXIST;
    let element = Element { table: file(table), key: key.as_ptr() as u64, value: value.as_ptr() as u64, flags };
    sys::check(call(BPF_MAP_UPDATE_ELEM, &element)).map(drop)
}

/// Does nothing if `key` is not there.
pub fn remove(table: &OwnedFd, key: &[u8]) -> io::Result<()> {
    let element = Element { table: file(table), key: key.as_ptr() as u64, value: 0, flags: 0 };
    match sys::check(call(BPF_MAP_DELETE_ELEM, &element)) {
        Err(e) if e.raw_os_error() != Some(libc::ENOENT) => Err(e),
        _ => Ok(()),
    }
}

/// The kernel only looks at the first half of this member. All phones are little-endian.
fn file(table: &OwnedFd) -> u64 {
    table.as_raw_fd() as u64
}
