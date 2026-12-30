//! Lines for the log of the app, in the form that it knows from Xray.

use std::cell::RefCell;
use std::fmt::Arguments;
use std::fs::File;
use std::io::Write as _;
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::os::unix::fs::FileTypeExt;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    None,
    Error,
    Warning,
    Info,
    Debug,
}

/// What waits for the daemon. If it does not read for a while, lines get lost, but nothing has to wait.
const ROOM: usize = 128 << 10;

static LEVEL: AtomicU8 = AtomicU8::new(Level::Warning as u8);
static ACCESS: AtomicBool = AtomicBool::new(false);

thread_local! {
    static WAITING: RefCell<(Vec<u8>, usize, usize)> = const { RefCell::new((Vec::new(), 0, 0)) };
}

/// Shows everything up to `level`, and with `access` a line for each connection.
pub fn set(level: Level, access: bool) {
    LEVEL.store(level as u8, Relaxed);
    ACCESS.store(access && level != Level::None, Relaxed);
}

pub fn shows(level: Level) -> bool {
    level as u8 <= LEVEL.load(Relaxed)
}

pub fn shows_access() -> bool {
    ACCESS.load(Relaxed)
}

/// Lines about connections have no level.
pub fn write(level: Option<Level>, text: Arguments) {
    WAITING.with(|all| {
        // Someone makes a mistake while writing a line.
        let Ok(mut all) = all.try_borrow_mut() else { return };
        let (waiting, done, lost) = &mut *all;
        if waiting.len() - *done > ROOM {
            *lost += 1;
            return;
        }
        if *lost > 0 {
            let _ = writeln!(waiting, "{} [Warning] {lost} lines were lost", Now);
            *lost = 0;
        }
        let _ = match level {
            Some(level) => writeln!(waiting, "{} [{level:?}] {text}", Now),
            None => writeln!(waiting, "{} {text}", Now),
        };
    });
}

/// Hands over what was written since the last time.
pub fn flush() {
    WAITING.with_borrow_mut(|(waiting, done, _)| {
        if *done >= waiting.len() {
            waiting.clear();
            *done = 0;
            return;
        }
        let rest = &waiting[*done..];
        let count = unsafe { libc::write(1, rest.as_ptr().cast(), rest.len()) };
        let interrupted = || std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted;
        match count {
            0.. if count as usize == rest.len() => {
                waiting.clear();
                *done = 0;
            }
            // The kernel may cut in the middle of a letter.
            0.. => *done += count as usize,
            _ if would_wait() || interrupted() => {}
            _ => {
                waiting.clear();
                *done = 0;
            }
        }
        if waiting.is_empty() && waiting.capacity() > ROOM / 8 {
            *waiting = Vec::new();
        }
    });
}

fn would_wait() -> bool {
    std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
}

/// Makes sure that nothing ever waits for the reader of the log.
pub fn prepare() {
    // It stays open after this.
    let out = ManuallyDrop::new(unsafe { File::from_raw_fd(1) });
    if out.metadata().is_ok_and(|about| about.file_type().is_fifo()) {
        unsafe { libc::fcntl(1, libc::F_SETFL, libc::fcntl(1, libc::F_GETFL) | libc::O_NONBLOCK) };
    }
}

struct Now;

impl std::fmt::Display for Now {
    fn fmt(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let (days, seconds) = (now.as_secs() / 86400, now.as_secs() % 86400);
        let (year, month, day) = date(days);
        let (hour, minute, second) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
        write!(out, "{year:04}/{month:02}/{day:02} {hour:02}:{minute:02}:{second:02}.{:06}", now.subsec_micros())
    }
}

/// The date `days` after the start of 1970, in years that begin in March so that leap days come last.
fn date(days: u64) -> (u64, u64, u64) {
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let month_of_year = if month < 10 { month + 3 } else { month - 9 };
    (era * 400 + year + u64::from(month >= 10), month_of_year, day - (153 * month + 2) / 5 + 1)
}

#[macro_export]
macro_rules! note {
    ($level:ident, $($part:tt)*) => {
        if $crate::log::shows($crate::log::Level::$level) {
            $crate::log::write(Some($crate::log::Level::$level), format_args!($($part)*));
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_have_dates() {
        assert_eq!(date(0), (1970, 1, 1));
        assert_eq!(date(11_016), (2000, 2, 29));
        assert_eq!(date(20_810), (2026, 12, 23));
    }
}
