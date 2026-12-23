//! Everything that happens, for whoever has to find a mistake: what Xray and bpf2socks print, and what
//! the daemon does. The last part of it is kept in memory. With the highest level of detail there are
//! files, too, which outlive the daemon.

use std::fmt::Display;
use std::fs::{self, File};
use std::io::Write;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use log::{Level, LevelFilter, Log, Metadata, Record};

/// How much there is in memory.
const LIMIT: usize = 256 * 1024;

/// In the directory where the daemon works. When the first file is full it takes the place of the second.
const FILES: [&str; 2] = ["log.txt", "log.old.txt"];
const FILE_LIMIT: usize = 4 << 20;

static JOURNAL: Journal = Journal(Mutex::new(Pages::new()));

/// Takes what the macros `error!` to `debug!` get.
struct Journal(Mutex<Pages>);

struct Pages {
    text: String,
    /// Where the part starts that nobody has asked for yet.
    new: usize,
    /// The start of a line whose end has not been printed.
    partial: Vec<u8>,
    /// The first of the files, and how much there is in it.
    file: Option<(File, usize)>,
}

/// Starts to write down everything. The end of the daemon should it make a mistake is a part of it.
pub fn open() {
    if log::set_logger(&JOURNAL).is_ok() {
        log::set_max_level(LevelFilter::Debug);
        std::panic::set_hook(Box::new(|mistake| {
            // It may have been made in here.
            if let Ok(mut pages) = JOURNAL.0.try_lock() {
                pages.write(&line("Error", "panic", mistake));
            }
        }));
    }
}

/// Only keeps what is at least as important as `level`, which is one of those in Xray's config.
pub fn limit(level: &str) {
    let level = match level {
        "debug" => LevelFilter::Debug,
        "info" => LevelFilter::Info,
        "error" => LevelFilter::Error,
        "none" => LevelFilter::Off,
        _ => LevelFilter::Warn,
    };
    log::set_max_level(level);
    pages().use_files(level == LevelFilter::Debug);
}

/// Adds what a program has printed.
pub fn add(printed: &[u8]) {
    pages().add(printed);
}

pub fn all() -> String {
    pages().text.clone()
}

/// What was added since the last call.
pub fn news() -> String {
    pages().news().to_owned()
}

fn pages() -> MutexGuard<'static, Pages> {
    JOURNAL.0.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Log for Journal {
    fn enabled(&self, _: &Metadata) -> bool {
        true
    }

    /// In the format of Xray, which uses UTC on Android.
    fn log(&self, record: &Record) {
        let level = match record.level() {
            Level::Error => "Error",
            Level::Warn => "Warning",
            Level::Info => "Info",
            Level::Debug | Level::Trace => "Debug",
        };
        let line = line(level, record.target().rsplit("::").next().unwrap_or_default(), record.args());
        pages().write(&line);
    }

    fn flush(&self) {}
}

/// More lines than one still belong together.
fn line(level: &str, part: &str, message: impl Display) -> String {
    let message = message.to_string();
    format!("{} [{level}] daemon/{part}: {}\n", now(), message.trim_end().replace('\n', "\n    "))
}

impl Pages {
    const fn new() -> Self {
        Self { text: String::new(), new: 0, partial: Vec::new(), file: None }
    }

    fn add(&mut self, printed: &[u8]) {
        self.partial.extend_from_slice(printed);
        let Some(end) = self.partial.iter().rposition(|&byte| byte == b'\n') else { return };
        let lines: Vec<u8> = self.partial.drain(..=end).collect();
        self.write(&String::from_utf8_lossy(&lines));
    }

    fn write(&mut self, lines: &str) {
        self.text += lines;
        if self.text.len() > 2 * LIMIT {
            let surplus = self.text.len() - LIMIT;
            let cut = self.text.as_bytes()[surplus..]
                .iter()
                .position(|&byte| byte == b'\n')
                .map_or(self.text.len(), |at| surplus + at + 1);
            self.text.drain(..cut);
            self.new = self.new.saturating_sub(cut);
        }
        if let Some((file, size)) = &mut self.file {
            let _ = file.write_all(lines.as_bytes());
            *size += lines.len();
            if *size > FILE_LIMIT {
                let _ = fs::rename(FILES[0], FILES[1]);
                self.file = File::create(FILES[0]).ok().map(|file| (file, 0));
            }
        }
    }

    fn news(&mut self) -> &str {
        let from = std::mem::replace(&mut self.new, self.text.len());
        &self.text[from..]
    }

    /// Goes on where an earlier daemon stopped, or removes what is there.
    fn use_files(&mut self, wanted: bool) {
        if !wanted {
            self.file = None;
            for file in FILES {
                let _ = fs::remove_file(file);
            }
        } else if self.file.is_none()
            && let Ok(mut file) = File::options().create(true).append(true).open(FILES[0])
        {
            let _ = file.write_all(self.text.as_bytes());
            let size = file.metadata().map_or(0, |data| data.len() as usize);
            self.file = Some((file, size));
        }
    }
}

fn now() -> String {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut time: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::gmtime_r(&(since.as_secs() as libc::time_t), &mut time) };
    let (year, month) = (time.tm_year + 1900, time.tm_mon + 1);
    let (day, hour, minute, second) = (time.tm_mday, time.tm_hour, time.tm_min, time.tm_sec);
    format!("{year}/{month:02}/{day:02} {hour:02}:{minute:02}:{second:02}.{:06}", since.subsec_micros())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_kept_whole() {
        let mut pages = Pages::new();
        pages.add("đầu".as_bytes().split_at(1).0);
        assert_eq!(pages.text, "");
        pages.write("in between\n");
        pages.add("đầu".as_bytes().split_at(1).1);
        pages.add(b" 1\nhalf");
        assert_eq!(pages.news(), "in between\nđầu 1\n");
        assert_eq!(pages.news(), "");
        pages.add(b" 2\n");
        assert_eq!(pages.news(), "half 2\n");
        assert_eq!(pages.text, "in between\nđầu 1\nhalf 2\n");
    }

    #[test]
    fn old_lines_make_room() {
        let mut pages = Pages::new();
        pages.add(b"first\n");
        for _ in 0..3 * LIMIT / 10 {
            pages.add(b"123456789\n");
        }
        assert!(pages.text.len() <= 2 * LIMIT && pages.text.starts_with("123456789\n"));
        assert_eq!(pages.news().len(), pages.text.len());
    }
}
