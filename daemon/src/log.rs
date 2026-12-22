//! The last things Xray and the daemon had to say. Kept in memory only.

use std::fmt::Display;
use std::time::{SystemTime, UNIX_EPOCH};

const LIMIT: usize = 256 * 1024;

#[derive(Default)]
pub struct Log {
    text: String,
    /// Where the part starts that nobody has asked for yet.
    new: usize,
    /// The start of a line whose end has not arrived.
    partial: Vec<u8>,
}

impl Log {
    pub fn add(&mut self, printed: &[u8]) {
        self.partial.extend_from_slice(printed);
        let Some(end) = self.partial.iter().rposition(|&byte| byte == b'\n') else { return };
        let lines: Vec<u8> = self.partial.drain(..=end).collect();
        self.text += &String::from_utf8_lossy(&lines);
        if self.text.len() > 2 * LIMIT {
            let surplus = self.text.len() - LIMIT;
            let cut = self.text.as_bytes()[surplus..]
                .iter()
                .position(|&byte| byte == b'\n')
                .map_or(self.text.len(), |at| surplus + at + 1);
            self.text.drain(..cut);
            self.new = self.new.saturating_sub(cut);
        }
    }

    /// Adds a line of our own, in the format of Xray, which uses UTC on Android.
    pub fn say(&mut self, level: &str, message: impl Display) {
        self.add(format!("{} [{level}] daemon: {message}\n", now()).as_bytes());
    }

    pub fn all(&self) -> &str {
        &self.text
    }

    /// What was added since the last call.
    pub fn news(&mut self) -> &str {
        let from = std::mem::replace(&mut self.new, self.text.len());
        &self.text[from..]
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
        let mut log = Log::default();
        log.add("đầu".as_bytes().split_at(1).0);
        assert_eq!(log.all(), "");
        log.add("đầu".as_bytes().split_at(1).1);
        log.add(b" 1\nhalf");
        assert_eq!(log.news(), "đầu 1\n");
        assert_eq!(log.news(), "");
        log.add(b" 2\n");
        assert_eq!(log.news(), "half 2\n");
        assert_eq!(log.all(), "đầu 1\nhalf 2\n");
    }

    #[test]
    fn old_lines_make_room() {
        let mut log = Log::default();
        log.add(b"first\n");
        for _ in 0..3 * LIMIT / 10 {
            log.add(b"123456789\n");
        }
        assert!(log.all().len() <= 2 * LIMIT && log.all().starts_with("123456789\n"));
        assert_eq!(log.news().len(), log.all().len());
    }
}
