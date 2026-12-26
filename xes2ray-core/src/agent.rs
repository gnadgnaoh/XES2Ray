//! What a browser says about itself. An old version would be a reason to look closer.

use std::ffi::CStr;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// The first Chrome after which there is a new one every two weeks, and its day, counted from 1970.
const FIRST: u64 = 153;
const DAY: u64 = 20_704;

pub static AGENT: LazyLock<String> = LazyLock::new(|| {
    let version = usual();
    format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version}.0.0.0 \
         Safari/537.36"
    )
});

pub static BRANDS: LazyLock<String> = LazyLock::new(|| brands(usual()));

/// The version that this phone pretends to have.
fn usual() -> u64 {
    let days = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs() / 86_400);
    // Some take a new version later than others.
    let mut name: libc::utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut name) };
    let text = unsafe { CStr::from_ptr(name.version.as_ptr()) }.to_bytes();
    let late = text.iter().fold(7u64, |sum, byte| sum.wrapping_mul(31).wrapping_add(u64::from(*byte))) % 30;
    chrome(days, late)
}

/// The one that most people have on a day.
fn chrome(days: u64, late: u64) -> u64 {
    FIRST + days.saturating_sub(DAY + 7 + late) / 16
}

/// The same, as Chromium writes it: with a name that does not exist, and in an order that changes.
fn brands(version: u64) -> String {
    const SIGNS: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
    const NUMBERS: [&str; 3] = ["8", "99", "24"];
    const PLACES: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    let at = version as usize;
    let names = [
        format!("Not{}A{}Brand\";v=\"{}", SIGNS[at % 11], SIGNS[(at + 1) % 11], NUMBERS[at % 3]),
        format!("Chromium\";v=\"{version}"),
        format!("Google Chrome\";v=\"{version}"),
    ];
    let mut list = ["", "", ""];
    for (name, place) in names.iter().zip(PLACES[at % 6]) {
        list[place] = name;
    }
    list.map(|name| format!("\"{name}\"")).join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_follow_each_other() {
        // 2026-09-20, 2026-12-26 and 2027-03-01
        assert_eq!(
            [20_716, 20_813, 20_878].map(|day| (chrome(day, 0), chrome(day, 29))),
            [(153, 153), (159, 157), (163, 161)]
        );
        for (version, wanted) in [
            (149, r#""Google Chrome";v="149", "Chromium";v="149", "Not)A;Brand";v="24""#),
            (156, r#""Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156""#),
            (157, r#""Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157""#),
            (158, r#""Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158""#),
        ] {
            assert_eq!(brands(version), wanted);
        }
        let own = usual();
        assert!(own >= FIRST && AGENT.contains(&format!("Chrome/{own}.0")) && BRANDS.contains(&format!("\"{own}\"")));
    }
}
