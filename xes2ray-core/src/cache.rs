//! Persists learned core state (NAT lifetimes, H3 fallback deadlines, fake-TTL hop distances,
//! and server-speaks-first ports) across restarts via an inherited `XES_CACHE_FD` directory fd.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use serde_json::{Value, json};

use crate::conn::NatSnapshot;
use crate::fake::DistanceEntry;
use crate::sys;

const VERSION: u64 = 1;
const MAX_BYTES: u64 = 128 << 10;
const NAT_STALE_SECS: u64 = 7 * 86_400;
const DIST_STALE_SECS: u64 = 86_400;
const MAX_H3_REMAINING_SECS: u64 = 300;
const MAX_NAT: usize = 32;
const MAX_SERVERS: usize = 32;
const MAX_DIST_ENTRIES: usize = 64;
const MAX_QUIET_PORTS: usize = 64;
const MAX_HOPS: u8 = 28;
const MAX_GUESS: u8 = 14;

const FILE_NAME: &std::ffi::CStr = c"learned.json";

/// Strips dynamic reload suffix (`~N`) so learned state survives in-place server updates.
pub fn base_tag(tag: &str) -> &str {
    tag.split('~').next().unwrap_or(tag)
}

/// Returns the inherited cache directory descriptor if the daemon provided `XES_CACHE_FD`.
pub fn open_dir() -> Option<OwnedFd> {
    let fd: i32 = std::env::var("XES_CACHE_FD").ok()?.parse().ok()?;
    sys::inherit(fd).ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerDistances {
    pub server: String,
    pub guess: u8,
    pub entries: Vec<DistanceEntry>,
    pub updated_s: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Learned {
    pub nat: Vec<NatSnapshot>,
    pub h3_blocked: Vec<(String, u64)>,
    pub distances: Vec<ServerDistances>,
    pub quiet_ports: Vec<(u16, u8)>,
}

pub fn encode(learned: &Learned, now_s: u64) -> Vec<u8> {
    let nat: Vec<Value> = learned
        .nat
        .iter()
        .take(MAX_NAT)
        .map(|&(ip, is_udp, interval_ms, ceiling_ms, updated_s)| {
            json!({
                "ip": ip.to_string(),
                "udp": is_udp,
                "interval_ms": interval_ms,
                "ceiling_ms": ceiling_ms,
                "updated_s": updated_s,
            })
        })
        .collect();
    let h3_blocked: Vec<Value> = learned
        .h3_blocked
        .iter()
        .take(MAX_SERVERS)
        .map(|(server, until_s)| json!({ "server": server, "until_s": until_s }))
        .collect();
    let distances: Vec<Value> = learned
        .distances
        .iter()
        .take(MAX_SERVERS)
        .map(|dist| {
            let entries: Vec<Value> = dist
                .entries
                .iter()
                .take(MAX_DIST_ENTRIES)
                .map(|&(own, peer, hops)| json!([own.to_string(), peer.to_string(), hops]))
                .collect();
            json!({
                "server": dist.server,
                "guess": dist.guess,
                "entries": entries,
                "updated_s": dist.updated_s,
            })
        })
        .collect();
    let quiet_ports: Vec<Value> = learned
        .quiet_ports
        .iter()
        .filter(|&&(_, score)| score >= 2)
        .take(MAX_QUIET_PORTS)
        .map(|&(port, score)| json!([port, score.min(8)]))
        .collect();
    let doc = json!({
        "version": VERSION,
        "updated_s": now_s,
        "nat": nat,
        "h3_blocked": h3_blocked,
        "distances": distances,
        "quiet_ports": quiet_ports,
    });
    serde_json::to_vec(&doc).unwrap_or_default()
}

pub fn decode(bytes: &[u8], now_s: u64) -> Option<Learned> {
    let doc: Value = serde_json::from_slice(bytes).ok()?;
    if doc["version"].as_u64() != Some(VERSION) {
        return None;
    }
    let mut out = Learned::default();
    if let Some(items) = doc["nat"].as_array() {
        for item in items.iter().take(MAX_NAT) {
            let (Some(ip_str), Some(is_udp), Some(interval_ms)) =
                (item["ip"].as_str(), item["udp"].as_bool(), item["interval_ms"].as_u64())
            else {
                continue;
            };
            let Ok(ip) = ip_str.parse::<IpAddr>() else { continue };
            let updated_s = item["updated_s"].as_u64().unwrap_or(0);
            if updated_s > 0 && now_s.saturating_sub(updated_s) > NAT_STALE_SECS {
                continue;
            }
            let ceiling_ms = item["ceiling_ms"].as_u64();
            out.nat.push((ip, is_udp, interval_ms, ceiling_ms, updated_s));
        }
    }
    if let Some(items) = doc["h3_blocked"].as_array() {
        for item in items.iter().take(MAX_SERVERS) {
            let (Some(server), Some(until_s)) = (item["server"].as_str(), item["until_s"].as_u64()) else {
                continue;
            };
            let remaining = until_s.saturating_sub(now_s);
            if remaining == 0 || remaining > MAX_H3_REMAINING_SECS || server.is_empty() {
                continue;
            }
            out.h3_blocked.push((base_tag(server).to_owned(), until_s));
        }
    }
    if let Some(items) = doc["distances"].as_array() {
        for item in items.iter().take(MAX_SERVERS) {
            let Some(server) = item["server"].as_str().filter(|s| !s.is_empty()) else { continue };
            let updated_s = item["updated_s"].as_u64().unwrap_or(0);
            if updated_s > 0 && now_s.saturating_sub(updated_s) > DIST_STALE_SECS {
                continue;
            }
            let guess = item["guess"].as_u64().unwrap_or(0).min(MAX_GUESS as u64) as u8;
            let mut entries = Vec::new();
            if let Some(list) = item["entries"].as_array() {
                for entry in list.iter().take(MAX_DIST_ENTRIES) {
                    let (Some(own_s), Some(peer_s), Some(hops)) =
                        (entry[0].as_str(), entry[1].as_str(), entry[2].as_u64())
                    else {
                        continue;
                    };
                    if hops == 0 || hops > MAX_HOPS as u64 {
                        continue;
                    }
                    if let (Ok(own), Ok(peer)) = (own_s.parse::<IpAddr>(), peer_s.parse::<IpAddr>()) {
                        entries.push((own, peer, hops as u8));
                    }
                }
            }
            if guess > 0 || !entries.is_empty() {
                out.distances.push(ServerDistances { server: base_tag(server).to_owned(), guess, entries, updated_s });
            }
        }
    }
    if let Some(items) = doc["quiet_ports"].as_array() {
        for item in items.iter().take(MAX_QUIET_PORTS) {
            let (Some(port), Some(score)) = (item[0].as_u64(), item[1].as_u64()) else { continue };
            if port == 0 || port > u16::MAX as u64 || score < 2 {
                continue;
            }
            out.quiet_ports.push((port as u16, score.min(8) as u8));
        }
    }
    Some(out)
}

pub fn load_from(dir: &OwnedFd, now_s: u64) -> Option<Learned> {
    let fd = unsafe { libc::openat(dir.as_raw_fd(), FILE_NAME.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let mut bytes = Vec::new();
    file.take(MAX_BYTES).read_to_end(&mut bytes).ok()?;
    decode(&bytes, now_s)
}

pub fn save_to(dir: &OwnedFd, learned: &Learned, now_s: u64) -> io::Result<()> {
    let bytes = encode(learned, now_s);
    let tmp = CString::new(format!("learned.{}.new", std::process::id()))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid cache temp name"))?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(dir.as_raw_fd(), tmp.as_ptr(), flags, 0o600 as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    if let Err(err) = file.write_all(&bytes) {
        drop(file);
        unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
        return Err(err);
    }
    drop(file);
    let res = unsafe { libc::renameat(dir.as_raw_fd(), tmp.as_ptr(), dir.as_raw_fd(), FILE_NAME.as_ptr()) };
    if res < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample(now_s: u64) -> Learned {
        Learned {
            nat: vec![(IpAddr::from([10, 0, 0, 2]), true, 30_000, Some(40_000), now_s)],
            h3_blocked: vec![("px-cf".to_owned(), now_s + 120)],
            distances: vec![ServerDistances {
                server: "px-a".to_owned(),
                guess: 9,
                entries: vec![(IpAddr::from([10, 0, 0, 2]), IpAddr::from([198, 51, 100, 1]), 11)],
                updated_s: now_s,
            }],
            quiet_ports: vec![(853, 3), (443, 1)],
        }
    }

    #[test]
    fn round_trips_learned_state_and_filters_stale_entries() {
        let now_s = 1_700_000_000;
        let encoded = encode(&sample(now_s), now_s);
        let decoded = decode(&encoded, now_s + 60).unwrap();
        assert_eq!(decoded.nat.len(), 1);
        assert_eq!(decoded.h3_blocked, vec![("px-cf".to_owned(), now_s + 120)]);
        assert_eq!(decoded.distances.len(), 1);
        assert_eq!(decoded.distances[0].guess, 9);
        assert_eq!(decoded.quiet_ports, vec![(853, 3)]);

        // Expired H3 fallback drops after deadline, distances after 24h, NAT after 7d.
        let after_h3 = decode(&encoded, now_s + 121).unwrap();
        assert!(after_h3.h3_blocked.is_empty());
        assert_eq!(after_h3.distances.len(), 1);
        assert_eq!(after_h3.nat.len(), 1);

        let after_dist = decode(&encoded, now_s + DIST_STALE_SECS + 1).unwrap();
        assert!(after_dist.distances.is_empty());
        assert_eq!(after_dist.nat.len(), 1);

        let after_nat = decode(&encoded, now_s + NAT_STALE_SECS + 1).unwrap();
        assert!(after_nat.nat.is_empty());

        assert!(decode(b"not json", now_s).is_none());
        assert!(decode(br#"{"version":2}"#, now_s).is_none());
    }

    #[test]
    fn save_and_load_via_dir_fd() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let path = std::env::temp_dir().join(format!("xes_cache_test_{nonce}"));
        fs::create_dir_all(&path).unwrap();
        let cpath = CString::new(path.to_str().unwrap()).unwrap();
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        assert!(fd >= 0);
        let dir = unsafe { OwnedFd::from_raw_fd(fd) };

        let now_s = 1_700_000_000;
        save_to(&dir, &sample(now_s), now_s).unwrap();
        let loaded = load_from(&dir, now_s + 10).unwrap();
        assert_eq!(loaded.nat.len(), 1);
        assert_eq!(loaded.h3_blocked.len(), 1);
        assert_eq!(loaded.distances.len(), 1);
        assert_eq!(loaded.quiet_ports, vec![(853, 3)]);

        drop(dir);
        let _ = fs::remove_dir_all(&path);
    }
}
