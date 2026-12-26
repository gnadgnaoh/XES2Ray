//! Data that begins like a request of HTTP/1.1. The server puts an answer in front of its own.

use std::fmt::Write as _;

use anyhow::{Result, ensure};
use serde_json::Value;

use crate::agent::{AGENT, BRANDS};
use crate::config::{only, text, texts};
use crate::mask::Dice;

/// The longest request that servers read.
const LONGEST: usize = 8192;

pub struct Mimic {
    method: String,
    paths: Vec<String>,
    version: String,
    /// Each connection gets one of the values.
    fields: Vec<(String, Vec<String>)>,
}

impl Mimic {
    pub fn read(value: &Value) -> Result<Self> {
        // What the server answers is up to the server.
        only(value, "rawSettings.header", &["type", "request", "response"])?;
        let request = &value["request"];
        only(request, "rawSettings.header.request", &["version", "method", "path", "headers"])?;
        let mut paths: Vec<_> = texts(&request["path"]).map(str::to_owned).collect();
        if paths.is_empty() {
            paths.push("/".into());
        }
        let mut fields: Vec<_> = Vec::new();
        for (name, value) in request["headers"].as_object().into_iter().flatten() {
            let values: Vec<_> = texts(value).map(str::to_owned).collect();
            ensure!(!values.is_empty(), "rawSettings.header.request.headers.{name} has no value");
            fields.push((name.clone(), values));
        }
        // Others write them in this order, too.
        fields.sort();
        if fields.is_empty() {
            fields = usual();
        }
        let mimic = Self {
            method: text(&request["method"], "GET").to_owned(),
            paths,
            version: text(&request["version"], "1.1").to_owned(),
            fields,
        };
        let longest = |list: &[String]| list.iter().map(String::len).max().unwrap_or(0);
        let size = mimic.fields.iter().map(|(name, values)| name.len() + longest(values) + 4).sum::<usize>();
        ensure!(
            size + mimic.method.len() + longest(&mimic.paths) + mimic.version.len() + 11 <= LONGEST,
            "rawSettings.header.request is too long"
        );
        let is_clean = |text: &str| !text.contains(['\r', '\n']);
        let is_right =
            mimic.fields.iter().flat_map(|(name, values)| values.iter().chain([name])).all(|text| is_clean(text))
                && [&mimic.method, &mimic.version]
                    .into_iter()
                    .chain(&mimic.paths)
                    .all(|text| is_clean(text) && !text.contains(' '));
        ensure!(is_right, "rawSettings.header.request cannot be a request");
        Ok(mimic)
    }

    /// A new request.
    pub fn make(&self, dice: &mut Dice) -> String {
        let mut one = |list: &[String]| list[dice.roll() as usize % list.len()].clone();
        let mut out = format!("{} {} HTTP/{}\r\n", self.method, one(&self.paths), self.version);
        for (name, values) in &self.fields {
            let _ = write!(out, "{name}: {}\r\n", one(values));
        }
        out + "\r\n"
    }
}

/// What Chrome says.
fn usual() -> Vec<(String, Vec<String>)> {
    let (agent, brands) = (AGENT.as_str(), BRANDS.as_str());
    let fields: [(&str, &[&str]); 12] = [
        ("Host", &["www.baidu.com", "www.bing.com"]),
        ("User-Agent", &[agent]),
        ("Sec-CH-UA", &[brands]),
        ("Sec-CH-UA-Mobile", &["?0"]),
        ("Sec-CH-UA-Platform", &["Windows"]),
        ("Sec-Fetch-Mode", &["no-cors", "cors", "same-origin"]),
        ("Sec-Fetch-Dest", &["empty"]),
        ("Sec-Fetch-Site", &["none"]),
        ("Sec-Fetch-User", &["?1"]),
        ("Accept-Encoding", &["gzip, deflate"]),
        ("Connection", &["keep-alive"]),
        ("Pragma", &["no-cache"]),
    ];
    let owned = |list: &[&str]| list.iter().map(|text| text.to_string()).collect();
    fields.map(|(name, values)| (name.to_owned(), owned(values))).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requests_are_different() {
        let mimic = Mimic::read(&json!({ "type": "http", "request": {
            "path": ["/a", "/b"],
            "headers": { "User-Agent": ["one", "two"], "Host": "example.com" },
        } }));
        let (mimic, mut dice) = (mimic.unwrap(), Dice::new(1));
        let mut all: Vec<_> = (0..100).map(|_| mimic.make(&mut dice)).collect();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 4);
        assert_eq!(all[0], "GET /a HTTP/1.1\r\nHost: example.com\r\nUser-Agent: one\r\n\r\n");
        let usual = Mimic::read(&json!({ "type": "http" })).unwrap().make(&mut dice);
        assert!(usual.starts_with("GET / HTTP/1.1\r\nHost: www.b") && usual.ends_with("Pragma: no-cache\r\n\r\n"));
        for wrong in
            [json!({ "path": "/a b" }), json!({ "headers": { "a": "b\r\nc: d" } }), json!({ "headers": { "a": [] } })]
        {
            assert!(Mimic::read(&json!({ "type": "http", "request": wrong })).is_err(), "{wrong}");
        }
    }
}
