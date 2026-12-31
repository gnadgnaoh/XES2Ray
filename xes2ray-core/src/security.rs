//! What a configuration says about TLS and REALITY.

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

use crate::browsers::{self, Look, Plain, version};
use crate::config::{Mode, Transport, base64, hex, list, only, text, texts};
use crate::handshake::{self, Config, Cover, Trust};

/// What the user wants to speak with the server. Nothing leaves it to us.
pub fn protocols(settings: &Value) -> Vec<&str> {
    several(&settings["alpn"], ",")
}

/// Texts from a list, or from a single text with something between them.
fn several<'a>(value: &'a Value, between: &'static str) -> Vec<&'a str> {
    let all = texts(value).flat_map(|text| text.split(|letter| between.contains(letter)));
    all.map(str::trim).filter(|text| !text.is_empty()).collect()
}

fn look(settings: &Value) -> Result<Look> {
    let (least, most) =
        (version(text(&settings["minVersion"], "1.2"))?, version(text(&settings["maxVersion"], "1.3"))?);
    match text(&settings["fingerprint"], "") {
        name if name.eq_ignore_ascii_case("unsafe") => {
            let ciphers = several(&settings["cipherSuites"], ":");
            Plain { ciphers, groups: several(&settings["curvePreferences"], ","), versions: least..=most }.look()
        }
        name => Look::find(name, false),
    }
}

pub fn tls(settings: &Value, name: &str, transport: &Transport) -> Result<Config> {
    let known = [
        "serverName",
        "alpn",
        "fingerprint",
        "pinnedPeerCertSha256",
        "verifyPeerCertByName",
        "enableSessionResumption",
        "minVersion",
        "maxVersion",
        "cipherSuites",
        "curvePreferences",
        "certificates",
        "disableSystemRoot",
        // There is no other list than the one of the phone.
        "useSystemCA",
        "echConfigList",
        "echSockopt",
    ];
    only(settings, "tlsSettings", &known)?;
    let wanted = protocols(settings);
    let is_quic = transport.http().is_some_and(|http| http.carrier.is_some());
    let protocols = match transport {
        _ if is_quic => vec!["h3"],
        Transport::Raw if !wanted.is_empty() => wanted,
        Transport::WebSocket(_) | Transport::Upgrade(_) => vec!["http/1.1"],
        // A browser always says the same, and then the server chooses.
        Transport::Http(http) if http.mode != Mode::Grpc && text(&settings["fingerprint"], "") == "unsafe" => {
            let own: Vec<_> = wanted.into_iter().filter(|name| ["h2", "http/1.1"].contains(name)).collect();
            if own.is_empty() { vec!["h2", "http/1.1"] } else { own }
        }
        _ => vec!["h2", "http/1.1"],
    };
    let pins = several(&settings["pinnedPeerCertSha256"], ",~").into_iter();
    let pins = pins.map(|pin| hex(pin)?.try_into().ok().context("a wrong SHA-256")).collect::<Result<_>>()?;
    let mut names = several(&settings["verifyPeerCertByName"], ",");
    if names.is_empty() {
        names.push(name);
    }
    let names = names.into_iter().map(str::to_owned).collect();
    let mut own = Vec::new();
    for certificate in list(&settings["certificates"]) {
        own.extend(authorities(certificate).context("tlsSettings.certificates")?);
    }
    let trust = Trust::Names { names, pins, own, only_own: settings["disableSystemRoot"] == true };
    // Over QUIC all look the same.
    let look = if is_quic { browsers::quic() } else { look(settings)? };
    let least = version(text(&settings["minVersion"], "1.2"))?.max(0x0303);
    let cover = text(&settings["echConfigList"], "");
    let cover = if cover.is_empty() { None } else { Some(self::cover(cover)?) };
    ensure!(cover.is_none() || look.knows(0x0304), "hiding the name (echConfigList) needs TLS 1.3");
    // Hide outer ALPN http/1.1 when using ECH with WS/HTTPUpgrade (Xray #5725).
    let protocols = match transport {
        Transport::WebSocket(_) | Transport::Upgrade(_) if cover.is_some() => vec!["h2", "http/1.1"],
        _ => protocols,
    };
    let protocols = protocols.into_iter().map(str::to_owned).collect();
    let resumes = settings["enableSessionResumption"] == true;
    Ok(Config::new(name, trust, protocols, look).with(least, cover).with_resumption(resumes))
}

/// Someone who may sign certificates for this server: a file, or the lines of one.
fn authorities(value: &Value) -> Result<Vec<rustls_pki_types::CertificateDer<'static>>> {
    let text = match value["certificateFile"].as_str().filter(|path| !path.is_empty()) {
        Some(path) => std::fs::read(path).with_context(|| path.to_owned())?,
        None => texts(&value["certificate"]).collect::<Vec<_>>().join("\n").into_bytes(),
    };
    let found = handshake::authorities(&text)?;
    ensure!(!found.is_empty(), "there is no certificate");
    Ok(found)
}

fn cover(text: &str) -> Result<Cover> {
    if text.contains("://") {
        // Somebody has to be asked for it.
        return Ok(Cover::default());
    }
    let list = base64(text).context("tlsSettings.echConfigList is neither a key nor an address")?;
    Cover::new(&list).context("tlsSettings.echConfigList")
}

pub fn reality(settings: &Value, name: &str) -> Result<Config> {
    let known = [
        "serverName",
        "fingerprint",
        "fingerprintWeights",
        "password",
        "publicKey",
        "shortId",
        "mldsa65Verify",
        // It pretends to look around on the site, which we do not have to do.
        "spiderX",
        "show",
        "masterKeyLog",
    ];
    only(settings, "realitySettings", &known)?;
    let key = base64(text(&settings["password"], text(&settings["publicKey"], ""))).and_then(|key| key.try_into().ok());
    let mut id = hex(text(&settings["shortId"], ""))?;
    ensure!(id.len() <= 8, "realitySettings.shortId is too long");
    id.resize(8, 0);
    let proof = text(&settings["mldsa65Verify"], "");
    let proof = match base64(proof) {
        Some(key) if key.is_empty() => None,
        Some(key) => Some(Box::new(key[..].try_into().ok().context("realitySettings.mldsa65Verify is no key")?)),
        None => bail!("realitySettings.mldsa65Verify is no key"),
    };
    let trust = Trust::Reality {
        key: key.context("realitySettings.password is no key")?,
        id: id.try_into().ok().context("realitySettings.shortId is wrong")?,
        proof,
    };
    let chosen = weighted_fingerprint(&settings["fingerprintWeights"])
        .unwrap_or_else(|| text(&settings["fingerprint"], "").to_owned());
    let look = Look::find(&chosen, true)?;
    ensure!(look.knows(0x0304), "REALITY needs TLS 1.3");
    Ok(Config::new(name, trust, vec!["h2".into(), "http/1.1".into()], look))
}

fn weighted_fingerprint(value: &Value) -> Option<String> {
    let map = value.as_object()?;
    let entries: Vec<(&str, u64)> =
        map.iter().filter_map(|(k, v)| v.as_u64().filter(|&w| w > 0).map(|w| (k.as_str(), w))).collect();
    let total: u64 = entries.iter().map(|(_, w)| *w).sum();
    if total == 0 {
        return None;
    }
    let roll = u64::from_ne_bytes(handshake::random::<8>().ok()?) % total;
    let mut acc = 0u64;
    for (name, weight) in entries {
        acc += weight;
        if roll < acc {
            return Some(name.to_owned());
        }
    }
    None
}
