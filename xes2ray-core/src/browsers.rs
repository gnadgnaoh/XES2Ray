//! What the first message of a handshake looks like. Servers and everyone on the way can tell from it which
//! program speaks, so this one speaks like a browser. The forms are those of uTLS, which Xray uses, too.

use std::ops::RangeInclusive;

use anyhow::{Context, Result, bail, ensure};

use crate::handshake::random;

// Groups for the exchange of keys.
pub const P256: u16 = 0x0017;
pub const P384: u16 = 0x0018;
const P521: u16 = 0x0019;
pub const X25519: u16 = 0x001d;
pub const HYBRID: u16 = 0x11ec;

// Extensions that hold lists.
pub const GROUPS: u16 = 10;
pub const SCHEMES: u16 = 13;
pub const VERSIONS: u16 = 43;
const PACKED: u16 = 27;

/// Stands for a value without a meaning, which is another one each time. Such values keep servers from being
/// surprised by new ones.
pub const STRANGE: u16 = 0x0a0a;
/// Ways to sign that are new in Chrome 155.
pub const NEWEST: RangeInclusive<u16> = 0x0904..=0x0906;

/// One extension.
#[derive(Clone, Debug, PartialEq)]
pub enum Item {
    Strange,
    Name,
    /// What to speak after the handshake, if this browser has a list of its own.
    Protocols(Vec<String>),
    /// Values with their length in front, which takes one or two bytes.
    Short(u16, Vec<u16>),
    Long(u16, Vec<u16>),
    /// Keys for these groups.
    Shares(Vec<u16>),
    /// Settings of the protocol, in an old and in a new form.
    Settings(u16),
    /// Looks as if the name was encrypted: how it would be, and how long that is.
    Hidden(&'static [u16], &'static [usize]),
    Anchors,
    Padding,
    Fixed(u16, Vec<u8>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Look {
    pub ciphers: Vec<u16>,
    pub items: Vec<Item>,
    /// The order is another one each time.
    pub is_shuffled: bool,
    pub family: &'static str,
}

const CHROME: &str = "* 1301 1302 1303 c02b c02f c02c c030 cca9 cca8 c013 c014 9c 9d 2f 35";
const OLD_CHROME: &str = "* 1301 1302 1303 c02b c02f c02c c030 cca9 cca8 c013 c014 9c 9d 2f 35 a";
const FIREFOX: &str = "1301 1303 1302 c02b c02f cca9 cca8 c02c c030 c00a c009 c013 c014 9c 9d 2f 35";

/// Names, ways to encrypt, and extensions. `~` stands for an order that changes, and `*` for a value without a
/// meaning. The rest are the numbers of extensions, with what they hold if that is not the usual.
const LOOKS: [(&str, &str, &str); 26] = [
    (
        "chrome_155",
        CHROME,
        "~ * name a=*,11ec,1d,17,18 d=*,904,905,906,403,804,401,503,805,501,806,601 alpn 5 12 1b=2 2d 2b=*,304,303 \
         33=*,11ec,1d 44cd 17 ff01 b 23 ca34 fe0d *",
    ),
    (
        "chrome_133",
        CHROME,
        "~ * name a=*,11ec,1d,17,18 d=403,804,401,503,805,501,806,601 alpn 5 12 1b=2 2d 2b=*,304,303 33=*,11ec,1d \
         44cd 17 ff01 b 23 fe0d *",
    ),
    (
        // Those before it had a key for a draft that nobody uses any more.
        "chrome_131 chrome_120_pq chrome_115_pq chrome_115_pq_psk",
        CHROME,
        "~ * name a=*,11ec,1d,17,18 d=403,804,401,503,805,501,806,601 alpn 5 12 1b=2 2d 2b=*,304,303 33=*,11ec,1d \
         4469 17 ff01 b 23 fe0d *",
    ),
    (
        "chrome_120",
        CHROME,
        "~ * name a=*,1d,17,18 d=403,804,401,503,805,501,806,601 alpn 5 12 1b=2 2d 2b=*,304,303 33=*,1d 4469 17 ff01 \
         b 23 fe0d * pad",
    ),
    (
        "chrome_106_shuffle chrome_112_psk_shuf chrome_114_padding_psk_shuf",
        CHROME,
        "~ * name a=*,1d,17,18 d=403,804,401,503,805,501,806,601 alpn 5 12 1b=2 2d 2b=*,304,303 33=*,1d 4469 17 ff01 \
         b 23 * pad",
    ),
    (
        "chrome_100 chrome_102 edge_106 chrome_100_psk",
        CHROME,
        "* name 17 ff01 a=*,1d,17,18 b 23 alpn 5 d=403,804,401,503,805,501,806,601 12 33=*,1d 2d 2b=*,304,303 1b=2 \
         4469 * pad",
    ),
    (
        "chrome_96 qq_11_1",
        CHROME,
        "* name 17 ff01 a=*,1d,17,18 b 23 alpn 5 d=403,804,401,503,805,501,806,601 12 33=*,1d 2d \
         2b=*,304,303,302,301 1b=2 4469 * pad",
    ),
    (
        "chrome_83 chrome_87 edge_85",
        CHROME,
        "* name 17 ff01 a=*,1d,17,18 b 23 alpn 5 d=403,804,401,503,805,501,806,601 12 33=*,1d 2d \
         2b=*,304,303,302,301 1b=2 * pad",
    ),
    (
        "chrome_72",
        OLD_CHROME,
        "* name 17 ff01 a=*,1d,17,18 b 23 alpn 5 d=403,804,401,503,805,501,806,601,201 12 33=*,1d 2d \
         2b=*,304,303,302,301 1b=2 * pad",
    ),
    (
        "chrome_70",
        OLD_CHROME,
        "* ff01 name 17 23 d=403,804,401,503,805,501,806,601,201 5 12 alpn 7550 b 33=*,1d 2d 2b=*,304,303,302,301 \
         a=*,1d,17,18 1b=2 * pad",
    ),
    (
        "chrome_58 chrome_62",
        "* c02b c02f c02c c030 cca9 cca8 c013 c014 9c 9d 2f 35 a",
        "* ff01 name 17 23 d=403,804,401,503,805,501,806,601,201 5 12 alpn 7550 b a=*,1d,17,18 *",
    ),
    (
        "360_11_0",
        OLD_CHROME,
        "* name 17 ff01 a=*,1d,17,18 b 23 alpn 5 d=403,804,401,503,805,501,806,601,201 12 7550 33=*,1d 2d \
         2b=*,304,303,302,301 1b=2 * pad",
    ),
    (
        "360_7_5",
        "c00a c014 39 6b 35 3d c007 c009 c023 c011 c013 c027 33 67 32 5 4 2f 3c a",
        "name ff01 a=17,18,19 b 23 3374 alpn=spdy/2,spdy/3,spdy/3.1,http/1.1 754f 5 d=401,501,201,403,503,203,402,202",
    ),
    (
        "firefox_148",
        FIREFOX,
        "name 17 ff01 a=11ec,1d,17,18,19,100,101 b alpn 5 22=403,503,603,203 12 33=11ec,1d,17 2b=304,303 \
         d=403,503,603,804,805,806,401,501,601,203,201 1c 1b=1,2,3 fe0d=firefox",
    ),
    (
        "firefox_120",
        FIREFOX,
        "name 17 ff01 a=1d,17,18,19,100,101 b 23 alpn 5 22=403,503,603,203 33=1d,17 2b=304,303 \
         d=403,503,603,804,805,806,401,501,601,203,201 2d 1c fe0d=firefox",
    ),
    (
        "firefox_105",
        FIREFOX,
        "name 17 ff01 a=1d,17,18,19,100,101 b 23 alpn 5 22=403,503,603,203 33=1d,17 2b=304,303 \
         d=403,503,603,804,805,806,401,501,601,203,201 2d 1c pad",
    ),
    (
        "firefox_102",
        FIREFOX,
        "name 17 ff01 a=1d,17,18,19,100,101 b 23 alpn=h2 5 22=403,503,603,203 33=1d,17 2b=304,303 \
         d=403,503,603,804,805,806,401,501,601,203,201 2d 1c pad",
    ),
    (
        "firefox_99",
        "1301 1303 1302 c02b c02f cca9 cca8 c02c c030 c00a c009 c013 c014 9c 9d 2f 35 a",
        "name 17 ff01 a=1d,17,18,19,100,101 b 23 alpn 5 22=403,503,603,203 33=1d,17 2b=304,303,302,301 \
         d=403,503,603,804,805,806,401,501,601,203,201 2d 1c pad",
    ),
    (
        "firefox_65 firefox_63",
        "1301 1303 1302 c02b c02f cca9 cca8 c02c c030 c00a c009 c013 c014 33 39 2f 35 a",
        "name 17 ff01 a=1d,17,18,19,100,101 b 23 alpn 5 33=1d,17 2b=304,303,302,301 \
         d=403,503,603,804,805,806,401,501,601,203,201 2d 1c pad",
    ),
    (
        "firefox_56 firefox_55",
        "c02b c02f cca9 cca8 c02c c030 c00a c009 c013 c014 33 39 2f 35 a",
        "name 17 ff01 a=1d,17,18,19 b 23 alpn 5 d=403,503,603,804,805,806,401,501,601,203,201",
    ),
    (
        "safari_26_3",
        "* 1302 1303 1301 c02c c02b cca9 c030 c02f cca8 c00a c009 c014 c013 9d 9c 35 2f c008 c012 a",
        "* name 17 ff01 a=*,11ec,1d,17,18,19 b alpn 5 d=403,804,401,503,805,805,501,806,601,201 12 33=*,11ec,1d 2d \
         2b=*,304,303 1b=1 fe0d=chrome *",
    ),
    (
        "safari_16_0",
        "* 1301 1302 1303 c02c c02b cca9 c030 c02f cca8 c00a c009 c014 c013 9d 9c 35 2f c008 c012 a",
        "* name 17 ff01 a=*,1d,17,18,19 b alpn 5 d=403,804,401,503,203,805,805,501,806,601,201 12 33=*,1d 2d \
         2b=*,304,303,302,301 1b=1 fe0d=chrome * pad",
    ),
    (
        "ios_14",
        "* 1301 1302 1303 c02c c02b cca9 c030 c02f cca8 c024 c023 c00a c009 c028 c027 c014 c013 9d 9c 3d 3c 35 2f c008 \
         c012 a",
        "* name 17 ff01 a=*,1d,17,18,19 b alpn 5 d=403,804,401,503,203,805,805,501,806,601,201 12 33=*,1d 2d \
         2b=*,304,303,302,301 * pad",
    ),
    (
        "ios_13",
        "1301 1302 1303 c02c c02b c024 c023 c00a c009 cca9 c030 c02f c028 c027 c014 c013 cca8 9d 9c 3d 3c 35 2f c008 \
         c012 a",
        "ff01 name 17 d=403,804,401,503,203,805,805,501,806,601,201 5 12 alpn b 33=1d 2d 2b=304,303,302,301 \
         a=1d,17,18,19 pad",
    ),
    (
        "ios_11_1",
        "c02c c02b c024 c023 c00a c009 cca9 c030 c02f c028 c027 c014 c013 cca8 9d 9c 3d 3c 35 2f",
        "ff01 name 17 d=403,804,401,503,805,501,806,601,201 5 3374 12 \
         alpn=h2,h2-16,h2-15,h2-14,spdy/3.1,spdy/3,http/1.1 b a=1d,17,18,19",
    ),
    (
        "ios_12_1",
        "c02c c02b c024 c023 c00a c009 cca9 c030 c02f c028 c027 c014 c013 cca8 9d 9c 3d 3c 35 2f c008 c012 a",
        "ff01 name 17 d=403,804,401,503,203,805,805,501,806,601,201 5 3374 12 \
         alpn=h2,h2-16,h2-15,h2-14,spdy/3.1,spdy/3,http/1.1 b a=1d,17,18,19",
    ),
];
/// Modern Android (TLS 1.3 + Conscrypt/OkHttp).
const ANDROID: (&str, &str) = (
    "1301 1302 1303 c02b c02c cca9 c02f c030 cca8 c013 c014 9c 9d 2f 35",
    "name 17 ff01 a=1d,17,18 b 5 d=403,804,401,503,805,501,806,601,201 33=1d,17 2d 2b=304,303",
);
/// One of these stands for `random`. All have a key that nobody can break later.
const MODERN: [&str; 5] = ["firefox_148", "chrome_131", "chrome_133", "chrome_155", "safari_26_3"];

fn numbers(text: &str) -> Vec<u16> {
    let number = |text| if text == "*" { STRANGE } else { u16::from_str_radix(text, 16).expect("a number in a table") };
    text.split([' ', ',']).map(number).collect()
}

fn item(text: &str) -> Item {
    let (name, content) = text.split_once('=').unwrap_or((text, ""));
    match name {
        "*" => return Item::Strange,
        "name" => return Item::Name,
        "pad" => return Item::Padding,
        "alpn" => {
            return Item::Protocols(content.split(',').map(str::to_owned).filter(|name| !name.is_empty()).collect());
        }
        "ca34" => return Item::Anchors,
        "fe0d" if content.is_empty() => return Item::Hidden(&[1], &[144, 176, 208, 240]),
        "fe0d" => return Item::Hidden(&[1, 3], &[239]),
        _ => {}
    }
    let kind = numbers(name)[0];
    match kind {
        0x33 => Item::Shares(numbers(content)),
        0x4469 | 0x44cd => Item::Settings(kind),
        VERSIONS | PACKED => Item::Short(kind, numbers(content)),
        _ if !content.is_empty() => Item::Long(kind, numbers(content)),
        5 => Item::Fixed(kind, vec![1, 0, 0, 0, 0]),
        11 => Item::Fixed(kind, vec![1, 0]),
        0x1c => Item::Fixed(kind, vec![0x40, 1]),
        45 => Item::Fixed(kind, vec![1, 1]),
        0xff01 => Item::Fixed(kind, vec![0]),
        _ => Item::Fixed(kind, Vec::new()),
    }
}

impl Look {
    fn new(ciphers: &str, items: &str) -> Self {
        let rest = items.strip_prefix("~ ");
        Self {
            ciphers: numbers(ciphers),
            items: rest.unwrap_or(items).split_ascii_whitespace().map(item).collect(),
            is_shuffled: rest.is_some(),
            family: "chrome",
        }
    }

    /// What the extension with this number lists.
    pub fn list(&self, wanted: u16) -> &[u16] {
        let find = |item: &Item| matches!(item, Item::Short(kind, _) | Item::Long(kind, _) if *kind == wanted);
        match self.items.iter().find(|item| find(item)) {
            Some(Item::Short(_, values) | Item::Long(_, values)) => values,
            _ => &[],
        }
    }

    pub fn shares(&self) -> &[u16] {
        self.items
            .iter()
            .find_map(|item| if let Item::Shares(groups) = item { Some(&groups[..]) } else { None })
            .unwrap_or(&[])
    }

    /// Whether it knows this version of TLS. Older ones have no list.
    pub fn knows(&self, version: u16) -> bool {
        let versions = self.list(VERSIONS);
        if versions.is_empty() { version == 0x0303 } else { versions.contains(&version) }
    }

    /// Whether this look uses the plain `"unsafe"` configuration rather than a browser preset.
    pub fn is_plain(&self) -> bool {
        self.family == "unsafe"
    }

    /// Whether it can go on where an earlier connection has ended.
    pub fn resumes(&self) -> bool {
        self.items.iter().any(|item| matches!(item, Item::Fixed(45, _)))
    }

    /// The one with this name, as Xray calls them. REALITY needs one with a key that nobody can break later.
    pub fn find(name: &str, is_reality: bool) -> Result<Self> {
        let name = name.to_ascii_lowercase();
        let name = match name.strip_prefix("hello").unwrap_or(&name) {
            "" | "chrome" | "chrome_auto" => "chrome_155",
            "firefox" | "firefox_auto" => "firefox_148",
            "safari" | "safari_auto" => "safari_26_3",
            "ios" | "ios_auto" => "ios_14",
            "edge" | "edge_auto" => "edge_85",
            "360" | "360_auto" => "360_7_5",
            "qq" | "qq_auto" => "qq_11_1",
            "random" => MODERN[random::<1>()?[0] as usize % MODERN.len()],
            name => name,
        };
        let known = |name: &str| {
            let row = LOOKS.iter().find(|(names, ..)| names.split(' ').any(|known| known == name));
            row.map(|(_, ciphers, items)| {
                let mut look = Self::new(ciphers, items);
                look.family = if name.starts_with("firefox") {
                    "firefox"
                } else if name.starts_with("safari") || name.starts_with("ios") {
                    "safari"
                } else {
                    "chrome"
                };
                look
            })
        };
        let look = match name {
            "randomized" | "randomizedalpn" => return randomized(true, is_reality),
            "randomizednoalpn" => return randomized(false, is_reality),
            "android" | "android_11_okhttp" => Some(Self::new(ANDROID.0, ANDROID.1)),
            name => known(name),
        };
        let look = look.with_context(|| format!("there is no browser \"{name}\" to imitate"))?;
        if !is_reality || look.shares().contains(&HYBRID) {
            return Ok(look);
        }
        // Its successor, because these servers take nobody without such a key.
        let family = match name.split('_').next() {
            Some("firefox") => "firefox_148",
            Some("safari" | "ios") => "safari_26_3",
            _ => "chrome_155",
        };
        known(family).context("no look")
    }
}

/// How programs in Go look, for those who do not want to imitate anyone. This one does what the config says.
pub struct Plain<'a> {
    pub ciphers: Vec<&'a str>,
    pub groups: Vec<&'a str>,
    pub versions: RangeInclusive<u16>,
}

impl Plain<'_> {
    pub fn look(&self) -> Result<Look> {
        ensure!(*self.versions.end() >= 0x0303, "TLS before 1.2 is not safe, and not possible");
        ensure!(self.versions.start() <= self.versions.end(), "minVersion is higher than maxVersion");
        let (newer, older) = (self.versions.contains(&0x0304), self.versions.contains(&0x0303));
        const CIPHERS: [(u16, &str); 6] = [
            (0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
            (0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
            (0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
            (0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
            (0xcca9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
            (0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
        ];
        let is_wanted = |name: &&str| name.starts_with("TLS_ECDHE") || !name.starts_with("TLS_AES");
        let wanted: Vec<_> = self.ciphers.iter().filter(|name| is_wanted(name)).collect();
        let mut ciphers: Vec<u16> = CIPHERS
            .iter()
            .filter(|(_, name)| {
                wanted.is_empty()
                    || wanted
                        .iter()
                        .any(|wanted| wanted.trim_end_matches("_SHA256") == name.trim_end_matches("_SHA256"))
            })
            .map(|(id, _)| *id)
            .collect();
        ensure!(newer || !ciphers.is_empty(), "none of these cipherSuites is safe enough");
        if !older {
            ciphers.clear();
        }
        if newer {
            ciphers.extend([0x1301, 0x1302, 0x1303]);
        }
        let group = |name: &&str| match name.to_ascii_lowercase().as_str() {
            "x25519mlkem768" => Some(HYBRID),
            "x25519" => Some(X25519),
            "curvep256" | "p256" | "p-256" | "secp256r1" => Some(P256),
            "curvep384" | "p384" | "p-384" | "secp384r1" => Some(P384),
            _ => None,
        };
        let mut groups: Vec<u16> = self.groups.iter().filter_map(group).collect();
        if groups.is_empty() {
            ensure!(self.groups.is_empty(), "none of these curvePreferences is known");
            groups = vec![HYBRID, X25519, P256, P384];
        }
        if !newer {
            groups.retain(|group| *group != HYBRID);
            ensure!(!groups.is_empty(), "this curve needs TLS 1.3");
        }
        let mut shares = vec![groups[0]];
        if groups[0] == HYBRID {
            shares.extend(groups[1..].iter().take(1));
        }
        let mut items: Vec<_> = "name b ff01 17 12 5".split(' ').map(item).collect();
        items.push(Item::Long(GROUPS, groups));
        items.push(item("d=804,403,807,805,806,401,501,601,503,603"));
        items.push(item("alpn"));
        let versions = [(newer, 0x0304), (older, 0x0303)];
        items.push(Item::Short(VERSIONS, versions.iter().filter(|it| it.0).map(|it| it.1).collect()));
        if newer {
            items.push(Item::Shares(shares));
            items.push(item("2d"));
        }
        Ok(Look { ciphers, items, is_shuffled: false, family: "chrome" })
    }
}

/// Over QUIC there is nothing old.
pub fn quic() -> Look {
    Look::new(
        "* 1301 1302 1303",
        "~ * name a=*,11ec,1d,17,18 d=*,904,905,906,403,804,401,503,805,501,806,601 alpn 5 12 1b=2 2d 2b=*,304 \
         33=*,11ec,1d 44cd ca34 fe0d *",
    )
}

/// Like nobody: ways and extensions by chance, as uTLS chooses them.
fn randomized(speaks: bool, is_reality: bool) -> Result<Look> {
    let dice = random::<96>()?;
    let mut next = dice.iter().map(|byte| usize::from(*byte));
    let mut roll = |sides: usize| next.next().unwrap_or(0) % sides;
    let mut shuffle = |list: &mut Vec<u16>| {
        for at in (1..list.len()).rev() {
            list.swap(at, roll(at + 1));
        }
    };
    let mut ciphers = vec![0x1301, 0x1302, 0x1303];
    let mut good = vec![0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8];
    let mut old = vec![0xc009, 0xc013, 0xc00a, 0xc014, 0x9c, 0x9d, 0x2f, 0x35, 0xc012, 0x0a];
    let mut schemes = vec![0x0403, 0x0401, 0x0503, 0x0501, 0x0201, 0x0601, 0x0804, 0x0805, 0x0806];
    for list in [&mut ciphers, &mut good, &mut old, &mut schemes] {
        shuffle(list);
    }
    ciphers.append(&mut good);
    ciphers.append(&mut old);
    let all = ciphers.len();
    let mut at = 0;
    ciphers.retain(|_| {
        at += 1;
        // The later, the more likely it is that one is missing.
        at == 1 || roll(250) >= 100 * at / all
    });
    let mut groups = vec![HYBRID, X25519, P256, P384];
    if roll(100) < 46 {
        groups.push(P521);
    }
    let mut shares = vec![X25519];
    if roll(2) == 0 {
        shares.push(P256);
    }
    if is_reality || roll(2) == 0 {
        shares.insert(0, HYBRID);
    } else if roll(100) >= 71 {
        groups.remove(0);
    }
    let mut items: Vec<_> = "name 23 b pad 2d".split(' ').map(item).collect();
    for (chance, name) in [(74, "5"), (46, "12"), (75, "ff01"), (77, "17")] {
        if roll(100) < chance {
            items.push(item(name));
        }
    }
    items.push(Item::Long(SCHEMES, schemes));
    items.push(Item::Long(GROUPS, groups));
    items.push(Item::Shares(shares));
    items.push(item(if roll(2) == 0 { "2b=304,303" } else { "2b=304,303,302,301" }));
    if speaks {
        items.push(item("alpn"));
    }
    for at in (1..items.len()).rev() {
        items.swap(at, roll(at + 1));
    }
    Ok(Look { ciphers, items, is_shuffled: false, family: "chrome" })
}

/// Reads the name of a version.
pub fn version(name: &str) -> Result<u16> {
    Ok(match name {
        "1.0" => 0x0301,
        "1.1" => 0x0302,
        "1.2" => 0x0303,
        "1.3" => 0x0304,
        _ => bail!("there is no TLS {name}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_look_can_be_read() {
        for (names, ciphers, items) in LOOKS {
            let look = Look::new(ciphers, items);
            assert_eq!(look.knows(0x0304), !look.shares().is_empty(), "{names}");
            assert!(look.knows(0x0303) && look.ciphers.len() >= 13, "{names}");
            assert_eq!(look.is_shuffled, items.starts_with('~'), "{names}");
            assert_eq!(look.items.iter().filter(|item| **item == Item::Name).count(), 1, "{names}");
            for name in names.split(' ') {
                let found = Look::find(&format!("hello{name}"), false).unwrap();
                assert_eq!(
                    (&found.ciphers, &found.items, found.is_shuffled),
                    (&look.ciphers, &look.items, look.is_shuffled)
                );
            }
        }
        for name in ["", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomizednoalpn"] {
            assert!(!Look::find(name, false).unwrap().ciphers.is_empty(), "{name}");
            assert!(Look::find(name, true).unwrap().shares().contains(&HYBRID), "{name}");
        }
        assert_eq!(Look::find("ios", true).unwrap(), Look::find("hellosafari_26_3", false).unwrap());
        assert!(Look::find("netscape", false).unwrap_err().to_string().contains("netscape"));
    }

    #[test]
    fn chance_leaves_what_is_needed() {
        for _ in 0..200 {
            let look = randomized(true, false).unwrap();
            assert!(look.ciphers[0] >> 8 == 0x13 && look.knows(0x0304) && look.shares().contains(&X25519));
            assert!(look.items.contains(&Item::Protocols(Vec::new())) && look.resumes());
            assert!(look.shares().iter().all(|group| look.list(GROUPS).contains(group)));
            assert!(!randomized(false, true).unwrap().items.contains(&Item::Protocols(Vec::new())));
        }
    }

    #[test]
    fn the_config_decides_how_a_plain_one_looks() {
        let plain = |ciphers: &[&'static str], groups: &[&'static str], versions| {
            Plain { ciphers: ciphers.to_vec(), groups: groups.to_vec(), versions }.look()
        };
        let usual = plain(&[], &[], 0x0303..=0x0304).unwrap();
        assert_eq!((usual.ciphers.len(), usual.shares()), (9, &[HYBRID, X25519][..]));
        let old = plain(&["TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305"], &["P256"], 0x0303..=0x0303).unwrap();
        assert_eq!((&old.ciphers[..], old.list(VERSIONS)), (&[0xcca8][..], &[0x0303][..]));
        let new = plain(&[], &["CurveP384", "X25519"], 0x0304..=0x0304).unwrap();
        assert_eq!((new.ciphers.len(), new.shares(), new.knows(0x0303)), (3, &[P384][..], false));
        assert!(plain(&["TLS_RSA_WITH_RC4_128_SHA"], &[], 0x0303..=0x0303).is_err());
        assert!(plain(&[], &["X25519MLKEM768"], 0x0303..=0x0303).is_err());
        assert!(plain(&[], &["P224"], 0x0303..=0x0304).is_err());
        assert!(plain(&[], &[], 0x0301..=0x0302).is_err());
    }
}
