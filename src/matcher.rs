//! Xray geodat.proto. Decode the selected category only.
use aho_corasick::AhoCorasick;
use anyhow::{Context, Result, bail, ensure};
use prost::Message;
use regex::RegexSet;
use std::{collections::HashSet, fs, net::IpAddr, path::Path};

#[derive(Message)]
struct List {
    #[prost(bytes = "vec", repeated, tag = "1")]
    entries: Vec<Vec<u8>>,
}
#[derive(Message)]
struct Group {
    #[prost(string, tag = "1")]
    code: String,
    #[prost(bytes = "vec", repeated, tag = "2")]
    values: Vec<Vec<u8>>,
}
#[derive(Message)]
struct Cidr {
    #[prost(bytes = "vec", tag = "1")]
    ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}
#[derive(Message)]
struct Site {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attrs: Vec<Attr>,
}
#[derive(Message)]
struct Attr {
    #[prost(string, tag = "1")]
    name: String,
}

fn group(path: &Path, file: &str, code: &str) -> Result<Group> {
    let all = List::decode(
        fs::read(path.join(file))
            .with_context(|| format!("read {file}"))?
            .as_slice(),
    )?;
    for entry in all.entries {
        let category = Group::decode(&*entry)?;
        if category.code.eq_ignore_ascii_case(code) {
            return Ok(category);
        }
    }
    bail!("missing {code} in {file}")
}

pub struct Domains {
    full: HashSet<String>,
    suffix: HashSet<String>,
    keyword: Option<AhoCorasick>,
    regex: RegexSet,
}
impl Domains {
    pub fn new(items: &[String], path: &Path) -> Result<Self> {
        let (mut full, mut suffix, mut keyword, mut regex) =
            (HashSet::new(), HashSet::new(), vec![], vec![]);
        let mut add = |kind: i32, value: &str| -> Result<()> {
            ensure!(!value.is_empty(), "empty domain matcher");
            match kind {
                0 => keyword.push(value.to_ascii_lowercase()),
                1 => regex.push(value.to_owned()),
                2 => {
                    suffix.insert(value.to_ascii_lowercase());
                }
                3 => {
                    full.insert(value.to_ascii_lowercase());
                }
                _ => bail!("invalid domain type"),
            }
            Ok(())
        };
        for item in items {
            if let Some(key) = item.strip_prefix("geosite:") {
                let mut parts = key.split('@');
                let code = parts.next().unwrap();
                let attrs: Vec<_> = parts.collect();
                for data in group(path, "geosite.dat", code)?.values {
                    let site = Site::decode(&*data)?;
                    if attrs.iter().all(|a| {
                        site.attrs
                            .iter()
                            .any(|v| v.name.eq_ignore_ascii_case(a.trim_start_matches('!')))
                            != a.starts_with('!')
                    }) {
                        add(site.kind, &site.value)?;
                    }
                }
            } else {
                let (kind, value) = match item.split_once(':') {
                    Some(("regexp", v)) => (1, v),
                    Some(("full", v)) => (3, v),
                    Some(("domain", v)) => (2, v),
                    Some(("keyword", v)) => (0, v),
                    None => (0, item.as_str()),
                    _ => bail!("unsupported domain matcher {item}"),
                };
                add(kind, value)?;
            }
        }
        Ok(Self {
            full,
            suffix,
            keyword: if keyword.is_empty() {
                None
            } else {
                Some(AhoCorasick::new(keyword)?)
            },
            regex: RegexSet::new(regex)?,
        })
    }
    pub fn matches(&self, domain: &str) -> bool {
        if self.full.contains(domain)
            || self.keyword.as_ref().is_some_and(|k| k.is_match(domain))
            || self.regex.is_match(domain)
        {
            return true;
        }
        if self.suffix.is_empty() {
            return false;
        }
        let mut part = domain;
        loop {
            if self.suffix.contains(part) {
                return true;
            }
            match part.split_once('.') {
                Some((_, rest)) => part = rest,
                None => return false,
            }
        }
    }
}

#[derive(Default)]
pub struct Networks {
    v4: Vec<(u128, u128)>,
    v6: Vec<(u128, u128)>,
    inverted: Vec<Networks>,
}
impl Networks {
    fn add(&mut self, ip: IpAddr, prefix: u32) -> Result<()> {
        let (bits, n, ranges) = match ip {
            IpAddr::V4(a) => (32, u32::from(a) as u128, &mut self.v4),
            IpAddr::V6(a) => (128, u128::from(a), &mut self.v6),
        };
        ensure!(prefix <= bits, "invalid CIDR");
        let mask = u128::MAX.checked_shl(bits - prefix).unwrap_or(0);
        ranges.push((n & mask, n | !mask));
        Ok(())
    }
    pub fn new(items: &[String], path: &Path) -> Result<Self> {
        let mut me = Self::default();
        for item in items {
            if let Some(code) = item.strip_prefix("geoip:") {
                if let Some(name) = code.strip_prefix('!') {
                    me.inverted
                        .push(Self::new(&[format!("geoip:{name}")], path)?);
                    continue;
                }
                for data in group(path, "geoip.dat", code)?.values {
                    let cidr = Cidr::decode(&*data)?;
                    let ip = match cidr.ip.len() {
                        4 => IpAddr::from(<[u8; 4]>::try_from(&*cidr.ip)?),
                        16 => IpAddr::from(<[u8; 16]>::try_from(&*cidr.ip)?),
                        _ => bail!("invalid GeoIP"),
                    };
                    me.add(ip, cidr.prefix)?;
                }
            } else {
                let (addr, prefix) = item
                    .split_once('/')
                    .map_or((item.as_str(), None), |(s, n)| (s, Some(n)));
                let ip = addr.parse::<IpAddr>()?;
                me.add(
                    ip,
                    prefix
                        .map(str::parse)
                        .transpose()?
                        .unwrap_or(if ip.is_ipv4() { 32 } else { 128 }),
                )?;
            }
        }
        for ranges in [&mut me.v4, &mut me.v6] {
            ranges.sort_unstable();
            let mut used = 0;
            for i in 0..ranges.len() {
                let (start, end) = ranges[i];
                if used > 0 && start <= ranges[used - 1].1.saturating_add(1) {
                    ranges[used - 1].1 = ranges[used - 1].1.max(end)
                } else {
                    ranges[used] = (start, end);
                    used += 1
                }
            }
            ranges.truncate(used);
            ranges.shrink_to_fit();
        }
        Ok(me)
    }
    pub fn matches(&self, ip: IpAddr) -> bool {
        let (n, ranges) = match ip.to_canonical() {
            IpAddr::V4(a) => (u32::from(a) as u128, &self.v4),
            IpAddr::V6(a) => (u128::from(a), &self.v6),
        };
        let i = ranges.partition_point(|r| r.0 <= n);
        i > 0 && n <= ranges[i - 1].1 || self.inverted.iter().any(|r| !r.matches(ip))
    }
}
