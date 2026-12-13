use crate::{address::host, route::Addr};

fn take<'a>(input: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (chunk, rest) = input.split_at_checked(n)?;
    *input = rest;
    Some(chunk)
}
fn item<'a>(input: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let len = take(input, size)?
        .iter()
        .fold(0usize, |a, &b| a * 256 + b as usize);
    take(input, len)
}
fn extension(mut data: &[u8], id: u16) -> Option<&[u8]> {
    while !data.is_empty() {
        let kind = take(&mut data, 2)?;
        let content = item(&mut data, 2)?;
        if kind == id.to_be_bytes() {
            return Some(content);
        }
    }
    None
}
pub fn server_tls13(mut hello: &[u8]) -> bool {
    fn parse(data: &mut &[u8]) -> Option<bool> {
        if take(data, 34)?[..2] != [3, 3] || item(data, 1)?.len() > 32 {
            return None;
        }
        let cipher = u16::from_be_bytes(take(data, 2)?.try_into().ok()?);
        if take(data, 1)? != [0] {
            return None;
        }
        let ext = item(data, 2)?;
        Some(
            data.is_empty() && (0x1301..=0x1304).contains(&cipher) && extension(ext, 43)? == [3, 4],
        )
    }
    parse(&mut hello).unwrap_or(false)
}
pub fn client_name(mut hello: &[u8]) -> Option<&str> {
    if take(&mut hello, 1)? != [1] {
        return None;
    }
    let mut data = item(&mut hello, 3)?;
    take(&mut data, 34)?;
    item(&mut data, 1)?;
    item(&mut data, 2)?;
    item(&mut data, 1)?;
    let mut names = extension(item(&mut data, 2)?, 0)?;
    let mut names = item(&mut names, 2)?;
    if take(&mut names, 1)? != [0] {
        return None;
    }
    std::str::from_utf8(item(&mut names, 2)?).ok()
}
fn http_host(data: &[u8]) -> Option<&str> {
    for line in data.split(|&c| c == b'\n').skip(1) {
        if line == b"\r" {
            break;
        }
        if line
            .get(..5)
            .is_some_and(|v| v.eq_ignore_ascii_case(b"host:"))
        {
            let host = std::str::from_utf8(&line[5..]).ok()?.trim();
            if let Some(ip) = host.strip_prefix('[') {
                return Some(ip.split_once(']')?.0);
            }
            return host.split(':').next();
        }
    }
    None
}
pub fn incomplete(data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    if data[0] == 22 {
        return data.len() < 5 || data.len() < 5 + u16::from_be_bytes([data[3], data[4]]) as usize;
    }
    if data[0] == 19 {
        return data.len() < 20;
    }
    [
        b"GET ".as_slice(),
        b"POST ",
        b"HEAD ",
        b"OPTIONS ",
        b"PUT ",
        b"DELETE ",
        b"PATCH ",
        b"CONNECT ",
    ]
    .iter()
    .any(|m| m.starts_with(data) || data.starts_with(m))
        && !data.windows(4).any(|w| w == b"\r\n\r\n")
}
pub fn inspect(addr: Addr, data: &[u8]) -> (Addr, &'static str) {
    let (protocol, name) = if data.starts_with(b"\x13BitTorrent protocol") {
        ("bittorrent", None)
    } else if data.starts_with(&[22, 3]) && data.len() >= 5 {
        ("tls", client_name(&data[5..]))
    } else if data
        .split(|&c| c == b'\n')
        .next()
        .is_some_and(|line| line.windows(6).any(|s| s == b" HTTP/"))
    {
        ("http", http_host(data))
    } else {
        ("", None)
    };
    (
        name.and_then(|n| host(n, addr.port()).ok()).unwrap_or(addr),
        protocol,
    )
}

fn varint(input: &mut &[u8]) -> Option<usize> {
    let n = 1 << (*input.first()? >> 6);
    let bytes = take(input, n)?;
    let value = bytes[1..]
        .iter()
        .fold(u64::from(bytes[0] & 63), |v, b| (v << 8) | u64::from(*b));
    value.try_into().ok()
}

// Decode only the public QUIC Initial used for routing. A partial or
// unsupported frame falls back to the original destination.
fn quic_initial(mut input: &[u8]) -> Option<String> {
    use rustls::{Side, crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256, quic::Version};
    let mut first = take(&mut input, 1)?[0];
    let version = match (first & 0xf0, take(&mut input, 4)?) {
        (0xc0, [0, 0, 0, 1]) => Version::V1,
        (0xc0, [255, 0, 0, 29]) => Version::V1Draft,
        (0xd0, [0x6b, 0x33, 0x43, 0xcf]) => Version::V2,
        _ => return None,
    };
    let mut header = vec![first];
    let before = input;
    let dcid = item(&mut input, 1)?;
    if dcid.len() > 20 || item(&mut input, 1)?.len() > 20 {
        return None;
    }
    let token_len = varint(&mut input)?;
    take(&mut input, token_len)?;
    let size = varint(&mut input)?;
    let body = take(&mut input, size)?;
    let keys = TLS13_AES_128_GCM_SHA256
        .tls13()?
        .quic_suite()?
        .keys(dcid, Side::Server, version)
        .remote;
    let mut pn: [u8; 4] = body.get(..4)?.try_into().ok()?;
    keys.header
        .decrypt_in_place(
            body.get(4..4 + keys.header.sample_len())?,
            &mut first,
            &mut pn,
        )
        .ok()?;
    let n = 1 + usize::from(first & 3);
    header[0] = first;
    header.extend(match version {
        Version::V1 => [0, 0, 0, 1],
        Version::V1Draft => [255, 0, 0, 29],
        _ => [0x6b, 0x33, 0x43, 0xcf],
    });
    header.extend(&before[..before.len() - input.len() - size]);
    header.extend(&pn[..n]);
    let number = pn[..n].iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
    let mut payload = body[n..].to_vec();
    let mut frames = keys
        .packet
        .decrypt_in_place(number, &header, &mut payload)
        .ok()?;
    while !frames.is_empty() {
        match varint(&mut frames)? {
            0 | 1 => (),
            6 => {
                let offset = varint(&mut frames)?;
                let len = varint(&mut frames)?;
                let chunk = take(&mut frames, len)?;
                if offset == 0 {
                    return client_name(chunk).map(str::to_owned);
                }
            }
            _ => return None,
        }
    }
    None
}
pub fn datagram(addr: Addr, data: &[u8]) -> (Addr, &'static str) {
    if data.len() >= 1200
        && data[0] & 0xc0 == 0xc0
        && let Some(name) = quic_initial(data)
    {
        return (host(&name, addr.port()).unwrap_or(addr), "quic");
    }
    let utp = if data.len() >= 20 && data[0] & 15 == 1 && data[0] >> 4 <= 4 && data[1] <= 1 {
        let time = u32::from_be_bytes(data[4..8].try_into().unwrap());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u32;
        (now.wrapping_sub(time) as i32).unsigned_abs() < 60_000_000
    } else {
        false
    };
    if utp || (data.starts_with(b"d1:") && data.windows(6).any(|s| s == b"1:y1:q")) {
        (addr, "bittorrent")
    } else {
        (addr, "")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{Side, crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256, quic::Version};
    fn vector(data: &[u8]) -> Vec<u8> {
        let mut v = (data.len() as u16).to_be_bytes().to_vec();
        v.extend(data);
        v
    }
    #[test]
    fn client_hello_and_quic_route_sni() {
        let mut name = vec![0];
        name.extend(vector(b"unit.test"));
        let mut ext = vec![0, 0];
        ext.extend(vector(&vector(&name)));
        let mut body = vec![0; 34];
        body.extend([0, 0, 2, 19, 1, 1, 0]);
        body.extend(vector(&ext));
        let mut hello = vec![1, 0, 0, body.len() as u8];
        hello.extend(body);
        assert_eq!(client_name(&hello), Some("unit.test"));
        let mut tls = vec![22, 3, 1];
        tls.extend(vector(&hello));
        let original = Addr::SocketAddress("192.0.2.1:443".parse().unwrap());
        assert_eq!(
            inspect(original.clone(), &tls).0.to_string(),
            "unit.test:443"
        );
        let dcid = b"testcid!";
        for (version, kind, number) in [(Version::V1, 0xc0, 1u32), (Version::V2, 0xd0, 0x6b3343cf)]
        {
            let mut header = vec![kind];
            header.extend(number.to_be_bytes());
            header.push(8);
            header.extend(dcid);
            header.extend([0, 0]);
            let size = 1200 - header.len() - 2;
            header.extend(((size as u16) | 0x4000).to_be_bytes());
            header.push(0);
            let mut payload = vec![6, 0, 0x40, hello.len() as u8];
            payload.extend(&hello);
            payload.resize(size - 17, 0);
            let keys = TLS13_AES_128_GCM_SHA256
                .tls13()
                .unwrap()
                .quic_suite()
                .unwrap()
                .keys(dcid, Side::Client, version)
                .local;
            let tag = keys
                .packet
                .encrypt_in_place(0, &header, &mut payload)
                .unwrap();
            payload.extend(tag.as_ref());
            let (first, rest) = header.split_first_mut().unwrap();
            keys.header
                .encrypt_in_place(
                    &payload[3..3 + keys.header.sample_len()],
                    first,
                    std::slice::from_mut(rest.last_mut().unwrap()),
                )
                .unwrap();
            header.extend(payload);
            assert_eq!(
                datagram(original.clone(), &header),
                (Addr::DomainNameAddress("unit.test".into(), 443), "quic")
            );
            header[100] ^= 1;
            assert_eq!(datagram(original.clone(), &header), (original.clone(), ""));
        }
    }
    #[test]
    fn truncated_bytes_do_not_panic() {
        let data = [0xc0, 0, 0, 0, 1, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64, 16];
        for i in 0..=data.len() {
            assert_eq!(quic_initial(&data[..i]), None);
            assert_eq!(client_name(&data[..i]), None);
        }
    }
}
