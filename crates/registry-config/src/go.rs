//! The pieces of Go's standard library that containerd's registry config code calls, which Rust's has no equal of.
//!
//! Ported from Go at go1.27.4 (Copyright 2009 The Go Authors, BSD-3-Clause, `NOTICE`): `net/url/url.go` (`Parse`),
//! `path/path.go` (`Clean`), `path/filepath/match.go` (`Match`, `Glob`), `time/format.go` (`ParseDuration`) and
//! `net/ipsock.go` (`SplitHostPort`). The `hosts` and `config` differential tests run them against containerd.

use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Text that Go's parser refuses.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct Refused(String);

fn refuse(message: impl Into<String>) -> Refused {
    Refused(message.into())
}

/// The parts of a URL that `hosts.toml` reads: Go's `url.Parse` result without user, query and fragment.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Url {
    pub(crate) scheme: String,
    pub(crate) host: String,
    /// Percent-decoded.
    pub(crate) path: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Host,
    Zone,
    Path,
    UserPassword,
    Fragment,
}

/// Go's `url.Parse`.
pub(crate) fn parse_url(raw: &str) -> Result<Url, Refused> {
    let (without_fragment, fragment) = match raw.split_once('#') {
        Some((url, fragment)) => (url, Some(fragment)),
        None => (raw, None),
    };
    let url = parse_without_fragment(without_fragment)?;
    if let Some(fragment) = fragment {
        unescape(fragment, Mode::Fragment)?;
    }
    Ok(url)
}

fn parse_without_fragment(raw: &str) -> Result<Url, Refused> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(refuse("invalid control character in URL"));
    }
    let mut url = Url::default();
    if raw == "*" {
        "*".clone_into(&mut url.path);
        return Ok(url);
    }
    let (scheme, rest) = get_scheme(raw)?;
    url.scheme = scheme.to_ascii_lowercase();
    // Go cuts a lone trailing `?` apart to set `ForceQuery`, which is not kept: the same cut as any query's.
    let mut rest = rest.split_once('?').map_or(rest, |(before, _query)| before);
    if !rest.starts_with('/') {
        if !url.scheme.is_empty() {
            // An opaque URL: no host, no path.
            return Ok(url);
        }
        let segment = rest.split('/').next().unwrap_or_default();
        if segment.contains(':') {
            return Err(refuse("first path segment in URL cannot contain colon"));
        }
    }
    if (!url.scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
        let after = &rest[2..];
        let (authority, path) = after.find('/').map_or((after, ""), |i| after.split_at(i));
        url.host = parse_authority(&url.scheme, authority)?;
        rest = path;
    }
    url.path = unescape(rest, Mode::Path)?;
    Ok(url)
}

fn get_scheme(raw: &str) -> Result<(&str, &str), Refused> {
    for (i, c) in raw.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' => {
                if i == 0 {
                    return Ok(("", raw));
                }
            }
            b':' => {
                if i == 0 {
                    return Err(refuse("missing protocol scheme"));
                }
                return Ok((&raw[..i], &raw[i + 1..]));
            }
            _ => return Ok(("", raw)),
        }
    }
    Ok(("", raw))
}

fn parse_authority(scheme: &str, authority: &str) -> Result<String, Refused> {
    let Some(at) = authority.rfind('@') else {
        return parse_host(scheme, authority);
    };
    let host = parse_host(scheme, &authority[at + 1..])?;
    let userinfo = &authority[..at];
    if !userinfo.chars().all(valid_userinfo) {
        return Err(refuse("net/url: invalid userinfo"));
    }
    match userinfo.split_once(':') {
        None => {
            unescape(userinfo, Mode::UserPassword)?;
        }
        Some((user, password)) => {
            unescape(user, Mode::UserPassword)?;
            unescape(password, Mode::UserPassword)?;
        }
    }
    Ok(host)
}

fn valid_userinfo(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-._:~!$&'()*+,;=%@".contains(c)
}

fn parse_host(scheme: &str, host: &str) -> Result<String, Refused> {
    match host.rfind('[') {
        Some(0) => return parse_ip_literal(host),
        Some(_) => return Err(refuse("invalid IP-literal")),
        None => {}
    }
    if let Some(first) = host.find(':') {
        let last = host.rfind(':').unwrap_or(first);
        // Go refuses several colons in an http(s) host; GODEBUG=urlstrictcolons=0 is not set.
        let i = if scheme == "http" || scheme == "https" {
            first
        } else {
            last
        };
        let colon_port = &host[i..];
        if !valid_optional_port(colon_port) {
            return Err(refuse(format!("invalid port {colon_port:?} after host")));
        }
    }
    unescape(host, Mode::Host)
}

/// An IP-literal of RFC 3986 and RFC 6874: `[fe80::1]`, `[fe80::1%25en0]`, `[fe80::1]:80`.
fn parse_ip_literal(host: &str) -> Result<String, Refused> {
    let Some(close) = host.rfind(']') else {
        return Err(refuse("missing ']' in host"));
    };
    let colon_port = &host[close + 1..];
    if !valid_optional_port(colon_port) {
        return Err(refuse(format!("invalid port {colon_port:?} after host")));
    }
    let colon_port = unescape(colon_port, Mode::Host)?;
    let hostname = &host[1..close];
    // RFC 6874: `%25` introduces the zone, whose escapes are free within limits.
    let unescaped = match hostname.find("%25") {
        Some(zone) => {
            unescape(&hostname[..zone], Mode::Host)? + &unescape(&hostname[zone..], Mode::Zone)?
        }
        None => unescape(hostname, Mode::Host)?,
    };
    // Only an IPv6 address can be enclosed by square brackets (`netip.ParseAddr`, a zone is any non-empty text).
    let (address, zone) = match unescaped.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (unescaped.as_str(), None),
    };
    if address.parse::<Ipv6Addr>().is_err() || zone == Some("") {
        return Err(refuse("invalid host: not an IPv6 address"));
    }
    Ok(format!("[{unescaped}]{colon_port}"))
}

fn valid_optional_port(port: &str) -> bool {
    match port.strip_prefix(':') {
        None => port.is_empty(),
        Some(digits) => digits.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// The bytes Go refuses in a host, as `shouldEscape(c, encodeHost)` says.
fn host_byte_refused(c: u8) -> bool {
    !(c.is_ascii_alphanumeric() || b"!$&'()*+,;=:[]<>\"".contains(&c) || b"-_.~".contains(&c))
}

fn unescape(s: &str, mode: Mode) -> Result<String, Refused> {
    let bytes = s.as_bytes();
    let hex = |b: u8| char::from(b).to_digit(16);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let digits = bytes
                    .get(i + 1)
                    .copied()
                    .and_then(hex)
                    .zip(bytes.get(i + 2).copied().and_then(hex));
                let Some((high, low)) = digits else {
                    let escape: String = s[i..].chars().take(3).collect();
                    return Err(refuse(format!("invalid URL escape {escape:?}")));
                };
                let escape = &s[i..i + 3];
                if mode == Mode::Host && high < 8 && escape != "%25" {
                    return Err(refuse(format!("invalid URL escape {escape:?}")));
                }
                let value = u8::try_from(high << 4 | low).unwrap_or_default();
                if mode == Mode::Zone
                    && escape != "%25"
                    && value != b' '
                    && host_byte_refused(value)
                {
                    return Err(refuse(format!("invalid URL escape {escape:?}")));
                }
                out.push(value);
                i += 3;
            }
            c => {
                if matches!(mode, Mode::Host | Mode::Zone) && c < 0x80 && host_byte_refused(c) {
                    return Err(refuse(format!(
                        "invalid character {:?} in host name",
                        char::from(c)
                    )));
                }
                out.push(c);
                i += 1;
            }
        }
    }
    // Go keeps the bytes of an escape that is not UTF-8; a `String` cannot.
    String::from_utf8(out).map_err(|_| refuse("URL escape decodes to invalid UTF-8"))
}

/// Go's `path.Clean`.
pub(crate) fn clean_path(path: &str) -> String {
    if path.is_empty() {
        return ".".to_owned();
    }
    let bytes = path.as_bytes();
    let rooted = bytes[0] == b'/';
    let n = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let (mut r, mut dotdot) = (0, 0);
    if rooted {
        out.push(b'/');
        r = 1;
        dotdot = 1;
    }
    while r < n {
        if bytes[r] == b'/' || (bytes[r] == b'.' && (r + 1 == n || bytes[r + 1] == b'/')) {
            r += 1;
        } else if bytes[r] == b'.' && bytes[r + 1] == b'.' && (r + 2 == n || bytes[r + 2] == b'/') {
            r += 2;
            if out.len() > dotdot {
                // Drop back to the previous '/', which goes too.
                let mut dropped = out.pop();
                while out.len() > dotdot && dropped != Some(b'/') {
                    dropped = out.pop();
                }
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            while r < n && bytes[r] != b'/' {
                out.push(bytes[r]);
                r += 1;
            }
        }
    }
    if out.is_empty() {
        return ".".to_owned();
    }
    // Only whole bytes of the input and ASCII were pushed, at the boundaries of its '/'.
    String::from_utf8(out).unwrap_or_default()
}

/// The longest duration Go's `time.ParseDuration` sums before it overflows: 2^63 ns.
const LIMIT: u64 = 1 << 63;

/// Go's `time.ParseDuration`; `None` for a negative duration, which a [`Duration`] cannot hold.
pub(crate) fn parse_duration(input: &str) -> Result<Option<Duration>, Refused> {
    let invalid = || refuse(format!("time: invalid duration {input:?}"));
    let mut s = input;
    let mut negative = false;
    if let Some(rest) = s.strip_prefix(['-', '+']) {
        negative = s.starts_with('-');
        s = rest;
    }
    if s == "0" {
        return Ok(Some(Duration::ZERO));
    }
    if s.is_empty() {
        return Err(invalid());
    }
    let mut total: u64 = 0;
    while !s.is_empty() {
        if !(s.starts_with('.') || s.starts_with(|c: char| c.is_ascii_digit())) {
            return Err(invalid());
        }
        let (mut whole, rest) = leading_int(s).ok_or_else(invalid)?;
        let pre = rest.len() != s.len();
        s = rest;
        let (mut fraction, mut scale, mut post) = (0u64, 1f64, false);
        if let Some(rest) = s.strip_prefix('.') {
            let (f, sc, rest) = leading_fraction(rest);
            post = rest.len() != s.len() - 1;
            (fraction, scale, s) = (f, sc, rest);
        }
        if !pre && !post {
            return Err(invalid());
        }
        let unit_len = s
            .find(|c: char| c == '.' || c.is_ascii_digit())
            .unwrap_or(s.len());
        if unit_len == 0 {
            return Err(refuse(format!("time: missing unit in duration {input:?}")));
        }
        let (unit, rest) = s.split_at(unit_len);
        s = rest;
        let nanos: u64 = match unit {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => {
                return Err(refuse(format!(
                    "time: unknown unit {unit:?} in duration {input:?}"
                )));
            }
        };
        if whole > LIMIT / nanos {
            return Err(invalid());
        }
        whole *= nanos;
        if fraction > 0 {
            // Go truncates the float product to an integer.
            #[expect(
                clippy::cast_precision_loss,
                reason = "Go does the same sum in float64"
            )]
            let extra = fraction as f64 * (nanos as f64 / scale);
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "Go converts the same float64 to uint64"
            )]
            let extra = extra as u64;
            whole += extra;
            if whole > LIMIT {
                return Err(invalid());
            }
        }
        // Go adds into a uint64 that wraps: 2^63 twice sums to zero, which Go then accepts
        // (go1.27.4 `src/time/format.go:1719`).
        total = total.wrapping_add(whole);
        if total > LIMIT {
            return Err(invalid());
        }
    }
    if total == 0 {
        return Ok(Some(Duration::ZERO));
    }
    if negative {
        return Ok(None);
    }
    if total > i64::MAX.unsigned_abs() {
        return Err(invalid());
    }
    Ok(Some(Duration::from_nanos(total)))
}

/// Go's `leadingInt`: the digits at the start, and the rest; `None` on overflow.
fn leading_int(s: &str) -> Option<(u64, &str)> {
    let mut x: u64 = 0;
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    for b in s[..end].bytes() {
        if x > (1 << 63) / 10 {
            return None;
        }
        x = x * 10 + u64::from(b - b'0');
        if x > 1 << 63 {
            return None;
        }
    }
    Some((x, &s[end..]))
}

/// Go's `leadingFraction`: the digits of a fraction as an integer, their scale, and the rest; digits that overflow
/// are dropped.
fn leading_fraction(s: &str) -> (u64, f64, &str) {
    let (mut x, mut scale, mut overflow) = (0u64, 1f64, false);
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    for b in s[..end].bytes() {
        if overflow {
            continue;
        }
        // Go also refuses `x > (1<<63-1)/10` first; any such `x` makes `y` exceed 1<<63 here, so one check does both.
        let y = x
            .checked_mul(10)
            .and_then(|x| x.checked_add(u64::from(b - b'0')))
            .filter(|&y| y <= 1 << 63);
        let Some(y) = y else {
            overflow = true;
            continue;
        };
        x = y;
        scale *= 10.0;
    }
    (x, scale, &s[end..])
}

/// Go's `net.SplitHostPort`, `None` where it errors.
pub(crate) fn split_host_port(hostport: &str) -> Option<(&str, &str)> {
    let i = hostport.rfind(':')?;
    let (host, j, k);
    if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        // The first ']' must come just before the last ':'. Anything else is a missing port or too many colons.
        if end + 1 != i {
            return None;
        }
        host = &hostport[1..end];
        (j, k) = (1, end + 1);
    } else {
        host = &hostport[..i];
        if host.contains(':') {
            return None;
        }
        (j, k) = (0, 0);
    }
    if hostport[j..].contains('[') || hostport[k..].contains(']') {
        return None;
    }
    Some((host, &hostport[i + 1..]))
}

/// Go's `docker.IsLocalhost`: `localhost`, or a loopback IP, with or without a port.
pub(crate) fn is_localhost(host: &str) -> bool {
    let host = split_host_port(host).map_or(host, |(host, _port)| host);
    host == "localhost"
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// A pattern that Go's `filepath.Match` calls malformed.
#[derive(Debug, thiserror::Error)]
#[error("syntax error in pattern")]
pub(crate) struct BadPattern;

/// Go's `filepath.Match` on Unix.
fn matches(pattern: &str, name: &str) -> Result<bool, BadPattern> {
    let mut pattern = pattern.as_bytes();
    let mut name = name.as_bytes();
    'pattern: while !pattern.is_empty() {
        let (star, chunk, rest) = scan_chunk(pattern);
        pattern = rest;
        if star && chunk.is_empty() {
            return Ok(!name.contains(&b'/'));
        }
        let first = match_chunk(chunk, name);
        if let Ok(Some(rest_of_name)) = first
            && (rest_of_name.is_empty() || !pattern.is_empty())
        {
            name = rest_of_name;
            continue;
        }
        first?;
        if star {
            let mut i = 0;
            while i < name.len() && name[i] != b'/' {
                let attempt = match_chunk(chunk, &name[i + 1..]);
                if let Ok(Some(rest_of_name)) = attempt {
                    if pattern.is_empty() && !rest_of_name.is_empty() {
                        i += 1;
                        continue;
                    }
                    name = rest_of_name;
                    continue 'pattern;
                }
                attempt?;
                i += 1;
            }
        }
        return Ok(false);
    }
    Ok(name.is_empty())
}

fn scan_chunk(mut pattern: &[u8]) -> (bool, &[u8], &[u8]) {
    let mut star = false;
    while pattern.first() == Some(&b'*') {
        pattern = &pattern[1..];
        star = true;
    }
    let mut in_range = false;
    let mut i = 0;
    while i < pattern.len() {
        match pattern[i] {
            b'\\' => {
                if i + 1 < pattern.len() {
                    i += 1;
                }
            }
            b'[' => in_range = true,
            b']' => in_range = false,
            b'*' if !in_range => break,
            _ => {}
        }
        i += 1;
    }
    (star, &pattern[..i], &pattern[i..])
}

/// A character and its length in bytes; Go's `utf8.DecodeRune`, with U+FFFD and 1 for bytes that are not UTF-8.
fn decode_rune(bytes: &[u8]) -> (char, usize) {
    for len in 1..=bytes.len().min(4) {
        if let Ok(text) = std::str::from_utf8(&bytes[..len])
            && let Some(c) = text.chars().next()
        {
            return (c, len);
        }
    }
    (char::REPLACEMENT_CHARACTER, 1)
}

fn match_chunk<'s>(mut chunk: &[u8], mut s: &'s [u8]) -> Result<Option<&'s [u8]>, BadPattern> {
    let mut failed = false;
    while !chunk.is_empty() {
        if !failed && s.is_empty() {
            failed = true;
        }
        match chunk[0] {
            b'[' => {
                let mut r = char::REPLACEMENT_CHARACTER;
                if !failed {
                    let (c, n) = decode_rune(s);
                    r = c;
                    s = &s[n..];
                }
                chunk = &chunk[1..];
                let negated = chunk.first() == Some(&b'^');
                if negated {
                    chunk = &chunk[1..];
                }
                let mut matched = false;
                let mut ranges = 0;
                loop {
                    if chunk.first() == Some(&b']') && ranges > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let (lo, rest) = get_esc(chunk)?;
                    chunk = rest;
                    let mut hi = lo;
                    if chunk.first() == Some(&b'-') {
                        let (h, rest) = get_esc(&chunk[1..])?;
                        hi = h;
                        chunk = rest;
                    }
                    if lo <= r && r <= hi {
                        matched = true;
                    }
                    ranges += 1;
                }
                if matched == negated {
                    failed = true;
                }
            }
            b'?' => {
                if !failed {
                    if s[0] == b'/' {
                        failed = true;
                    }
                    let (_, n) = decode_rune(s);
                    s = &s[n..];
                }
                chunk = &chunk[1..];
            }
            c => {
                if c == b'\\' {
                    chunk = &chunk[1..];
                    if chunk.is_empty() {
                        return Err(BadPattern);
                    }
                }
                if !failed {
                    if chunk[0] != s[0] {
                        failed = true;
                    }
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
        }
    }
    Ok((!failed).then_some(s))
}

fn get_esc(mut chunk: &[u8]) -> Result<(char, &[u8]), BadPattern> {
    if chunk.is_empty() || chunk[0] == b'-' || chunk[0] == b']' {
        return Err(BadPattern);
    }
    if chunk[0] == b'\\' {
        chunk = &chunk[1..];
        if chunk.is_empty() {
            return Err(BadPattern);
        }
    }
    let (r, n) = decode_rune(chunk);
    if r == char::REPLACEMENT_CHARACTER && n == 1 {
        return Err(BadPattern);
    }
    let rest = &chunk[n..];
    if rest.is_empty() {
        return Err(BadPattern);
    }
    Ok((r, rest))
}

fn has_meta(path: &str) -> bool {
    path.contains(['*', '?', '[', '\\'])
}

/// Go's `filepath.Glob`: the paths that match, sorted per directory; I/O errors hide a directory.
///
/// Go recurses once per directory level that has metacharacters, and refuses a pattern that reaches 10 000 levels
/// (`globWithLimit`, CVE-2022-30632). This walks the levels in a loop instead, since the recursion overflows a 2 MiB
/// thread stack near 3 000 levels, and refuses the same patterns.
pub(crate) fn glob(pattern: &str) -> Result<Vec<PathBuf>, BadPattern> {
    matches(pattern, "")?;
    if !has_meta(pattern) {
        return Ok(if std::fs::symlink_metadata(pattern).is_ok() {
            vec![PathBuf::from(pattern)]
        } else {
            Vec::new()
        });
    }
    // The last element of each level, from the pattern's own up.
    let mut files = Vec::new();
    let mut pattern = pattern;
    let mut found = loop {
        let (dir, file) = pattern.split_at(pattern.rfind('/').map_or(0, |i| i + 1));
        let dir = match dir {
            "" => ".",
            "/" => "/",
            other => &other[..other.len() - 1],
        };
        if !has_meta(dir) {
            break glob_in(Path::new(dir), file)?;
        }
        if dir == pattern || files.len() + 1 == 10_000 {
            return Err(BadPattern);
        }
        matches(dir, "")?;
        files.push(file);
        pattern = dir;
    };
    while let Some(file) = files.pop() {
        let mut next = Vec::new();
        for parent in found {
            next.extend(glob_in(&parent, file)?);
        }
        found = next;
    }
    Ok(found)
}

fn glob_in(dir: &Path, pattern: &str) -> Result<Vec<PathBuf>, BadPattern> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    let mut found = Vec::new();
    for name in names {
        if matches(pattern, &name)? {
            found.push(join(dir, &name));
        }
    }
    Ok(found)
}

/// Go's `filepath.Join` of a directory and a name: `.` leaves the name alone.
fn join(dir: &Path, name: &str) -> PathBuf {
    if dir == Path::new(".") {
        PathBuf::from(name)
    } else {
        dir.join(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_split_into_scheme_host_and_decoded_path() {
        let url = parse_url("HTTPS://Mirror.example:5000/v2/a%20b?x=1#frag").expect("a url");
        assert_eq!(
            url,
            Url {
                scheme: "https".to_owned(),
                host: "Mirror.example:5000".to_owned(),
                path: "/v2/a b".to_owned()
            }
        );
        assert_eq!(
            parse_url("registry.example").expect("a url").path,
            "registry.example"
        );
        assert_eq!(
            parse_url("http://[fe80::1%25eth0]:80/x")
                .expect("a url")
                .host,
            "[fe80::1%eth0]:80"
        );
        // A space is no control character: a path keeps it.
        assert_eq!(parse_url("http://h/a b").expect("a url").path, "/a b");
        // A byte of 0x80 and above, raw in the host, is not checked as ASCII is.
        assert_eq!(
            parse_url("http://\u{c0}.example/").expect("a url").host,
            "\u{c0}.example"
        );
    }

    /// Go's `urltests`, go1.27.4 `src/net/url/url_test.go:30-663`: the input and the scheme, host and path parsed. An
    /// opaque URL has neither host nor path here. The last row, which Go does not parse, is left out.
    #[test]
    #[expect(clippy::too_many_lines, reason = "Go's table, row for row")]
    fn urls_parse_as_in_gos_own_table() {
        for (raw, scheme, host, path) in [
            ("http://www.google.com", "http", "www.google.com", ""),
            ("http://www.google.com/", "http", "www.google.com", "/"),
            (
                "http://www.google.com/file%20one%26two",
                "http",
                "www.google.com",
                "/file one&two",
            ),
            (
                "http://www.google.com/#file%20one%26two",
                "http",
                "www.google.com",
                "/",
            ),
            (
                "ftp://webmaster@www.google.com/",
                "ftp",
                "www.google.com",
                "/",
            ),
            (
                "ftp://john%20doe@www.google.com/",
                "ftp",
                "www.google.com",
                "/",
            ),
            ("http://www.google.com/?", "http", "www.google.com", "/"),
            (
                "http://www.google.com/?foo=bar?",
                "http",
                "www.google.com",
                "/",
            ),
            (
                "http://www.google.com/?q=go+language",
                "http",
                "www.google.com",
                "/",
            ),
            (
                "http://www.google.com/?q=go%20language",
                "http",
                "www.google.com",
                "/",
            ),
            (
                "http://www.google.com/a%20b?q=c+d",
                "http",
                "www.google.com",
                "/a b",
            ),
            ("http:www.google.com/?q=go+language", "http", "", ""),
            ("http:%2f%2fwww.google.com/?q=go+language", "http", "", ""),
            (
                "mailto:/webmaster@golang.org",
                "mailto",
                "",
                "/webmaster@golang.org",
            ),
            ("mailto:webmaster@golang.org", "mailto", "", ""),
            ("/foo?query=http://bad", "", "", "/foo"),
            ("//foo", "", "foo", ""),
            ("//user@foo/path?a=b", "", "foo", "/path"),
            ("///threeslashes", "", "", "///threeslashes"),
            ("http://user:password@google.com", "http", "google.com", ""),
            ("http://j@ne:password@google.com", "http", "google.com", ""),
            ("http://jane:p@ssword@google.com", "http", "google.com", ""),
            (
                "http://j@ne:password@google.com/p@th?q=@go",
                "http",
                "google.com",
                "/p@th",
            ),
            (
                "http://www.google.com/?q=go+language#foo",
                "http",
                "www.google.com",
                "/",
            ),
            (
                "http://www.google.com/?q=go+language#foo&bar",
                "http",
                "www.google.com",
                "/",
            ),
            (
                "http://www.google.com/?q=go+language#foo%26bar",
                "http",
                "www.google.com",
                "/",
            ),
            ("file:///home/adg/rabbits", "file", "", "/home/adg/rabbits"),
            (
                "file:///C:/FooBar/Baz.txt",
                "file",
                "",
                "/C:/FooBar/Baz.txt",
            ),
            ("MaIlTo:webmaster@golang.org", "mailto", "", ""),
            ("a/b/c", "", "", "a/b/c"),
            (
                // In two pieces, so that no secret scanner takes Go's made-up login for a leak.
                concat!("http://%3Fam:pa%3Fsword", "@google.com"),
                "http",
                "google.com",
                "",
            ),
            ("http://192.168.0.1/", "http", "192.168.0.1", "/"),
            ("http://192.168.0.1:8080/", "http", "192.168.0.1:8080", "/"),
            ("http://[fe80::1]/", "http", "[fe80::1]", "/"),
            ("http://[fe80::1]:8080/", "http", "[fe80::1]:8080", "/"),
            (
                "https://[2001:db8::1]:8443/test/path",
                "https",
                "[2001:db8::1]:8443",
                "/test/path",
            ),
            ("http://[fe80::1%25en0]/", "http", "[fe80::1%en0]", "/"),
            (
                "http://[fe80::1%25en0]:8080/",
                "http",
                "[fe80::1%en0]:8080",
                "/",
            ),
            (
                "http://[fe80::1%25%65%6e%301-._~]/",
                "http",
                "[fe80::1%en01-._~]",
                "/",
            ),
            (
                "http://[fe80::1%25%65%6e%301-._~]:8080/",
                "http",
                "[fe80::1%en01-._~]:8080",
                "/",
            ),
            (
                "http://rest.rsc.io/foo%2fbar/baz%2Fquux?alt=media",
                "http",
                "rest.rsc.io",
                "/foo/bar/baz/quux",
            ),
            ("mysql://a,b,c/bar", "mysql", "a,b,c", "/bar"),
            (
                "scheme://!$&'()*+,;=hello!:1/path",
                "scheme",
                "!$&'()*+,;=hello!:1",
                "/path",
            ),
            (
                "http://host/!$&'()*+,;=:@[hello]",
                "http",
                "host",
                "/!$&'()*+,;=:@[hello]",
            ),
            (
                "http://example.com/oid/[order_id]",
                "http",
                "example.com",
                "/oid/[order_id]",
            ),
            (
                "http://192.168.0.2:8080/foo",
                "http",
                "192.168.0.2:8080",
                "/foo",
            ),
            ("http://192.168.0.2:/foo", "http", "192.168.0.2:", "/foo"),
            (
                "http://[2b01:e34:ef40:7730:8e70:5aff:fefe:edac]:8080/foo",
                "http",
                "[2b01:e34:ef40:7730:8e70:5aff:fefe:edac]:8080",
                "/foo",
            ),
            (
                "http://[2b01:e34:ef40:7730:8e70:5aff:fefe:edac]:/foo",
                "http",
                "[2b01:e34:ef40:7730:8e70:5aff:fefe:edac]:",
                "/foo",
            ),
            (
                "http://hello.世界.com/foo",
                "http",
                "hello.世界.com",
                "/foo",
            ),
            (
                "http://hello.%e4%b8%96%e7%95%8c.com/foo",
                "http",
                "hello.世界.com",
                "/foo",
            ),
            (
                "http://hello.%E4%B8%96%E7%95%8C.com/foo",
                "http",
                "hello.世界.com",
                "/foo",
            ),
            ("http://example.com//foo", "http", "example.com", "//foo"),
            (
                "myscheme://authority<\"hi\">/foo",
                "myscheme",
                "authority<\"hi\">",
                "/foo",
            ),
            (
                "tcp://[2020::2020:20:2020:2020%25Windows%20Loves%20Spaces]:2020",
                "tcp",
                "[2020::2020:20:2020:2020%Windows Loves Spaces]:2020",
                "",
            ),
            (
                "magnet:?xt=urn:btih:c12fe1c06bba254a9dc9f519b335aa7c1367a88a&dn",
                "magnet",
                "",
                "",
            ),
            ("mailto:?subject=hi", "mailto", "", ""),
            (
                "postgres://host1:1,host2:2,host3:3",
                "postgres",
                "host1:1,host2:2,host3:3",
                "",
            ),
            (
                "postgresql://host1:1,host2:2,host3:3",
                "postgresql",
                "host1:1,host2:2,host3:3",
                "",
            ),
            (
                "mongodb://user:password@host1:1,host2:2,host3:3",
                "mongodb",
                "host1:1,host2:2,host3:3",
                "",
            ),
            (
                "mongodb+srv://user:password@host1:1,host2:2,host3:3",
                "mongodb+srv",
                "host1:1,host2:2,host3:3",
                "",
            ),
        ] {
            let want = Url {
                scheme: scheme.to_owned(),
                host: host.to_owned(),
                path: path.to_owned(),
            };
            assert_eq!(parse_url(raw).ok(), Some(want), "{raw}");
        }
    }

    /// Go's `TestParseErrors`, go1.27.4 `src/net/url/url_test.go:1780-1826`, and the absolute URLs of
    /// `parseRequestURLTests` (`:763-781`), which `Parse` reads as `ParseRequestURI` does.
    #[test]
    fn urls_are_refused_as_in_gos_own_tables() {
        for (raw, refused) in [
            ("http://[::1]", false),
            ("http://[::1]:80", false),
            ("http://[::1]:namedport", true),
            ("http://x:namedport", true),
            ("http://[::1]/", false),
            ("http://[::1]a", true),
            ("http://[::1]%23", true),
            ("http://[::1%25en0]", false),
            ("http://[::1]:", false),
            ("http://x:", false),
            ("http://[::1]:%38%30", true),
            ("http://[::1%25%41]", false),
            ("http://[%10::1]", true),
            ("http://[::1]/%48", false),
            ("http://%41:8080/", true),
            ("mysql://x@y(z:123)/foo", true),
            ("mysql://x@y(1.2.3.4:123)/foo", true),
            (" http://foo.com", true),
            ("ht tp://foo.com", true),
            ("ahttp://foo.com", false),
            ("1http://foo.com", true),
            (
                "http://[]%20%48%54%54%50%2f%31%2e%31%0a%4d%79%48%65%61%64%65%72%3a%20%31%32%33%0a%0a/",
                true,
            ),
            ("http://a b.com/", true),
            ("cache_object://foo", true),
            ("cache_object:foo", true),
            ("cache_object:foo/bar", true),
            ("cache_object/:foo/bar", false),
            ("http://[192.168.0.1]/", true),
            ("http://[192.168.0.1]:8080/", true),
            ("http://[::ffff:192.168.0.1]/", false),
            ("http://[::ffff:192.168.0.1000]/", true),
            ("http://[::ffff:192.168.0.1]:8080/", false),
            ("http://[::ffff:c0a8:1]/", false),
            ("http://[not-an-ip]/", true),
            ("http://[fe80::1%foo]/", true),
            ("http://[fe80::1", true),
            ("http://fe80::1]/", true),
            ("http://[test.com]/", true),
            ("http://example.com[::1]", true),
            ("http://example.com[::1", true),
            ("http://[::1", true),
            ("http://.[::1]", true),
            ("http:// [::1]", true),
            ("hxxp://mathepqo[.]serveftp(.)com:9059", true),
            ("https://[1:2:3:4:5:6:7:8]", false),
            ("https://[2001:db8::a:b:c:d]", false),
            ("https://[fe80::1%25eth0]", false),
            ("https://[fe80::abc:def%254]", false),
            ("https://[2001:db8::1]/path", false),
            ("https://[fe80::1%25eth0]/path?query=1", false),
            ("https://[::ffff:192.0.2.1]", false),
            ("https://[:1] ", true),
            ("https://[1:2:3:4:5:6:7:8:9]", true),
            ("https://[1::1::1]", true),
            ("https://[1:2:3:]", true),
            ("https://[ffff::127.0.0.4000]", true),
            ("https://[0:0::test.com]:80", true),
            ("https://[2001:db8::test.com]", true),
            ("https://[test.com]", true),
            ("https://1:2:3:4:5:6:7:8", true),
            ("https://1:2:3:4:5:6:7:8:80", true),
            ("https://example.com:80:", true),
        ] {
            assert_eq!(parse_url(raw).is_err(), refused, "{raw}");
        }
    }

    /// Go's `TestRejectControlCharacters` and `TestInvalidUserPassword`, go1.27.4
    /// `src/net/url/url_test.go:2126-2152`. Go's last row, a lone byte 0x80, is not a `str`.
    #[test]
    fn control_characters_and_bad_userinfo_are_refused_as_go_does() {
        for raw in [
            "http://foo.com/?foo\nbar",
            "http\r://foo.com/",
            "http://foo\x7f.com/",
        ] {
            let refused = parse_url(raw).err().map(|e| e.to_string());
            assert_eq!(
                refused.as_deref(),
                Some("invalid control character in URL"),
                "{raw:?}"
            );
        }
        let refused = parse_url(concat!("http://user^:passwo^rd", "@foo.com/")).err();
        assert_eq!(
            refused.map(|e| e.to_string()).as_deref(),
            Some("net/url: invalid userinfo")
        );
    }

    #[test]
    fn urls_that_go_refuses_are_refused() {
        for bad in [
            "http://a b/",
            "http://[::1/",
            "http://[1.2.3.4]/",
            "http://a:b:80/",
            "http://a:x/",
            "http://x[a]/",
            "http://a%zz/",
            "http://a%41/",
            ":x",
            "1x:y",
            "http://[fe80::1%25]/",
        ] {
            assert!(parse_url(bad).is_err(), "{bad:?} is accepted");
        }
        assert!(parse_url("a:b").is_ok(), "an opaque URL is not refused");
    }

    #[test]
    fn paths_are_cleaned_lexically() {
        for (path, clean) in [
            ("", "."),
            ("a//b/./c/..", "a/b"),
            ("/../a", "/a"),
            ("../../a", "../../a"),
            ("/", "/"),
            ("a/..", "."),
        ] {
            assert_eq!(clean_path(path), clean, "{path:?}");
        }
    }

    #[test]
    fn durations_are_read_as_go_does() {
        for (text, seconds) in [
            ("1m30s", 90.0),
            ("1.5h", 5400.0),
            ("300ms", 0.3),
            ("0", 0.0),
            ("+2s", 2.0),
            ("9223372036854775808ns9223372036854775808ns", 0.0),
            // A fraction longer than 63 bits drops its last digits.
            ("0.12345678901234567890123456789s", 0.123_456_789),
        ] {
            let parsed = parse_duration(text)
                .expect("a duration")
                .expect("not negative")
                .as_secs_f64();
            assert!((parsed - seconds).abs() < 1e-9, "{text}: {parsed}");
        }
        // Go's limit is one nanosecond further below zero than above it.
        for negative in ["-1s", "-9223372036854775808ns"] {
            assert_eq!(
                parse_duration(negative).expect("a duration"),
                None,
                "{negative}"
            );
        }
        assert_eq!(
            parse_duration("-0s").expect("a duration"),
            Some(Duration::ZERO)
        );
        for bad in [
            "",
            "1",
            "1x",
            "s",
            "99999999999999999999s",
            "9223372036854775808ns",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?} is accepted");
        }
    }

    /// Go's `parseDurationTests` and `parseDurationErrorTests`, go1.27.4 `src/time/time_test.go:945-1043`, in
    /// nanoseconds. A negative duration reads as `None`. Go's three error rows of bytes that are not UTF-8 are not a
    /// `str`.
    #[test]
    fn durations_are_read_as_in_gos_own_tables() {
        const NS: i128 = 1;
        const US: i128 = 1_000;
        const MS: i128 = 1_000_000;
        const S: i128 = 1_000_000_000;
        const M: i128 = 60 * S;
        const H: i128 = 60 * M;
        for (text, nanos) in [
            ("0", 0),
            ("5s", 5 * S),
            ("30s", 30 * S),
            ("1478s", 1478 * S),
            ("-5s", -5 * S),
            ("+5s", 5 * S),
            ("-0", 0),
            ("+0", 0),
            ("5.0s", 5 * S),
            ("5.6s", 5 * S + 600 * MS),
            ("5.s", 5 * S),
            (".5s", 500 * MS),
            ("1.0s", S),
            ("1.00s", S),
            ("1.004s", S + 4 * MS),
            ("1.0040s", S + 4 * MS),
            ("100.00100s", 100 * S + MS),
            ("10ns", 10 * NS),
            ("11us", 11 * US),
            ("12\u{b5}s", 12 * US),
            ("12\u{3bc}s", 12 * US),
            ("13ms", 13 * MS),
            ("14s", 14 * S),
            ("15m", 15 * M),
            ("16h", 16 * H),
            ("3h30m", 3 * H + 30 * M),
            ("10.5s4m", 4 * M + 10 * S + 500 * MS),
            ("-2m3.4s", -(2 * M + 3 * S + 400 * MS)),
            (
                "1h2m3s4ms5us6ns",
                H + 2 * M + 3 * S + 4 * MS + 5 * US + 6 * NS,
            ),
            ("39h9m14.425s", 39 * H + 9 * M + 14 * S + 425 * MS),
            ("52763797000ns", 52_763_797_000 * NS),
            ("0.3333333333333333333h", 20 * M),
            ("9007199254740993ns", (1 << 53) + 1),
            ("9223372036854775807ns", (1 << 63) - 1),
            ("9223372036854775.807us", (1 << 63) - 1),
            ("9223372036s854ms775us807ns", (1 << 63) - 1),
            ("-9223372036854775808ns", -(1 << 63)),
            ("-9223372036854775.808us", -(1 << 63)),
            ("-9223372036s854ms775us808ns", -(1 << 63)),
            ("-2562047h47m16.854775808s", -(1 << 63)),
            ("0.100000000000000000000h", 6 * M),
            (
                "0.830103483285477580700h",
                49 * M + 48 * S + 372_539_827 * NS,
            ),
        ] {
            let want = u64::try_from(nanos).ok().map(Duration::from_nanos);
            assert_eq!(parse_duration(text).ok(), Some(want), "{text}");
        }
        for bad in [
            "",
            "3",
            "-",
            "s",
            ".",
            "-.",
            ".s",
            "+.s",
            "1d",
            "\u{fffd}",
            "\u{fffd} hello \u{fffd} world",
            "9223372036854775810ns",
            "9223372036854775808ns",
            "-9223372036854775809ns",
            "9223372036854776us",
            "3000000h",
            "9223372036854775.808us",
            "9223372036854ms775us808ns",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?} is accepted");
        }
    }

    #[test]
    fn host_and_port_split_at_the_last_colon_outside_brackets() {
        assert_eq!(split_host_port("a.io:5000"), Some(("a.io", "5000")));
        assert_eq!(split_host_port("[::1]:80"), Some(("::1", "80")));
        assert_eq!(split_host_port("a.io"), None);
        assert_eq!(split_host_port("::1"), None);
        // A bracket anywhere else is an error, whichever of the two checks sees it.
        for bad in ["a[b:80", "a]b:80", "[a[]:80", "[a]:8]0"] {
            assert_eq!(split_host_port(bad), None, "{bad}");
        }
    }

    #[test]
    fn localhost_is_the_name_and_the_loopback_addresses() {
        assert!(is_localhost("localhost"));
        assert!(is_localhost("localhost:5000"));
        assert!(is_localhost("127.0.0.1:5000"));
        assert!(is_localhost("[::1]:5000"));
        assert!(!is_localhost("a.io"));
        assert!(!is_localhost("10.0.0.1"));
    }

    #[test]
    fn patterns_match_by_segment() {
        for (pattern, name, matched) in [
            ("*.toml", "a.toml", true),
            ("*.toml", "a/b.toml", false),
            ("a?c", "abc", true),
            ("[a-c]x", "bx", true),
            ("[^a-c]x", "bx", false),
            (r"a\*", "a*", true),
            ("*", "", true),
            // The star tries each start in the name, and a try that leaves a rest of the name is not the last.
            ("*a", "aba", true),
            ("*a", "xaab", false),
            ("*a", "xaaa", true),
            ("*/a", "x/a", true),
            ("*/a", "x/b", false),
        ] {
            assert_eq!(
                matches(pattern, name).ok(),
                Some(matched),
                "{pattern} {name}"
            );
        }
        for bad in ["[", "a[b", r"a\", "[a-]"] {
            assert!(matches(bad, "a").is_err(), "{bad:?} is accepted");
        }
    }

    /// Go's `matchTests`, go1.27.4 `src/path/filepath/match_test.go:24-81`; `None` for `ErrBadPattern`. The last rows
    /// are not Go's: no row of Go's has a `*` or a U+FFFD inside brackets.
    #[test]
    fn patterns_match_as_in_gos_own_table() {
        for (pattern, name, matched) in [
            ("abc", "abc", Some(true)),
            ("*", "abc", Some(true)),
            ("*c", "abc", Some(true)),
            ("a*", "a", Some(true)),
            ("a*", "abc", Some(true)),
            ("a*", "ab/c", Some(false)),
            ("a*/b", "abc/b", Some(true)),
            ("a*/b", "a/c/b", Some(false)),
            ("a*b*c*d*e*/f", "axbxcxdxe/f", Some(true)),
            ("a*b*c*d*e*/f", "axbxcxdxexxx/f", Some(true)),
            ("a*b*c*d*e*/f", "axbxcxdxe/xxx/f", Some(false)),
            ("a*b*c*d*e*/f", "axbxcxdxexxx/fff", Some(false)),
            ("a*b?c*x", "abxbbxdbxebxczzx", Some(true)),
            ("a*b?c*x", "abxbbxdbxebxczzy", Some(false)),
            ("ab[c]", "abc", Some(true)),
            ("ab[b-d]", "abc", Some(true)),
            ("ab[e-g]", "abc", Some(false)),
            ("ab[^c]", "abc", Some(false)),
            ("ab[^b-d]", "abc", Some(false)),
            ("ab[^e-g]", "abc", Some(true)),
            (r"a\*b", "a*b", Some(true)),
            (r"a\*b", "ab", Some(false)),
            ("a?b", "a☺b", Some(true)),
            ("a[^a]b", "a☺b", Some(true)),
            ("a???b", "a☺b", Some(false)),
            ("a[^a][^a][^a]b", "a☺b", Some(false)),
            ("[a-ζ]*", "α", Some(true)),
            ("*[a-ζ]", "A", Some(false)),
            ("a?b", "a/b", Some(false)),
            ("a*b", "a/b", Some(false)),
            (r"[\]a]", "]", Some(true)),
            (r"[\-]", "-", Some(true)),
            (r"[x\-]", "x", Some(true)),
            (r"[x\-]", "-", Some(true)),
            (r"[x\-]", "z", Some(false)),
            (r"[\-x]", "x", Some(true)),
            (r"[\-x]", "-", Some(true)),
            (r"[\-x]", "a", Some(false)),
            ("[]a]", "]", None),
            ("[-]", "-", None),
            ("[x-]", "x", None),
            ("[x-]", "-", None),
            ("[x-]", "z", None),
            ("[-x]", "x", None),
            ("[-x]", "-", None),
            ("[-x]", "a", None),
            (r"\", "a", None),
            ("[a-b-c]", "a", None),
            ("[", "a", None),
            ("[^", "a", None),
            ("[^bc", "a", None),
            ("a[", "a", None),
            ("a[", "ab", None),
            ("a[", "x", None),
            ("a/b[", "x", None),
            ("*x", "xxx", Some(true)),
            // A star inside brackets is a character of the range, not the end of the chunk.
            ("a[*]", "a*", Some(true)),
            ("a[*]", "ab", Some(false)),
            // A U+FFFD written in the pattern is a character, not a byte that is no UTF-8.
            ("[\u{fffd}]", "\u{fffd}", Some(true)),
        ] {
            assert_eq!(matches(pattern, name).ok(), matched, "{pattern} {name}");
        }
    }

    #[test]
    fn globs_list_matches_in_order_and_a_missing_directory_has_none() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        for name in ["b.toml", "a.toml", "c.txt"] {
            std::fs::write(dir.path().join(name), "").expect("a file");
        }
        let pattern = format!("{}/*.toml", dir.path().display());
        let found = glob(&pattern).expect("a glob");
        let names: Vec<_> = found.iter().filter_map(|p| p.file_name()).collect();
        assert_eq!(names, ["a.toml", "b.toml"]);
        let none = glob(&format!("{}/none/*.toml", dir.path().display())).expect("a glob");
        assert_eq!(none.len(), 0);
        assert!(glob("[").is_err());
    }

    #[test]
    fn a_glob_of_ten_thousand_levels_with_metacharacters_is_refused() {
        // Below the last level, each pattern reads the root alone.
        assert!(glob(&format!("/speculaire-none-*{}", "/*".repeat(10_000))).is_err());
        let deepest = format!("/speculaire-none-*{}", "/*".repeat(9_999));
        assert_eq!(glob(&deepest).expect("a glob").len(), 0);
    }
}
