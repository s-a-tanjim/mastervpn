//! The HTTPS request that opens an SSTP stream ([MS-SSTP] 3.2.4.1, 4.1).
use crate::Failure;

const PATH: &str = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/";
/// The most bytes and header lines a reply may have.
pub const MAX_REPLY: usize = 8192;
const MAX_LINES: usize = 64;

/// The request, for the server as the certificate names it. `correlation` is
/// a fresh random value the server may log.
pub fn request(host: &str, mut correlation: [u8; 16]) -> Vec<u8> {
    // A version 4 GUID.
    correlation[6] = correlation[6] & 0x0f | 0x40;
    correlation[8] = correlation[8] & 0x3f | 0x80;
    let mut id = String::with_capacity(38);
    for (index, byte) in correlation.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        id.push_str(&format!("{byte:02X}"));
    }
    format!(
        "SSTP_DUPLEX_POST {PATH} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Length: {}\r\n\
         SSTPCORRELATIONID: {{{id}}}\r\n\r\n",
        u64::MAX
    )
    .into_bytes()
}

/// The length of the reply's header in `bytes`, once all of it is there.
/// Anything but a plain `200` ends the call: no redirect is followed.
pub fn reply(bytes: &[u8]) -> Result<Option<usize>, Failure> {
    let Some(end) = bytes
        .windows(4)
        .take(MAX_REPLY - 3)
        .position(|window| window == b"\r\n\r\n")
    else {
        return if bytes.len() < MAX_REPLY {
            Ok(None)
        } else {
            Err(Failure::Protocol)
        };
    };
    let text = std::str::from_utf8(&bytes[..end]).map_err(|_| Failure::Protocol)?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.strip_prefix("HTTP/1.1 "))
        .ok_or(Failure::Protocol)?;
    let (code, _) = status.split_at_checked(3).ok_or(Failure::Protocol)?;
    if !code.bytes().all(|digit| digit.is_ascii_digit())
        || !matches!(status.as_bytes().get(3), None | Some(b' '))
        || text
            .bytes()
            .any(|byte| byte.is_ascii_control() && !matches!(byte, b'\r' | b'\n' | b'\t'))
    {
        return Err(Failure::Protocol);
    }
    for (index, line) in lines.enumerate() {
        let (name, _) = line.split_once(':').ok_or(Failure::Protocol)?;
        // A chunked body would put lengths between the SSTP packets.
        if index == MAX_LINES
            || name.is_empty()
            || line.contains(['\r', '\n'])
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            return Err(Failure::Protocol);
        }
    }
    match code.parse() {
        Ok(200) => Ok(Some(end + 4)),
        Ok(other) => Err(Failure::HttpStatus(other)),
        Err(_) => Err(Failure::Protocol),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\
        Server: Microsoft-HTTPAPI/2.0\r\nDate: Thu, 09 Nov 2006 00:51:09 GMT\r\n\r\n";

    #[test]
    fn the_request_has_the_fixed_length_and_its_own_id() {
        let text = String::from_utf8(request("vpn.example.com", [0xff; 16])).unwrap();
        assert_eq!(
            text,
            "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n\
             Host: vpn.example.com\r\n\
             Content-Length: 18446744073709551615\r\n\
             SSTPCORRELATIONID: {FFFFFFFF-FFFF-4FFF-BFFF-FFFFFFFFFFFF}\r\n\r\n"
        );
    }

    #[test]
    fn a_reply_is_complete_or_waits() {
        for cut in 0..GOOD.len() {
            assert_eq!(reply(&GOOD[..cut]), Ok(None), "{cut}");
        }
        let mut with_data = GOOD.to_vec();
        with_data.extend_from_slice(b"\x10\x01\r\n\r\n");
        assert_eq!(reply(&with_data), Ok(Some(GOOD.len())));
        assert_eq!(reply(b"HTTP/1.1 200\r\n\r\n"), Ok(Some(16)));
    }

    #[test]
    fn other_statuses_and_malformed_replies_end_the_call() {
        for (text, status) in [
            (
                "HTTP/1.1 302 Found\r\nLocation: https://example.com/\r\n\r\n",
                302,
            ),
            ("HTTP/1.1 404 Not Found\r\n\r\n", 404),
            ("HTTP/1.1 503 Busy\r\nRetry-After: 1\r\n\r\n", 503),
        ] {
            assert_eq!(reply(text.as_bytes()), Err(Failure::HttpStatus(status)));
        }
        let many = format!("HTTP/1.1 200 OK\r\n{}\r\n", "A: b\r\n".repeat(65));
        for text in [
            "HTTP/1.0 200 OK\r\n\r\n",
            "HTTP/1.1 2000\r\n\r\n",
            "HTTP/1.1 +20 OK\r\n\r\n",
            "HTTP/1.1 20\r\n\r\n",
            "HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            "HTTP/1.1 200 OK\r\n: empty\r\n\r\n",
            "HTTP/1.1 200 OK\r\nA: b\nC: d\r\n\r\n",
            "HTTP/1.1 200 OK\r\nA: \x1b[31m\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "\r\n\r\n",
            &many,
        ] {
            assert_eq!(reply(text.as_bytes()), Err(Failure::Protocol), "{text:?}");
        }
        // A header that never ends is given up at the limit.
        assert_eq!(reply(&[b'a'; MAX_REPLY - 1]), Ok(None));
        assert_eq!(reply(&[b'a'; MAX_REPLY]), Err(Failure::Protocol));
        // One that ends past it is refused however its bytes arrive.
        for (length, expected) in [
            (MAX_REPLY, Ok(Some(MAX_REPLY))),
            (MAX_REPLY + 1, Err(Failure::Protocol)),
        ] {
            let start = "HTTP/1.1 200 OK\r\nA: ";
            let filler = "b".repeat(length - start.len() - 4);
            let text = format!("{start}{filler}\r\n\r\n");
            assert_eq!(reply(text.as_bytes()), expected);
        }
    }

    #[test]
    fn a_damaged_reply_never_panics() {
        let mut seed = 0x9e37_79b9;
        for _ in 0..20_000 {
            let mut bytes = GOOD.to_vec();
            for _ in 0..crate::noise(&mut seed) % 4 + 1 {
                let at = crate::noise(&mut seed) as usize % bytes.len();
                bytes[at] = crate::noise(&mut seed) as u8;
            }
            bytes.truncate(crate::noise(&mut seed) as usize % (bytes.len() + 40));
            let _ = reply(&bytes);
        }
    }
}
