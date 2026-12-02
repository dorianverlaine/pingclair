// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧾 The one builder for HTTP/1 responses this process writes itself.
//!
//! 🚨 A hand-written header had the connection-ceiling 503 declare 19 bytes
//! over a 17-byte body: a client that trusted the number waited for two bytes
//! that never came. Building the response from its body makes that class of
//! drift impossible, because there is only one number and it is measured.

/// 🧾 Builds a complete `Connection: close` plain-text response.
///
/// 📏 The declared length is the body's own length. Every caller that writes
/// raw HTTP/1 bytes before a session exists — the listener guard's 503 and the
/// pre-parser header rejections — goes through this function, so none of them
/// can disagree with itself.
pub(crate) fn plain_response(status_line: &str, body: &str) -> Vec<u8> {
    let mut response = Vec::with_capacity(status_line.len() + body.len() + 128);
    response.extend_from_slice(b"HTTP/1.1 ");
    response.extend_from_slice(status_line.as_bytes());
    response.extend_from_slice(b"\r\nConnection: close\r\nContent-Length: ");
    response.extend_from_slice(body.len().to_string().as_bytes());
    response.extend_from_slice(b"\r\nContent-Type: text/plain\r\n\r\n");
    response.extend_from_slice(body.as_bytes());
    response
}

#[cfg(test)]
mod tests {
    use super::plain_response;

    /// Splits the response where a client does: the empty line ends the header.
    fn split(response: &[u8]) -> (&str, &[u8]) {
        let boundary = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("every response has a header terminator")
            + 4;
        let head = std::str::from_utf8(&response[..boundary]).expect("ASCII header");
        (head, &response[boundary..])
    }

    fn declared_length(head: &str) -> usize {
        head.lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .expect("every response declares its length")
            .parse()
            .expect("the declared length is a number")
    }

    #[test]
    fn the_declared_length_is_the_body_length() {
        for body in [
            "",
            "x",
            "400 Bad Request",
            "505 HTTP Version Not Supported",
            "Connection limit\n",
            "a longer body, so the digits themselves have to be measured",
        ] {
            let response = plain_response("503 Service Unavailable", body);
            let (head, actual) = split(&response);
            assert_eq!(declared_length(head), actual.len(), "{body:?}");
            assert_eq!(actual, body.as_bytes(), "{body:?}");
        }
    }

    #[test]
    fn the_status_line_is_the_one_asked_for() {
        let response = plain_response("501 Not Implemented", "501 Not Implemented");
        let (head, _) = split(&response);
        assert!(head.starts_with("HTTP/1.1 501 Not Implemented\r\n"));
    }
}
