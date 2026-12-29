// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧾 Bounded XML parsers for S3 `ListObjectsV2` and error responses.
//!
//! Deliberately avoids adding an XML crate dependency: S3 returns compact,
//! flat `<ListBucketResult>` and `<Error>` documents whose element names are
//! fixed by the API specification.

use crate::client::{ListObjectsPage, S3Error};

/// 📦 Parses an S3 `ListObjectsV2` `<ListBucketResult>` XML body.
///
/// Enforces `max_keys` as a hard upper bound on returned entries and rejects
/// `IsTruncated=true` responses that omit or leave blank
/// `NextContinuationToken` so callers can never loop forever.
pub fn parse_list_objects_v2(xml: &str, max_keys: usize) -> Result<ListObjectsPage, S3Error> {
    let mut keys = Vec::new();
    let mut common_prefixes = Vec::new();
    let mut is_truncated: Option<bool> = None;
    let mut next_token: Option<String> = None;

    let mut stack: Vec<String> = Vec::new();
    let mut saw_root = false;
    let mut text_target: Option<TextTarget> = None;
    let mut current_text = String::new();

    let bytes = xml.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        if bytes[pos] == b'<' {
            if xml[pos..].starts_with("<?") {
                let end = xml[pos + 2..]
                    .find("?>")
                    .ok_or_else(|| S3Error::InvalidXml("unterminated XML declaration".into()))?;
                pos += 2 + end + 2;
                continue;
            }
            if xml[pos..].starts_with("<!--") {
                let end = xml[pos + 4..]
                    .find("-->")
                    .ok_or_else(|| S3Error::InvalidXml("unterminated XML comment".into()))?;
                pos += 4 + end + 3;
                continue;
            }
            if xml[pos..].starts_with("<![CDATA[") {
                let end = xml[pos + 9..]
                    .find("]]>")
                    .ok_or_else(|| S3Error::InvalidXml("unterminated CDATA section".into()))?;
                if text_target.is_some() {
                    current_text.push_str(&xml[pos + 9..pos + 9 + end]);
                }
                pos += 9 + end + 3;
                continue;
            }

            if let Some(target) = text_target.take() {
                let decoded = std::mem::take(&mut current_text);
                match target {
                    TextTarget::Key => {
                        if keys.len().saturating_add(common_prefixes.len()) >= max_keys {
                            return Err(S3Error::InvalidXml(format!(
                                "ListObjectsV2 returned more than {max_keys} entries"
                            )));
                        }
                        keys.push(decoded);
                    }
                    TextTarget::CommonPrefix => {
                        if keys.len().saturating_add(common_prefixes.len()) >= max_keys {
                            return Err(S3Error::InvalidXml(format!(
                                "ListObjectsV2 returned more than {max_keys} entries"
                            )));
                        }
                        common_prefixes.push(decoded);
                    }
                    TextTarget::IsTruncated => {
                        is_truncated = Some(match decoded.trim() {
                            "true" => true,
                            "false" => false,
                            other => {
                                return Err(S3Error::InvalidXml(format!(
                                    "invalid IsTruncated value {other:?}"
                                )));
                            }
                        });
                    }
                    TextTarget::NextContinuationToken => {
                        if !decoded.is_empty() {
                            next_token = Some(decoded);
                        }
                    }
                }
            }

            let tag_end = find_tag_end(xml, pos + 1)?;
            let raw_tag = xml[pos + 1..tag_end].trim();
            pos = tag_end + 1;

            if let Some(closing) = raw_tag.strip_prefix('/') {
                let name = local_name(closing.trim());
                match stack.pop() {
                    Some(open) if open == name => {}
                    Some(open) => {
                        return Err(S3Error::InvalidXml(format!(
                            "mismatched closing tag </{name}> for <{open}>"
                        )));
                    }
                    None => {
                        return Err(S3Error::InvalidXml(format!(
                            "unexpected closing tag </{name}>"
                        )));
                    }
                }
                continue;
            }

            let self_closing = raw_tag.ends_with('/');
            let tag_body = raw_tag.strip_suffix('/').unwrap_or(raw_tag).trim();
            let raw_name = tag_body
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or("");
            if raw_name.is_empty() {
                return Err(S3Error::InvalidXml("empty XML tag name".into()));
            }
            let name = local_name(raw_name).to_string();

            if stack.is_empty() {
                if name != "ListBucketResult" {
                    return Err(S3Error::InvalidXml(format!(
                        "expected <ListBucketResult> root element, got <{name}>"
                    )));
                }
                saw_root = true;
            }

            if !self_closing {
                if stack.len() == 1 && stack[0] == "ListBucketResult" {
                    if name == "IsTruncated" {
                        text_target = Some(TextTarget::IsTruncated);
                    } else if name == "NextContinuationToken" {
                        text_target = Some(TextTarget::NextContinuationToken);
                    }
                } else if stack.len() == 2
                    && stack[0] == "ListBucketResult"
                    && stack[1] == "Contents"
                    && name == "Key"
                {
                    text_target = Some(TextTarget::Key);
                } else if stack.len() == 2
                    && stack[0] == "ListBucketResult"
                    && stack[1] == "CommonPrefixes"
                    && name == "Prefix"
                {
                    text_target = Some(TextTarget::CommonPrefix);
                }
                if stack.len() >= 32 {
                    return Err(S3Error::InvalidXml("XML nesting depth exceeded 32".into()));
                }
                stack.push(name);
            }
        } else {
            let next_lt = xml[pos..]
                .find('<')
                .map_or(xml.len(), |offset| pos + offset);
            if text_target.is_some() {
                let decoded = unescape_xml(&xml[pos..next_lt])?;
                current_text.push_str(&decoded);
            }
            pos = next_lt;
        }
    }

    if !saw_root {
        return Err(S3Error::InvalidXml("missing <ListBucketResult>".into()));
    }
    if !stack.is_empty() {
        return Err(S3Error::InvalidXml(format!(
            "unclosed XML element <{}>",
            stack[stack.len() - 1]
        )));
    }

    let truncated = is_truncated.unwrap_or(false);
    if truncated {
        match next_token {
            Some(ref token) if !token.trim().is_empty() => Ok(ListObjectsPage {
                keys,
                common_prefixes,
                next_continuation_token: Some(token.clone()),
            }),
            _ => Err(S3Error::InvalidXml(
                "ListObjectsV2 set IsTruncated=true without NextContinuationToken".into(),
            )),
        }
    } else {
        Ok(ListObjectsPage {
            keys,
            common_prefixes,
            next_continuation_token: None,
        })
    }
}

/// 🧾 Best-effort parser for S3 `<Error><Code/><Message/></Error>` bodies.
pub fn parse_error_body(xml: &str) -> (Option<String>, Option<String>) {
    let code = extract_flat_tag(xml, "Code");
    let message = extract_flat_tag(xml, "Message");
    (code, message)
}

enum TextTarget {
    Key,
    CommonPrefix,
    IsTruncated,
    NextContinuationToken,
}

fn find_tag_end(xml: &str, start: usize) -> Result<usize, S3Error> {
    let bytes = xml.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Ok(i),
            None => {}
        }
        i += 1;
    }
    Err(S3Error::InvalidXml("unterminated XML tag".into()))
}

fn local_name(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

fn extract_flat_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    unescape_xml(xml[start..end].trim()).ok()
}

fn unescape_xml(input: &str) -> Result<String, S3Error> {
    if !input.contains('&') {
        return Ok(input.to_string());
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after
            .find(';')
            .ok_or_else(|| S3Error::InvalidXml("unterminated XML entity".into()))?;
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with("#x") || num.starts_with("#X") => {
                let value = u32::from_str_radix(&num[2..], 16)
                    .map_err(|_| S3Error::InvalidXml(format!("invalid hex entity &{num};")))?;
                let ch = char::from_u32(value)
                    .ok_or_else(|| S3Error::InvalidXml(format!("invalid code point &{num};")))?;
                out.push(ch);
            }
            num if num.starts_with('#') => {
                let value = num[1..]
                    .parse::<u32>()
                    .map_err(|_| S3Error::InvalidXml(format!("invalid decimal entity &{num};")))?;
                let ch = char::from_u32(value)
                    .ok_or_else(|| S3Error::InvalidXml(format!("invalid code point &{num};")))?;
                out.push(ch);
            }
            other => {
                return Err(S3Error::InvalidXml(format!("unknown XML entity &{other};")));
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_paginated_list_and_unescapes_entities() {
        let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>my-bucket</Name>
  <IsTruncated>true</IsTruncated>
  <Contents>
    <Key>certs/a&amp;b&lt;1&gt;.crt</Key>
    <Size>123</Size>
  </Contents>
  <Contents>
    <Key>certs/quote&quot;apos&apos;&#x2B;.key</Key>
    <Size>456</Size>
  </Contents>
  <CommonPrefixes>
    <Prefix>certs/sub/</Prefix>
  </CommonPrefixes>
  <NextContinuationToken>tok&amp;2</NextContinuationToken>
</ListBucketResult>"#;

        let page = parse_list_objects_v2(body, 256).expect("valid xml");
        assert_eq!(
            page.keys,
            vec!["certs/a&b<1>.crt", "certs/quote\"apos'+.key"]
        );
        assert_eq!(page.common_prefixes, vec!["certs/sub/"]);
        assert_eq!(page.next_continuation_token.as_deref(), Some("tok&2"));
    }

    #[test]
    fn enforces_max_keys_across_keys_and_common_prefixes_combined() {
        let body = r#"<ListBucketResult>
  <IsTruncated>false</IsTruncated>
  <Contents><Key>a</Key></Contents>
  <CommonPrefixes><Prefix>sub/</Prefix></CommonPrefixes>
</ListBucketResult>"#;
        assert!(parse_list_objects_v2(body, 2).is_ok());
        assert!(parse_list_objects_v2(body, 1).is_err());
    }

    #[test]
    fn rejects_truncated_page_without_continuation_token() {
        let body = r#"<ListBucketResult>
  <IsTruncated>true</IsTruncated>
  <Contents><Key>a</Key></Contents>
</ListBucketResult>"#;
        assert!(parse_list_objects_v2(body, 256).is_err());
    }

    #[test]
    fn rejects_malformed_or_oversized_pages() {
        let mismatched = "<ListBucketResult><Contents><Key>a</Size></Contents></ListBucketResult>";
        assert!(parse_list_objects_v2(mismatched, 256).is_err());

        let too_many = "<ListBucketResult><Contents><Key>a</Key></Contents><Contents><Key>b</Key></Contents></ListBucketResult>";
        assert!(parse_list_objects_v2(too_many, 1).is_err());
    }

    #[test]
    fn preserves_cdata_and_inline_comments_inside_keys() {
        let body = r#"<ListBucketResult>
  <IsTruncated>false</IsTruncated>
  <Contents><Key><![CDATA[certs/a&b/c.crt]]></Key></Contents>
  <Contents><Key>certs/foo<!--ignored-->bar.key</Key></Contents>
</ListBucketResult>"#;
        let page = parse_list_objects_v2(body, 256).expect("valid xml");
        assert_eq!(page.keys, vec!["certs/a&b/c.crt", "certs/foobar.key"]);
    }

    #[test]
    fn extracts_error_code_and_message() {
        let body = "<Error><Code>AccessDenied</Code><Message>Denied &amp; logged</Message></Error>";
        let (code, msg) = parse_error_body(body);
        assert_eq!(code.as_deref(), Some("AccessDenied"));
        assert_eq!(msg.as_deref(), Some("Denied & logged"));
    }
}
