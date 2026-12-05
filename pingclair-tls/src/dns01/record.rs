// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🏷️ Record names, zone selection, and the marker that says a record is ours.
//!
//! 📡 A DNS-01 challenge hands a provider a fully qualified name and a value;
//! it does not hand it a zone or a relative record name. Both of the newer
//! providers therefore need the same three answers, and they have to agree —
//! a zone chosen one way for the write and another for the delete would leave
//! a record nobody can find.
//!
//! 🚫 The zone is never guessed from the number of labels. `example.co.uk` and
//! `example.com.cn` are registrable domains with three labels, `api.example.com`
//! is a delegated zone with three, and only the account knows which suffix it
//! actually serves. The caller lists the account's zones and this module picks
//! the longest suffix that ends on a label boundary.
//!
//! 🔐 The ownership marker is a hash rather than the challenge value. Both APIs
//! cap the remark at a short string, and the value is a 43-character digest
//! that would be truncated into something two concurrent challenges could
//! share.

use super::DnsError;
use std::collections::HashSet;

/// 🧭 A name as it is compared: no trailing dot, ASCII lower case.
///
/// 🌍 Internationalised names are refused rather than converted. ACME
/// identifiers are A-labels by definition, so the zone list is matched in the
/// same form the challenge arrives in; silently punycoding one side and not
/// the other is how `例え.jp` and `xn--r8jz45g.jp` become two different zones.
pub(super) fn canonical_name(name: &str) -> Result<String, DnsError> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(DnsError::Config(
            "a DNS name cannot be empty; pass the zone or challenge name".into(),
        ));
    }
    if !trimmed.is_ascii() {
        return Err(DnsError::Config(format!(
            "`{trimmed}` is not an ASCII DNS name; write internationalised names in their \
             A-label (punycode) form, which is what ACME sends"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// 🪜 Every suffix of `name` that could be a zone, longest first.
///
/// 🧱 Split on label boundaries only, so `notexample.com` never yields
/// `example.com`: the suffix must start one label to the right of a dot.
/// A single label is skipped because a top-level domain is never a hosted zone.
pub(super) fn candidate_zones(name: &str) -> Vec<&str> {
    // 🏠 Start with `name` itself so a challenge written straight at a
    // delegated zone apex (for example `dns_challenge_override_domain`) can
    // still discover that zone and write `@`.
    std::iter::once(name)
        .chain(name.match_indices('.').map(|(index, _)| &name[index + 1..]))
        .filter(|candidate| candidate.contains('.'))
        .collect()
}

/// 🏢 The longest account zone that covers `fqdn`.
///
/// 🔎 Longest first is what lets a delegated child win over its parent, which
/// is the entire point of delegating it. `None` means the account does not
/// serve any suffix of the name — the honest answer, and the one that becomes
/// `ZoneNotFound` rather than a write into a guessed zone.
pub(super) fn longest_zone_for(fqdn: &str, zones: &HashSet<String>) -> Option<String> {
    candidate_zones(fqdn)
        .into_iter()
        .find(|candidate| zones.contains(*candidate))
        .map(str::to_string)
}

/// ✂️ The host record for `fqdn` inside `zone`, relative to the zone.
///
/// 🅰️ The apex is `@` rather than an empty string: both APIs spell the zone
/// itself that way, and an empty `RR` is a different (invalid) request.
/// 🛡️ The suffix check is on a label boundary and returns `None` for a name
/// the zone does not contain, so a caller cannot accidentally write
/// `notexample.com` into `example.com` as `not`.
pub(super) fn relative_name(fqdn: &str, zone: &str) -> Option<String> {
    if fqdn == zone {
        return Some("@".to_string());
    }
    fqdn.strip_suffix(zone)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .filter(|prefix| !prefix.is_empty())
        .map(str::to_string)
}

/// 🏷️ The remark both providers put on a TXT record they wrote.
///
/// 🔁 The digest is stable for one challenge — the same `fqdn` and value
/// always produce the same marker — which is what makes a redeployed challenge
/// find the record it published before instead of creating a second one.
pub(super) fn owner_marker(fqdn: &str, value: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, format!("{fqdn}\n{value}").as_bytes());
    let mut hex = String::with_capacity(16);
    for byte in &digest.as_ref()[..8] {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    format!("pingclair-acme:{hex}")
}

/// 🔎 Whether a listed record carries exactly the TXT value we asked about.
///
/// ☁️ Some APIs hand TXT content back wrapped in double quotes; one pair is
/// stripped before comparing so a quoted answer is not mistaken for somebody
/// else's record.
pub(super) fn content_matches(remote: &str, expected: &str) -> bool {
    let unquoted = remote
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(remote);
    unquoted == expected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_names_drop_one_trailing_dot_and_lower_case() {
        assert_eq!(
            canonical_name("_ACME-Challenge.Example.COM.").unwrap(),
            "_acme-challenge.example.com"
        );
        assert!(canonical_name("  ").is_err());
        assert!(canonical_name("例え.jp").is_err());
    }

    #[test]
    fn candidate_zones_split_on_labels_not_characters() {
        assert_eq!(
            candidate_zones("_acme-challenge.api.example.co.uk"),
            vec![
                "_acme-challenge.api.example.co.uk",
                "api.example.co.uk",
                "example.co.uk",
                "co.uk",
            ]
        );
    }

    #[test]
    fn the_longest_zone_wins_on_a_label_boundary() {
        let zones: HashSet<String> = [
            "example.com",
            "api.example.com",
            "example.net",
            "acme.example.net",
            "co.uk",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(
            longest_zone_for("_acme-challenge.api.example.com", &zones).as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            longest_zone_for("acme.example.net", &zones).as_deref(),
            Some("acme.example.net")
        );
        assert_eq!(
            longest_zone_for("_acme-challenge.example.com", &zones).as_deref(),
            Some("example.com")
        );
        assert_eq!(
            longest_zone_for("_acme-challenge.notexample.com", &zones),
            None
        );
    }

    #[test]
    fn relative_names_use_at_for_the_apex() {
        assert_eq!(
            relative_name("example.com", "example.com").as_deref(),
            Some("@")
        );
        assert_eq!(
            relative_name("_acme-challenge.api.example.com", "example.com").as_deref(),
            Some("_acme-challenge.api")
        );
        assert_eq!(relative_name("notexample.com", "example.com"), None);
        assert_eq!(relative_name("example.com.evil", "example.com"), None);
    }

    #[test]
    fn the_owner_marker_is_stable_and_challenge_specific() {
        let marker = owner_marker("_acme-challenge.example.com", "value-a");
        assert_eq!(
            marker,
            owner_marker("_acme-challenge.example.com", "value-a")
        );
        assert_ne!(
            marker,
            owner_marker("_acme-challenge.example.com", "value-b")
        );
        assert!(marker.starts_with("pingclair-acme:"));
    }

    #[test]
    fn quoted_txt_content_still_matches() {
        assert!(content_matches("\"abc\"", "abc"));
        assert!(content_matches("abc", "abc"));
        assert!(!content_matches("abcd", "abc"));
    }
}
