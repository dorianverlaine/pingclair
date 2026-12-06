// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🏷️ Fixed metric label sets shared by the data plane and the Admin API.
//!
//! 📌 The method in a Prometheus label is request data. `hyper` accepts an
//! extension method, so feeding `request.method` to a labelled counter lets an
//! unauthenticated client create one time series per spelling, and series are
//! never reclaimed. The set of methods is small and known, so the label is
//! classified at the sink: a standard method keeps its name, anything else is
//! `other`.

use http::Method;

/// 🏷️ The metric label for a request method.
///
/// Static and allocation-free: the value is one of the nine standard methods
/// or `other`, never the client's spelling.
pub fn metric_method(method: &Method) -> &'static str {
    metric_method_str(method.as_str())
}

/// 🏷️ The metric label for a method already carried as text.
///
/// The HTTP/3 path keeps the request line as text, so it classifies through
/// this entry point rather than building an `http::Method` to throw away.
pub fn metric_method_str(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        "CONNECT" => "CONNECT",
        "TRACE" => "TRACE",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🛡️ A standard method keeps its name; an extension method never becomes
    /// a label.
    #[test]
    fn standard_methods_keep_their_name_and_extensions_are_other() {
        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::HEAD,
            Method::OPTIONS,
            Method::CONNECT,
            Method::TRACE,
        ] {
            assert_eq!(metric_method(&method), method.as_str());
        }

        for extension in ["WIBBLE7", "PURGE", "MTHD1RDY7f3a91"] {
            let method = Method::from_bytes(extension.as_bytes()).unwrap();
            assert_eq!(metric_method(&method), "other", "{extension}");
        }

        for extension in ["WIBBLE7", "PURGE", "MTHD1RDY7f3a91"] {
            assert_eq!(metric_method_str(extension), "other", "{extension}");
        }
    }
}
