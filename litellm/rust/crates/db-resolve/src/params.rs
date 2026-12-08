use std::borrow::Cow;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC};
use serde::Deserialize;
use url::Url;

use crate::Error;

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, strum::Display, strum::EnumString, strum::IntoStaticStr,
)]
#[strum(serialize_all = "kebab-case")]
pub(crate) enum SslModeText {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub(crate) struct Params {
    pub host: Option<String>,
    pub schema: Option<String>,
    pub sslmode: Option<String>,
    pub sslaccept: Option<String>,
    pub sslcert: Option<String>,
    pub sslrootcert: Option<String>,
    pub sslidentity: Option<String>,
    pub connection_limit: Option<String>,
    pub pool_timeout: Option<String>,
    pub socket_timeout: Option<String>,
    pub max_idle_connection_lifetime: Option<String>,
    pub pgbouncer: Option<String>,
    pub statement_cache_size: Option<String>,
    pub application_name: Option<String>,
    pub options: Option<String>,
    pub channel_binding: Option<String>,
}

impl Params {
    pub(crate) fn from_url(source: &'static str, url: &Url) -> Result<Self, Error> {
        Self::from_pairs(url.query_pairs()).ok_or(Error::Url { setting: source })
    }

    pub(crate) fn from_pairs<'a>(
        pairs: impl Iterator<Item = (Cow<'a, str>, Cow<'a, str>)>,
    ) -> Option<Self> {
        let query: serde_json::Map<String, serde_json::Value> = pairs
            .filter(|(_, value)| !value.is_empty())
            .map(|(key, value)| {
                (
                    key.into_owned(),
                    serde_json::Value::String(value.into_owned()),
                )
            })
            .collect();
        serde_json::from_value(serde_json::Value::Object(query)).ok()
    }

    pub(crate) fn ssl_mode(&self) -> SslModeText {
        self.sslmode.as_deref().map_or(SslModeText::Prefer, |text| {
            text.parse().unwrap_or(SslModeText::Unknown)
        })
    }
}

/// The characters Python's `urllib.parse.quote(text, safe="")` leaves as they are.
pub(crate) const UNRESERVED: AsciiSet = NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// `url` as Python's `urlsplit` reads it: without leading whitespace and without any tab or line break.
pub(crate) fn url_text(url: &str) -> String {
    url.trim_start_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect()
}
