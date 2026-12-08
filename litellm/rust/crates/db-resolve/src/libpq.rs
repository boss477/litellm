//! The url a libpq client such as psycopg connects with, for the url Prisma connects with. libpq reads
//! `sslcert` as a client certificate where Prisma reads it as the CA, and refuses Prisma's own keys.

use std::borrow::Cow;

use percent_encoding::{percent_decode_str, utf8_percent_encode};
use url::form_urlencoded;

use crate::{
    params::{Params, SslModeText, UNRESERVED, url_text},
    tls::{Check, Encryption, SYSTEM_ROOTS, Tls, Verify},
};

const SSLMODE: &str = "sslmode";
const SSLROOTCERT: &str = "sslrootcert";
const SSLKEY: &str = "sslkey";

/// The query keys libpq reads. Every other key, Prisma's included, is dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::EnumString)]
#[strum(serialize_all = "snake_case")]
enum LibpqKey {
    Host,
    Sslmode,
    Sslcert,
    Sslkey,
    Sslrootcert,
    Sslpassword,
    ApplicationName,
    ConnectTimeout,
    ClientEncoding,
    Options,
    Service,
    Gssencmode,
    Krbsrvname,
    TargetSessionAttrs,
}

impl LibpqKey {
    fn is_tls(self) -> bool {
        matches!(self, Self::Sslmode | Self::Sslcert | Self::Sslrootcert)
    }
}

/// `url` with its credentials encoded for libpq, its query cut down to the keys libpq reads, and its TLS
/// settings meaning what they mean to Prisma and the native pool, read through the same `Tls`. libpq has no
/// verify-if-offered mode, so `prefer` with verification becomes the verifying mode. Verification without a
/// CA file trusts the system roots, as Prisma does, which libpq allows only with `verify-full`. A url that
/// carries `sslkey` already speaks libpq's client certificate dialect and keeps its TLS keys.
pub fn libpq_url(url: &str) -> String {
    let text = url_text(url);
    let (resource, fragment) = text.split_once('#').unwrap_or((&text, ""));
    let (head, query) = resource.split_once('?').unwrap_or((resource, ""));
    let canonical = canonical_head(head);
    let fragment = match fragment.is_empty() {
        true => String::new(),
        false => format!("#{fragment}"),
    };
    if query.is_empty() {
        return match canonical == head {
            true => url.to_owned(),
            false => format!("{canonical}{fragment}"),
        };
    }
    let pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .filter(|(_, value)| !value.is_empty())
        .collect();
    let client_certificate = pairs.iter().any(|(key, _)| key == SSLKEY);
    let kept = pairs.iter().filter(|(key, _)| {
        key.parse::<LibpqKey>()
            .is_ok_and(|key| client_certificate || !key.is_tls())
    });
    let tls = match client_certificate {
        true => Vec::new(),
        false => tls_pairs(&pairs),
    };
    let query: Vec<String> = kept
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .chain(tls.iter().map(|(key, value)| (*key, value.as_str())))
        .map(|(key, value)| format!("{}={}", quote(key), quote(value)))
        .collect();
    let query = match query.is_empty() {
        true => String::new(),
        false => format!("?{}", query.join("&")),
    };
    format!("{canonical}{query}{fragment}")
}

fn tls_pairs(pairs: &[(String, String)]) -> Vec<(&'static str, String)> {
    let Some(params) = Params::from_pairs(
        pairs
            .iter()
            .map(|(key, value)| (Cow::from(key.as_str()), Cow::from(value.as_str()))),
    ) else {
        return Vec::new();
    };
    let sslmode = params.sslmode.clone();
    let tls = Tls::read(&params);
    let mode = |mode: SslModeText| (SSLMODE, mode.to_string());
    match (tls.encryption, tls.verify) {
        (Encryption::Off, _) => vec![mode(SslModeText::Disable)],
        (
            _,
            Some(Verify {
                check,
                root_cert: Some(path),
            }),
        ) => vec![
            (SSLROOTCERT, path.to_string_lossy().into_owned()),
            mode(match check {
                Check::Chain => SslModeText::VerifyCa,
                Check::ChainAndHost => SslModeText::VerifyFull,
            }),
        ],
        (
            _,
            Some(Verify {
                root_cert: None, ..
            }),
        ) => vec![
            (SSLROOTCERT, SYSTEM_ROOTS.to_owned()),
            mode(SslModeText::VerifyFull),
        ],
        (Encryption::Required, None) => vec![mode(SslModeText::Require)],
        (Encryption::IfOffered, None) => sslmode.map(|text| (SSLMODE, text)).into_iter().collect(),
    }
}

fn canonical_head(head: &str) -> String {
    let Some((scheme, rest)) = head.split_once("://") else {
        return head.to_owned();
    };
    let (netloc, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let Some((userinfo, hostport)) = netloc.rsplit_once('@') else {
        return head.to_owned();
    };
    let userinfo = match userinfo.split_once(':') {
        Some((user, password)) => format!("{}:{}", reencode(user), reencode(password)),
        None => reencode(userinfo),
    };
    format!("{scheme}://{userinfo}@{hostport}{path}")
}

fn reencode(text: &str) -> String {
    quote(&percent_decode_str(text).decode_utf8_lossy())
}

/// Python's `urllib.parse.quote(text, safe="")`, so libpq never reads a `+` as a space.
fn quote(text: &str) -> String {
    utf8_percent_encode(text, &UNRESERVED).to_string()
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use std::path::PathBuf;

    use litellm_db::SslMode;
    use url::Url;

    use super::libpq_url;
    use crate::{params::Params, tls::Tls};

    fn ssl(url: &str) -> (SslMode, Option<PathBuf>) {
        Tls::read(&Params::from_url("DATABASE_URL", &Url::parse(url).unwrap()).unwrap()).ssl(true)
    }

    fn system_roots_check_the_host(ssl: (SslMode, Option<PathBuf>)) -> (SslMode, Option<PathBuf>) {
        match ssl {
            (SslMode::VerifyCa, None) => (SslMode::VerifyFull, None),
            other => other,
        }
    }

    #[rstest]
    #[case::prisma_keys_dropped_and_libpq_keys_kept(
        "postgresql://u@pooler:6543/db?schema=tenant&pgbouncer=true&connection_limit=5&connect_timeout=3&channel_binding=require&options=-c%20statement_timeout%3D5000",
        "postgresql://u@pooler:6543/db?connect_timeout=3&options=-c%20statement_timeout%3D5000"
    )]
    #[case::an_unverified_mode_is_passed_on_as_written(
        "postgresql://writer/db?sslmode=allow",
        "postgresql://writer/db?sslmode=allow"
    )]
    #[case::empty_values_are_dropped(
        "postgresql://writer/db?connect_timeout=&application_name=billing",
        "postgresql://writer/db?application_name=billing"
    )]
    #[case::empty_password_keeps_its_separator(
        "postgresql://u:@writer/db",
        "postgresql://u:@writer/db"
    )]
    #[case::a_ca_without_verification_leaves_libpq_its_defaults(
        "postgresql://writer/db?sslcert=/ca.pem",
        "postgresql://writer/db"
    )]
    #[case::strict_becomes_verify_full_with_the_ca_as_root(
        "postgresql://writer/db?sslmode=require&sslcert=/ca.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::any_accept_mode_but_accept_invalid_certs_verifies(
        "postgresql://writer/db?sslmode=require&sslcert=/ca.pem&sslaccept=yes",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::disable_stays_off(
        "postgresql://writer/db?sslmode=disable&sslcert=/ca.pem&sslaccept=strict",
        "postgresql://writer/db?sslmode=disable"
    )]
    #[case::prefer_with_verification_becomes_verify_full(
        "postgresql://writer/db?sslmode=prefer&sslaccept=strict&sslcert=/ca.pem",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::the_prisma_ca_wins_over_a_libpq_root_cert_as_it_does_for_prisma(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca.pem&sslcert=/pinned.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fpinned.pem&sslmode=verify-full"
    )]
    #[case::the_last_prisma_ca_is_the_one_read(
        "postgresql://writer/db?sslcert=/a.pem&sslcert=/b.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fb.pem&sslmode=verify-full"
    )]
    #[case::strict_without_a_ca_trusts_the_system_roots(
        "postgresql://writer/db?sslmode=require&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=system&sslmode=verify-full"
    )]
    #[case::the_system_roots_stay_the_system_roots(
        "postgresql://writer/db?sslmode=verify-full&sslrootcert=system",
        "postgresql://writer/db?sslrootcert=system&sslmode=verify-full"
    )]
    #[case::a_chain_only_check_with_the_prisma_ca_stays_chain_only(
        "postgresql://writer/db?sslmode=verify-ca&sslcert=/ca.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-ca"
    )]
    #[case::the_fragment_is_kept(
        "postgresql://writer/db?sslmode=require&sslaccept=strict&sslcert=/ca.pem#tag",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full#tag"
    )]
    #[case::a_query_left_empty_is_dropped_before_the_fragment(
        "postgresql://writer/db?schema=x#frag",
        "postgresql://writer/db#frag"
    )]
    #[case::a_trailing_newline_is_not_part_of_the_query(
        "postgresql://writer/db?sslmode=require\n",
        "postgresql://writer/db?sslmode=require"
    )]
    #[case::a_trailing_space_is_part_of_the_value(
        "postgresql://writer/db?sslmode=require ",
        "postgresql://writer/db?sslmode=require%20"
    )]
    #[case::an_empty_query_is_left_alone("postgresql://writer/db?", "postgresql://writer/db?")]
    #[case::a_libpq_root_cert_verifies_what_prisma_verifies(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca.pem",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::a_libpq_root_cert_alone_verifies(
        "postgresql://writer/db?sslrootcert=/ca.pem",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::a_libpq_verify_ca_stays_chain_only(
        "postgresql://writer/db?sslmode=verify-ca&sslrootcert=/ca.pem",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-ca"
    )]
    #[case::accept_invalid_certs_checks_nothing_as_it_does_for_prisma(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca.pem&sslaccept=accept_invalid_certs",
        "postgresql://writer/db?sslmode=require"
    )]
    #[case::a_client_certificate_url_is_left_to_libpq(
        "postgresql://writer/db?sslmode=verify-full&sslrootcert=/ca.pem&sslcert=/client.crt&sslkey=/client.key",
        "postgresql://writer/db?sslmode=verify-full&sslrootcert=%2Fca.pem&sslcert=%2Fclient.crt&sslkey=%2Fclient.key"
    )]
    fn a_prisma_url_becomes_the_url_libpq_reads(#[case] url: &str, #[case] expected: &str) {
        assert_eq!(libpq_url(url), expected);
    }

    #[test]
    fn credentials_are_reencoded_for_libpq() {
        let url = |password: &str| format!("postgresql://u:{password}@writer:5433/litellm");

        assert_eq!(
            libpq_url(&url(&["wr ong", "'p%zw"].concat())),
            url(&["wr%20ong", "%27p%25zw"].concat())
        );
    }

    #[rstest]
    fn libpq_reads_the_tls_prisma_and_the_native_pool_read(
        #[values(
            None,
            Some("disable"),
            Some("allow"),
            Some("prefer"),
            Some("require"),
            Some("verify-ca"),
            Some("verify-full")
        )]
        sslmode: Option<&str>,
        #[values(None, Some("strict"), Some("accept_invalid_certs"), Some("yes"))]
        sslaccept: Option<&str>,
        #[values(None, Some("/ca.pem"))] sslcert: Option<&str>,
        #[values(None, Some("/root.pem"), Some("system"))] sslrootcert: Option<&str>,
    ) {
        let url = format!(
            "postgresql://u@db/proxy?{}",
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(
                    [
                        ("sslmode", sslmode),
                        ("sslaccept", sslaccept),
                        ("sslcert", sslcert),
                        ("sslrootcert", sslrootcert),
                    ]
                    .into_iter()
                    .filter_map(|(key, value)| value.map(|value| (key, value)))
                )
                .finish()
        );

        assert_eq!(
            ssl(&libpq_url(&url)),
            system_roots_check_the_host(ssl(&url)),
            "{url}"
        );
    }
}
