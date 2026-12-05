//! The url a libpq client such as psycopg connects with, for the url Prisma connects with. libpq reads
//! `sslcert` as a client certificate where Prisma reads it as the CA, and refuses Prisma's own keys.

use percent_encoding::{percent_decode_str, utf8_percent_encode};
use url::form_urlencoded;

use crate::params::{UNRESERVED, url_text};

const SSLMODE: &str = "sslmode";
const SSLCERT: &str = "sslcert";
const SSLROOTCERT: &str = "sslrootcert";
const SSLKEY: &str = "sslkey";
const SSLACCEPT: &str = "sslaccept";
const ACCEPT_INVALID_CERTS: &str = "accept_invalid_certs";
const DISABLE: &str = "disable";
const VERIFY_CA: &str = "verify-ca";
const VERIFY_FULL: &str = "verify-full";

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

/// `url` with its credentials encoded for libpq, its query cut down to the keys libpq reads, and Prisma's
/// CA moved back to `sslrootcert`. Prisma verifies chain and hostname under any `sslaccept` but
/// `accept_invalid_certs`, which libpq does only in `verify-full`, so that is the mode a verifying url
/// gets unless it disables TLS. Without verification the CA is dropped and `sslmode` is kept as written.
/// A libpq `sslrootcert` under a mode that does not verify gets `verify-full` too, since the rewrite for
/// Prisma makes Prisma check chain and hostname for it. A url that carries `sslkey` already speaks libpq's
/// client certificate dialect and keeps its TLS keys.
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
    let sslaccept = pairs
        .iter()
        .find(|(key, _)| key == SSLACCEPT)
        .map(|(_, value)| value.as_str());
    let kept = pairs
        .iter()
        .filter(|(key, _)| key.parse::<LibpqKey>().is_ok())
        .cloned()
        .collect();
    let query: Vec<String> = libpq_tls(kept, sslaccept)
        .iter()
        .map(|(key, value)| format!("{}={}", quote(key), quote(value)))
        .collect();
    let query = match query.is_empty() {
        true => String::new(),
        false => format!("?{}", query.join("&")),
    };
    format!("{canonical}{query}{fragment}")
}

fn libpq_tls(pairs: Vec<(String, String)>, sslaccept: Option<&str>) -> Vec<(String, String)> {
    let has = |wanted: &str| pairs.iter().any(|(key, _)| key == wanted);
    if has(SSLKEY) {
        return pairs;
    }
    let sslmode = pairs
        .iter()
        .find(|(key, _)| key == SSLMODE)
        .map(|(_, value)| value.clone());
    if !has(SSLCERT) {
        let settled = matches!(sslmode.as_deref(), Some(VERIFY_CA | VERIFY_FULL | DISABLE))
            || sslaccept == Some(ACCEPT_INVALID_CERTS);
        if !has(SSLROOTCERT) || settled {
            return pairs;
        }
        return pairs
            .into_iter()
            .filter(|(key, _)| key != SSLMODE)
            .chain([(SSLMODE.to_owned(), VERIFY_FULL.to_owned())])
            .collect();
    }
    let rest = pairs
        .iter()
        .filter(|(key, _)| key != SSLCERT && key != SSLMODE)
        .cloned();
    let verifies = !matches!(sslaccept, None | Some(ACCEPT_INVALID_CERTS))
        && sslmode.as_deref() != Some(DISABLE);
    if !verifies {
        return rest
            .chain(sslmode.map(|mode| (SSLMODE.to_owned(), mode)))
            .collect();
    }
    let root_certs = pairs
        .iter()
        .filter(|(key, _)| key == SSLCERT && !has(SSLROOTCERT))
        .map(|(_, path)| (SSLROOTCERT.to_owned(), path.clone()));
    rest.chain(root_certs)
        .chain([(SSLMODE.to_owned(), VERIFY_FULL.to_owned())])
        .collect()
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

    use super::libpq_url;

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
    #[case::an_explicit_root_cert_wins_over_the_prisma_ca(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca.pem&sslcert=/pinned.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::every_prisma_ca_becomes_a_root_cert(
        "postgresql://writer/db?sslcert=/a.pem&sslcert=/b.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fa.pem&sslrootcert=%2Fb.pem&sslmode=verify-full"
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
        "postgresql://writer/db?sslmode=verify-ca&sslrootcert=%2Fca.pem"
    )]
    #[case::a_libpq_root_cert_under_accept_invalid_certs_is_left_alone(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca.pem&sslaccept=accept_invalid_certs",
        "postgresql://writer/db?sslmode=require&sslrootcert=%2Fca.pem"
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
}
