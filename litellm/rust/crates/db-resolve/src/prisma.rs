//! The url Prisma connects with, for a url that spells TLS in libpq's dialect. Prisma reads only
//! `sslmode=disable|prefer|require`, takes its CA from `sslcert` and verifies only under `sslaccept=strict`,
//! so it drops libpq's `sslrootcert` and reads `verify-ca` and `verify-full` as `prefer`.

use percent_encoding::{AsciiSet, utf8_percent_encode};
use url::{Host, Url, form_urlencoded};

use crate::{
    location::DEFAULT_PORT,
    params::{SslModeText, UNRESERVED, url_text},
};

const SSLMODE: &str = "sslmode";
const SSLROOTCERT: &str = "sslrootcert";
const SSLCERT: &str = "sslcert";
const SSLACCEPT: &str = "sslaccept";
const QUOTE_PLUS: &AsciiSet = &UNRESERVED.remove(b' ');

/// A CA file a rewrite moves from `sslrootcert` to `sslcert`, and the server it is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootCert {
    pub path: String,
    pub host: String,
    pub port: u16,
}

/// A url rewritten into the TLS keys Prisma reads. `root_certs` are the CAs a host may narrow down before
/// handing them to Prisma, which loads one certificate from `sslcert`.
pub struct PrismaUrl {
    base: String,
    kept: Vec<(String, String)>,
    added: Vec<(String, String)>,
    fragment: Option<String>,
    pub root_certs: Vec<RootCert>,
}

impl PrismaUrl {
    /// The final url, with one `sslcert` per entry of `root_certs` as the host resolved it.
    pub fn render(self, sslcerts: Vec<String>) -> String {
        let sslcerts = sslcerts.into_iter().map(|path| (SSLCERT.to_owned(), path));
        let query: Vec<String> = self
            .kept
            .into_iter()
            .chain(sslcerts)
            .chain(self.added)
            .map(|(key, value)| format!("{}={}", quote_plus(&key), quote_plus(&value)))
            .collect();
        let fragment = self
            .fragment
            .map(|fragment| format!("#{fragment}"))
            .unwrap_or_default();
        format!("{}?{}{fragment}", self.base, query.join("&"))
    }
}

/// `None` when the url asks for no libpq verification. Otherwise every `verify-*` mode becomes `require`,
/// every `sslrootcert` becomes an `sslcert` unless the url pins one, and `sslaccept=strict` is added unless
/// the url pins an `sslaccept`. Prisma has no chain-only check, so `verify-ca` checks the hostname too.
/// Every other key is kept as it is.
pub fn prisma_url(url: &str) -> Option<PrismaUrl> {
    let url = url_text(url);
    let (resource, fragment) = match url.split_once('#') {
        Some((resource, fragment)) => (resource, Some(fragment)),
        None => (url.as_str(), None),
    };
    let (base, query) = resource.split_once('?')?;
    let pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let has = |wanted: &str| pairs.iter().any(|(key, _)| key == wanted);
    if !pairs.iter().any(|pair| sslmode(pair).is_some_and(verifies)) && !has(SSLROOTCERT) {
        return None;
    }
    let server = server(&url);
    let root_certs = pairs
        .iter()
        .filter(|(key, _)| key == SSLROOTCERT && !has(SSLCERT))
        .map(|(_, path)| RootCert {
            path: path.clone(),
            host: server.0.clone(),
            port: server.1,
        })
        .collect();
    let added = (!has(SSLACCEPT))
        .then(|| (SSLACCEPT.to_owned(), "strict".to_owned()))
        .into_iter()
        .collect();
    let kept = pairs
        .iter()
        .filter(|(key, _)| key != SSLROOTCERT)
        .map(|pair| match sslmode(pair).is_some_and(verifies) {
            true => (
                SSLMODE.to_owned(),
                <&str>::from(SslModeText::Require).to_owned(),
            ),
            false => pair.clone(),
        })
        .collect();
    Some(PrismaUrl {
        base: base.to_owned(),
        kept,
        added,
        fragment: fragment
            .filter(|fragment| !fragment.is_empty())
            .map(str::to_owned),
        root_certs,
    })
}

fn sslmode((key, value): &(String, String)) -> Option<SslModeText> {
    (key == SSLMODE).then(|| value.parse().ok()).flatten()
}

fn verifies(mode: SslModeText) -> bool {
    matches!(mode, SslModeText::VerifyCa | SslModeText::VerifyFull)
}

/// Python's `urllib.parse.quote_plus(text, safe="")`, which `urlencode` applies to each key and value.
fn quote_plus(text: &str) -> String {
    utf8_percent_encode(text, QUOTE_PLUS)
        .to_string()
        .replace(' ', "+")
}

fn server(url: &str) -> (String, u16) {
    let parsed = Url::parse(url).ok();
    let host = parsed.as_ref().and_then(Url::host).map(|host| match host {
        Host::Ipv6(address) => address.to_string(),
        other => other.to_string().to_lowercase(),
    });
    let port = parsed.as_ref().and_then(Url::port).unwrap_or(DEFAULT_PORT);
    (host.unwrap_or_default(), port)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use url::{Url, form_urlencoded};

    use super::{RootCert, prisma_url};
    use crate::{
        params::Params,
        tls::{Check, Tls, Verify},
    };

    const BASE: &str = "postgresql://u@db.example.com:6543/litellm";

    fn tls(url: &str) -> Tls {
        Tls::read(&Params::from_url("DATABASE_URL", &Url::parse(url).unwrap()).unwrap())
    }

    fn prisma_checks_the_host_too(tls: Tls) -> Tls {
        Tls {
            verify: tls.verify.map(|verify| Verify {
                check: Check::ChainAndHost,
                ..verify
            }),
            ..tls
        }
    }

    #[rstest]
    #[case::no_query("")]
    #[case::no_tls("?connection_limit=5")]
    #[case::prisma_strict("?sslmode=require&sslcert=/ca.pem&sslaccept=strict")]
    #[case::a_mode_spelled_in_another_case("?sslmode=VERIFY-FULL")]
    #[case::a_mode_with_a_trailing_space("?sslmode=verify-full ")]
    fn a_url_prisma_already_reads_is_left_alone(#[case] query: &str) {
        assert!(prisma_url(&format!("{BASE}{query}")).is_none());
    }

    #[rstest]
    #[case::verify_full_with_root_cert(
        "?schema=tenant&sslmode=verify-full&sslrootcert=/bundle.pem&connection_limit=5",
        "?schema=tenant&sslmode=require&connection_limit=5&sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::verify_ca_checks_the_hostname_too(
        "?sslmode=verify-ca",
        "?sslmode=require&sslaccept=strict"
    )]
    #[case::root_cert_alone_verifies(
        "?sslrootcert=/bundle.pem",
        "?sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::pinned_prisma_keys_win(
        "?sslmode=verify-full&sslrootcert=/ignored.pem&sslcert=/operator.pem&sslaccept=accept_invalid_certs",
        "?sslmode=require&sslcert=%2Foperator.pem&sslaccept=accept_invalid_certs"
    )]
    #[case::the_fragment_follows_the_query(
        "?sslmode=verify-full#writer",
        "?sslmode=require&sslaccept=strict#writer"
    )]
    #[case::an_empty_fragment_is_dropped(
        "?sslmode=verify-full#",
        "?sslmode=require&sslaccept=strict"
    )]
    #[case::a_trailing_newline_is_not_part_of_the_mode(
        "?sslmode=verify-full\n",
        "?sslmode=require&sslaccept=strict"
    )]
    #[case::every_repeated_mode_is_rewritten(
        "?sslmode=verify-full&sslmode=allow",
        "?sslmode=require&sslmode=allow&sslaccept=strict"
    )]
    #[case::every_root_cert_becomes_a_cert(
        "?sslrootcert=/a.pem&sslrootcert=/b.pem",
        "?sslcert=%2Fpinned.pem&sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::an_empty_root_cert_still_verifies(
        "?sslmode=require&sslrootcert=",
        "?sslmode=require&sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::other_keys_are_encoded_as_urlencode_does(
        "?sslmode=verify-full&options=-c%20search_path%3Dx~y*z&application_name=a+b",
        "?sslmode=require&options=-c+search_path%3Dx~y%2Az&application_name=a+b&sslaccept=strict"
    )]
    fn libpq_tls_is_rewritten_into_prisma_keys(#[case] query: &str, #[case] expected: &str) {
        let rewrite = prisma_url(&format!("{BASE}{query}")).unwrap();
        let sslcerts = vec!["/pinned.pem".to_owned(); rewrite.root_certs.len()];

        assert_eq!(rewrite.render(sslcerts), format!("{BASE}{expected}"));
    }

    #[rstest]
    #[case::default_port(
        "postgresql://u@DB.example.com/litellm?sslrootcert=/b.pem",
        "db.example.com",
        5432
    )]
    #[case::ipv6("postgresql://u@[::1]:6543/litellm?sslrootcert=/b.pem", "::1", 6543)]
    #[case::a_fragment(
        "postgresql://u@db.example.com/litellm?sslrootcert=/b.pem#writer",
        "db.example.com",
        5432
    )]
    #[case::socket_without_a_host(
        "postgresql://u@/litellm?host=/run/postgresql&sslrootcert=/b.pem",
        "",
        5432
    )]
    fn the_root_cert_names_the_server_it_is_for(
        #[case] url: &str,
        #[case] host: &str,
        #[case] port: u16,
    ) {
        assert_eq!(
            prisma_url(url).unwrap().root_certs,
            vec![RootCert {
                path: "/b.pem".to_owned(),
                host: host.to_owned(),
                port,
            }]
        );
    }

    #[rstest]
    fn the_rewrite_reads_the_same_but_for_the_hostname_and_carries_only_keys_prisma_reads(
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
        #[values(None, Some("/root.pem"))] sslrootcert: Option<&str>,
        #[values(None, Some("strict"), Some("accept_invalid_certs"))] sslaccept: Option<&str>,
        #[values(None, Some("/operator.pem"))] sslcert: Option<&str>,
    ) {
        let original = format!(
            "{BASE}?{}",
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(
                    [
                        ("sslmode", sslmode),
                        ("sslrootcert", sslrootcert),
                        ("sslaccept", sslaccept),
                        ("sslcert", sslcert),
                    ]
                    .into_iter()
                    .filter_map(|(key, value)| value.map(|value| (key, value)))
                )
                .finish()
        );

        let rendered = prisma_url(&original).map_or_else(
            || original.clone(),
            |rewrite| {
                let sslcerts = rewrite
                    .root_certs
                    .iter()
                    .map(|root| root.path.clone())
                    .collect();
                rewrite.render(sslcerts)
            },
        );

        assert_eq!(tls(&rendered), prisma_checks_the_host_too(tls(&original)));
        assert!(
            Url::parse(&rendered)
                .unwrap()
                .query_pairs()
                .all(|(key, value)| key != "sslrootcert"
                    && !(key == "sslmode" && value.starts_with("verify-"))),
            "{rendered}"
        );
    }
}
