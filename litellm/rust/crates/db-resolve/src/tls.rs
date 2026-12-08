//! TLS settings in one form whichever dialect a url spells them in, and the pool's TLS mode they give.

use std::path::PathBuf;

use litellm_db::SslMode;

use crate::params::{Params, SslModeText};

const ACCEPT_INVALID_CERTS: &str = "accept_invalid_certs";
pub(crate) const SYSTEM_ROOTS: &str = "system";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Encryption {
    Off,
    IfOffered,
    Required,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    Chain,
    ChainAndHost,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Verify {
    pub check: Check,
    pub root_cert: Option<PathBuf>,
}

/// What a url asks of TLS, whichever dialect spelled it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tls {
    pub encryption: Encryption,
    pub verify: Option<Verify>,
}

impl Tls {
    pub(crate) fn read(params: &Params) -> Self {
        let mode = params.ssl_mode();
        let libpq_check = match mode {
            SslModeText::VerifyCa => Some(Check::Chain),
            SslModeText::VerifyFull => Some(Check::ChainAndHost),
            SslModeText::Disable
            | SslModeText::Prefer
            | SslModeText::Require
            | SslModeText::Unknown => None,
        };
        let strict = params.sslaccept.as_deref().map_or(
            libpq_check.is_some() || params.sslrootcert.is_some(),
            |accept| accept != ACCEPT_INVALID_CERTS,
        );
        let verify = strict.then(|| Verify {
            check: libpq_check.unwrap_or(Check::ChainAndHost),
            root_cert: params
                .sslcert
                .as_deref()
                .or(params
                    .sslrootcert
                    .as_deref()
                    .filter(|path| *path != SYSTEM_ROOTS))
                .map(PathBuf::from),
        });
        Self {
            encryption: encryption(mode, verify.is_some()),
            verify,
        }
    }

    pub(crate) fn needs_probe(&self) -> bool {
        self.encryption == Encryption::IfOffered && self.verify.is_some()
    }

    pub(crate) fn ssl(self, tls_offered: bool) -> (SslMode, Option<PathBuf>) {
        match (self.encryption, self.verify) {
            (Encryption::Off, _) => (SslMode::Disable, None),
            (Encryption::IfOffered, Some(_)) if !tls_offered => (SslMode::Disable, None),
            (_, Some(Verify { check, root_cert })) => (check.into(), root_cert),
            (Encryption::IfOffered, None) => (SslMode::Prefer, None),
            (Encryption::Required, None) => (SslMode::Require, None),
        }
    }
}

fn encryption(mode: SslModeText, verified: bool) -> Encryption {
    match mode {
        SslModeText::Disable => Encryption::Off,
        SslModeText::Prefer => Encryption::IfOffered,
        SslModeText::Require | SslModeText::VerifyCa | SslModeText::VerifyFull => {
            Encryption::Required
        }
        SslModeText::Unknown if verified => Encryption::Required,
        SslModeText::Unknown => Encryption::IfOffered,
    }
}

impl From<Check> for SslMode {
    fn from(check: Check) -> Self {
        match check {
            Check::Chain => Self::VerifyCa,
            Check::ChainAndHost => Self::VerifyFull,
        }
    }
}
