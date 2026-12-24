// Changed for Vaultwarden MCP in 2026 (see NOTICE): a client that is too old, keys of version 2.

//! Error types. Texts never contain secret values, item names or server response bodies.

use std::fmt;

/// Boxed error returned by a two-factor prompt callback; it is passed through as [`Error::Prompt`].
pub type PromptError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Result alias of the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything the client can fail with.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The vault is locked (`unlock` was not called, or `lock` was).
    #[error("vwclient: vault is locked")]
    Locked,
    /// `unlock` succeeded but `sync` has not run yet.
    #[error("vwclient: vault is not synced")]
    NotSynced,
    /// No item (or no such field) for the request.
    #[error("vwclient: not found")]
    NotFound,
    /// More than one item (or custom field) matches exactly.
    #[error("vwclient: ambiguous match")]
    Ambiguous,
    /// The server demands a second factor and the caller gave no usable way to supply it.
    #[error("vwclient: two-factor authentication required")]
    TwoFactorRequired {
        /// Provider ids the server offers (0 authenticator, 1 e-mail, 2 Duo, 3 YubiKey, 4 U2F, 7 WebAuthn).
        providers: Vec<TwoFactorProvider>,
    },
    /// The server asks to confirm a new device (code by e-mail). Not handled by the client.
    #[error("vwclient: new device verification required")]
    NewDeviceVerification,
    /// The server does not let a client of this version sign in to this account.
    #[error("vwclient: the server wants a newer client")]
    ClientTooOld,
    /// The keys of the account, as the server sent them, do not fit together or have a wrong signature.
    #[error("vwclient: the keys of the account were refused: {0}")]
    AccountKeys(&'static str),
    /// Wrong master password, wrong API key, wrong second-factor code, or the session expired. At the sign-in only when the server says so in
    /// a way that is known; any other refusal is [`Error::Server`].
    #[error("vwclient: authentication failed")]
    AuthFailed,
    /// Transport failure or unexpected server answer.
    #[error(transparent)]
    Server(#[from] ServerError),
    /// A value did not pass MAC verification or has a malformed structure.
    #[error("vwclient: decryption failed: {0}")]
    Decrypt(&'static str),
    /// The server announced key derivation parameters below the floor (PBKDF2 under 100 000 passes, Argon2id
    /// under 2 passes or 16 MiB) and the configuration does not allow weak ones: possibly a server that wants a
    /// cheap hash of the master password.
    #[error("vwclient: key derivation parameters are too weak")]
    WeakKdf,
    /// A format or provider the client does not implement.
    #[error("vwclient: unsupported: {0}")]
    Unsupported(&'static str),
    /// The exported session state is damaged, has an unknown version, or belongs to another server.
    #[error("vwclient: invalid session state")]
    BadSession,
    /// The configuration is not acceptable (bad URL, plain http to a non-loopback host, bad PEM).
    #[error("vwclient: bad configuration: {0}")]
    Config(&'static str),
    /// The two-factor prompt callback failed (for example the user cancelled); the cause is attached.
    #[error("vwclient: two-factor prompt failed")]
    Prompt(#[source] PromptError),
}

impl Error {
    pub(crate) fn server(op: &'static str, kind: ServerErrorKind) -> Self {
        Error::Server(ServerError { op, kind })
    }
    pub(crate) fn transport(op: &'static str) -> Self {
        Self::server(op, ServerErrorKind::Transport)
    }
    pub(crate) fn status(op: &'static str, status: u16) -> Self {
        Self::server(op, ServerErrorKind::Status(status))
    }
    pub(crate) fn malformed(op: &'static str, what: &'static str) -> Self {
        Self::server(op, ServerErrorKind::Malformed(what))
    }
}

/// What went wrong in a server exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerErrorKind {
    /// Connection, TLS, timeout or read failure.
    Transport,
    /// Unexpected HTTP status.
    Status(u16),
    /// The response exceeded the configured size limit.
    TooLarge,
    /// The answer was unusable (bad JSON, missing field, parameter out of range).
    Malformed(&'static str),
}

/// A failed exchange with the server. The response body is never kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerError {
    /// Fixed operation label: `prelogin`, `token`, `sync`, ...
    pub op: &'static str,
    /// Details without any server-provided text.
    pub kind: ServerErrorKind,
}

impl ServerError {
    /// HTTP status of an unexpected answer, if the failure was one.
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        match self.kind {
            ServerErrorKind::Status(s) => Some(s),
            _ => None,
        }
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "vwclient: server error: {}: ", self.op)?;
        match self.kind {
            ServerErrorKind::Transport => f.write_str("transport failure"),
            ServerErrorKind::Status(s) => write!(f, "status {s}"),
            ServerErrorKind::TooLarge => f.write_str("response too large"),
            ServerErrorKind::Malformed(w) => f.write_str(w),
        }
    }
}

impl std::error::Error for ServerError {}

/// A Bitwarden two-factor provider id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TwoFactorProvider(pub u32);

impl TwoFactorProvider {
    /// Time-based one-time password from an authenticator app.
    pub const AUTHENTICATOR: Self = Self(0);
    /// Code sent by e-mail.
    pub const EMAIL: Self = Self(1);
    /// Duo (not supported by the client).
    pub const DUO: Self = Self(2);
    /// YubiKey OTP (not supported).
    pub const YUBIKEY: Self = Self(3);
    /// U2F (not supported).
    pub const U2F: Self = Self(4);
    /// WebAuthn (not supported).
    pub const WEBAUTHN: Self = Self(7);

    pub(crate) fn supported(self) -> bool {
        self == Self::AUTHENTICATOR || self == Self::EMAIL
    }
}
