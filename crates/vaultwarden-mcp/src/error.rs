//! Errors an agent may see. Every text is fixed: no value, page text, server answer or argument is ever formatted in.

use serde_json::{Value, json};
use thiserror::Error;

/// Result alias of the crate.
pub type Result<T> = std::result::Result<T, AgentError>;

/// Everything a tool call can fail with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AgentError {
    #[error("the arguments of the call are not valid")]
    BadArguments,
    #[error("the configuration has no rule that allows this action on this item")]
    NotAllowed,
    #[error("the rule for this item has expired")]
    RuleExpired,
    #[error("the rule for this item has no uses left in this session")]
    NoUsesLeft,
    #[error("the item has no address that a browser sign-in can be bound to")]
    NoUsableUri,
    #[error("the page is not at an address of this item; nothing was filled in")]
    OriginMismatch,
    #[error(
        "the login form would send its data somewhere else or put it in the address; the secret was not filled in"
    )]
    UnsafeForm,
    #[error(
        "the page tried to leave the addresses of the item during the sign-in, to put a secret into an address, or to use the passkey too often; it was stopped"
    )]
    RequestBlocked,
    #[error(
        "the site accepted the sign-in, but the session did not work, or not in the agent's browser; nothing was left there"
    )]
    SessionNotTransferred,
    #[error("no login form was found on the page")]
    NoLoginForm,
    #[error("the page shows more than one password field; nothing was filled in")]
    AmbiguousForm,
    #[error(
        "this is not the login page of the kind of site that the rule names, in a version that is known, or it wants something that cannot be done here, such as a captcha or the choice of a database; no password, code or passkey was used"
    )]
    SiteUnsupported,
    #[error(
        "the name of the site leads to no address that is allowed; the operator has to list a private address under `internal` in the rule"
    )]
    AddressRefused,
    #[error("the certificate of the site was not accepted; nothing was sent there")]
    CertificateRefused,
    #[error("the item has no value for a field the login form needs")]
    MissingField,
    #[error(
        "the site did not accept the password; it was sent once and will not be sent again in this call"
    )]
    PasswordRejected,
    #[error("the site did not accept the one-time code")]
    OtpRejected,
    #[error("the item holds no passkey")]
    NoPasskey,
    #[error("the passkey belongs to a site that is not among the allowed addresses of this item")]
    PasskeyMismatch,
    #[error(
        "the passkey cannot be used here: only one P-256 key without a use counter is supported"
    )]
    UnsupportedPasskey,
    #[error("the page did not ask for the passkey in a way that is recognised; it was not used")]
    NoPasskeyRequest,
    #[error("the site did not accept the passkey; it was not tried again")]
    PasskeyRejected,
    #[error(
        "the item holds no SSH key that can be used: only Ed25519 and RSA from 2048 bits, in OpenSSH format without a passphrase"
    )]
    UnsupportedSshKey,
    #[error("the configuration has no rule for an SSH key, so there is no SSH agent")]
    NoSshAgent,
    #[error(
        "the item is not a secure note with a certificate, its chain and its one private key in PEM format, in this order"
    )]
    BadTlsItem,
    #[error("the files could not be written")]
    ExportFailed,
    #[error("the sign-in did not finish in time")]
    Timeout,
    #[error("the sign-in was stopped; what it had opened was taken back")]
    Stopped,
    #[error("the page could not be opened")]
    NavigationFailed,
    #[error(
        "this server has no browser that a session could be opened in, so it cannot sign in to web sites this way; nothing was sent to the site; `vaultwarden-mcp connect` next to the agent's browser can, if the operator allows it"
    )]
    NoBrowser,
    #[error("the session was not taken over in time, or was given back; the server has ended it")]
    HandoverOver,
    #[error(
        "the Vaultwarden MCP server could not be reached or gave an unusable answer; a session it may have made ends by itself"
    )]
    ServerUnavailable,
    #[error(
        "the certificate of the Vaultwarden MCP server was not accepted; the token was not sent"
    )]
    ServerCertificate,
    #[error(
        "the Vaultwarden MCP server refused the call: the token is wrong, or the server is not known by this address"
    )]
    ServerRefused,
    #[error("there were too many calls to the Vaultwarden MCP server; wait a few seconds")]
    ServerBusy,
    #[error(
        "the Vaultwarden MCP server does not hand over sessions; the operator has to set connect = true under [daemon]"
    )]
    ConnectOff,
    #[error("the browser could not be reached or started")]
    BrowserUnavailable,
    #[error(
        "the browser for the sign-in could not be started with all of its protections; the sign-in was not started"
    )]
    UnsafeBrowser,
    #[error("the browser refused a command")]
    BrowserCommand,
    #[error("the vault could not be unlocked; the operator has to check the configuration")]
    UnlockFailed,
    #[error("the vault server could not be reached or gave an unusable answer")]
    VaultUnavailable,
    #[error("a stored value could not be decrypted or has an unsupported format")]
    BadVaultData,
}

impl AgentError {
    /// Stable machine-readable code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::BadArguments => "bad_arguments",
            Self::NotAllowed => "not_allowed",
            Self::RuleExpired => "rule_expired",
            Self::NoUsesLeft => "no_uses_left",
            Self::NoUsableUri => "no_usable_uri",
            Self::OriginMismatch => "origin_mismatch",
            Self::UnsafeForm => "unsafe_form",
            Self::RequestBlocked => "request_blocked",
            Self::SessionNotTransferred => "session_not_transferred",
            Self::NoLoginForm => "no_login_form",
            Self::AmbiguousForm => "ambiguous_form",
            Self::SiteUnsupported => "site_unsupported",
            Self::AddressRefused => "address_refused",
            Self::CertificateRefused => "certificate_refused",
            Self::MissingField => "missing_field",
            Self::PasswordRejected => "password_rejected",
            Self::OtpRejected => "otp_rejected",
            Self::NoPasskey => "no_passkey",
            Self::PasskeyMismatch => "passkey_mismatch",
            Self::UnsupportedPasskey => "unsupported_passkey",
            Self::NoPasskeyRequest => "no_passkey_request",
            Self::PasskeyRejected => "passkey_rejected",
            Self::UnsupportedSshKey => "unsupported_ssh_key",
            Self::NoSshAgent => "no_ssh_agent",
            Self::BadTlsItem => "bad_tls_item",
            Self::ExportFailed => "export_failed",
            Self::Timeout => "timeout",
            Self::Stopped => "stopped",
            Self::NavigationFailed => "navigation_failed",
            Self::NoBrowser => "no_browser",
            Self::HandoverOver => "handover_over",
            Self::ServerUnavailable => "server_unavailable",
            Self::ServerCertificate => "server_certificate_refused",
            Self::ServerBusy => "server_busy",
            Self::ServerRefused => "server_refused",
            Self::ConnectOff => "connect_off",
            Self::BrowserUnavailable => "browser_unavailable",
            Self::UnsafeBrowser => "unsafe_browser",
            Self::BrowserCommand => "browser_command",
            Self::UnlockFailed => "unlock_failed",
            Self::VaultUnavailable => "vault_unavailable",
            Self::BadVaultData => "bad_vault_data",
        }
    }

    /// What an agent gets to see.
    #[must_use]
    pub fn body(self) -> Value {
        json!({"error": self.code(), "message": self.to_string()})
    }
}
