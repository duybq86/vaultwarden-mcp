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
    #[error(
        "the configuration has no rule that allows this action on this item, or the account of the server cannot see the item"
    )]
    NotAllowed,
    #[error(
        "web_login needs the address of the site in `url`, and the account; nothing was sent to the site"
    )]
    UrlRequired,
    #[error(
        "web_login needs the account too, as `item_id` or `username`: take one of `accounts`; when the user did not say which, ask the user; nothing was sent to the site"
    )]
    AccountRequired,
    #[error(
        "more than one account of this site has this user name; name one of `accounts` by its id in `item_id`; when the user did not say which, ask the user; nothing was sent to the site"
    )]
    AccountAmbiguous,
    #[error(
        "this account does not have this user name, or no account of this site has it; nothing was sent to the site"
    )]
    AccountUnknown,
    #[error(
        "the vault has no account for exactly this site (scheme, host and port) that may be used here"
    )]
    NoAccount,
    #[error("the rule for this item has expired")]
    RuleExpired,
    #[error("the rule for this item has no uses left in this session")]
    NoUsesLeft,
    #[error("the item has no address that a browser sign-in can be bound to")]
    NoUsableUri,
    #[error("the page is not at an address of this item; nothing was filled in there")]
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
        "this is not the login page of the kind of site that the rule names, in a version that is known, or it wants something that cannot be done here, such as a captcha or the choice of a database; no password or passkey was used, unless it is the page for the one-time code that is not known: then the site has accepted the password, and no code was sent"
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
    #[error(
        "the site is not one that the operator named with --site for `vaultwarden-mcp connect` on this machine; nothing was opened in the browser"
    )]
    SiteNotListed,
    #[error(
        "`vaultwarden-mcp connect` on this machine and the Vaultwarden MCP server do not fit together; the operator has to bring both to the same version"
    )]
    VersionMismatch,
    #[error("the browser could not be reached or started")]
    BrowserUnavailable,
    #[error(
        "the browser for the sign-in could not be started with all of its protections; the sign-in was not started"
    )]
    UnsafeBrowser,
    #[error("the browser refused a command")]
    BrowserCommand,
    #[error(
        "the vault could not be unlocked: the master password or the API key could not be read, or the server wants something else that is not possible here; the operator has to check the configuration"
    )]
    UnlockFailed,
    #[error(
        "the vault server did not accept the email address with the master password or the API key; it is not tried again until the operator has corrected the configuration and restarted this server"
    )]
    VaultLoginRefused,
    #[error(
        "the vault server wants a newer client for this account; the operator has to update Vaultwarden MCP"
    )]
    VaultClientTooOld,
    #[error(
        "the vault server asks for a second step, a code or the confirmation of a new device, and that is not possible here; the operator has to give Vaultwarden MCP the personal API key of the account"
    )]
    VaultTwoStep,
    #[error(
        "the account of the vault uses an encryption that this version does not support; the operator has to look for a newer version of Vaultwarden MCP"
    )]
    VaultFormatUnsupported,
    #[error(
        "the keys of the account that the vault server sent do not fit together or have a wrong signature, so nothing was opened with them; the operator has to look into this"
    )]
    VaultKeysRefused,
    #[error("the vault server could not be reached or gave an unusable answer")]
    VaultUnavailable,
    #[error("a stored value could not be decrypted or has an unsupported format")]
    BadVaultData,
}

/// The codes, once for both directions.
macro_rules! codes {
    ($($error:ident $code:literal)*) => {
        impl AgentError {
            /// Stable machine-readable code.
            #[must_use]
            pub fn code(self) -> &'static str {
                match self {
                    $(Self::$error => $code,)*
                }
            }

            /// The error with this code.
            #[must_use]
            pub fn from_code(code: &str) -> Option<Self> {
                match code {
                    $($code => Some(Self::$error),)*
                    _ => None,
                }
            }
        }
    };
}

codes! {
    BadArguments "bad_arguments"
    NotAllowed "not_allowed"
    UrlRequired "url_required"
    AccountRequired "account_required"
    AccountAmbiguous "account_ambiguous"
    AccountUnknown "account_unknown"
    NoAccount "no_account"
    RuleExpired "rule_expired"
    NoUsesLeft "no_uses_left"
    NoUsableUri "no_usable_uri"
    OriginMismatch "origin_mismatch"
    UnsafeForm "unsafe_form"
    RequestBlocked "request_blocked"
    SessionNotTransferred "session_not_transferred"
    NoLoginForm "no_login_form"
    AmbiguousForm "ambiguous_form"
    SiteUnsupported "site_unsupported"
    AddressRefused "address_refused"
    CertificateRefused "certificate_refused"
    MissingField "missing_field"
    PasswordRejected "password_rejected"
    OtpRejected "otp_rejected"
    NoPasskey "no_passkey"
    PasskeyMismatch "passkey_mismatch"
    UnsupportedPasskey "unsupported_passkey"
    NoPasskeyRequest "no_passkey_request"
    PasskeyRejected "passkey_rejected"
    UnsupportedSshKey "unsupported_ssh_key"
    NoSshAgent "no_ssh_agent"
    BadTlsItem "bad_tls_item"
    ExportFailed "export_failed"
    Timeout "timeout"
    Stopped "stopped"
    NavigationFailed "navigation_failed"
    NoBrowser "no_browser"
    HandoverOver "handover_over"
    ServerUnavailable "server_unavailable"
    ServerCertificate "server_certificate_refused"
    ServerBusy "server_busy"
    ServerRefused "server_refused"
    ConnectOff "connect_off"
    SiteNotListed "site_not_listed"
    VersionMismatch "version_mismatch"
    BrowserUnavailable "browser_unavailable"
    UnsafeBrowser "unsafe_browser"
    BrowserCommand "browser_command"
    UnlockFailed "unlock_failed"
    VaultLoginRefused "vault_login_refused"
    VaultClientTooOld "vault_client_too_old"
    VaultTwoStep "vault_two_step"
    VaultFormatUnsupported "vault_format_unsupported"
    VaultKeysRefused "vault_keys_refused"
    VaultUnavailable "vault_unavailable"
    BadVaultData "bad_vault_data"
}

impl AgentError {
    /// What an agent gets to see.
    #[must_use]
    pub fn body(self) -> Value {
        json!({"error": self.code(), "message": self.to_string()})
    }
}
