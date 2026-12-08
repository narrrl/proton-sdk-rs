//! Client configuration and defaults.

use std::time::Duration;

/// Proton's own Drive API, the default server. Point
/// [`ProtonClientConfiguration::with_base_url`] elsewhere to talk to another
/// server that speaks the same API.
pub const DEFAULT_BASE_URL: &str = "https://drive-api.proton.me/";

/// Proton's redirect URI, sent with token refresh requests by default.
pub const DEFAULT_REFRESH_REDIRECT_URI: &str = "https://proton.me";

/// Proton's hosted human-verification (CAPTCHA) page.
pub const DEFAULT_VERIFICATION_BASE: &str = "https://verify.proton.me/";

/// The registrable domains Proton serves its API and web apps from.
const PROTON_DOMAINS: [&str; 3] = ["proton.me", "protonmail.com", "protonmail.ch"];

/// Default per-request timeout, matching `ProtonApiDefaults.DefaultTimeoutSeconds`.
/// Applies to the JSON API calls (link details, listings, revision creation) —
/// small requests where 30s is generous and a stall should fail fast.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default timeout for a single block-storage transfer (`get_storage_blob` /
/// `post_storage_blob`). A block is up to 4 MiB and rides a different host from
/// the API; on a slow uplink that transfer legitimately takes far longer than a
/// JSON call, so it gets its own, much larger budget rather than tripping the
/// 30s API timeout spuriously.
pub const DEFAULT_STORAGE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default number of automatic retries on a retryable failure (rate-limit,
/// transient transport error). The original attempt is not counted, so the
/// total request budget is `1 + max_retries`.
pub const DEFAULT_MAX_RETRIES: u32 = 3;

/// Default base delay for exponential backoff between retries.
pub const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_millis(500);

/// Default upper bound for a single computed backoff sleep. A server-supplied
/// `Retry-After` overrides it, up to [`DEFAULT_MAX_RETRY_AFTER`].
pub const DEFAULT_RETRY_MAX_DELAY: Duration = Duration::from_secs(30);

/// Default upper bound for a server-supplied `Retry-After` wait.
///
/// The header is advice, and a caller is blocked on the sleep for its whole
/// duration: an unbounded one is indistinguishable, from outside, from a hung
/// process. Waiting less than asked risks another rate-limit answer, which the
/// retry budget absorbs; waiting an hour risks a daemon that looks dead.
pub const DEFAULT_MAX_RETRY_AFTER: Duration = Duration::from_secs(120);

/// Controls automatic retries on retryable responses (HTTP 408/429/502/503/504)
/// and transient transport errors (timeout, connect).
///
/// Mirrors the Polly-style retry pipeline in the C# SDK: a server-supplied
/// `Retry-After` header wins (clamped to `max_retry_after`); otherwise the delay
/// is exponential backoff (`base_delay * 2^attempt`, capped at `max_delay`) with
/// full jitter.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    /// Maximum number of retries after the initial attempt. `0` disables retry.
    pub max_retries: u32,
    /// Base delay for exponential backoff.
    pub base_delay: Duration,
    /// Cap on a single computed backoff sleep.
    pub max_delay: Duration,
    /// Cap on a server-supplied `Retry-After` wait. A longer header value is
    /// clamped to this.
    pub max_retry_after: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: DEFAULT_MAX_RETRIES,
            base_delay: DEFAULT_RETRY_BASE_DELAY,
            max_delay: DEFAULT_RETRY_MAX_DELAY,
            max_retry_after: DEFAULT_MAX_RETRY_AFTER,
        }
    }
}

impl RetryPolicy {
    /// A policy that performs no automatic retries.
    pub fn disabled() -> Self {
        Self {
            max_retries: 0,
            ..Self::default()
        }
    }
}

/// Content type used for the `Accept` header on API requests.
pub const API_CONTENT_TYPE: &str = "application/vnd.protonmail.api+json";

/// Configuration for a client session against a server speaking the Proton
/// Drive API: Proton's own by default, or another one through
/// [`with_base_url`](Self::with_base_url).
///
/// `app_version` is mandatory and must honour the operational requirements in
/// the SDK README (`external-drive-{name}@{semver}-{channel}`), sent as the
/// `x-pm-appversion` header.
#[derive(Debug, Clone)]
pub struct ProtonClientConfiguration {
    pub base_url: String,
    pub app_version: String,
    pub user_agent: String,
    pub refresh_redirect_uri: String,
    pub request_timeout: Duration,
    /// Timeout for a single block-storage transfer. Separate from
    /// `request_timeout` so a large block on a slow link does not fail against
    /// the (short) API timeout. See [`DEFAULT_STORAGE_TIMEOUT`].
    pub storage_timeout: Duration,
    pub retry_policy: RetryPolicy,
    /// Root certificates to trust beyond the bundled web PKI roots, each a
    /// PEM document holding one or more certificates. For a server behind a
    /// private certificate authority, such as a self-hosted instance on a
    /// home network. Empty by default.
    pub extra_root_certificates: Vec<Vec<u8>>,
    /// Armored public keys whose signature on the SRP modulus is trusted
    /// besides Proton's own. Sign-in and public links check the modulus the
    /// server sends against them; a server with its own modulus signs it
    /// with one of these. Empty by default.
    pub trusted_modulus_keys: Vec<String>,
    /// The human-verification page to send the user to when the server asks
    /// for one. `None` (the default) means Proton's page, and only while the
    /// base URL is Proton's own: another server's challenge token is never
    /// handed to Proton. See [`verification_base`](Self::verification_base).
    pub verification_base: Option<String>,
}

impl ProtonClientConfiguration {
    /// Create a configuration with the given app version and otherwise defaults.
    pub fn new(app_version: impl Into<String>) -> Self {
        Self {
            base_url: DEFAULT_BASE_URL.to_owned(),
            app_version: app_version.into(),
            user_agent: String::new(),
            refresh_redirect_uri: DEFAULT_REFRESH_REDIRECT_URI.to_owned(),
            request_timeout: DEFAULT_TIMEOUT,
            storage_timeout: DEFAULT_STORAGE_TIMEOUT,
            retry_policy: RetryPolicy::default(),
            extra_root_certificates: Vec::new(),
            trusted_modulus_keys: Vec::new(),
            verification_base: None,
        }
    }

    /// Whether the base URL is one of Proton's own hosts.
    pub fn is_proton_server(&self) -> bool {
        is_proton_url(&self.base_url)
    }

    /// The human-verification page for this server: the configured
    /// [`verification_base`](Self::verification_base) field, else Proton's page
    /// when the base URL is Proton's, else `None`. `None` means the server
    /// asked for a verification this client has no page for.
    pub fn verification_base(&self) -> Option<&str> {
        match &self.verification_base {
            Some(base) => Some(base),
            None if self.is_proton_server() => Some(DEFAULT_VERIFICATION_BASE),
            None => None,
        }
    }

    /// Send human-verification challenges to `base` instead of the default.
    pub fn with_verification_base(mut self, base: impl Into<String>) -> Self {
        self.verification_base = Some(base.into());
        self
    }

    /// Send `uri` as the redirect URI with token refreshes.
    pub fn with_refresh_redirect_uri(mut self, uri: impl Into<String>) -> Self {
        self.refresh_redirect_uri = uri.into();
        self
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = user_agent.into();
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    pub fn with_storage_timeout(mut self, timeout: Duration) -> Self {
        self.storage_timeout = timeout;
        self
    }

    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Also trust the root certificates in `pem`, a PEM document holding one
    /// or more certificates, on top of the bundled web PKI roots. Call it once
    /// per document. A document that does not parse fails the first client
    /// built from this configuration.
    pub fn with_extra_root_certificate(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.extra_root_certificates.push(pem.into());
        self
    }

    /// Also trust an SRP modulus signed by `armored_public_key`, besides one
    /// signed by Proton's key. Proton's servers never need it; a server that
    /// generates its own modulus does.
    pub fn with_trusted_modulus_key(mut self, armored_public_key: impl Into<String>) -> Self {
        self.trusted_modulus_keys.push(armored_public_key.into());
        self
    }
}

/// Whether `url`'s host is one of Proton's domains or a subdomain of one.
pub fn is_proton_url(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = host_port
        .split(':')
        .next()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    PROTON_DOMAINS
        .iter()
        .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proton_hosts_are_recognised_and_lookalikes_are_not() {
        for url in [
            DEFAULT_BASE_URL,
            "https://mail.proton.me/api/",
            "https://drive.protonmail.com",
            "https://account.protonmail.ch:443/x",
            "https://drive-api.proton.me./",
        ] {
            assert!(is_proton_url(url), "{url}");
        }
        for url in [
            "https://drive.example.org/",
            "https://notproton.me/",
            "https://proton.me.evil.example/",
            "https://proton.me@evil.example/",
            "http://localhost:8080/",
        ] {
            assert!(!is_proton_url(url), "{url}");
        }
    }
}
