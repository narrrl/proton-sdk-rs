//! Authenticated API session.
//!
//! Mirrors `Proton.Sdk.ProtonApiSession`. [`ProtonApiSession::resume`] rebuilds
//! a session from previously obtained tokens — the path used by all read
//! workflows. [`ProtonApiSession::begin`] (SRP password login) is intentionally
//! deferred, matching the official SDK's stance that login flows live outside
//! the core Drive scope.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};

use crate::api::HumanVerificationCredential;
use crate::config::ProtonClientConfiguration;
use crate::crypto;
use crate::error::{ProtonError, Result};
use crate::http::{self, ApiHttpClient, Tokens};
use crate::ids::{SessionId, UserId};

/// Whether the account uses a single password or a separate data password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordMode {
    Single,
    Dual,
}

impl PasswordMode {
    /// Map Proton's number (`1` single, `2` separate mailbox password).
    /// Anything else reads as dual, which at worst asks for a mailbox password
    /// that is the login password.
    pub fn from_wire(value: i32) -> Self {
        match value {
            1 => PasswordMode::Single,
            _ => PasswordMode::Dual,
        }
    }

    /// Proton's number for this mode: the inverse of [`Self::from_wire`], for
    /// callers that store it.
    pub fn to_wire(self) -> i32 {
        match self {
            PasswordMode::Single => 1,
            PasswordMode::Dual => 2,
        }
    }
}

/// Parameters required to resume a session from persisted credentials.
///
/// `Debug` leaves the tokens out.
#[derive(Clone)]
pub struct ResumeParameters {
    pub session_id: SessionId,
    pub username: String,
    pub user_id: UserId,
    pub access_token: String,
    pub refresh_token: String,
    pub scopes: Vec<String>,
    pub is_waiting_for_second_factor_code: bool,
    pub password_mode: PasswordMode,
}

impl std::fmt::Debug for ResumeParameters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResumeParameters")
            .field("session_id", &self.session_id)
            .field("username", &self.username)
            .field("user_id", &self.user_id)
            .field("scopes", &self.scopes)
            .field(
                "is_waiting_for_second_factor_code",
                &self.is_waiting_for_second_factor_code,
            )
            .field("password_mode", &self.password_mode)
            .finish_non_exhaustive()
    }
}

/// An authenticated Proton API session.
#[derive(Clone)]
pub struct ProtonApiSession {
    http: ApiHttpClient,
    session_id: SessionId,
    username: String,
    user_id: UserId,
    scopes: Vec<String>,
    password_mode: PasswordMode,
    is_waiting_for_second_factor: bool,
    second_factor_methods: SecondFactorMethods,
}

/// Which second factors an account has enabled, as its login reported them.
///
/// Proton sends a bitmask: `1` an authenticator app (TOTP), `2` a security
/// key (FIDO2). [`ProtonApiSession::apply_second_factor_code`] answers only
/// the first, so a client without WebAuthn uses this to tell an account it
/// cannot finish signing in apart from a code that was simply wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SecondFactorMethods {
    pub totp: bool,
    pub fido2: bool,
}

impl SecondFactorMethods {
    fn from_wire(enabled: i32) -> Self {
        Self {
            totp: enabled & 1 != 0,
            fido2: enabled & 2 != 0,
        }
    }
}

impl ProtonApiSession {
    /// Resume a session from previously obtained tokens.
    pub fn resume(config: ProtonClientConfiguration, params: ResumeParameters) -> Result<Self> {
        let tokens = Tokens {
            access_token: params.access_token,
            refresh_token: params.refresh_token,
        };
        let http = ApiHttpClient::new(config, params.session_id.clone(), tokens)?;

        Ok(Self {
            http,
            session_id: params.session_id,
            username: params.username,
            user_id: params.user_id,
            scopes: params.scopes,
            password_mode: params.password_mode,
            is_waiting_for_second_factor: params.is_waiting_for_second_factor_code,
            // Only a login reports them, and a resumed session is past that.
            second_factor_methods: SecondFactorMethods::default(),
        })
    }

    /// SRP password login.
    ///
    /// Mirrors C# `ProtonApiSession.BeginAsync`: initiate an SRP session
    /// (`auth/v4/info`), run the client handshake, then authenticate
    /// (`auth/v4`). The returned session is ready for read/write workflows once
    /// the data password is applied (see CLAUDE.md key chain); if the account
    /// requires a second factor, [`is_waiting_for_second_factor`](Self::is_waiting_for_second_factor) is set and the
    /// caller must complete 2FA before authorized scopes are granted.
    ///
    /// Both API calls are unauthenticated (no session id / bearer), matching the
    /// reference SDK.
    pub async fn begin(
        config: ProtonClientConfiguration,
        username: &str,
        password: &[u8],
    ) -> Result<Self> {
        Self::begin_verified(config, username, password, None).await
    }

    /// [`begin`](Self::begin)(Self::begin), replaying a solved human-verification challenge.
    ///
    /// When a login is gated, the API answers `auth/v4/info` (or `auth/v4`) with
    /// `9001` and a [`HumanVerification`](crate::api::HumanVerification)
    /// challenge rather than a session. The caller presents that challenge,
    /// collects the resulting token, and calls this — the login is *restarted*
    /// from scratch with the credential attached, because the SRP handshake from
    /// the gated attempt never completed and its `srp_session` is spent.
    ///
    /// The credential rides on both calls: the gate can be applied at either.
    pub async fn begin_verified(
        config: ProtonClientConfiguration,
        username: &str,
        password: &[u8],
        verification: Option<&HumanVerificationCredential>,
    ) -> Result<Self> {
        let init: SessionInitiationResponse = http::post_unauthenticated_verified(
            &config,
            "auth/v4/info",
            &SessionInitiationRequest { username },
            verification,
        )
        .await?;

        let salt = BASE64
            .decode(init.salt.trim())
            .map_err(|e| ProtonError::invalid_operation(format!("decode SRP salt: {e}")))?;
        let server_ephemeral = BASE64
            .decode(init.server_ephemeral.trim())
            .map_err(|e| ProtonError::invalid_operation(format!("decode server ephemeral: {e}")))?;

        let proofs = crypto::generate_proofs_trusting(
            init.version,
            password,
            &salt,
            &init.modulus,
            &server_ephemeral,
            crypto::DEFAULT_BIT_LENGTH,
            &config.trusted_modulus_keys,
        )?;

        let auth: AuthenticationResponse = http::post_unauthenticated_verified(
            &config,
            "auth/v4",
            &AuthenticationRequest {
                username,
                client_ephemeral: BASE64.encode(&proofs.client_ephemeral),
                client_proof: BASE64.encode(&proofs.client_proof),
                srp_session: init.srp_session,
            },
            verification,
        )
        .await?;

        // Reject a forged server: the server must prove it holds the verifier.
        let server_proof = BASE64
            .decode(auth.server_proof.trim())
            .map_err(|e| ProtonError::invalid_operation(format!("decode server proof: {e}")))?;
        if server_proof != proofs.expected_server_proof {
            return Err(ProtonError::invalid_operation(
                "SRP server proof mismatch — server failed authentication",
            ));
        }

        let tokens = Tokens {
            access_token: auth.access_token,
            refresh_token: auth.refresh_token,
        };
        let http = ApiHttpClient::new(config, auth.session_id.clone(), tokens)?;
        let enabled = auth.second_factor.map_or(0, |f| f.enabled);

        Ok(Self {
            http,
            session_id: auth.session_id,
            username: username.to_owned(),
            user_id: auth.user_id,
            scopes: auth.scopes,
            password_mode: PasswordMode::from_wire(auth.password_mode),
            is_waiting_for_second_factor: enabled != 0,
            second_factor_methods: SecondFactorMethods::from_wire(enabled),
        })
    }

    /// Submit a second-factor code (`POST auth/v4/2fa`).
    ///
    /// Mirrors C# `ProtonApiSession.ApplySecondFactorCodeAsync`: on success the
    /// server returns the now-elevated scopes; clear the waiting flag and adopt
    /// them. Must be called on a session whose [`is_waiting_for_second_factor`](Self::is_waiting_for_second_factor)
    /// is set (typically right after [`begin`](Self::begin), before the session is shared
    /// with a Drive client).
    pub async fn apply_second_factor_code(&mut self, code: &str) -> Result<()> {
        let response: ScopesResponse = self
            .http
            .post("auth/v4/2fa", &SecondFactorValidationRequest { code })
            .await?;
        self.is_waiting_for_second_factor = false;
        self.scopes = response.scopes;
        Ok(())
    }

    /// Refresh the session's authorized scopes (`GET auth/v4/scopes`).
    ///
    /// Mirrors C# `ProtonApiSession.RefreshScopesAsync`.
    pub async fn refresh_scopes(&mut self) -> Result<()> {
        let response: ScopesResponse = self.http.get("auth/v4/scopes").await?;
        self.scopes = response.scopes;
        Ok(())
    }

    /// End the session server-side (`DELETE auth/v4`).
    pub async fn end(&self) -> Result<()> {
        let _: crate::api::ApiResponse = self.http.delete("auth/v4").await?;
        Ok(())
    }

    pub fn http(&self) -> &ApiHttpClient {
        &self.http
    }

    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    pub fn user_id(&self) -> &UserId {
        &self.user_id
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    pub fn password_mode(&self) -> PasswordMode {
        self.password_mode
    }

    /// Whether the account still needs a second-factor code before its scopes
    /// are fully authorized.
    pub fn is_waiting_for_second_factor(&self) -> bool {
        self.is_waiting_for_second_factor
    }

    /// The second factors the account has enabled, as its login reported
    /// them. All `false` on a resumed session, which no longer needs one.
    pub fn second_factor_methods(&self) -> SecondFactorMethods {
        self.second_factor_methods
    }

    /// Snapshot current tokens for persistence (they may have rotated on refresh).
    pub async fn current_tokens(&self) -> Tokens {
        self.http.current_tokens().await
    }

    /// What [`resume`](Self::resume) needs to rebuild this session, with the
    /// tokens as they are now.
    pub async fn resume_parameters(&self) -> ResumeParameters {
        self.resume_parameters_with(self.current_tokens().await)
    }

    /// [`resume_parameters`](Self::resume_parameters) with given `tokens`,
    /// such as the pair a refresh handed to
    /// [`ApiHttpClient::set_on_tokens_refreshed`](crate::http::ApiHttpClient::set_on_tokens_refreshed).
    pub fn resume_parameters_with(&self, tokens: Tokens) -> ResumeParameters {
        ResumeParameters {
            session_id: self.session_id.clone(),
            username: self.username.clone(),
            user_id: self.user_id.clone(),
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
            scopes: self.scopes.clone(),
            is_waiting_for_second_factor_code: self.is_waiting_for_second_factor,
            password_mode: self.password_mode,
        }
    }
}

#[derive(Serialize)]
struct SessionInitiationRequest<'a> {
    #[serde(rename = "Username")]
    username: &'a str,
}

#[derive(Deserialize)]
struct SessionInitiationResponse {
    #[serde(rename = "Version")]
    version: i32,
    /// Cleartext-signed modulus (verified before use).
    #[serde(rename = "Modulus")]
    modulus: String,
    /// Base64 server ephemeral `B`.
    #[serde(rename = "ServerEphemeral")]
    server_ephemeral: String,
    /// Base64 login salt.
    #[serde(rename = "Salt")]
    salt: String,
    #[serde(rename = "SRPSession")]
    srp_session: String,
}

#[derive(Serialize)]
struct AuthenticationRequest<'a> {
    #[serde(rename = "Username")]
    username: &'a str,
    /// Base64 client ephemeral `A`.
    #[serde(rename = "ClientEphemeral")]
    client_ephemeral: String,
    /// Base64 client proof `M1`.
    #[serde(rename = "ClientProof")]
    client_proof: String,
    #[serde(rename = "SRPSession")]
    srp_session: String,
}

#[derive(Deserialize)]
struct AuthenticationResponse {
    #[serde(rename = "UID")]
    session_id: SessionId,
    #[serde(rename = "UserID")]
    user_id: UserId,
    /// Base64 server proof `M2`.
    #[serde(rename = "ServerProof")]
    server_proof: String,
    #[serde(rename = "AccessToken")]
    access_token: String,
    #[serde(rename = "RefreshToken")]
    refresh_token: String,
    #[serde(rename = "Scopes", default)]
    scopes: Vec<String>,
    #[serde(rename = "PasswordMode")]
    password_mode: i32,
    #[serde(rename = "2FA")]
    second_factor: Option<SecondFactorInfo>,
}

#[derive(Serialize)]
struct SecondFactorValidationRequest<'a> {
    #[serde(rename = "TwoFactorCode")]
    code: &'a str,
}

#[derive(Deserialize)]
struct ScopesResponse {
    #[serde(rename = "Scopes", default)]
    scopes: Vec<String>,
}

#[derive(Deserialize)]
struct SecondFactorInfo {
    #[serde(rename = "Enabled", default)]
    enabled: i32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_modes_round_trip_through_proton_numbers() {
        for mode in [PasswordMode::Single, PasswordMode::Dual] {
            assert_eq!(PasswordMode::from_wire(mode.to_wire()), mode);
        }
        assert_eq!(PasswordMode::Single.to_wire(), 1);
        assert_eq!(PasswordMode::Dual.to_wire(), 2);
        assert_eq!(PasswordMode::from_wire(0), PasswordMode::Dual);
    }

    #[test]
    fn resume_parameters_hide_their_tokens() {
        let params = ResumeParameters {
            session_id: SessionId::from("sid".to_owned()),
            username: "user".into(),
            user_id: UserId::from("uid".to_owned()),
            access_token: "access-secret".into(),
            refresh_token: "refresh-secret".into(),
            scopes: vec!["full".into()],
            is_waiting_for_second_factor_code: false,
            password_mode: PasswordMode::Single,
        };
        let shown = format!("{params:?}");
        assert!(shown.contains("user"), "{shown}");
        assert!(!shown.contains("secret"), "{shown}");
    }

    #[test]
    fn second_factor_methods_read_from_the_login_bitmask() {
        assert_eq!(
            SecondFactorMethods::from_wire(0),
            SecondFactorMethods::default()
        );
        assert_eq!(
            SecondFactorMethods::from_wire(1),
            SecondFactorMethods {
                totp: true,
                fido2: false
            }
        );
        assert_eq!(
            SecondFactorMethods::from_wire(2),
            SecondFactorMethods {
                totp: false,
                fido2: true
            }
        );
        assert_eq!(
            SecondFactorMethods::from_wire(3),
            SecondFactorMethods {
                totp: true,
                fido2: true
            }
        );
    }
}
