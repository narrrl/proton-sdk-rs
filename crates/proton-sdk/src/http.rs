//! HTTP plumbing: header injection, the Proton response envelope, bearer-token
//! authentication and transparent 401 refresh.
//!
//! Mirrors `HttpApiCallBuilder`, `AuthorizationHandler` and `TokenCredential`
//! from the C# SDK, collapsed into a single reqwest-based client since Rust has
//! no `DelegatingHandler` pipeline.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rand::RngExt;
use reqwest::{Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::Mutex;

use crate::api::{ApiResponse, HumanVerificationCredential, ResponseCode};
use crate::config::{API_CONTENT_TYPE, ProtonClientConfiguration, RetryPolicy};
use crate::error::{ProtonApiError, ProtonError, Result};
use crate::ids::SessionId;
use crate::telemetry::{NoopTelemetry, Telemetry, TelemetryExt};

const SESSION_ID_HEADER: &str = "x-pm-uid";
const APP_VERSION_HEADER: &str = "x-pm-appversion";
const STORAGE_TOKEN_HEADER: &str = "pm-storage-token";
const HV_TOKEN_HEADER: &str = "x-pm-human-verification-token";
const HV_TOKEN_TYPE_HEADER: &str = "x-pm-human-verification-token-type";

/// How often an open connection is pinged, and how long a ping may go
/// unanswered before the connection is dropped.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long opening a new connection may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// How much of one HTTP/2 response the server may send before this side has
/// read it, and how much of all of a connection's responses together.
///
/// hyper's defaults are 2 MiB and 5 MiB. A Drive block is up to 4 MiB, so with
/// those a single block download stopped twice to wait a round trip for the
/// window to open again; at 150 ms that capped one download near 9 MiB/s
/// whatever the link could do, and a few blocks at once shared 5 MiB. These fit
/// a whole block, and several in flight. They bound buffering only when the
/// reader is slower than the network, which for blocks it is not.
const STREAM_WINDOW: u32 = 8 * 1024 * 1024;
const CONNECTION_WINDOW: u32 = 32 * 1024 * 1024;

/// The HTTP client every request goes through.
///
/// HTTP/2 sends all requests to a host over one connection. When a NAT or a
/// network switch drops that connection without a reset, every request on it
/// waits for the full `request_timeout`, and the next request reuses the same
/// dead connection. Pings detect a dead connection within
/// `KEEP_ALIVE_INTERVAL + KEEP_ALIVE_TIMEOUT` and make the pool open a new one.
///
/// `gzip` makes reqwest advertise Accept-Encoding and transparently decode the
/// response. The Proton API honours it for the JSON envelope, which is the bulk
/// of a metadata-heavy walk (link details, listings). Block bodies are already
/// ciphertext and will not compress; the header costs nothing there.
///
/// Extra root certificates from the configuration are trusted on top of the
/// bundled web PKI roots; one that does not parse is an error here.
fn client_builder(config: &ProtonClientConfiguration) -> Result<reqwest::ClientBuilder> {
    let mut builder = reqwest::Client::builder()
        .timeout(config.request_timeout)
        .connect_timeout(CONNECT_TIMEOUT.min(config.request_timeout))
        .tcp_keepalive(KEEP_ALIVE_INTERVAL)
        .http2_keep_alive_interval(KEEP_ALIVE_INTERVAL)
        .http2_keep_alive_timeout(KEEP_ALIVE_TIMEOUT)
        .http2_keep_alive_while_idle(true)
        .http2_initial_stream_window_size(STREAM_WINDOW)
        .http2_initial_connection_window_size(CONNECTION_WINDOW)
        .gzip(true);
    for pem in &config.extra_root_certificates {
        let certificates = reqwest::Certificate::from_pem_bundle(pem)?;
        // Text without a PEM certificate parses as an empty bundle; trusting
        // nothing in its place would only surface later as a TLS failure.
        if certificates.is_empty() {
            return Err(ProtonError::invalid_operation(
                "an extra root certificate holds no PEM certificate",
            ));
        }
        for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
        }
    }
    Ok(builder)
}

/// The mutable authentication tokens for a session, shared between every
/// request and the refresh path.
#[derive(Debug, Clone)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
}

/// A reqwest-backed client bound to a single authenticated session.
///
/// Cloning is cheap (everything is reference-counted) and shares the same token
/// state, so a refresh triggered by one request is visible to all others.
#[derive(Clone)]
pub struct ApiHttpClient {
    inner: Arc<Inner>,
    /// Extra path segment prepended to every request path (after `base_url`,
    /// before the per-call `path`). Mirrors C# `session.GetHttpClient(baseRoute)`
    /// — the Drive client targets `…/drive/` while account/auth calls stay at the
    /// root. Empty by default. Lives on the outer struct (not `Inner`) so clones
    /// can carry different prefixes while sharing one token/telemetry store.
    route_prefix: Arc<str>,
    /// Whether a 401 should be met with a token refresh and one retry.
    ///
    /// True for an ordinary bearer session. False for an anonymous public-link
    /// session, whose refresh token is deliberately empty
    /// (`public_link.rs::PublicLinkSession::auth`) — there, refreshing posts an
    /// empty token to `auth/v4/refresh` and the caller sees an error about
    /// *refresh* instead of the 401 that actually happened. Lives on the outer
    /// struct alongside `route_prefix`, for the same reason: clones differ
    /// while sharing one token store.
    refresh_tokens: bool,
}

/// Callback invoked after a successful token refresh.
type TokensRefreshedCallback = Arc<dyn Fn(Tokens) + Send + Sync>;

struct Inner {
    http: reqwest::Client,
    base_url: String,
    config: ProtonClientConfiguration,
    session_id: SessionId,
    /// The current tokens, read on every request and replaced by a refresh.
    ///
    /// A plain `std::sync::RwLock` over an `Arc` snapshot, deliberately *not*
    /// the tokio mutex it used to be: reading the access token is what every
    /// ordinary request does, and holding an async mutex for it meant queueing
    /// behind whoever was refreshing — a refresh that stalls on the network (up
    /// to the retry policy's whole budget) stalled every other API call with it.
    /// The lock here is only ever held for a clone of an `Arc`, never across an
    /// await; the mutual exclusion a refresh needs lives in [`Inner::refresh`].
    tokens: std::sync::RwLock<Arc<Tokens>>,
    /// Serializes token refreshes. Held across the refresh network call, so it
    /// must be the async mutex; readers of `tokens` never touch it.
    refresh: Mutex<()>,
    /// Routes the server asked to leave alone for a while.
    holds: Holds,
    /// Telemetry sink for per-request events. Interior-mutable because the
    /// client is already shared (cloned into the Drive client) by the time a
    /// caller attaches a sink via [`ApiHttpClient::set_telemetry`]. Defaults to
    /// a no-op. `std::sync::Mutex` (not tokio's) — held only for the cheap
    /// clone/replace, never across an await.
    telemetry: std::sync::Mutex<Arc<dyn Telemetry>>,
    on_tokens_refreshed: std::sync::Mutex<Option<TokensRefreshedCallback>>,
}

impl ApiHttpClient {
    /// Build a client for an authenticated session.
    pub fn new(
        config: ProtonClientConfiguration,
        session_id: SessionId,
        tokens: Tokens,
    ) -> Result<Self> {
        let http = client_builder(&config)?.build()?;

        let base_url = ensure_trailing_slash(&config.base_url);

        Ok(Self {
            inner: Arc::new(Inner {
                http,
                base_url,
                config,
                session_id,
                tokens: std::sync::RwLock::new(Arc::new(tokens)),
                refresh: Mutex::new(()),
                holds: Holds::default(),
                telemetry: std::sync::Mutex::new(NoopTelemetry::shared()),
                on_tokens_refreshed: std::sync::Mutex::new(None),
            }),
            route_prefix: Arc::from(""),
            refresh_tokens: true,
        })
    }

    /// The configuration this client was built from.
    pub fn config(&self) -> &ProtonClientConfiguration {
        &self.inner.config
    }

    /// Derive a clone that prepends `route` to every request path, sharing this
    /// client's token store, telemetry sink and connection pool. Mirrors C#
    /// `session.GetHttpClient(baseRoute)`: the Drive client passes `"drive/"` so
    /// its routes resolve under `…/drive/` while auth/account calls (and token
    /// refresh) stay at the root. `route` should end in `/`.
    pub fn with_base_route(&self, route: impl Into<Arc<str>>) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            route_prefix: route.into(),
            refresh_tokens: self.refresh_tokens,
        }
    }

    /// Derive a clone that does **not** try to refresh its tokens on a 401,
    /// sharing this client's token store, telemetry sink and connection pool.
    ///
    /// For a session that has no refresh token to spend — an anonymous
    /// public-link session is minted with an empty one — refreshing turns a
    /// clean "your session is gone" 401 into a confusing failure of
    /// `auth/v4/refresh` itself. With refresh off, the 401 reaches the caller
    /// intact as `ProtonError::Api { http_status: 401 }`, which is what a
    /// re-handshake path needs in order to recognise its cue.
    pub fn without_token_refresh(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            route_prefix: Arc::clone(&self.route_prefix),
            refresh_tokens: false,
        }
    }

    /// Snapshot the current tokens (e.g. to persist for a later `resume`).
    pub async fn current_tokens(&self) -> Tokens {
        (*self.tokens()).clone()
    }

    /// The current tokens, as a cheap `Arc` snapshot. Never held across an await.
    fn tokens(&self) -> Arc<Tokens> {
        self.inner
            .tokens
            .read()
            .expect("tokens rwlock poisoned")
            .clone()
    }

    /// Attach a telemetry sink to receive a per-request
    /// [`TelemetryEvent`](crate::telemetry::TelemetryEvent) (operation
    /// `http_request` for API calls, `storage_download` / `storage_upload` for
    /// block storage; attributes carry the HTTP method and status). Replaces any
    /// previous sink. Takes effect for every clone of this client, since they
    /// share state.
    pub fn set_telemetry(&self, telemetry: Arc<dyn Telemetry>) {
        *self
            .inner
            .telemetry
            .lock()
            .expect("telemetry mutex poisoned") = telemetry;
    }

    /// Set a callback to be invoked whenever the session's tokens are refreshed.
    /// Replaces any previous callback. Takes effect for every clone of this client.
    pub fn set_on_tokens_refreshed(&self, callback: impl Fn(Tokens) + Send + Sync + 'static) {
        *self
            .inner
            .on_tokens_refreshed
            .lock()
            .expect("on_tokens_refreshed mutex poisoned") = Some(Arc::new(callback));
    }

    /// Snapshot the current telemetry sink.
    fn telemetry(&self) -> Arc<dyn Telemetry> {
        self.inner
            .telemetry
            .lock()
            .expect("telemetry mutex poisoned")
            .clone()
    }

    /// `GET {url}` against block storage, returning the raw (still-encrypted)
    /// blob bytes.
    ///
    /// Block storage lives on a different host from the API: the URL is
    /// absolute and authorization is a per-block `pm-storage-token` header
    /// rather than the session bearer. Mirrors C# `StorageApiClient
    /// .GetBlobStreamAsync`. A successful response is raw binary; an error
    /// response is the usual JSON envelope.
    ///
    /// Returns [`Bytes`] rather than `Vec<u8>` so the 4 MiB body is not copied
    /// on its way to the decryptor — the reference-counted buffer reqwest
    /// already assembled is handed straight through, including into the
    /// blocking decrypt task.
    pub async fn get_storage_blob(&self, url: &str, token: &str) -> Result<Bytes> {
        let mut timer = self.telemetry().start("storage_download");
        let Buffered { status, bytes, .. } = send_retrying(
            &self.inner.config.retry_policy,
            Replay::Safe,
            self.inner.holds.route(STORAGE_ROUTE),
            || {
                // Override the client-level (API) timeout: a 4 MiB block on a slow
                // uplink legitimately outruns the 30s JSON budget.
                let mut request = self
                    .inner
                    .http
                    .get(url)
                    .timeout(self.inner.config.storage_timeout)
                    .header(STORAGE_TOKEN_HEADER, token);
                if !self.inner.config.user_agent.is_empty() {
                    request =
                        request.header(reqwest::header::USER_AGENT, &self.inner.config.user_agent);
                }
                request
            },
        )
        .await?;
        timer.attr("status", status.as_u16());

        // Success bodies are raw block bytes (not JSON); only error responses
        // carry the envelope.
        if let Ok(envelope) = serde_json::from_slice::<ApiResponse>(&bytes) {
            if !envelope.is_success() {
                return Err(api_error(status, &bytes));
            }
        } else if !status.is_success() {
            return Err(api_error(status, &bytes));
        }

        timer.success();
        Ok(bytes)
    }

    /// `POST {url}` a block blob to storage as `multipart/form-data`.
    ///
    /// Mirrors C# `StorageApiClient.UploadBlobAsync`: a single `Block` part
    /// (filename `blob`, `application/octet-stream`) on the storage host,
    /// authorized by the per-block `pm-storage-token` header rather than the
    /// session bearer. The response is the usual JSON envelope.
    ///
    /// Takes [`Bytes`] rather than `Vec<u8>` because the multipart body has to be
    /// rebuilt per attempt (a stream body can't be cloned) and a block is up to
    /// 4 MiB: cloning `Bytes` bumps a refcount where cloning the `Vec` copied the
    /// whole block on *every* attempt, first one included. The part is built with
    /// an explicit length so the request still carries a `Content-Length`.
    pub async fn post_storage_blob(&self, url: &str, token: &str, blob: Bytes) -> Result<()> {
        // Validate the part once up front; the multipart body itself is rebuilt
        // per attempt inside the retry closure.
        reqwest::multipart::Part::bytes(Vec::new())
            .mime_str("application/octet-stream")
            .map_err(ProtonError::from)?;

        let blob_len = blob.len() as u64;
        let mut timer = self.telemetry().start("storage_upload");
        let Buffered { status, bytes, .. } = send_retrying(
            &self.inner.config.retry_policy,
            Replay::Block,
            self.inner.holds.route(STORAGE_ROUTE),
            || {
                let body = reqwest::Body::from(blob.clone());
                let part = reqwest::multipart::Part::stream_with_length(body, blob_len)
                    .file_name("blob")
                    .mime_str("application/octet-stream")
                    .expect("octet-stream is a valid MIME type");
                let form = reqwest::multipart::Form::new().part("Block", part);

                let mut request = self
                    .inner
                    .http
                    .post(url)
                    .timeout(self.inner.config.storage_timeout)
                    .header(STORAGE_TOKEN_HEADER, token)
                    .multipart(form);

                if !self.inner.config.user_agent.is_empty() {
                    request =
                        request.header(reqwest::header::USER_AGENT, &self.inner.config.user_agent);
                }
                request
            },
        )
        .await?;
        timer.attr("status", status.as_u16());

        if let Ok(envelope) = serde_json::from_slice::<ApiResponse>(&bytes) {
            if !envelope.is_success() {
                return Err(api_error(status, &bytes));
            }
        } else if !status.is_success() {
            return Err(api_error(status, &bytes));
        }
        timer.success();
        Ok(())
    }

    pub fn session_id(&self) -> &SessionId {
        &self.inner.session_id
    }

    /// `GET {path}` returning a typed success body.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.send::<(), T>(Method::GET, path, None, Replay::Safe)
            .await
    }

    /// `POST {path}` with a JSON body, returning a typed success body.
    pub async fn post<B: Serialize, T: DeserializeOwned>(&self, path: &str, body: &B) -> Result<T> {
        self.send::<B, T>(Method::POST, path, Some(body), Replay::Unsafe)
            .await
    }

    /// `POST {path}` for an endpoint that only reads, such as fetching link
    /// details or thumbnail URLs, where the body is a query too long for a URL.
    ///
    /// Retried like a `GET`: a connection that drops after the request left is
    /// sent again, because the server changed nothing. Only use this for an
    /// endpoint that changes nothing; [`post`](Self::post) for everything else.
    pub async fn post_query<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        self.send::<B, T>(Method::POST, path, Some(body), Replay::Safe)
            .await
    }

    /// `POST {path}` as multipart form data with a JSON `Metadata` part and
    /// zero or more binary parts. Used by Drive's atomic small-upload endpoints.
    pub async fn post_multipart<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        metadata: &B,
        binary_parts: &[(String, Vec<u8>)],
    ) -> Result<T> {
        let metadata = serde_json::to_vec(metadata)?;
        let mut timer = self.telemetry().start("http_request");
        timer.attr("method", "POST");
        timer.attr("endpoint", endpoint(path));
        let rejected_token = self.tokens().access_token.clone();
        let (response, sends) = counting_sends(async {
            let response = self
                .send_multipart_with_token(path, &metadata, binary_parts, &rejected_token)
                .await?;
            if response.status != StatusCode::UNAUTHORIZED || !self.refresh_tokens {
                return Ok(response);
            }
            let bytes = &response.bytes;
            if let Ok(envelope) = serde_json::from_slice::<ApiResponse>(bytes)
                && matches!(
                    envelope.code,
                    ResponseCode::AccountDeleted | ResponseCode::AccountDisabled
                )
            {
                return Err(api_error(StatusCode::UNAUTHORIZED, bytes));
            }
            let token = self.refresh_access_token(&rejected_token).await?;
            self.send_multipart_with_token(path, &metadata, binary_parts, &token)
                .await
        })
        .await;
        timer.attr("attempts", sends);
        let response = response?;
        timer.attr("status", response.status.as_u16());
        let parsed = parse_buffered(response)?;
        timer.success();
        Ok(parsed)
    }

    /// `PUT {path}` with a JSON body, returning a typed success body.
    pub async fn put<B: Serialize, T: DeserializeOwned>(&self, path: &str, body: &B) -> Result<T> {
        self.send::<B, T>(Method::PUT, path, Some(body), Replay::Unsafe)
            .await
    }

    /// `DELETE {path}` returning a typed success body.
    pub async fn delete<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.send::<(), T>(Method::DELETE, path, None, Replay::Unsafe)
            .await
    }

    /// `DELETE {path}` with a JSON body, returning a typed success body.
    ///
    /// A few Drive endpoints take their operand in the body of a `DELETE`
    /// (C# `HttpApiCallBuilder.DeleteAsync(route, payload, ...)`), e.g. removing
    /// photo tags.
    pub async fn delete_with_body<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        self.send::<B, T>(Method::DELETE, path, Some(body), Replay::Unsafe)
            .await
    }

    async fn send<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        replay: Replay,
    ) -> Result<T> {
        let mut timer = self.telemetry().start("http_request");
        timer.attr("method", method.as_str());
        timer.attr("endpoint", endpoint(path));

        let access_token = self.tokens().access_token.clone();

        let (response, sends) = counting_sends(async {
            let response = self
                .send_with_token(method.clone(), path, body, replay, &access_token)
                .await?;
            if response.status == StatusCode::UNAUTHORIZED && self.refresh_tokens {
                self.handle_unauthorized(method, path, body, replay, response, access_token)
                    .await
            } else {
                Ok(response)
            }
        })
        .await;
        timer.attr("attempts", sends);
        // An early `?` here records the op as a failure (OpTimer defaults to it).
        let response = response?;

        timer.attr("status", response.status.as_u16());
        let parsed = parse_buffered(response)?;
        timer.success();
        Ok(parsed)
    }

    async fn handle_unauthorized<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        replay: Replay,
        response: Buffered,
        rejected_access_token: String,
    ) -> Result<Buffered> {
        // Don't bother refreshing for terminal account states.
        if let Ok(envelope) = serde_json::from_slice::<ApiResponse>(&response.bytes)
            && matches!(
                envelope.code,
                ResponseCode::AccountDeleted | ResponseCode::AccountDisabled
            )
        {
            return Err(api_error(StatusCode::UNAUTHORIZED, &response.bytes));
        }

        let access_token = self.refresh_access_token(&rejected_access_token).await?;
        self.send_with_token(method, path, body, replay, &access_token)
            .await
    }

    async fn send_with_token<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        replay: Replay,
        access_token: &str,
    ) -> Result<Buffered> {
        let url = format!(
            "{}{}{}",
            self.inner.base_url,
            self.route_prefix,
            path.trim_start_matches('/')
        );
        let route = endpoint(&format!("{} {}{path}", method, self.route_prefix));
        let hold = self.inner.holds.route(&route);
        send_retrying(&self.inner.config.retry_policy, replay, hold, || {
            let mut request = self
                .inner
                .http
                .request(method.clone(), &url)
                .header(SESSION_ID_HEADER, self.inner.session_id.as_str())
                .header(APP_VERSION_HEADER, &self.inner.config.app_version)
                .header(reqwest::header::ACCEPT, API_CONTENT_TYPE)
                .bearer_auth(access_token);

            if !self.inner.config.user_agent.is_empty() {
                request =
                    request.header(reqwest::header::USER_AGENT, &self.inner.config.user_agent);
            }

            if let Some(body) = body {
                request = request.json(body);
            }

            request
        })
        .await
    }

    async fn send_multipart_with_token(
        &self,
        path: &str,
        metadata: &[u8],
        binary_parts: &[(String, Vec<u8>)],
        access_token: &str,
    ) -> Result<Buffered> {
        let url = format!(
            "{}{}{}",
            self.inner.base_url,
            self.route_prefix,
            path.trim_start_matches('/')
        );
        let route = endpoint(&format!("POST {}{path}", self.route_prefix));
        let hold = self.inner.holds.route(&route);
        send_retrying(
            &self.inner.config.retry_policy,
            Replay::Unsafe,
            hold,
            || {
                let metadata_part = reqwest::multipart::Part::bytes(metadata.to_vec())
                    .file_name("Metadata")
                    .mime_str("application/json")
                    .expect("application/json is a valid MIME type");
                let mut form = reqwest::multipart::Form::new().part("Metadata", metadata_part);
                for (name, bytes) in binary_parts {
                    let part = reqwest::multipart::Part::bytes(bytes.clone())
                        .file_name(name.clone())
                        .mime_str("application/octet-stream")
                        .expect("octet-stream is a valid MIME type");
                    form = form.part(name.clone(), part);
                }
                let mut request = self
                    .inner
                    .http
                    .post(&url)
                    .timeout(self.inner.config.storage_timeout)
                    .header(SESSION_ID_HEADER, self.inner.session_id.as_str())
                    .header(APP_VERSION_HEADER, &self.inner.config.app_version)
                    .header(reqwest::header::ACCEPT, API_CONTENT_TYPE)
                    .bearer_auth(access_token)
                    .multipart(form);
                if !self.inner.config.user_agent.is_empty() {
                    request =
                        request.header(reqwest::header::USER_AGENT, &self.inner.config.user_agent);
                }
                request
            },
        )
        .await
    }

    /// Refresh the session tokens, deduplicating concurrent refreshes: if the
    /// in-memory access token already differs from the rejected one, another
    /// task refreshed first and we reuse its result.
    ///
    /// The refresh runs on a task of its own, so a caller that stops waiting —
    /// a timeout around the request — cannot drop it between Proton rotating
    /// the tokens and this client storing them. Refresh tokens are single-use:
    /// a rotation dropped there ends the session for good. The new tokens are
    /// stored and the callback fired whether or not anyone still waits.
    async fn refresh_access_token(&self, rejected_access_token: &str) -> Result<String> {
        let client = self.clone();
        let rejected = rejected_access_token.to_owned();
        tokio::spawn(async move { client.refresh_access_token_now(&rejected).await })
            .await
            .map_err(|e| {
                ProtonError::invalid_operation(format!("token refresh task failed: {e}"))
            })?
    }

    async fn refresh_access_token_now(&self, rejected_access_token: &str) -> Result<String> {
        // The refresh lock, not the token lock: ordinary requests read the
        // tokens without ever waiting on this.
        let _guard = self.inner.refresh.lock().await;

        // Re-read under the refresh lock — whoever held it before us may have
        // already replaced the token we were handed a 401 for.
        let current = self.tokens();
        if current.access_token != rejected_access_token {
            return Ok(current.access_token.clone());
        }

        let refreshed = self.request_refresh(&current.refresh_token).await?;
        *self.inner.tokens.write().expect("tokens rwlock poisoned") = Arc::new(refreshed.clone());

        // Notify callback
        if let Some(ref cb) = *self
            .inner
            .on_tokens_refreshed
            .lock()
            .expect("on_tokens_refreshed mutex poisoned")
        {
            cb(refreshed.clone());
        }

        Ok(refreshed.access_token)
    }

    async fn request_refresh(&self, refresh_token: &str) -> Result<Tokens> {
        let url = format!("{}auth/v4/refresh", self.inner.base_url);
        let body = SessionRefreshRequest {
            response_type: "token",
            grant_type: "refresh_token",
            refresh_token,
            redirect_uri: &self.inner.config.refresh_redirect_uri,
        };

        // The refresh call carries the session id but, deliberately, no bearer
        // token (the access token is the thing being replaced).
        let response = send_unrepeatable(&self.inner.config.retry_policy, || {
            self.inner
                .http
                .post(&url)
                .header(SESSION_ID_HEADER, self.inner.session_id.as_str())
                .header(APP_VERSION_HEADER, &self.inner.config.app_version)
                .header(reqwest::header::ACCEPT, API_CONTENT_TYPE)
                .json(&body)
        })
        .await?;

        let refreshed: SessionRefreshResponse = parse_response(response).await?;
        Ok(Tokens {
            access_token: refreshed.access_token,
            refresh_token: refreshed.refresh_token,
        })
    }
}

#[derive(Serialize)]
struct SessionRefreshRequest<'a> {
    #[serde(rename = "ResponseType")]
    response_type: &'a str,
    #[serde(rename = "GrantType")]
    grant_type: &'a str,
    #[serde(rename = "RefreshToken")]
    refresh_token: &'a str,
    #[serde(rename = "RedirectURI")]
    redirect_uri: &'a str,
}

#[derive(serde::Deserialize)]
struct SessionRefreshResponse {
    #[serde(rename = "AccessToken")]
    access_token: String,
    #[serde(rename = "RefreshToken")]
    refresh_token: String,
}

/// `GET {path}` without a session: no `x-pm-uid` and no bearer token.
///
/// The public-link flow needs this: `drive/urls/{token}/info` opens the SRP
/// handshake and is by definition callable by a visitor who has no Proton
/// session at all.
pub async fn get_unauthenticated<T: DeserializeOwned>(
    config: &ProtonClientConfiguration,
    path: &str,
) -> Result<T> {
    get_unauthenticated_observed(config, path, None).await
}

/// A route and the sink that times a session-less request to it.
///
/// The route is given rather than derived from the path, because these paths
/// can carry a secret: a public link's token is no id that
/// `endpoint` would recognise, and must never reach an observer.
#[derive(Clone, Copy)]
pub struct Observed<'a> {
    /// The label reported as the event's `endpoint`, e.g.
    /// `drive/urls/{token}/info`.
    pub endpoint: &'static str,
    pub telemetry: &'a Arc<dyn Telemetry>,
}

/// [`get_unauthenticated`], reporting one `http_request` event to `observed`.
///
/// One event is one logical call: the retries [`RetryPolicy`] makes inside it
/// are not counted separately.
pub async fn get_unauthenticated_observed<T: DeserializeOwned>(
    config: &ProtonClientConfiguration,
    path: &str,
    observed: Option<Observed<'_>>,
) -> Result<T> {
    let mut timer = observed.map(|o| {
        let mut timer = o.telemetry.start("http_request");
        timer.attr("method", "GET");
        timer.attr("endpoint", o.endpoint);
        timer
    });
    let http = client_builder(config)?.build()?;

    let base_url = ensure_trailing_slash(&config.base_url);
    let url = format!("{}{}", base_url, path.trim_start_matches('/'));

    let (response, sends) = counting_sends(send_retrying(
        &config.retry_policy,
        Replay::Safe,
        Hold::default(),
        || {
            let mut request = http
                .get(&url)
                .header(APP_VERSION_HEADER, &config.app_version)
                .header(reqwest::header::ACCEPT, API_CONTENT_TYPE);
            if !config.user_agent.is_empty() {
                request = request.header(reqwest::header::USER_AGENT, &config.user_agent);
            }
            request
        },
    ))
    .await;
    if let Some(timer) = timer.as_mut() {
        timer.attr("attempts", sends);
    }

    observe_reply(timer.as_mut(), response?)
}

/// Record `response`'s status on `timer`, and its success once it parses.
fn observe_reply<T: DeserializeOwned>(
    timer: Option<&mut crate::telemetry::OpTimer>,
    response: Buffered,
) -> Result<T> {
    let Some(timer) = timer else {
        return parse_buffered(response);
    };
    timer.attr("status", response.status.as_u16());
    let parsed = parse_buffered(response)?;
    timer.success();
    Ok(parsed)
}

/// `POST {path}` without a session: no `x-pm-uid` and no bearer token.
///
/// Used by the SRP login flow (`auth/v4/info`, `auth/v4`), which runs before a
/// session exists. Mirrors the C# SDK's `BeginAsync`, which issues these calls
/// on a session-less `HttpClient`.
pub async fn post_unauthenticated<B: Serialize, T: DeserializeOwned>(
    config: &ProtonClientConfiguration,
    path: &str,
    body: &B,
) -> Result<T> {
    post_unauthenticated_verified(config, path, body, None).await
}

/// [`post_unauthenticated`], optionally replaying a solved human-verification
/// challenge.
///
/// A login from an unfamiliar IP comes back `9001` with a challenge instead of a
/// session. Once the user has solved it, the *same* request is sent again with
/// the resulting token in the header pair below — the challenge is not a
/// separate handshake, it is a precondition attached to the original call, which
/// is why this takes the credential rather than exposing a "verify" endpoint.
pub(crate) async fn post_unauthenticated_verified<B: Serialize, T: DeserializeOwned>(
    config: &ProtonClientConfiguration,
    path: &str,
    body: &B,
    verification: Option<&HumanVerificationCredential>,
) -> Result<T> {
    post_unauthenticated_observed(config, path, body, verification, None).await
}

/// `post_unauthenticated_verified`, reporting one `http_request` event to
/// `observed`.
pub async fn post_unauthenticated_observed<B: Serialize, T: DeserializeOwned>(
    config: &ProtonClientConfiguration,
    path: &str,
    body: &B,
    verification: Option<&HumanVerificationCredential>,
    observed: Option<Observed<'_>>,
) -> Result<T> {
    let mut timer = observed.map(|o| {
        let mut timer = o.telemetry.start("http_request");
        timer.attr("method", "POST");
        timer.attr("endpoint", o.endpoint);
        timer
    });
    let http = client_builder(config)?.build()?;

    let base_url = ensure_trailing_slash(&config.base_url);
    let url = format!("{}{}", base_url, path.trim_start_matches('/'));

    let (response, sends) = counting_sends(send_retrying(
        &config.retry_policy,
        Replay::Unsafe,
        Hold::default(),
        || {
            let mut request = http
                .post(&url)
                .header(APP_VERSION_HEADER, &config.app_version)
                .header(reqwest::header::ACCEPT, API_CONTENT_TYPE)
                .json(body);
            if !config.user_agent.is_empty() {
                request = request.header(reqwest::header::USER_AGENT, &config.user_agent);
            }
            if let Some(hv) = verification {
                request = request
                    .header(HV_TOKEN_HEADER, &hv.token)
                    .header(HV_TOKEN_TYPE_HEADER, &hv.method);
            }
            request
        },
    ))
    .await;
    if let Some(timer) = timer.as_mut() {
        timer.attr("attempts", sends);
    }
    let response = response?;

    observe_reply(timer.as_mut(), response)
}

/// Read a response body, enforce the Proton success envelope, and deserialize
/// the typed success payload.
async fn parse_response<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    parse_buffered(Buffered::read(response).await?)
}

/// [`parse_response`] for a response whose body is already read.
fn parse_buffered<T: DeserializeOwned>(response: Buffered) -> Result<T> {
    let Buffered {
        status,
        path,
        bytes,
    } = response;

    // Every Proton response embeds the envelope; a missing/non-success code or a
    // non-2xx HTTP status is an API error. `MultipleResponses` (1001) is a batch
    // multi-status, not a failure: the real per-item codes live in the body, so
    // the caller (e.g. trash/restore/delete) inspects them itself.
    let failed = match serde_json::from_slice::<ApiResponse>(&bytes) {
        Ok(envelope) => !envelope.is_success() && envelope.code != ResponseCode::MultipleResponses,
        Err(_) => !status.is_success(),
    };
    if failed {
        // A code missing from `ResponseCode` deserializes to `Unknown`, so this
        // line is the only place its number survives.
        tracing::debug!(
            path,
            http_status = status.as_u16(),
            code = raw_code(&bytes),
            "proton api request failed"
        );
        return Err(api_error(status, &bytes));
    }

    // The error text alone ("invalid type: null, expected a string at line 1
    // column 2063") does not say which endpoint sent it; the log line does.
    serde_json::from_slice::<T>(&bytes).map_err(|error| {
        tracing::warn!(path, %error, "cannot decode a proton api response");
        error.into()
    })
}

/// The envelope's `Code` exactly as sent, before [`ResponseCode`] maps it.
fn raw_code(bytes: &[u8]) -> Option<i64> {
    #[derive(serde::Deserialize)]
    struct RawCode {
        #[serde(rename = "Code")]
        code: i64,
    }
    serde_json::from_slice::<RawCode>(bytes)
        .ok()
        .map(|raw| raw.code)
}

fn api_error(status: StatusCode, bytes: &[u8]) -> ProtonError {
    let envelope = serde_json::from_slice::<ApiResponse>(bytes).ok();
    let code = envelope
        .as_ref()
        .map(|e| e.code)
        .unwrap_or(ResponseCode::Unknown);
    let details = envelope.as_ref().and_then(|e| e.details.clone());
    let message = envelope.and_then(|e| e.error_message).unwrap_or_else(|| {
        status
            .canonical_reason()
            .unwrap_or("unknown error")
            .to_owned()
    });

    ProtonError::Api(ProtonApiError {
        code,
        http_status: status.as_u16(),
        message,
        details,
    })
}

/// Whether a request may be sent again after it may already have reached the
/// server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Replay {
    /// The request only reads: a `GET`, or a [`ApiHttpClient::post_query`].
    /// Sending it twice changes nothing, so a connection that drops after the
    /// request left — mid-request or mid-body — is worth another attempt.
    Safe,
    /// A block upload to its own storage URL: it writes, but sending it again
    /// changes nothing beyond the first. Retried on a timeout as well as a
    /// refused or failed connection, but not after the connection broke
    /// mid-response. A server timeout (408, 504) is handed straight back:
    /// sending the block again at once would take as long again, so the
    /// uploader retries it with fewer blocks sharing the link (TS
    /// `retryServerTimeouts: false`, upstream `6181e20c`).
    Block,
    /// The request may change something. Only a failure that shows the request
    /// was not acted on is retried: a failed connection, or a 408, 429, 502
    /// or 503. A timeout or a 504 may come after the server acted, and a
    /// second attempt then meets the first one's result, e.g. creating a
    /// folder fails with `AlreadyExists` although the first attempt made it.
    Unsafe,
}

/// A response with its body read to the end.
///
/// The body is read inside [`send_retrying`], so a body that breaks off can be
/// retried for a [`Replay::Safe`] request like a failed send.
struct Buffered {
    status: StatusCode,
    /// The request path, for the failure log in [`parse_buffered`].
    path: String,
    bytes: Bytes,
}

impl Buffered {
    async fn read(response: reqwest::Response) -> reqwest::Result<Self> {
        let status = response.status();
        let path = response.url().path().to_owned();
        let bytes = response.bytes().await?;
        Ok(Self {
            status,
            path,
            bytes,
        })
    }
}

tokio::task_local! {
    /// The sends of the logical call being counted ([`counting_sends`]).
    static SENDS: std::cell::Cell<u32>;
}

/// Count one send of a request towards the call around it, if any.
fn note_send() {
    let _ = SENDS.try_with(|sends| sends.set(sends.get() + 1));
}

/// Run `call` and count the requests [`send_retrying`] sent for it: the
/// first send, its retries, and the replay after a token refresh. The
/// refresh itself is its own request and is not counted. Reported as the
/// `attempts` attribute of the call's `http_request` event, beside the one
/// event per call.
async fn counting_sends<F: std::future::Future>(call: F) -> (F::Output, u32) {
    SENDS
        .scope(std::cell::Cell::new(0), async {
            let output = call.await;
            (output, SENDS.with(std::cell::Cell::get))
        })
        .await
}

/// Send a request and read its body, transparently retrying retryable failures
/// per `policy`.
///
/// `build` is called once per attempt to produce a fresh `RequestBuilder`
/// (reqwest builders are consumed by `send`, and streaming bodies like
/// `multipart` can't be cloned), so every retry resends the full request.
///
/// Retryable = HTTP 408/429/502/503/504 or a transient transport error
/// (timeout / connect); for a [`Replay::Unsafe`] request not a timeout or a
/// 504, which may come after the server acted. A [`Replay::Safe`] request is
/// also retried when the
/// connection drops after the request was sent, before or during the body —
/// a phone does that when the OS closes a pooled connection or the network
/// changes. A `Retry-After` header (delta-seconds) is honoured, up
/// to `policy.max_retry_after`; otherwise the delay is exponential backoff with
/// full jitter. With a 429 it holds every request that shares `hold`, not only
/// this one: see [`Hold`]. Non-retryable
/// responses and errors — including ordinary 4xx and the 401 that drives token
/// refresh — pass straight through to the caller untouched.
async fn send_retrying<F>(
    policy: &RetryPolicy,
    replay: Replay,
    hold: Hold,
    build: F,
) -> Result<Buffered>
where
    F: Fn() -> reqwest::RequestBuilder,
{
    let mut attempt: u32 = 0;
    loop {
        hold.wait().await;
        note_send();
        let retry = match build().send().await {
            Ok(response) => {
                note_server_time(&response);
                // A policy without retries wants no waiting of any kind.
                if policy.max_retries > 0
                    && response.status() == StatusCode::TOO_MANY_REQUESTS
                    && let Some(delay) = retry_after(&response)
                {
                    hold.extend(delay.min(policy.max_retry_after));
                    if attempt < policy.max_retries {
                        attempt += 1;
                        continue;
                    }
                }
                if attempt < policy.max_retries && is_retryable_status(response.status(), replay) {
                    let delay = retry_after(&response)
                        .map(|delay| delay.min(policy.max_retry_after))
                        .unwrap_or_else(|| backoff(policy, attempt));
                    tokio::time::sleep(delay).await;
                    attempt += 1;
                    continue;
                }
                match Buffered::read(response).await {
                    Ok(buffered) => return Ok(buffered),
                    // The server answered, so an unsafe request may have acted.
                    Err(err) => (replay == Replay::Safe, err),
                }
            }
            Err(err) => (is_retryable_error(&err, replay), err),
        };
        match retry {
            (true, _) if attempt < policy.max_retries => {
                tokio::time::sleep(backoff(policy, attempt)).await;
                attempt += 1;
            }
            (_, err) => return Err(err.into()),
        }
    }
}

/// The route of every request to block storage: one host, one limit.
const STORAGE_ROUTE: &str = "storage";

/// After a hold ends, the requests that waited are spread over this long, or a
/// tenth of the hold if that is less.
const HOLD_SPREAD: Duration = Duration::from_secs(1);

/// The routes with a [`Hold`], by method and [`endpoint`]. Proton limits routes
/// apart from each other, so a limit on thumbnails must not stop a download.
#[derive(Default)]
struct Holds(std::sync::Mutex<std::collections::HashMap<String, Hold>>);

impl Holds {
    fn route(&self, route: &str) -> Hold {
        let mut holds = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hold) = holds.get(route) {
            return hold.clone();
        }
        let hold = Hold::default();
        holds.insert(route.to_owned(), hold.clone());
        hold
    }
}

/// When the requests of one route may go out again.
///
/// A 429 with `Retry-After` used to stop only the request it answered. The other
/// requests in flight each ran into the same limit, spent their own retries on
/// it, and came back at the same moment. Now the first answer holds them all.
#[derive(Clone, Default)]
struct Hold(Arc<std::sync::Mutex<Option<HoldUntil>>>);

#[derive(Clone, Copy)]
struct HoldUntil {
    end: tokio::time::Instant,
    spread: Duration,
}

impl Hold {
    /// Hold the route for `delay` from now, never shorter than it already is.
    fn extend(&self, delay: Duration) {
        let end = tokio::time::Instant::now() + delay;
        let mut until = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if until.is_none_or(|until| until.end < end) {
            *until = Some(HoldUntil {
                end,
                spread: HOLD_SPREAD.min(delay / 10),
            });
        }
    }

    /// Wait until the route is open. A hold extended meanwhile is waited out
    /// too.
    async fn wait(&self) {
        loop {
            let until = *self.0.lock().unwrap_or_else(|e| e.into_inner());
            let Some(until) = until.filter(|until| until.end > tokio::time::Instant::now()) else {
                return;
            };
            let spread = until.spread.as_millis() as u64;
            let extra = Duration::from_millis(rand::rng().random_range(0..=spread));
            tokio::time::sleep_until(until.end + extra).await;
        }
    }
}

/// Send a request that must not be sent twice, such as `auth/v4/refresh`, which
/// spends its single-use refresh token: retried only when the connection
/// failed, so the request never left.
///
/// A timeout or a 5xx may come after the server acted. Repeating a refresh then
/// presents the token it just spent, Proton answers `InvalidRefreshToken`, and
/// the session is over although the first attempt worked.
async fn send_unrepeatable<F>(policy: &RetryPolicy, build: F) -> Result<reqwest::Response>
where
    F: Fn() -> reqwest::RequestBuilder,
{
    let mut attempt: u32 = 0;
    loop {
        match build().send().await {
            Ok(response) => {
                note_server_time(&response);
                return Ok(response);
            }
            Err(err) if attempt < policy.max_retries && err.is_connect() => {
                tokio::time::sleep(backoff(policy, attempt)).await;
                attempt += 1;
            }
            Err(err) => return Err(err.into()),
        }
    }
}

/// Keep the clock that new keys are stamped with in step with the server.
fn note_server_time(response: &reqwest::Response) {
    if let Some(date) = response
        .headers()
        .get(reqwest::header::DATE)
        .and_then(|value| value.to_str().ok())
    {
        crate::crypto::note_server_date(date);
    }
}

/// Status codes Proton (or an intermediary) returns for transient conditions:
/// request timeout, rate limit, and the gateway/unavailable family. A 504
/// means a gateway stopped waiting for the server, which may still have acted,
/// so an unsafe request is not repeated after one.
fn is_retryable_status(status: StatusCode, replay: Replay) -> bool {
    match status.as_u16() {
        429 | 502 | 503 => true,
        408 => replay != Replay::Block,
        504 => !matches!(replay, Replay::Unsafe | Replay::Block),
        _ => false,
    }
}

/// A failed send worth retrying: a failure to connect; a timeout, unless the
/// request is [`Replay::Unsafe`] and the connection was made (the server may
/// have acted on it); and for a [`Replay::Safe`] request any failure of the
/// request itself, such as a connection closed before the response arrived.
fn is_retryable_error(err: &reqwest::Error, replay: Replay) -> bool {
    retryable_failure(err.is_connect(), err.is_timeout(), err.is_request(), replay)
}

fn retryable_failure(connect: bool, timeout: bool, request: bool, replay: Replay) -> bool {
    connect || (timeout && replay != Replay::Unsafe) || (request && replay == Replay::Safe)
}

/// Parse a `Retry-After` header expressed as delta-seconds. The HTTP-date form
/// is not emitted by the Proton API, so it is ignored (falls back to backoff).
fn retry_after(response: &reqwest::Response) -> Option<Duration> {
    let value = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?;
    parse_retry_after_secs(value)
}

/// Parse a `Retry-After` delta-seconds value into a delay. Non-numeric values
/// (the HTTP-date form, which Proton does not emit) yield `None`.
fn parse_retry_after_secs(value: &str) -> Option<Duration> {
    value.trim().parse().ok().map(Duration::from_secs)
}

/// Exponential backoff with full jitter: a uniformly random delay in
/// `[0, base_delay * 2^attempt]`, capped at `max_delay`.
fn backoff(policy: &RetryPolicy, attempt: u32) -> Duration {
    let ceiling = policy
        .base_delay
        .saturating_mul(1u32.checked_shl(attempt).unwrap_or(u32::MAX))
        .min(policy.max_delay);
    let ceiling_ms = ceiling.as_millis() as u64;
    if ceiling_ms == 0 {
        return Duration::ZERO;
    }
    Duration::from_millis(rand::rng().random_range(0..=ceiling_ms))
}

fn ensure_trailing_slash(url: &str) -> String {
    if url.ends_with('/') {
        url.to_owned()
    } else {
        format!("{url}/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_code_keeps_codes_response_code_does_not_know() {
        let body = br#"{"Code":5099,"Error":"This version of the app is no longer supported"}"#;
        assert_eq!(raw_code(body), Some(5099));
        assert_eq!(raw_code(b"<html>bad gateway</html>"), None);
    }

    /// A self-signed P-256 root, valid until 2126, made for this test only.
    const TEST_ROOT: &str = "-----BEGIN CERTIFICATE-----
MIIBXjCCAQSgAwIBAgIUbn4vEfSEXtMVVTZXnofw4ENzy0owCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJVGVzdCBSb290MCAXDTI2MTEyOTIyNDM1N1oYDzIxMjYxMTA1
MjI0MzU3WjAUMRIwEAYDVQQDDAlUZXN0IFJvb3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAR0AjtRITwd1w+vdtnwzqA5RV65xeqZtD7svFI5JMP80tWNU+h3Zp05
sSg6Hx/Necg+sVp/AWIkOe1VPoFu8PUVozIwMDAdBgNVHQ4EFgQUieiIg4uDKFMn
nmhjIJWrtq6qM9IwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEA
xtyiw2AKd1SKMQiGrASaJSIYuN/7MvX2GfcFkZgDk7sCICC8AEGCdeJfJdR9KzYS
cPkUR/oysNh2DMRe+EXPKJkL
-----END CERTIFICATE-----
";

    #[test]
    fn extra_root_certificates_must_hold_a_certificate() {
        let config = ProtonClientConfiguration::new("external-drive-test@1.0.0-stable");
        assert!(client_builder(&config).is_ok());

        let trusting = config
            .clone()
            .with_extra_root_certificate(TEST_ROOT)
            .with_extra_root_certificate(format!("{TEST_ROOT}{TEST_ROOT}"));
        assert!(client_builder(&trusting).unwrap().build().is_ok());

        let garbage = config.with_extra_root_certificate("not a certificate");
        assert!(client_builder(&garbage).is_err());
    }

    #[test]
    fn retryable_statuses() {
        let status = |code| StatusCode::from_u16(code).unwrap();
        for replay in [Replay::Safe, Replay::Block, Replay::Unsafe] {
            for code in [429u16, 502, 503] {
                assert!(is_retryable_status(status(code), replay));
            }
            for code in [200u16, 400, 401, 403, 404, 500] {
                assert!(!is_retryable_status(status(code), replay));
            }
        }
        assert!(is_retryable_status(status(408), Replay::Safe));
        assert!(is_retryable_status(status(408), Replay::Unsafe));
        assert!(is_retryable_status(status(504), Replay::Safe));
        assert!(!is_retryable_status(status(504), Replay::Unsafe));
        // A block upload leaves server timeouts to the uploader.
        assert!(!is_retryable_status(status(504), Replay::Block));
        assert!(!is_retryable_status(status(408), Replay::Block));
    }

    #[test]
    fn a_write_that_timed_out_is_not_repeated() {
        // A connect failure (including a connect timeout) never reached the
        // server: always retried.
        for replay in [Replay::Safe, Replay::Block, Replay::Unsafe] {
            assert!(retryable_failure(true, false, false, replay));
            assert!(retryable_failure(true, true, false, replay));
        }
        // A timeout after the request went out.
        assert!(retryable_failure(false, true, false, Replay::Safe));
        assert!(retryable_failure(false, true, false, Replay::Block));
        assert!(!retryable_failure(false, true, false, Replay::Unsafe));
        // The connection broke after the request went out.
        assert!(retryable_failure(false, false, true, Replay::Safe));
        assert!(!retryable_failure(false, false, true, Replay::Block));
        assert!(!retryable_failure(false, false, true, Replay::Unsafe));
    }

    #[test]
    fn retry_after_parses_seconds_only() {
        assert_eq!(parse_retry_after_secs("5"), Some(Duration::from_secs(5)));
        assert_eq!(
            parse_retry_after_secs("  12 "),
            Some(Duration::from_secs(12))
        );
        assert_eq!(parse_retry_after_secs("0"), Some(Duration::ZERO));
        // HTTP-date form is unsupported -> falls back to backoff.
        assert_eq!(
            parse_retry_after_secs("Wed, 21 Oct 2015 07:28:00 GMT"),
            None
        );
        assert_eq!(parse_retry_after_secs(""), None);
    }

    /// A `Retry-After` longer than the policy allows is clamped: the caller is
    /// blocked on this sleep, and an unbounded one looks exactly like a hang.
    #[test]
    fn retry_after_is_clamped_to_policy_ceiling() {
        let policy = RetryPolicy::default();
        let advised = parse_retry_after_secs("3600").expect("delta-seconds parses");
        assert_eq!(
            advised.min(policy.max_retry_after),
            crate::config::DEFAULT_MAX_RETRY_AFTER
        );
        // A shorter wait is honoured verbatim.
        let short = parse_retry_after_secs("5").expect("delta-seconds parses");
        assert_eq!(short.min(policy.max_retry_after), Duration::from_secs(5));
    }

    #[test]
    fn backoff_grows_then_caps_within_jitter_bounds() {
        let policy = RetryPolicy {
            max_retries: 5,
            base_delay: Duration::from_millis(100),
            max_delay: Duration::from_millis(1000),
            ..RetryPolicy::default()
        };
        // Full jitter: every sample stays within [0, ceiling] where the
        // ceiling is base*2^attempt capped at max_delay.
        for attempt in 0..8u32 {
            let ceiling = Duration::from_millis(100u64.saturating_mul(1 << attempt.min(20)))
                .min(policy.max_delay);
            for _ in 0..64 {
                assert!(backoff(&policy, attempt) <= ceiling);
            }
        }
    }

    #[test]
    fn backoff_handles_large_attempt_without_overflow() {
        let policy = RetryPolicy::default();
        // attempt >= 32 would overflow a naive shift; must saturate to max_delay.
        assert!(backoff(&policy, 64) <= policy.max_delay);
    }

    #[test]
    fn disabled_policy_has_no_retries() {
        assert_eq!(RetryPolicy::disabled().max_retries, 0);
    }

    /// A telemetry sink that records every event for assertions.
    struct Capture(std::sync::Mutex<Vec<crate::telemetry::TelemetryEvent>>);

    impl Telemetry for Capture {
        fn record(&self, event: &crate::telemetry::TelemetryEvent) {
            self.0.lock().unwrap().push(event.clone());
        }
    }

    #[tokio::test]
    async fn http_request_records_telemetry_event() {
        use crate::telemetry::Outcome;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // One-shot loopback server: read the request, reply with the success
        // envelope, then close.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = br#"{"Code":1000}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(head.as_bytes()).await.unwrap();
            sock.write_all(body).await.unwrap();
            sock.flush().await.unwrap();
        });

        let config = ProtonClientConfiguration::new("test@1.0")
            .with_base_url(format!("http://{addr}/"))
            .with_retry_policy(RetryPolicy::disabled());
        let client = ApiHttpClient::new(
            config,
            SessionId::from("test-session"),
            Tokens {
                access_token: "access".into(),
                refresh_token: "refresh".into(),
            },
        )
        .unwrap();

        let capture = Arc::new(Capture(std::sync::Mutex::new(Vec::new())));
        client.set_telemetry(capture.clone());

        let _: ApiResponse = client.get("some/path").await.unwrap();
        server.await.unwrap();

        let events = capture.0.lock().unwrap();
        assert_eq!(events.len(), 1, "exactly one http_request event");
        let event = &events[0];
        assert_eq!(event.operation, "http_request");
        assert_eq!(event.outcome, Outcome::Success);
        assert!(
            event
                .attributes
                .iter()
                .any(|(k, v)| *k == "method" && v == "GET")
        );
        assert!(
            event
                .attributes
                .iter()
                .any(|(k, v)| *k == "status" && v == "200")
        );
    }

    /// A client built with [`ApiHttpClient::without_token_refresh`] hands the
    /// 401 straight to the caller instead of spending a refresh token on it.
    ///
    /// The request count is the real assertion: an ordinary client answers a 401
    /// by posting to `auth/v4/refresh` and retrying, so a second connection
    /// would prove the opt-out did not take. A public-link session has no
    /// refresh token to spend, and needs the bare 401 to know it must re-run the
    /// SRP handshake.
    #[tokio::test]
    async fn a_client_without_token_refresh_surfaces_the_401() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));

        // Answers every connection with a 401, so a client that retries after a
        // refresh gets counted rather than hanging.
        let seen = requests.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await.unwrap();
                let body = br#"{"Code":401,"Error":"Invalid access token"}"#;
                let head = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                sock.write_all(head.as_bytes()).await.unwrap();
                sock.write_all(body).await.unwrap();
                sock.flush().await.unwrap();
            }
        });

        let config = ProtonClientConfiguration::new("test@1.0")
            .with_base_url(format!("http://{addr}/"))
            .with_retry_policy(RetryPolicy::disabled());
        let client = ApiHttpClient::new(
            config,
            SessionId::from("test-session"),
            // Empty, exactly as a public-link session is minted.
            Tokens {
                access_token: "access".into(),
                refresh_token: String::new(),
            },
        )
        .unwrap()
        .without_token_refresh();

        let error = client
            .get::<ApiResponse>("some/path")
            .await
            .expect_err("a 401 is an error");

        match error {
            ProtonError::Api(e) => assert_eq!(e.http_status, 401, "the 401 reaches the caller"),
            other => panic!("expected an api error, got {other:?}"),
        }
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "no refresh attempt, no retry"
        );

        server.abort();
    }

    /// The opt-out rides along on `with_base_route`, so a Drive/public-link
    /// client derived from a non-refreshing one does not silently regain the
    /// refresh behaviour.
    #[test]
    fn the_token_refresh_opt_out_survives_a_base_route_change() {
        let client = ApiHttpClient::new(
            ProtonClientConfiguration::new("test@1.0"),
            SessionId::from("test-session"),
            Tokens {
                access_token: "access".into(),
                refresh_token: String::new(),
            },
        )
        .unwrap();

        assert!(client.refresh_tokens, "an ordinary session refreshes");
        assert!(
            !client.without_token_refresh().refresh_tokens,
            "the opt-out takes"
        );
        assert!(
            !client
                .without_token_refresh()
                .with_base_route("drive/unauth/")
                .refresh_tokens,
            "and survives a route change"
        );
        assert!(
            client.with_base_route("drive/").refresh_tokens,
            "an ordinary session keeps refreshing across a route change"
        );
    }

    /// An ordinary request reads the access token without queueing behind an
    /// in-flight refresh.
    ///
    /// This is the property the token lock exists to have: the tokens were once
    /// behind a tokio `Mutex` that the refresh path held across its network
    /// call, so one slow `auth/v4/refresh` — up to the whole retry budget —
    /// stalled every other API call on the session. The refresh here is made
    /// deliberately slow; the concurrent GET has to finish long before it.
    #[tokio::test]
    async fn an_ordinary_request_does_not_wait_for_an_in_flight_refresh() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Instant;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const REFRESH_DELAY: Duration = Duration::from_millis(1500);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // `/needs-refresh` 401s once, which sends the caller to
        // `auth/v4/refresh` — and that reply is held back. Everything else is
        // answered immediately.
        let unauthorized = Arc::new(AtomicUsize::new(0));
        let seen = unauthorized.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap();
                    let request = String::from_utf8_lossy(&buf[..n]).into_owned();

                    let (status, body) = if request.contains("auth/v4/refresh") {
                        tokio::time::sleep(REFRESH_DELAY).await;
                        (
                            "200 OK",
                            r#"{"Code":1000,"AccessToken":"fresh","RefreshToken":"fresh-refresh","UID":"test-session"}"#.to_string(),
                        )
                    } else if request.contains("needs-refresh")
                        && seen.fetch_add(1, Ordering::SeqCst) == 0
                    {
                        // Only the first attempt 401s; the retry after the
                        // refresh succeeds, as it would against the real API.
                        ("401 Unauthorized", r#"{"Code":401}"#.to_string())
                    } else {
                        ("200 OK", r#"{"Code":1000}"#.to_string())
                    };

                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    sock.write_all(head.as_bytes()).await.unwrap();
                    sock.write_all(body.as_bytes()).await.unwrap();
                    sock.flush().await.unwrap();
                });
            }
        });

        let config = ProtonClientConfiguration::new("test@1.0")
            .with_base_url(format!("http://{addr}/"))
            .with_retry_policy(RetryPolicy::disabled());
        let client = ApiHttpClient::new(
            config,
            SessionId::from("test-session"),
            Tokens {
                access_token: "access".into(),
                refresh_token: "refresh".into(),
            },
        )
        .unwrap();

        let refreshing = tokio::spawn({
            let client = client.clone();
            async move { client.get::<ApiResponse>("needs-refresh").await }
        });

        // Give the refresh time to be issued and be sitting on the network.
        tokio::time::sleep(Duration::from_millis(200)).await;

        let started = Instant::now();
        let _: ApiResponse = client.get("ordinary").await.unwrap();
        let waited = started.elapsed();

        assert!(
            waited < REFRESH_DELAY / 2,
            "an ordinary request waited {waited:?} on a refresh still in flight"
        );

        refreshing.await.unwrap().unwrap();
        server.abort();
    }

    /// A 429 on one route holds the other requests of that route until the time
    /// is up, and no request of another route.
    #[tokio::test]
    async fn a_rate_limit_holds_every_request_of_its_route() {
        use std::time::Instant;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, Instant)>::new()));
        let log = seen.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap();
                let request = String::from_utf8_lossy(&buf[..n]);
                let line = request.lines().next().unwrap_or_default().to_owned();
                let first = {
                    let mut log = log.lock().unwrap();
                    log.push((line, Instant::now()));
                    log.len() == 1
                };
                let (status, extra, body) = if first {
                    (
                        "429 Too Many Requests",
                        "Retry-After: 1\r\n",
                        r#"{"Code":429}"#,
                    )
                } else {
                    ("200 OK", "", r#"{"Code":1000}"#)
                };
                let answer = format!(
                    "HTTP/1.1 {status}\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(answer.as_bytes()).await.unwrap();
                sock.flush().await.unwrap();
            }
        });
        let client = refresh_client(addr, RetryPolicy::default());

        let limited = tokio::spawn({
            let client = client.clone();
            async move { client.get::<ApiResponse>("thumbnails").await }
        });
        while seen.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        let start = seen.lock().unwrap()[0].1;
        let waiting: Vec<_> = (0..5)
            .map(|_| {
                let client = client.clone();
                tokio::spawn(async move { client.get::<ApiResponse>("thumbnails").await })
            })
            .collect();
        client.get::<ApiResponse>("other").await.unwrap();
        assert!(start.elapsed() < Duration::from_millis(900), "held too");

        limited.await.unwrap().unwrap();
        for request in waiting {
            request.await.unwrap().unwrap();
        }
        server.abort();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 8, "one retry, five that waited: {seen:?}");
        for (line, at) in &seen[1..] {
            let early = at.duration_since(start) < Duration::from_millis(1000);
            assert_eq!(early, line.contains("other"), "{line}");
        }
    }

    /// A test server that answers `auth/v4/refresh` with `refresh` after
    /// `delay`, 401s the first `needs-refresh` and answers everything else with
    /// success. Returns its address and how many refreshes it was asked for.
    async fn refresh_server(
        refresh: &'static str,
        delay: Duration,
    ) -> (
        std::net::SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let refreshes = Arc::new(AtomicUsize::new(0));
        let unauthorized = Arc::new(AtomicUsize::new(0));
        let counted = refreshes.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (counted, unauthorized) = (counted.clone(), unauthorized.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap();
                    let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let (status, body) = if request.contains("auth/v4/refresh") {
                        counted.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(delay).await;
                        (refresh, refresh_body(refresh))
                    } else if request.contains("needs-refresh")
                        && unauthorized.fetch_add(1, Ordering::SeqCst) == 0
                    {
                        ("401 Unauthorized", r#"{"Code":401}"#)
                    } else {
                        ("200 OK", r#"{"Code":1000}"#)
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(body.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });
        (addr, refreshes, server)
    }

    fn refresh_body(status: &str) -> &'static str {
        if status.starts_with("200") {
            r#"{"Code":1000,"AccessToken":"fresh","RefreshToken":"fresh-refresh","UID":"test-session"}"#
        } else {
            r#"{"Code":503,"Error":"try later"}"#
        }
    }

    fn refresh_client(addr: std::net::SocketAddr, retry: RetryPolicy) -> ApiHttpClient {
        let config = ProtonClientConfiguration::new("test@1.0")
            .with_base_url(format!("http://{addr}/"))
            .with_retry_policy(retry);
        ApiHttpClient::new(
            config,
            SessionId::from("test-session"),
            Tokens {
                access_token: "access".into(),
                refresh_token: "refresh".into(),
            },
        )
        .unwrap()
    }

    /// A caller that gives up while the refresh is on the wire must not take
    /// the rotation with it: Proton has spent the old refresh token by then,
    /// and a client that never stores the new one has no session left.
    #[tokio::test]
    async fn a_refresh_outlives_a_caller_that_stops_waiting() {
        let (addr, _, server) = refresh_server("200 OK", Duration::from_millis(300)).await;
        let client = refresh_client(addr, RetryPolicy::disabled());
        let stored = Arc::new(std::sync::Mutex::new(None));
        let seen = stored.clone();
        client.set_on_tokens_refreshed(move |tokens| *seen.lock().unwrap() = Some(tokens));

        let gave_up = tokio::time::timeout(
            Duration::from_millis(50),
            client.get::<ApiResponse>("needs-refresh"),
        )
        .await;
        assert!(gave_up.is_err(), "the caller stopped waiting");

        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(client.tokens().refresh_token, "fresh-refresh");
        assert_eq!(
            stored
                .lock()
                .unwrap()
                .as_ref()
                .map(|t| t.refresh_token.clone()),
            Some("fresh-refresh".to_string()),
            "the callback ran although nobody waited"
        );
        server.abort();
    }

    /// How the first connection to [`dropping_server`] fails.
    #[derive(Clone, Copy)]
    enum Drop {
        /// Read the request, then close without answering.
        BeforeResponse,
        /// Send the headers and part of the body, then close.
        MidBody,
    }

    /// A test server whose first connection fails as `drop` says and whose
    /// later connections answer with success. Returns its address and how many
    /// connections it accepted.
    async fn dropping_server(
        drop: Drop,
    ) -> (
        std::net::SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = connections.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let first = counted.fetch_add(1, Ordering::SeqCst) == 0;
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = br#"{"Code":1000}"#;
                if first {
                    if let Drop::MidBody = drop {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                            body.len() + 100
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(&body[..4]).await;
                        let _ = sock.flush().await;
                    }
                    continue;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.flush().await;
            }
        });
        (addr, connections, server)
    }

    fn quick_retries() -> RetryPolicy {
        RetryPolicy {
            max_retries: 3,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(1),
            max_retry_after: Duration::from_millis(1),
        }
    }

    /// A read is sent again when the connection drops after the request left,
    /// whether before the response or partway through its body.
    #[tokio::test]
    async fn a_read_is_sent_again_after_the_connection_drops() {
        use std::sync::atomic::Ordering;

        for drop in [Drop::BeforeResponse, Drop::MidBody] {
            let (addr, connections, server) = dropping_server(drop).await;
            let client = refresh_client(addr, quick_retries());
            let _: ApiResponse = client.get("listing").await.expect("the GET is retried");
            assert_eq!(connections.load(Ordering::SeqCst), 2);
            server.abort();

            let (addr, connections, server) = dropping_server(drop).await;
            let client = refresh_client(addr, quick_retries());
            let _: ApiResponse = client
                .post_query("links", &serde_json::json!({}))
                .await
                .expect("the read-only POST is retried");
            assert_eq!(connections.load(Ordering::SeqCst), 2);
            server.abort();
        }
    }

    /// A write is not sent again once the request may have reached the server:
    /// the first attempt may have acted, and a second one could create a
    /// duplicate.
    #[tokio::test]
    async fn a_write_is_not_sent_again_after_the_connection_drops() {
        use std::sync::atomic::Ordering;

        for drop in [Drop::BeforeResponse, Drop::MidBody] {
            let (addr, connections, server) = dropping_server(drop).await;
            let client = refresh_client(addr, quick_retries());
            let error = client
                .post::<_, ApiResponse>("folders", &serde_json::json!({}))
                .await
                .expect_err("the POST is not retried");
            assert!(matches!(error, ProtonError::Transport(_)), "{error:?}");
            assert_eq!(connections.load(Ordering::SeqCst), 1);
            server.abort();
        }
    }

    /// A 5xx from `auth/v4/refresh` may come after Proton rotated the tokens;
    /// a retry would spend the old refresh token a second time.
    #[tokio::test]
    async fn a_replayed_request_is_one_event_with_its_attempts_beside_it() {
        use crate::telemetry::Outcome;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Every send, in order, as the server saw it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sends = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let unauthorized = Arc::new(AtomicUsize::new(0));
        let seen = sends.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (seen, unauthorized) = (seen.clone(), unauthorized.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap();
                    let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let line = request.lines().next().unwrap_or_default().to_owned();
                    seen.lock().unwrap().push(line);
                    let (status, body) = if request.contains("auth/v4/refresh") {
                        ("200 OK", refresh_body("200 OK"))
                    } else if unauthorized.fetch_add(1, Ordering::SeqCst) == 0 {
                        ("401 Unauthorized", r#"{"Code":401}"#)
                    } else {
                        ("200 OK", r#"{"Code":1000}"#)
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(body.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });
        let client = refresh_client(addr, RetryPolicy::disabled());
        let capture = Arc::new(Capture(std::sync::Mutex::new(Vec::new())));
        client.set_telemetry(capture.clone());

        let _: ApiResponse = client.get("drive/volumes").await.unwrap();
        server.abort();

        let sends = sends.lock().unwrap().clone();
        assert_eq!(sends.len(), 3, "request, refresh, replay: {sends:?}");
        assert!(sends[1].contains("auth/v4/refresh"), "{sends:?}");
        let events = capture.0.lock().unwrap();
        let http: Vec<_> = events
            .iter()
            .filter(|e| e.operation == "http_request")
            .collect();
        // One logical call, whatever it took on the wire. A counter built on
        // these events counts calls, not sends.
        assert_eq!(http.len(), 1, "{events:?}");
        assert_eq!(http[0].outcome, Outcome::Success);
        assert!(
            http[0]
                .attributes
                .iter()
                .any(|(k, v)| *k == "endpoint" && v == "drive/volumes"),
            "{:?}",
            http[0].attributes
        );
        // The sends are counted beside it: the request and its replay. The
        // refresh between them is a request of its own.
        assert!(
            http[0]
                .attributes
                .iter()
                .any(|(k, v)| *k == "attempts" && v == "2"),
            "{:?}",
            http[0].attributes
        );
    }

    #[tokio::test]
    async fn a_refresh_is_not_repeated_after_the_server_answered() {
        use std::sync::atomic::Ordering;

        let (addr, refreshes, server) =
            refresh_server("503 Service Unavailable", Duration::ZERO).await;
        let retry = RetryPolicy {
            max_retries: 3,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(1),
            max_retry_after: Duration::from_millis(1),
        };
        let client = refresh_client(addr, retry);

        assert!(client.get::<ApiResponse>("needs-refresh").await.is_err());
        assert_eq!(refreshes.load(Ordering::SeqCst), 1, "one refresh, no retry");
        server.abort();
    }
}

/// `path` with its ids replaced by `{id}` and without its query, so telemetry
/// can group requests by endpoint without carrying volume, share or link ids.
fn endpoint(path: &str) -> String {
    let path = path.split('?').next().unwrap_or(path);
    let mut after_urls = false;
    path.split('/')
        .map(|segment| {
            // A public link's token is half of what opens the link, and need
            // not look like an id.
            let id_like = std::mem::replace(&mut after_urls, segment == "urls")
                || segment.len() >= 16
                || segment.contains('=')
                || (segment.chars().any(|c| c.is_ascii_digit())
                    && segment.chars().any(|c| c.is_ascii_alphabetic())
                    && !segment.starts_with('v'));
            if id_like { "{id}" } else { segment }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod endpoint_tests {
    use super::endpoint;

    #[test]
    fn an_endpoint_keeps_the_route_and_drops_the_ids() {
        assert_eq!(
            endpoint(
                "v2/volumes/AbC123xyz-_09AbC123xyz==/files/Zz9_8yY7xX6wW5vV4uU==/revisions/Rr1?Page=2"
            ),
            "v2/volumes/{id}/files/{id}/revisions/{id}"
        );
        assert_eq!(endpoint("drive/shares/my-files"), "drive/shares/my-files");
        assert_eq!(endpoint("core/v4/addresses"), "core/v4/addresses");
        assert_eq!(endpoint("urls/ABCDEFGHIJ/security"), "urls/{id}/security");
    }
}
