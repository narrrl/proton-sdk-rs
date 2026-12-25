//! A client against a server on this computer, for tests.

use std::sync::{Arc, Mutex};

use proton_sdk::config::{ProtonClientConfiguration, RetryPolicy};
use proton_sdk::ids::{SessionId, UserId};
use proton_sdk::session::{PasswordMode, ProtonApiSession, ResumeParameters};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::ProtonDriveClient;

/// A client whose every request is answered by `answer`, which is given the
/// request line and returns the HTTP status and the body. Returns the request
/// lines seen too.
pub(crate) async fn client_answering<A>(answer: A) -> (ProtonDriveClient, Arc<Mutex<Vec<String>>>)
where
    A: FnMut(&str) -> (u16, serde_json::Value) + Send + 'static,
{
    let (client, seen, _) = client_answering_at(|_| answer).await;
    (client, seen)
}

/// As [`client_answering`], for answers that hold URLs of the server itself:
/// `answers` is given its address, which is returned too.
pub(crate) async fn client_answering_at<A>(
    answers: impl FnOnce(String) -> A,
) -> (ProtonDriveClient, Arc<Mutex<Vec<String>>>, String)
where
    A: FnMut(&str) -> (u16, serde_json::Value) + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let mut answer = answers(base.clone());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]);
            let line = request.lines().next().unwrap_or_default().to_owned();
            let (status, body) = answer(&line);
            log.lock().unwrap().push(line);
            let body = body.to_string();
            let answer = format!(
                "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(answer.as_bytes()).await;
            let _ = sock.flush().await;
        }
    });
    let session = ProtonApiSession::resume(
        ProtonClientConfiguration::new("test@1.0")
            .with_base_url(&base)
            .with_retry_policy(RetryPolicy::disabled()),
        ResumeParameters {
            session_id: SessionId::new("session"),
            username: "user".into(),
            user_id: UserId::new("user"),
            access_token: "access".into(),
            refresh_token: "refresh".into(),
            scopes: Vec::new(),
            is_waiting_for_second_factor_code: false,
            password_mode: PasswordMode::Single,
        },
    )
    .unwrap();
    (ProtonDriveClient::new(&session, "password"), seen, base)
}
