//! A Proton server that is just enough for one account's My Files.
//!
//! It keeps what the client sends and hands it back, so all keys and content
//! are real and only the network is made up: every answer waits for a round
//! trip, and all bodies share one line of a given speed.
//!
//! It counts the requests by kind.

#![allow(dead_code)] // The benchmark that shares this file uses all of it.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use proton_sdk::crypto::GeneratedNodeKey;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The made-up network.
#[derive(Clone, Copy)]
pub struct Network {
    pub round_trip: Duration,
    /// Bytes a second, all connections together. `None` is as fast as it goes.
    pub speed: Option<f64>,
    /// Every how many stored blocks one is slow, and by how much.
    pub slow: Option<(usize, Duration)>,
}

#[derive(Default)]
struct State {
    older: bool,
    base: String,
    share: Option<Value>,
    root: Option<Value>,
    links: HashMap<String, Value>,
    children: HashMap<String, Vec<String>>,
    blocks: HashMap<String, BTreeMap<i64, String>>,
    blobs: HashMap<String, Arc<Vec<u8>>>,
    seals: HashMap<String, Value>,
    next: usize,
    stored: usize,
    line_free: Option<Instant>,
    requests: BTreeMap<String, usize>,
}

impl State {
    fn id(&mut self, kind: &str) -> String {
        self.next += 1;
        format!("{kind}{}", self.next)
    }

    /// Take `bytes` of the shared line and return when they are through.
    fn send(&mut self, bytes: usize, speed: Option<f64>) -> Option<Instant> {
        let now = Instant::now();
        let start = self.line_free.map_or(now, |free| free.max(now));
        let end = start + Duration::from_secs_f64(bytes as f64 / speed?);
        self.line_free = Some(end);
        Some(end)
    }
}

pub struct Server {
    pub base: String,
    state: Arc<Mutex<State>>,
    network: Arc<Mutex<Network>>,
}

impl Server {
    pub async fn start(key: &GeneratedNodeKey, network: Network) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State {
            base: base.clone(),
            ..State::default()
        }));
        let network = Arc::new(Mutex::new(network));
        let key = Arc::new(key.locked_armored.clone());
        let (serving, over) = (state.clone(), network.clone());
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let _ = socket.set_nodelay(true);
                tokio::spawn(serve(socket, serving.clone(), over.clone(), key.clone()));
            }
        });
        Self {
            base,
            state,
            network,
        }
    }

    /// Forget the routes that a self-hosted server may not have.
    pub fn make_older(&self) {
        self.state.lock().unwrap().older = true;
    }

    pub fn set_network(&self, network: Network) {
        *self.network.lock().unwrap() = network;
    }

    /// The requests since the last call, by kind.
    pub fn take_requests(&self) -> BTreeMap<String, usize> {
        std::mem::take(&mut self.state.lock().unwrap().requests)
    }

    /// The sealed revision of a file.
    pub fn revision_of(&self, link: &str) -> String {
        let state = self.state.lock().unwrap();
        let revision = &state.links[link]["File"]["ActiveRevision"]["RevisionID"];
        revision.as_str().expect("the file is sealed").to_owned()
    }
}

async fn serve(
    mut socket: TcpStream,
    state: Arc<Mutex<State>>,
    network: Arc<Mutex<Network>>,
    key: Arc<String>,
) {
    let mut pending = Vec::new();
    loop {
        let (head, length) = loop {
            if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&pending[..end]).into_owned();
                pending.drain(..end + 4);
                let length = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .map_or(0, |(_, value)| value.trim().parse::<usize>().unwrap());
                break (head, length);
            }
            if socket.read_buf(&mut pending).await.unwrap_or(0) == 0 {
                return;
            }
        };
        while pending.len() < length {
            if socket.read_buf(&mut pending).await.unwrap_or(0) == 0 {
                return;
            }
        }
        let rest = pending.split_off(length);
        let body = std::mem::replace(&mut pending, rest);

        let network = *network.lock().unwrap();
        let mut words = head.split_whitespace();
        let method = words.next().unwrap_or_default();
        let path = words.next().unwrap_or_default();
        let (status, reply, wait, through) = {
            let mut state = state.lock().unwrap();
            let (status, reply, stored) = answer(&mut state, &key, method, path, &body);
            let mut wait = network.round_trip;
            if stored {
                state.stored += 1;
                if let Some((every, extra)) = network.slow
                    && state.stored.is_multiple_of(every)
                {
                    wait += extra;
                }
            }
            let through = state.send(body.len() + reply.len(), network.speed);
            (status, reply, wait, through)
        };
        if let Some(through) = through {
            tokio::time::sleep_until(through.into()).await;
        }
        tokio::time::sleep(wait).await;
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            reply.len()
        );
        if socket.write_all(head.as_bytes()).await.is_err()
            || socket.write_all(&reply).await.is_err()
        {
            return;
        }
    }
}

/// The path with ids left out, to count requests by.
fn kind(method: &str, path: &str) -> String {
    let path = path.split('?').next().unwrap_or_default();
    let is_id = |word: &str| word.ends_with(|c: char| c.is_ascii_digit()) && !word.starts_with('v');
    let words = path
        .split('/')
        .filter(|word| !word.is_empty() && !is_id(word));
    format!("{method} {}", words.collect::<Vec<_>>().join("/"))
}

/// Status, body, and whether the request stored a block.
fn answer(
    state: &mut State,
    key: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> (&'static str, Arc<Vec<u8>>, bool) {
    *state.requests.entry(kind(method, path)).or_default() += 1;
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let path = path.trim_start_matches('/');
    let number = |name: &str| {
        query.split('&').find_map(|part| {
            part.strip_prefix(name)?
                .strip_prefix('=')?
                .parse::<i64>()
                .ok()
        })
    };
    if let Some(id) = path.strip_prefix("storage/") {
        if method == "GET" {
            return ("200 OK", state.blobs[id].clone(), false);
        }
        // One multipart part: its content is between its head and the last
        // boundary.
        let from = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let boundary = body.windows(2).position(|w| w == b"\r\n").unwrap();
        let to = body.len() - boundary - "\r\n--\r\n".len();
        state
            .blobs
            .insert(id.to_owned(), Arc::new(body[from..to].to_vec()));
        return ("200 OK", Arc::new(br#"{"Code":1000}"#.to_vec()), true);
    }
    let sent: Value = serde_json::from_slice(body).unwrap_or_default();
    let words: Vec<&str> = path.split('/').collect();
    let mut reply = match (method, words.as_slice()) {
        ("GET", ["core", "v4", "users"]) => json!({ "User": {
            "ID": "user", "MaxSpace": 1i64 << 40, "UsedSpace": 0,
            "Keys": [{ "ID": "key", "PrivateKey": key, "Primary": 1, "Active": 1 }],
        }}),
        ("GET", ["core", "v4", "keys", "all"]) => {
            let body = br#"{"Code":33102,"Error":"no such address"}"#.to_vec();
            return ("422 Unprocessable Entity", Arc::new(body), false);
        }
        ("GET", ["core", "v4", "addresses"]) => json!({ "Addresses": [{
            "ID": "address", "Email": "bench@example.com", "Status": 1, "Order": 1,
            "Keys": [{ "ID": "key", "PrivateKey": key, "Primary": 1, "Active": 1 }],
        }]}),
        ("GET", ["drive", "v2", "shares", "my-files"]) => match (&state.share, &state.root) {
            (Some(share), Some(root)) => {
                json!({ "Volume": { "VolumeID": "volume" }, "Share": share, "Link": root })
            }
            _ => return not_found(),
        },
        ("POST", ["drive", "volumes"]) => {
            state.share = Some(json!({
                "ShareID": "share", "Key": sent["ShareKey"], "Passphrase": sent["SharePassphrase"],
                "PassphraseSignature": sent["SharePassphraseSignature"], "AddressID": "address",
            }));
            let root = json!({
                "Link": link("root", 1, Value::Null, &sent["FolderName"], &sent["FolderKey"],
                    &sent["FolderPassphrase"], &sent["FolderPassphraseSignature"]),
                "Folder": { "NodeHashKey": sent["FolderHashKey"], "XAttr": null },
                "Sharing": { "ShareID": "share" },
            });
            state.links.insert("root".into(), root.clone());
            state.root = Some(root);
            json!({})
        }
        ("POST", ["drive", "v2", "volumes", _, "links"]) => {
            let asked = sent["LinkIDs"].as_array().unwrap();
            let found = asked.iter().filter_map(|id| state.links.get(id.as_str()?));
            json!({ "Links": found.cloned().collect::<Vec<_>>() })
        }
        ("POST", ["drive", "v2", "volumes", _, what @ ("folders" | "files")]) => {
            let id = state.id("link");
            let folder = *what == "folders";
            let mut node = json!({
                "Link": link(&id, if folder { 1 } else { 2 }, sent["ParentLinkID"].clone(), &sent["Name"],
                    &sent["NodeKey"], &sent["NodePassphrase"], &sent["NodePassphraseSignature"]),
            });
            let parent = sent["ParentLinkID"].as_str().unwrap().to_owned();
            state.children.entry(parent).or_default().push(id.clone());
            let reply = if folder {
                node["Folder"] = json!({ "NodeHashKey": sent["NodeHashKey"], "XAttr": null });
                json!({ "Folder": { "ID": id } })
            } else {
                node["File"] = json!({
                    "MediaType": sent["MIMEType"], "TotalEncryptedSize": 0,
                    "ContentKeyPacket": sent["ContentKeyPacket"],
                    "ContentKeyPacketSignature": sent["ContentKeyPacketSignature"],
                });
                json!({ "File": { "ID": id, "RevisionID": state.id("revision") } })
            };
            state.links.insert(id, node);
            reply
        }
        ("POST", ["drive", "volumes", _, "revisions", "thumbnails"]) if !state.older => {
            json!({ "Blocks": [], "Errors": [] })
        }
        ("GET", ["drive", "v2", "volumes", _, "folders", id, "children"]) => json!({
            "LinkIDs": state.children.get(*id).cloned().unwrap_or_default(),
            "AnchorID": null, "More": false,
        }),
        (
            "GET",
            [
                "drive",
                "v2",
                "volumes",
                _,
                "links",
                id,
                "revisions",
                _,
                "verification",
            ],
        ) => json!({
            "VerificationCode": BASE64.encode([7u8; 32]),
            "ContentKeyPacket": state.links[*id]["File"]["ContentKeyPacket"],
        }),
        ("POST", ["drive", "blocks"]) => {
            let revision = sent["RevisionID"].as_str().unwrap().to_owned();
            let mut links = Vec::new();
            for block in sent["BlockList"].as_array().unwrap() {
                let index = block["Index"].as_i64().unwrap();
                let blob = state.id("blob");
                links.push(json!({
                    "BareURL": format!("{}storage/{blob}", state.base), "Token": "token", "Index": index,
                }));
                state
                    .blocks
                    .entry(revision.clone())
                    .or_default()
                    .insert(index, blob);
            }
            json!({ "UploadLinks": links })
        }
        (
            "PUT",
            [
                "drive",
                "v2",
                "volumes",
                _,
                "files",
                id,
                "revisions",
                revision,
            ],
        ) => {
            state.seals.insert((*revision).to_owned(), sent.clone());
            state.links.get_mut(*id).unwrap()["File"]["ActiveRevision"] = json!({
                "RevisionID": revision, "CreateTime": 1, "State": 1, "EncryptedSize": 0,
                "SignatureEmail": sent["SignatureAddress"], "XAttr": sent["XAttr"],
            });
            json!({})
        }
        (
            "GET",
            [
                "drive",
                "v2",
                "volumes",
                _,
                "files",
                _,
                "revisions",
                revision,
            ],
        ) => {
            let from = number("FromBlockIndex").unwrap_or(1);
            let size = number("PageSize").unwrap_or(50);
            let seal = state.seals.get(*revision).cloned().unwrap_or_default();
            let blocks: Vec<Value> = state.blocks.get(*revision).into_iter().flatten()
                .filter(|(index, _)| (from..from + size).contains(*index))
                .map(|(index, blob)| json!({
                    "Index": index, "BareURL": format!("{}storage/{blob}", state.base), "Token": "token",
                }))
                .collect();
            json!({ "Revision": {
                "ID": revision, "ManifestSignature": seal["ManifestSignature"],
                "SignatureEmail": seal["SignatureAddress"], "XAttr": seal["XAttr"], "Blocks": blocks,
            }})
        }
        _ => {
            eprintln!("not served: {method} {path}");
            let body = br#"{"Code":404,"Error":"no such route"}"#.to_vec();
            return ("404 Not Found", Arc::new(body), false);
        }
    };
    reply["Code"] = 1000.into();
    ("200 OK", Arc::new(reply.to_string().into_bytes()), false)
}

fn not_found() -> (&'static str, Arc<Vec<u8>>, bool) {
    let body = br#"{"Code":2501,"Error":"not there"}"#.to_vec();
    ("422 Unprocessable Entity", Arc::new(body), false)
}

fn link(
    id: &str,
    kind: i32,
    parent: Value,
    name: &Value,
    key: &Value,
    passphrase: &Value,
    signature: &Value,
) -> Value {
    json!({
        "LinkID": id, "Type": kind, "ParentLinkID": parent, "State": 1, "CreateTime": 1,
        "ModifyTime": 1, "Name": name, "NodeKey": key, "NodePassphrase": passphrase,
        "NodePassphraseSignature": signature, "SignatureEmail": "bench@example.com",
        "NameSignatureEmail": "bench@example.com",
    })
}
