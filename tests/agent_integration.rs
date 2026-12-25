//! End-to-end tests for `vaultic-agent`. Spins up the daemon on a temp
//! socket, builds a fixture vault, and exercises every protocol method
//! through real Unix-socket frames.

use std::path::PathBuf;
use std::time::Duration;

use tempfile::TempDir;
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use uuid::Uuid;
use vaultic::agent::protocol::{
    read_frame_async, write_frame_async, ErrorCode, Frame, Method, Request, Response, ResponseBody,
    PROTOCOL_VERSION,
};
use vaultic::agent::{serve, ServerConfig};
use vaultic::crypto::MasterKey;
use vaultic::models::{EntryType, KdfParams, PasswordStrength, SensitiveString, VaultEntry};
use vaultic::storage::VaultStorage;

/// The fixture GitHub entry's original password. Several write-path tests
/// assert it ends up archived in `password_history` after an edit.
const FIXTURE_GITHUB_PASSWORD: &str = "hunter2-correct-horse";

const TEST_KEY_BYTES: [u8; 32] = [0x77; 32];

/// One end-to-end fixture: a populated vault on disk, a key to unlock it
/// with, and a running daemon listening on a temp Unix socket.
struct DaemonHarness {
    _vault_dir: TempDir,
    _socket_dir: TempDir,
    vault_path: PathBuf,
    socket_path: PathBuf,
    derived_key_hex: String,
    sample_entry_id: Uuid,
    totp_entry_id: Uuid,
    shutdown_tx: mpsc::Sender<()>,
    server_task: tokio::task::JoinHandle<()>,
}

impl DaemonHarness {
    async fn boot() -> Self {
        let vault_dir = TempDir::new().expect("vault tempdir");
        let socket_dir = TempDir::new().expect("socket tempdir");
        let vault_path = vault_dir.path().join("vault");
        let socket_path = socket_dir.path().join("agent.sock");

        let key = MasterKey::from_bytes(TEST_KEY_BYTES);

        // Build the vault. VaultStorage::create insists the path doesn't
        // already exist; the join above gives us a fresh subdir under the
        // tempdir.
        let mut storage = VaultStorage::create(
            &vault_path,
            "agent-test",
            &key,
            KdfParams::default(),
            "test-owner".to_string(),
        )
        .expect("create vault");

        let mut entry = VaultEntry::new("GitHub", EntryType::Password);
        entry.username = Some("octocat@example.com".to_string());
        entry.password = Some(SensitiveString::new("hunter2-correct-horse"));
        entry.url = Some("https://github.com/login".to_string());
        entry.tags = vec!["work".to_string()];
        let sample_entry_id = entry.id;
        storage.add_entry(&entry).expect("add github");

        let mut totp_entry = VaultEntry::new("GitHub TOTP", EntryType::Totp);
        // RFC 6238 test secret, base32-encoded.
        totp_entry.totp_secret = Some(SensitiveString::new("JBSWY3DPEHPK3PXP".to_string()));
        let totp_entry_id = totp_entry.id;
        storage.add_entry(&totp_entry).expect("add totp");

        drop(storage);

        let derived_key_hex = hex_encode(&TEST_KEY_BYTES);

        let (shutdown_tx, shutdown_rx) = mpsc::channel(1);
        let config = ServerConfig {
            socket_path: socket_path.clone(),
            inactivity_timeout: Duration::from_secs(900),
        };
        let server_task = tokio::spawn(async move {
            serve(config, shutdown_rx).await.expect("serve");
        });

        // Wait for the listener to come up. Polling is more robust than
        // sleeping for a fixed duration on slow CI.
        for _ in 0..50 {
            if UnixStream::connect(&socket_path).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        Self {
            _vault_dir: vault_dir,
            _socket_dir: socket_dir,
            vault_path,
            socket_path,
            derived_key_hex,
            sample_entry_id,
            totp_entry_id,
            shutdown_tx,
            server_task,
        }
    }

    async fn connect(&self) -> UnixStream {
        UnixStream::connect(&self.socket_path)
            .await
            .expect("connect")
    }

    async fn rpc(&self, stream: &mut UnixStream, method: Method) -> Response {
        let id = Uuid::new_v4();
        let req = Frame::Request(Request { id, method });
        write_frame_async(stream, &req).await.expect("send req");
        loop {
            let frame = read_frame_async(stream)
                .await
                .expect("read frame")
                .expect("eof");
            match frame {
                Frame::Response(resp) if resp.id == id => return resp,
                // Skip any events that arrive while we're waiting for our
                // matched response.
                _ => continue,
            }
        }
    }

    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(()).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), self.server_task).await;
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn expect_result(resp: Response) -> serde_json::Value {
    match resp.body {
        ResponseBody::Result(v) => v,
        ResponseBody::Error(e) => panic!("expected result, got error: {:?}", e),
    }
}

fn expect_error(resp: Response) -> ErrorCode {
    match resp.body {
        ResponseBody::Error(e) => e.code,
        ResponseBody::Result(v) => panic!("expected error, got result: {:?}", v),
    }
}

#[tokio::test]
async fn ping_works_when_locked() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    let resp = h.rpc(&mut s, Method::Ping).await;
    let v = expect_result(resp);
    assert_eq!(v["protocol_version"], PROTOCOL_VERSION);
    assert!(v["agent_version"].is_string());
    h.shutdown().await;
}

#[tokio::test]
async fn status_locked_initially() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    let v = expect_result(h.rpc(&mut s, Method::Status).await);
    assert_eq!(v["unlocked"], false);
    h.shutdown().await;
}

#[tokio::test]
async fn list_when_locked_errors_with_vault_locked() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    let code = expect_error(h.rpc(&mut s, Method::ListSummary).await);
    assert_eq!(code, ErrorCode::VaultLocked);
    h.shutdown().await;
}

#[tokio::test]
async fn unlock_then_list_returns_entries() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;

    let unlock = expect_result(
        h.rpc(
            &mut s,
            Method::Unlock {
                vault_path: h.vault_path.display().to_string(),
                derived_key_hex: h.derived_key_hex.clone(),
            },
        )
        .await,
    );
    assert_eq!(unlock["unlocked"], true);

    let list = expect_result(h.rpc(&mut s, Method::ListSummary).await);
    let arr = list.as_array().expect("array");
    assert_eq!(arr.len(), 2);
    let names: Vec<&str> = arr.iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"GitHub"));
    assert!(names.contains(&"GitHub TOTP"));

    h.shutdown().await;
}

#[tokio::test]
async fn unlock_with_wrong_key_errors_with_bad_key() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;

    let bad_key = "00".repeat(32); // wrong key
    let code = expect_error(
        h.rpc(
            &mut s,
            Method::Unlock {
                vault_path: h.vault_path.display().to_string(),
                derived_key_hex: bad_key,
            },
        )
        .await,
    );
    assert_eq!(code, ErrorCode::BadKey);
    h.shutdown().await;
}

#[tokio::test]
async fn unlock_with_short_hex_errors_with_bad_key() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    let code = expect_error(
        h.rpc(
            &mut s,
            Method::Unlock {
                vault_path: h.vault_path.display().to_string(),
                derived_key_hex: "abcd".to_string(),
            },
        )
        .await,
    );
    assert_eq!(code, ErrorCode::BadKey);
    h.shutdown().await;
}

#[tokio::test]
async fn get_entry_returns_password_for_known_id() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    expect_result(
        h.rpc(
            &mut s,
            Method::Unlock {
                vault_path: h.vault_path.display().to_string(),
                derived_key_hex: h.derived_key_hex.clone(),
            },
        )
        .await,
    );
    let entry = expect_result(
        h.rpc(
            &mut s,
            Method::GetEntry {
                id: h.sample_entry_id,
            },
        )
        .await,
    );
    assert_eq!(entry["name"], "GitHub");
    h.shutdown().await;
}

#[tokio::test]
async fn get_entry_unknown_id_errors_with_not_found() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    expect_result(
        h.rpc(
            &mut s,
            Method::Unlock {
                vault_path: h.vault_path.display().to_string(),
                derived_key_hex: h.derived_key_hex.clone(),
            },
        )
        .await,
    );
    let code = expect_error(h.rpc(&mut s, Method::GetEntry { id: Uuid::new_v4() }).await);
    assert_eq!(code, ErrorCode::NotFound);
    h.shutdown().await;
}

#[tokio::test]
async fn get_totp_returns_six_digit_code() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    expect_result(
        h.rpc(
            &mut s,
            Method::Unlock {
                vault_path: h.vault_path.display().to_string(),
                derived_key_hex: h.derived_key_hex.clone(),
            },
        )
        .await,
    );
    let v = expect_result(
        h.rpc(
            &mut s,
            Method::GetTotp {
                id: h.totp_entry_id,
            },
        )
        .await,
    );
    let code = v["code"].as_str().expect("code");
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
    assert_eq!(v["period_total_seconds"], 30);
    h.shutdown().await;
}

#[tokio::test]
async fn get_totp_for_non_totp_entry_errors_with_not_found() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    expect_result(
        h.rpc(
            &mut s,
            Method::Unlock {
                vault_path: h.vault_path.display().to_string(),
                derived_key_hex: h.derived_key_hex.clone(),
            },
        )
        .await,
    );
    let code = expect_error(
        h.rpc(
            &mut s,
            Method::GetTotp {
                id: h.sample_entry_id,
            },
        )
        .await,
    );
    assert_eq!(code, ErrorCode::NotFound);
    h.shutdown().await;
}

#[tokio::test]
async fn search_filters_by_username() {
    // Search uses fuzzy matching across name/username/url/tags, so queries
    // like "totp" can hit unrelated entries (it's a subsequence of
    // "octocat@example.com"). "octocat" is unambiguous: it appears only
    // in the GitHub entry's username.
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    expect_result(
        h.rpc(
            &mut s,
            Method::Unlock {
                vault_path: h.vault_path.display().to_string(),
                derived_key_hex: h.derived_key_hex.clone(),
            },
        )
        .await,
    );
    let v = expect_result(
        h.rpc(
            &mut s,
            Method::Search {
                query: "octocat".to_string(),
            },
        )
        .await,
    );
    let arr = v.as_array().expect("array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["name"], "GitHub");
    h.shutdown().await;
}

#[tokio::test]
async fn lock_clears_unlocked_state() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    expect_result(
        h.rpc(
            &mut s,
            Method::Unlock {
                vault_path: h.vault_path.display().to_string(),
                derived_key_hex: h.derived_key_hex.clone(),
            },
        )
        .await,
    );
    expect_result(h.rpc(&mut s, Method::Lock).await);

    let v = expect_result(h.rpc(&mut s, Method::Status).await);
    assert_eq!(v["unlocked"], false);

    let code = expect_error(h.rpc(&mut s, Method::ListSummary).await);
    assert_eq!(code, ErrorCode::VaultLocked);
    h.shutdown().await;
}

#[tokio::test]
async fn shutdown_method_terminates_daemon() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    expect_result(h.rpc(&mut s, Method::Shutdown).await);
    // Give the server a moment to wind down.
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Reconnect should fail because the socket is gone.
    let result = UnixStream::connect(&h.socket_path).await;
    assert!(result.is_err(), "expected socket to be gone after shutdown");
    // Don't call shutdown() since the daemon already stopped itself; just
    // join the task to avoid a leak.
    let _ = tokio::time::timeout(Duration::from_secs(2), h.server_task).await;
}

#[tokio::test]
async fn refusing_to_start_when_socket_is_already_in_use() {
    let h = DaemonHarness::boot().await;

    // Try to bring up a SECOND daemon on the same socket. It must refuse.
    let (_tx, rx) = mpsc::channel(1);
    let config = ServerConfig {
        socket_path: h.socket_path.clone(),
        inactivity_timeout: Duration::from_secs(900),
    };
    let result = serve(config, rx).await;
    assert!(matches!(
        result,
        Err(vaultic::agent::ServerError::AlreadyRunning(_))
    ));
    h.shutdown().await;
}

#[tokio::test]
async fn pipelined_requests_on_one_connection() {
    // Two requests written back-to-back on one connection; each gets its
    // matching response.
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;

    let id1 = Uuid::new_v4();
    let id2 = Uuid::new_v4();
    write_frame_async(
        &mut s,
        &Frame::Request(Request {
            id: id1,
            method: Method::Ping,
        }),
    )
    .await
    .unwrap();
    write_frame_async(
        &mut s,
        &Frame::Request(Request {
            id: id2,
            method: Method::Status,
        }),
    )
    .await
    .unwrap();

    // Order is preserved (single connection, request-loop processes
    // serially) but we don't depend on it: collect both and match by id.
    let r1 = read_frame_async(&mut s).await.unwrap().unwrap();
    let r2 = read_frame_async(&mut s).await.unwrap().unwrap();
    let mut got_ping = false;
    let mut got_status = false;
    for frame in [r1, r2] {
        if let Frame::Response(resp) = frame {
            if resp.id == id1 {
                got_ping = true;
                assert!(matches!(resp.body, ResponseBody::Result(_)));
            } else if resp.id == id2 {
                got_status = true;
                assert!(matches!(resp.body, ResponseBody::Result(_)));
            }
        }
    }
    assert!(got_ping && got_status);
    h.shutdown().await;
}

// ============ Write-path (AddEntry / EditEntry / DeleteEntry) ============

/// Unlock the harness's vault over `stream`, panicking on any error.
async fn unlock(h: &DaemonHarness, stream: &mut UnixStream) {
    expect_result(
        h.rpc(
            stream,
            Method::Unlock {
                vault_path: h.vault_path.display().to_string(),
                derived_key_hex: h.derived_key_hex.clone(),
            },
        )
        .await,
    );
}

/// Build a password entry with a fresh id for the add/edit/delete tests.
fn new_password_entry(name: &str, password: &str) -> VaultEntry {
    let mut entry = VaultEntry::new(name, EntryType::Password);
    entry.username = Some("user@example.com".to_string());
    entry.password = Some(SensitiveString::new(password));
    entry
}

/// Fetch one entry over the socket and deserialize it back into a `VaultEntry`
/// so a test can mutate it and send it straight to `EditEntry` — exactly what a
/// real GUI edit-form round-trip does.
async fn fetch_entry(h: &DaemonHarness, stream: &mut UnixStream, id: Uuid) -> VaultEntry {
    let v = expect_result(h.rpc(stream, Method::GetEntry { id }).await);
    serde_json::from_value(v).expect("deserialize VaultEntry")
}

async fn status_count(h: &DaemonHarness, stream: &mut UnixStream) -> u64 {
    let v = expect_result(h.rpc(stream, Method::Status).await);
    v["entry_count"].as_u64().expect("entry_count")
}

#[tokio::test]
async fn add_entry_shows_in_list_and_bumps_count() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    unlock(&h, &mut s).await;

    let before = status_count(&h, &mut s).await;

    let entry = new_password_entry("GitLab", "s3cr3t-token");
    let id = entry.id;
    let res = expect_result(h.rpc(&mut s, Method::AddEntry { entry }).await);
    assert_eq!(res["id"], serde_json::json!(id));

    let list = expect_result(h.rpc(&mut s, Method::ListSummary).await);
    let names: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"GitLab"), "new entry missing from list");

    assert_eq!(status_count(&h, &mut s).await, before + 1);
    h.shutdown().await;
}

#[tokio::test]
async fn add_entry_then_get_returns_fields() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    unlock(&h, &mut s).await;

    let entry = new_password_entry("GitLab", "s3cr3t-token");
    let id = entry.id;
    expect_result(h.rpc(&mut s, Method::AddEntry { entry }).await);

    let got = expect_result(h.rpc(&mut s, Method::GetEntry { id }).await);
    assert_eq!(got["name"], "GitLab");
    assert_eq!(got["username"], "user@example.com");
    assert_eq!(got["password"], "s3cr3t-token");
    h.shutdown().await;
}

#[tokio::test]
async fn edit_entry_changing_password_archives_old_into_history() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    unlock(&h, &mut s).await;

    let id = h.sample_entry_id;
    let mut entry = fetch_entry(&h, &mut s, id).await;
    assert!(
        entry.password_history.is_empty(),
        "precondition: no history yet"
    );
    entry.password = Some(SensitiveString::new("new-rotated-password"));
    let res = expect_result(h.rpc(&mut s, Method::EditEntry { entry }).await);
    assert_eq!(res["id"], serde_json::json!(id));

    let after = expect_result(h.rpc(&mut s, Method::GetEntry { id }).await);
    assert_eq!(after["password"], "new-rotated-password");
    // Key invariant: the server (not the client) stamped the change time and
    // archived the OLD password into history.
    assert!(
        after["password_changed_at"].is_string(),
        "password_changed_at should be set"
    );
    let history = after["password_history"].as_array().expect("history array");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0]["password"], FIXTURE_GITHUB_PASSWORD);
    h.shutdown().await;
}

#[tokio::test]
async fn edit_entry_changing_only_name_leaves_history_untouched() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    unlock(&h, &mut s).await;

    let id = h.sample_entry_id;
    let mut entry = fetch_entry(&h, &mut s, id).await;
    entry.name = "GitHub (renamed)".to_string();
    expect_result(h.rpc(&mut s, Method::EditEntry { entry }).await);

    let after = expect_result(h.rpc(&mut s, Method::GetEntry { id }).await);
    assert_eq!(after["name"], "GitHub (renamed)");
    // Password unchanged → no history entry, no password_changed_at stamp.
    assert!(after["password_history"].as_array().unwrap().is_empty());
    assert!(after["password_changed_at"].is_null());
    h.shutdown().await;
}

#[tokio::test]
async fn delete_entry_removes_it_and_drops_count() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    unlock(&h, &mut s).await;

    let before = status_count(&h, &mut s).await;
    let id = h.sample_entry_id;
    let res = expect_result(h.rpc(&mut s, Method::DeleteEntry { id }).await);
    assert_eq!(res["deleted"], true);

    let code = expect_error(h.rpc(&mut s, Method::GetEntry { id }).await);
    assert_eq!(code, ErrorCode::NotFound);
    assert_eq!(status_count(&h, &mut s).await, before - 1);
    h.shutdown().await;
}

#[tokio::test]
async fn write_methods_when_locked_error_with_vault_locked() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    // Deliberately NOT unlocked.

    let add = new_password_entry("Locked", "p");
    assert_eq!(
        expect_error(h.rpc(&mut s, Method::AddEntry { entry: add }).await),
        ErrorCode::VaultLocked
    );

    let edit = new_password_entry("Locked", "p");
    assert_eq!(
        expect_error(h.rpc(&mut s, Method::EditEntry { entry: edit }).await),
        ErrorCode::VaultLocked
    );

    assert_eq!(
        expect_error(
            h.rpc(&mut s, Method::DeleteEntry { id: Uuid::new_v4() })
                .await
        ),
        ErrorCode::VaultLocked
    );
    h.shutdown().await;
}

#[tokio::test]
async fn edit_and_delete_unknown_id_error_with_not_found() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    unlock(&h, &mut s).await;

    // A well-formed entry with an id that isn't in the vault.
    let ghost = new_password_entry("Ghost", "p");
    assert_eq!(
        expect_error(h.rpc(&mut s, Method::EditEntry { entry: ghost }).await),
        ErrorCode::NotFound
    );

    assert_eq!(
        expect_error(
            h.rpc(&mut s, Method::DeleteEntry { id: Uuid::new_v4() })
                .await
        ),
        ErrorCode::NotFound
    );
    h.shutdown().await;
}

#[tokio::test]
async fn add_entry_with_invalid_totp_secret_errors_with_bad_request() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    unlock(&h, &mut s).await;

    let mut entry = VaultEntry::new("Bad TOTP", EntryType::Totp);
    entry.totp_secret = Some(SensitiveString::new("not@a@valid@secret"));
    let code = expect_error(h.rpc(&mut s, Method::AddEntry { entry }).await);
    assert_eq!(code, ErrorCode::BadRequest);
    h.shutdown().await;
}

#[tokio::test]
async fn add_entry_with_empty_name_errors_with_bad_request() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    unlock(&h, &mut s).await;

    let entry = new_password_entry("   ", "p");
    let code = expect_error(h.rpc(&mut s, Method::AddEntry { entry }).await);
    assert_eq!(code, ErrorCode::BadRequest);
    h.shutdown().await;
}

#[tokio::test]
async fn ping_advertises_write_capability() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    let v = expect_result(h.rpc(&mut s, Method::Ping).await);
    let caps = v["capabilities"].as_array().expect("capabilities array");
    assert!(
        caps.iter().any(|c| c == "write"),
        "daemon should advertise the write capability"
    );
    h.shutdown().await;
}

/// Cross-path invariant: an `EditEntry` over the socket must leave the vault in
/// exactly the state the local CLI edit path would — same archived history and
/// same timestamp handling. Open the SAME vault directly with `VaultStorage`
/// (safe because the daemon holds no sled handle between operations) and assert
/// the on-disk entry matches.
#[tokio::test]
async fn edit_over_socket_matches_cli_write_path_on_disk() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    unlock(&h, &mut s).await;

    let id = h.sample_entry_id;
    let entry = fetch_entry(&h, &mut s, id).await;
    let created_at_before = entry.created_at;

    let mut edited = entry;
    edited.password = Some(SensitiveString::new("rotated-via-socket"));
    expect_result(h.rpc(&mut s, Method::EditEntry { entry: edited }).await);

    // Open the vault directly — the daemon does open-storage-per-op, so no
    // sled lock is held once the RPC above has returned.
    let key = MasterKey::from_bytes(TEST_KEY_BYTES);
    let mut storage = VaultStorage::open(&h.vault_path).expect("open vault directly");
    storage.unlock(&key).expect("unlock directly");
    let on_disk = storage.get_entry(&id).expect("get").expect("exists");

    // New password persisted.
    assert_eq!(
        on_disk.password.as_ref().unwrap().expose(),
        "rotated-via-socket"
    );
    // Old password archived exactly once (CLI edit-path behaviour).
    assert_eq!(on_disk.password_history.len(), 1);
    assert_eq!(
        on_disk.password_history[0].password.expose(),
        FIXTURE_GITHUB_PASSWORD
    );
    // Timestamps: password_changed_at stamped, created_at preserved,
    // updated_at advanced.
    assert!(on_disk.password_changed_at.is_some());
    assert_eq!(on_disk.created_at, created_at_before);
    assert!(on_disk.updated_at >= on_disk.created_at);

    drop(storage);
    h.shutdown().await;
}

/// Negative test for the authz-integrity fix: a malicious client sends a whole
/// `VaultEntry` over `EditEntry` with `password_history` cleared and
/// `created_at` / `password_changed_at` forged to bogus values. The daemon must
/// IGNORE all three client-supplied server-managed fields and keep its own:
/// `created_at` preserved from disk, the OLD password archived into history
/// despite the client clearing it, and `password_changed_at` stamped by the
/// server (not the forgery). Verified by reopening the vault directly on disk.
#[tokio::test]
async fn edit_cannot_forge_server_managed_fields() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    unlock(&h, &mut s).await;

    let id = h.sample_entry_id;
    let mut edited = fetch_entry(&h, &mut s, id).await;
    let created_at_original = edited.created_at;

    // A distinct, bogus timestamp lifted from a different entry so we don't
    // need to construct one (chrono isn't a dev-dependency).
    let bogus_ts = fetch_entry(&h, &mut s, h.totp_entry_id).await.created_at;
    assert_ne!(
        bogus_ts, created_at_original,
        "need a distinct bogus timestamp for the forgery"
    );

    // Change the password (so archival must fire) AND forge every
    // server-managed field a client could try to tamper with.
    edited.password = Some(SensitiveString::new("rotated-despite-forgery"));
    edited.password_history.clear(); // client tries to drop its history
    edited.created_at = bogus_ts; // client forges the creation time
    edited.password_changed_at = Some(bogus_ts); // client forges the change time
    edited.password_strength = Some(PasswordStrength::VeryStrong); // forged
    expect_result(h.rpc(&mut s, Method::EditEntry { entry: edited }).await);

    // Reopen the vault directly — the daemon holds no sled handle between ops.
    let key = MasterKey::from_bytes(TEST_KEY_BYTES);
    let mut storage = VaultStorage::open(&h.vault_path).expect("open vault directly");
    storage.unlock(&key).expect("unlock directly");
    let on_disk = storage.get_entry(&id).expect("get").expect("exists");

    // New password persisted (the user-editable change DID take effect).
    assert_eq!(
        on_disk.password.as_ref().unwrap().expose(),
        "rotated-despite-forgery"
    );
    // created_at is the STORED one, not the client's forgery.
    assert_eq!(on_disk.created_at, created_at_original);
    assert_ne!(on_disk.created_at, bogus_ts);
    // History is server-authoritative: the OLD password archived exactly once,
    // even though the client sent an empty history.
    assert_eq!(on_disk.password_history.len(), 1);
    assert_eq!(
        on_disk.password_history[0].password.expose(),
        FIXTURE_GITHUB_PASSWORD
    );
    // password_changed_at is server-stamped, NOT the forged value.
    assert!(on_disk.password_changed_at.is_some());
    assert_ne!(on_disk.password_changed_at, Some(bogus_ts));
    // password_strength preserved from stored (None), not the forged VeryStrong.
    assert!(on_disk.password_strength.is_none());

    drop(storage);
    h.shutdown().await;
}

/// `AddEntry` with an id that already exists must be rejected with
/// `AlreadyExists` and must NOT overwrite the entry or bump `entry_count`.
#[tokio::test]
async fn add_entry_with_duplicate_id_errors_and_leaves_count() {
    let h = DaemonHarness::boot().await;
    let mut s = h.connect().await;
    unlock(&h, &mut s).await;

    let before = status_count(&h, &mut s).await;

    // Reuse an existing entry's id — a real `add` always has a fresh UUID.
    let mut entry = new_password_entry("Clone", "p");
    entry.id = h.sample_entry_id;
    let code = expect_error(h.rpc(&mut s, Method::AddEntry { entry }).await);
    assert_eq!(code, ErrorCode::AlreadyExists);

    // Count unchanged: no blind overwrite, no bogus increment.
    assert_eq!(status_count(&h, &mut s).await, before);

    // And the original entry is untouched.
    let got = expect_result(
        h.rpc(
            &mut s,
            Method::GetEntry {
                id: h.sample_entry_id,
            },
        )
        .await,
    );
    assert_eq!(got["name"], "GitHub");
    h.shutdown().await;
}
