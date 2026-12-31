use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use peergent_connector::{
    CALENDAR_CALDAV_KIND, CALENDAR_HTTP_KIND, CalendarBackend, ConnectorErrorCode, Request,
    Response, WorkerConfig, link_account, list_accounts, read_catalog, revoke_account,
    run_worker_with_backend_until, sync_catalog, vault_path,
};
use peergent_core::ConnectorAction;
use peergent_llm::FreeBusySlot;

const PASS: &str = "connector vault passphrase 123";
const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn write_passphrase(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn setup() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let connectors = dir.path().join("connectors");
    std::fs::create_dir(&connectors).unwrap();
    std::fs::set_permissions(&connectors, std::fs::Permissions::from_mode(0o700)).unwrap();
    let vault = vault_path(dir.path());
    let passphrase = connectors.join("passphrase");
    write_passphrase(&passphrase, &format!("{PASS}\n"));
    (dir, vault, passphrase)
}

#[test]
fn vault_link_list_catalog_tamper_sync_revoke() {
    let (_dir, vault, _passphrase) = setup();
    assert!(read_catalog(&vault).unwrap().is_empty());
    let meta = link_account(
        &vault,
        PASS,
        CALENDAR_HTTP_KIND,
        " Work calendar ",
        "https://Calendar.Example.com/freebusy",
        "secret-token-ABC_123",
        100,
    )
    .unwrap();
    assert_eq!(meta.label, "Work calendar");
    assert_eq!(meta.endpoint_host, "calendar.example.com");
    assert_eq!(meta.scopes, vec!["calendar.freebusy.read".to_string()]);
    let listed = list_accounts(&vault, PASS).unwrap();
    assert_eq!(listed, vec![meta.clone()]);
    assert_eq!(read_catalog(&vault).unwrap(), vec![meta.clone()]);
    // Wrong passphrase -> VaultLocked; malformed/tampered ciphertext -> locked/corrupt closed.
    assert!(matches!(
        list_accounts(&vault, "wrong passphrase 123"),
        Err(err) if err.code() == ConnectorErrorCode::VaultLocked
    ));

    // Tamper vault bytes (fresh write after touching) => catalog stale closed.
    let bytes = std::fs::read(&vault).unwrap();
    let mut tampered = bytes.clone();
    let last = tampered.len() - 3;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    std::fs::write(&vault, &tampered).unwrap();
    std::fs::set_permissions(&vault, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        read_catalog(&vault),
        Err(err) if err.code() == ConnectorErrorCode::CatalogStale
    ));
    assert!(matches!(
        list_accounts(&vault, PASS),
        Err(err) if matches!(err.code(), ConnectorErrorCode::VaultLocked | ConnectorErrorCode::VaultCorrupt)
    ));
    // Restore original bytes and force stale catalog by rewriting vault via sync.
    std::fs::write(&vault, &bytes).unwrap();
    std::fs::set_permissions(&vault, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(read_catalog(&vault).unwrap(), vec![meta.clone()]);
    // Remove catalog -> missing, sync rebuilds.
    std::fs::remove_file(vault.parent().unwrap().join("catalog.json")).unwrap();
    assert!(matches!(
        read_catalog(&vault),
        Err(err) if err.code() == ConnectorErrorCode::CatalogMissing
    ));
    assert_eq!(sync_catalog(&vault, PASS).unwrap(), vec![meta.clone()]);
    // Revoke removes secret first/idempotent.
    assert!(revoke_account(&vault, PASS, &meta.account_handle).unwrap());
    assert!(!revoke_account(&vault, PASS, &meta.account_handle).unwrap());
    assert!(list_accounts(&vault, PASS).unwrap().is_empty());
    assert!(read_catalog(&vault).unwrap().is_empty());
    // Bad endpoint/secret/label rejected.
    assert!(
        link_account(
            &vault,
            PASS,
            CALENDAR_HTTP_KIND,
            "x",
            "http://example.com/x",
            "tok",
            1
        )
        .is_err()
    );
    assert!(
        link_account(
            &vault,
            PASS,
            CALENDAR_HTTP_KIND,
            "x",
            "https://example.com/x",
            "bad token",
            1
        )
        .is_err()
    );
}

#[test]
fn vault_links_lists_syncs_and_revokes_mixed_caldav_and_http_accounts() {
    let (_dir, vault, _passphrase) = setup();
    let http = link_account(
        &vault,
        PASS,
        CALENDAR_HTTP_KIND,
        "HTTP calendar",
        "https://calendar.example.com/freebusy",
        "http-secret-token-123",
        10,
    )
    .unwrap();
    let caldav_secret = "caldav-user-canary-7f3a:caldav-pass-canary-9b2c";
    let caldav = link_account(
        &vault,
        PASS,
        CALENDAR_CALDAV_KIND,
        "Work CalDAV",
        "https://dav.example.com/calendars/work/",
        caldav_secret,
        20,
    )
    .unwrap();
    assert_eq!(caldav.kind, CALENDAR_CALDAV_KIND);
    assert_eq!(caldav.endpoint_host, "dav.example.com");
    assert_eq!(caldav.label, "Work CalDAV");
    let rendered_meta = format!("{caldav:?} {}", serde_json::to_string(&caldav).unwrap());
    assert!(!rendered_meta.contains("caldav-user-canary-7f3a"));
    assert!(!rendered_meta.contains("caldav-pass-canary-9b2c"));

    assert_eq!(
        list_accounts(&vault, PASS).unwrap(),
        vec![http.clone(), caldav.clone()]
    );
    assert_eq!(
        read_catalog(&vault).unwrap(),
        vec![http.clone(), caldav.clone()]
    );
    assert_eq!(
        sync_catalog(&vault, PASS).unwrap(),
        vec![http.clone(), caldav.clone()]
    );

    // Malformed CalDAV credentials and unknown kinds fail closed without mutating the vault.
    let bad = link_account(
        &vault,
        PASS,
        CALENDAR_CALDAV_KIND,
        "Bad",
        "https://dav.example.com/calendars/work/",
        "canary-only-no-colon-91bc",
        30,
    )
    .unwrap_err();
    assert_eq!(bad.code(), ConnectorErrorCode::Internal);
    let rendered = format!("{bad} {bad:?}");
    assert!(!rendered.contains("canary-only-no-colon-91bc"));
    let unknown = link_account(
        &vault,
        PASS,
        "caldav",
        "Unknown",
        "https://dav.example.com/calendars/work/",
        "alice:app-pass",
        31,
    )
    .unwrap_err();
    assert_eq!(unknown.code(), ConnectorErrorCode::InvalidAction);
    assert_eq!(
        list_accounts(&vault, PASS).unwrap(),
        vec![http.clone(), caldav.clone()]
    );

    assert!(revoke_account(&vault, PASS, &caldav.account_handle).unwrap());
    assert_eq!(list_accounts(&vault, PASS).unwrap(), vec![http.clone()]);
    assert_eq!(read_catalog(&vault).unwrap(), vec![http.clone()]);
    assert!(revoke_account(&vault, PASS, &http.account_handle).unwrap());
    assert!(list_accounts(&vault, PASS).unwrap().is_empty());
    assert!(read_catalog(&vault).unwrap().is_empty());
}

#[derive(Debug)]
struct FakeBackend;

impl CalendarBackend for FakeBackend {
    fn query_freebusy(
        &self,
        account: &peergent_connector::vault::VaultAccount,
        action: &ConnectorAction,
    ) -> Result<Vec<FreeBusySlot>, peergent_connector::ConnectorError> {
        assert!(account.secret.starts_with("secret-token-"));
        let ConnectorAction::CalendarFreebusyRead { start_ms, end_ms } = action else {
            return Err(ConnectorErrorCode::ActionNotAllowed.into());
        };
        Ok(vec![FreeBusySlot {
            start_ms: *start_ms,
            end_ms: (*start_ms + *end_ms) / 2,
            busy: true,
        }])
    }
}

fn send(socket: &Path, request: &Request) -> Response {
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    peergent_connector::protocol::write_frame(&mut stream, &request.to_value()).unwrap();
    let value = peergent_connector::protocol::read_frame(&mut stream).unwrap();
    Response::from_value(value).unwrap()
}

#[test]
fn worker_plan_execute_auth_replay_and_refusals() {
    let (_dir, vault, passphrase_file) = setup();
    let meta = link_account(
        &vault,
        PASS,
        CALENDAR_HTTP_KIND,
        "Work",
        "https://calendar.example.com/freebusy",
        "secret-token-XYZ",
        10,
    )
    .unwrap();
    let run_dir = vault.parent().unwrap().join("r-test-1");
    std::fs::create_dir(&run_dir).unwrap();
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let token_file = run_dir.join("t");
    std::fs::write(&token_file, TOKEN).unwrap();
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let socket = run_dir.join("s");
    let stop = Arc::new(AtomicBool::new(false));
    let config = WorkerConfig {
        vault_path: vault.clone(),
        passphrase_file,
        socket_path: socket.clone(),
        token_file: token_file.clone(),
        run_dir: run_dir.clone(),
    };
    let stop_thread = stop.clone();
    let handle = std::thread::spawn(move || {
        run_worker_with_backend_until(config, Arc::new(FakeBackend), stop_thread)
    });
    // Worker startup unlocks the Argon2id vault before binding the socket; under a
    // loaded CI runner that can take well over 2s. Wait up to 60s and fail clearly
    // instead of racing into a connect() ENOENT.
    let mut ready = false;
    for _ in 0..6000 {
        if socket.exists() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(ready, "worker socket did not become ready within 60s");
    assert!(!token_file.exists(), "worker unlinks token after read");

    // Wrong token rejected; ping works.
    let bad = send(
        &socket,
        &Request::Ping {
            token: "0".repeat(64),
        },
    );
    assert_eq!(
        bad,
        Response::Error {
            code: ConnectorErrorCode::WorkerAuthFailed
        }
    );
    let pong = send(
        &socket,
        &Request::Ping {
            token: TOKEN.to_string(),
        },
    );
    assert_eq!(
        pong,
        Response::Pong {
            version: 1,
            accounts: 1
        }
    );

    // Accepted worker sockets must stay blocking: a client that connects and
    // delays its first write (across the worker accept poll interval) must not
    // hit an immediate WouldBlock timeout or BrokenPipe.
    for _ in 0..3 {
        let mut delayed = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        delayed
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        peergent_connector::protocol::write_frame(
            &mut delayed,
            &Request::Ping {
                token: TOKEN.to_string(),
            }
            .to_value(),
        )
        .unwrap();
        let value = peergent_connector::protocol::read_frame(&mut delayed).unwrap();
        assert_eq!(
            Response::from_value(value).unwrap(),
            Response::Pong {
                version: 1,
                accounts: 1
            }
        );
    }

    // Write/unknown actions refused at plan.
    let write = send(
        &socket,
        &Request::Plan {
            token: TOKEN.to_string(),
            account_handle: meta.account_handle.clone(),
            action: ConnectorAction::CalendarEventCreate,
        },
    );
    assert_eq!(
        write,
        Response::Error {
            code: ConnectorErrorCode::ActionNotAllowed
        }
    );
    let unknown_account = send(
        &socket,
        &Request::Plan {
            token: TOKEN.to_string(),
            account_handle: "acct_00000000000000000000000000000000".to_string(),
            action: ConnectorAction::read(10, 20),
        },
    );
    assert_eq!(
        unknown_account,
        Response::Error {
            code: ConnectorErrorCode::AccountNotFound
        }
    );

    // Plan/execute happy path + replay denied + hash mismatch.
    let action = ConnectorAction::read(100, 200);
    let planned = send(
        &socket,
        &Request::Plan {
            token: TOKEN.to_string(),
            account_handle: meta.account_handle.clone(),
            action: action.clone(),
        },
    );
    let Response::Planned { action_id, .. } = planned else {
        panic!("expected planned, got {planned:?}");
    };
    let mismatch = send(
        &socket,
        &Request::Execute {
            token: TOKEN.to_string(),
            account_handle: meta.account_handle.clone(),
            action_id: action_id.clone(),
            planned_hash: "sha256:".to_string() + &"0".repeat(64),
        },
    );
    assert_eq!(
        mismatch,
        Response::Error {
            code: ConnectorErrorCode::ActionHashMismatch
        }
    );

    // Fresh plan for execute success and replay.
    let Response::Planned {
        action_id,
        planned_hash,
        ..
    } = send(
        &socket,
        &Request::Plan {
            token: TOKEN.to_string(),
            account_handle: meta.account_handle.clone(),
            action: action.clone(),
        },
    )
    else {
        panic!("expected planned");
    };
    let executed = send(
        &socket,
        &Request::Execute {
            token: TOKEN.to_string(),
            account_handle: meta.account_handle.clone(),
            action_id: action_id.clone(),
            planned_hash: planned_hash.clone(),
        },
    );
    let Response::Executed { slots } = executed else {
        panic!("expected executed, got {executed:?}");
    };
    assert_eq!(slots.len(), 1);
    assert_eq!(
        (slots[0].start_ms, slots[0].end_ms, slots[0].busy),
        (100, 150, true)
    );
    let replay = send(
        &socket,
        &Request::Execute {
            token: TOKEN.to_string(),
            account_handle: meta.account_handle.clone(),
            action_id,
            planned_hash,
        },
    );
    assert_eq!(
        replay,
        Response::Error {
            code: ConnectorErrorCode::ReplayDenied
        }
    );

    // Wrong action_id/hash shape is protocol closed.
    let wrong = send(
        &socket,
        &Request::Execute {
            token: TOKEN.to_string(),
            account_handle: meta.account_handle,
            action_id: "act_00000000000000000000000000000000".to_string(),
            planned_hash: "sha256:".to_string() + &"0".repeat(64),
        },
    );
    assert_eq!(
        wrong,
        Response::Error {
            code: ConnectorErrorCode::ActionNotFound
        }
    );

    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap().unwrap();
    assert!(!socket.exists());
}
