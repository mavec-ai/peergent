//! Release-mode local device-enrollment performance measurement (ignored by default).
//!
//! Run: `cargo test --release -p peergent --test perf_lifecycle -- --ignored --nocapture`

use std::time::Instant;

use peergent::{Daemon, DeviceJoinHost, DeviceJoinOptions};
use peergent_crypto::DEVICE_ENROLL_SCHEME_PREFIX;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "release-mode performance measurement"]
async fn measure_local_device_enrollment_performance() {
    let existing_dir = tempfile::tempdir().unwrap();
    let existing = Daemon::init_with_device_name(
        existing_dir.path(),
        "Alice",
        "Existing Device",
        "perf-enrollment-existing-pass",
    )
    .unwrap();
    let iterations = 3u32;
    let start = Instant::now();
    for index in 0..iterations {
        let new_dir = tempfile::tempdir().unwrap();
        let host = DeviceJoinHost::start(DeviceJoinOptions {
            data_dir: new_dir.path().to_path_buf(),
            passphrase: "perf-enrollment-new-pass".to_string(),
            device_name: format!("New Device {index}"),
            device_id: None,
            listen_addr: "127.0.0.1:0".to_string(),
            advertise: None,
            ttl_ms: 600_000,
            now_ms: peergent::util::now_ms(),
            expected_agent_id: Some(existing.agent_id().to_string()),
        })
        .await
        .unwrap();
        let code = format!("{DEVICE_ENROLL_SCHEME_PREFIX}{}", host.enrollment_code());
        let (host_result, enroll_result) = tokio::join!(
            host.wait_for_existing_device(|_| true),
            existing.enroll_device(&code, |_| true)
        );
        let host_outcome = host_result.unwrap();
        let enroll_outcome = enroll_result.unwrap();
        assert_eq!(host_outcome.device_id, enroll_outcome.new_device_id);
    }
    let elapsed = start.elapsed();
    let avg_ms = elapsed.as_secs_f64() * 1000.0 / f64::from(iterations);
    println!(
        "local device enrollment e2e (release, n={iterations}): {avg_ms:.1} ms/enrollment (including new-device keystore Encrypt + Noise/TCP + bundles + device persistence)"
    );
    assert!(avg_ms < 10_000.0, "local enrollment too slow: {avg_ms} ms");
}
