//! Test-only ACP binary that never responds, used to verify production
//! sandboxed timeout/scope cleanup.

use std::{thread, time::Duration};

fn main() {
    thread::sleep(Duration::from_secs(300));
}
