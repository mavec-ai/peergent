use crate::error::CoreError;

/// Sliding-window rate/loop guard.
///
/// Fails when at least `max_messages` timestamps fall inside
/// `[now_ms - window_ms, now_ms]`. Timestamps in the future are ignored.
pub fn check_rate(
    timestamps_ms: &[u64],
    now_ms: u64,
    window_ms: u64,
    max_messages: u32,
) -> Result<(), CoreError> {
    if window_ms == 0 {
        return Ok(());
    }
    let recent = timestamps_ms
        .iter()
        .filter(|&&ts| ts <= now_ms && now_ms - ts < window_ms)
        .count();
    if recent >= max_messages as usize {
        return Err(CoreError::RateLimited(format!(
            "{recent} messages within the last {window_ms} ms (limit {max_messages})"
        )));
    }
    Ok(())
}
