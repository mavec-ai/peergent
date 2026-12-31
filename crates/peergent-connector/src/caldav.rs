//! CalDAV free-busy request builder and strict VFREEBUSY response parser.

use base64::Engine as _;
use peergent_core::ConnectorAction;
use peergent_llm::FreeBusySlot;
use zeroize::Zeroizing;

use crate::{
    backend::CalendarBackend,
    egress::{EndpointTarget, validate_endpoint_url},
    error::{ConnectorError, ConnectorErrorCode, ConnectorResult},
    http::{
        check_identity_encoding, classify_transport_error, map_status, prepare_http,
        read_bounded_body,
    },
    vault::{CALENDAR_CALDAV_KIND, VaultAccount, split_basic_credential},
};

pub const MAX_CALDAV_RESPONSE_BYTES: usize = 262_144;

const MAX_UTC_SECONDS: u64 = 253_402_300_799;
const MAX_UTC_MS_I128: i128 = 253_402_300_799_000;
const MAX_PHYSICAL_LINES: usize = 8192;
const MAX_PHYSICAL_LINE_BYTES: usize = 1023;
const MAX_LOGICAL_LINE_BYTES: usize = 65_536;
const MAX_CONTINUATIONS_PER_LINE: usize = 2048;
const MAX_LOGICAL_LINES: usize = 4096;
const MAX_RAW_PERIODS: usize = 1024;
const MAX_COALESCED_INTERVALS: usize = 256;
const FORBIDDEN_CALENDAR_PROPERTIES: [&str; 15] = [
    "RRULE",
    "RDATE",
    "EXDATE",
    "EXRULE",
    "DURATION",
    "TRANSP",
    "STATUS",
    "CLASS",
    "SUMMARY",
    "DESCRIPTION",
    "LOCATION",
    "PRIORITY",
    "SEQUENCE",
    "RECURRENCE-ID",
    "ATTACH",
];

fn is_forbidden_calendar_property(name: &str) -> bool {
    FORBIDDEN_CALENDAR_PROPERTIES.contains(&name)
}

type ParseResult<T> = Result<T, ()>;

struct Param {
    name: String,
    values: Vec<String>,
}

struct ContentLine<'a> {
    name: String,
    params: Vec<Param>,
    value: &'a str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Header,
    InFreebusy,
    AfterFreebusy,
    Done,
}

/// Strict, bounded `text/calendar` VFREEBUSY parser (no XML parsing, no event
/// content extraction). Checks run in pinned order: body cap, window validity,
/// then syntax. All parsed periods are clipped, sorted, and coalesced; more than
/// 256 busy intervals fails closed instead of truncating.
pub fn parse_caldav_freebusy_body(
    bytes: &[u8],
    window_start_ms: u64,
    window_end_ms: u64,
) -> ConnectorResult<Vec<FreeBusySlot>> {
    if bytes.len() > MAX_CALDAV_RESPONSE_BYTES {
        return Err(ConnectorError::new(ConnectorErrorCode::ResponseTooLarge));
    }
    if window_end_ms <= window_start_ms {
        return Err(ConnectorError::new(ConnectorErrorCode::InvalidWindow));
    }
    parse_body_inner(bytes, window_start_ms, window_end_ms)
        .map_err(|_| ConnectorError::new(ConnectorErrorCode::ProviderBadResponse))
}

fn parse_body_inner(
    bytes: &[u8],
    window_start_ms: u64,
    window_end_ms: u64,
) -> ParseResult<Vec<FreeBusySlot>> {
    let logical = split_logical_lines(bytes)?;
    let lines = validate_lines(&logical)?;
    let Some(&first_line) = lines.first() else {
        return Err(());
    };
    let first = parse_content_line(first_line)?;
    if first.name != "BEGIN"
        || !first.params.is_empty()
        || !is_component_name(first.value)
        || !first.value.eq_ignore_ascii_case("VCALENDAR")
    {
        return Err(());
    }

    let mut state = State::Header;
    let mut version_seen = false;
    let mut prodid_seen = false;
    let mut calscale_seen = false;
    let mut dtstamp_seen = false;
    let mut dtstart_seen = false;
    let mut dtend_seen = false;
    let mut raw_periods = 0usize;
    let mut intervals: Vec<(i128, i128)> = Vec::new();

    for &line in &lines[1..] {
        if line.is_empty() {
            if state == State::Done {
                continue;
            }
            return Err(());
        }
        let parsed = parse_content_line(line)?;
        match state {
            State::Header => match parsed.name.as_str() {
                "BEGIN" => {
                    if !parsed.params.is_empty()
                        || !is_component_name(parsed.value)
                        || !parsed.value.eq_ignore_ascii_case("VFREEBUSY")
                        || !version_seen
                        || !prodid_seen
                    {
                        return Err(());
                    }
                    state = State::InFreebusy;
                }
                "END" => return Err(()),
                "VERSION" => {
                    if !parsed.params.is_empty() || parsed.value != "2.0" || version_seen {
                        return Err(());
                    }
                    version_seen = true;
                }
                "PRODID" => {
                    if !parsed.params.is_empty()
                        || prodid_seen
                        || parsed.value.is_empty()
                        || parsed.value.contains('\t')
                    {
                        return Err(());
                    }
                    prodid_seen = true;
                }
                "CALSCALE" => {
                    if !parsed.params.is_empty()
                        || calscale_seen
                        || !parsed.value.eq_ignore_ascii_case("GREGORIAN")
                    {
                        return Err(());
                    }
                    calscale_seen = true;
                }
                "FREEBUSY" | "DTSTAMP" | "DTSTART" | "DTEND" => return Err(()),
                _ if is_forbidden_calendar_property(&parsed.name) => return Err(()),
                _ => {}
            },
            State::InFreebusy => match parsed.name.as_str() {
                "BEGIN" => return Err(()),
                "END" => {
                    if !parsed.params.is_empty()
                        || !is_component_name(parsed.value)
                        || !parsed.value.eq_ignore_ascii_case("VFREEBUSY")
                    {
                        return Err(());
                    }
                    state = State::AfterFreebusy;
                }
                "FREEBUSY" => {
                    parse_freebusy_line(
                        &parsed,
                        window_start_ms,
                        window_end_ms,
                        &mut raw_periods,
                        &mut intervals,
                    )?;
                }
                "DTSTAMP" | "DTSTART" | "DTEND" => {
                    let seen = match parsed.name.as_str() {
                        "DTSTAMP" => &mut dtstamp_seen,
                        "DTSTART" => &mut dtstart_seen,
                        _ => &mut dtend_seen,
                    };
                    if *seen
                        || !parsed.params.is_empty()
                        || parse_utc_datetime(parsed.value).is_none()
                    {
                        return Err(());
                    }
                    *seen = true;
                }
                "VERSION" | "PRODID" | "CALSCALE" => return Err(()),
                _ if is_forbidden_calendar_property(&parsed.name) => return Err(()),
                _ => {}
            },
            State::AfterFreebusy => {
                if parsed.name != "END"
                    || !parsed.params.is_empty()
                    || !is_component_name(parsed.value)
                    || !parsed.value.eq_ignore_ascii_case("VCALENDAR")
                {
                    return Err(());
                }
                state = State::Done;
            }
            State::Done => return Err(()),
        }
    }

    if state != State::Done || !version_seen || !prodid_seen {
        return Err(());
    }
    normalize_intervals(intervals)
}

fn split_logical_lines(mut data: &[u8]) -> ParseResult<Vec<Vec<u8>>> {
    if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        data = &data[3..];
        if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return Err(());
        }
    }
    if data.starts_with(&[0xFF, 0xFE])
        || data.starts_with(&[0xFE, 0xFF])
        || data.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
    {
        return Err(());
    }

    let mut logical: Vec<Vec<u8>> = Vec::new();
    let mut current: Option<Vec<u8>> = None;
    let mut continuations = 0usize;
    let mut physical_count = 0usize;
    let mut logical_count = 0usize;
    let mut pos = 0usize;
    while pos < data.len() {
        let start = pos;
        let mut end = start;
        let mut terminator_len = 0usize;
        while end < data.len() {
            match data[end] {
                b'\r' => {
                    if data.get(end + 1) == Some(&b'\n') {
                        terminator_len = 2;
                    } else {
                        return Err(());
                    }
                    break;
                }
                b'\n' => {
                    terminator_len = 1;
                    break;
                }
                _ => end += 1,
            }
        }
        physical_count += 1;
        if physical_count > MAX_PHYSICAL_LINES {
            return Err(());
        }
        let line = &data[start..end];
        if line.len() > MAX_PHYSICAL_LINE_BYTES {
            return Err(());
        }
        if let Some(&first) = line.first()
            && (first == b' ' || first == b'\t')
        {
            let Some(cur) = current.as_mut() else {
                return Err(());
            };
            if cur.is_empty() {
                return Err(());
            }
            continuations += 1;
            if continuations > MAX_CONTINUATIONS_PER_LINE {
                return Err(());
            }
            cur.extend_from_slice(&line[1..]);
            if cur.len() > MAX_LOGICAL_LINE_BYTES {
                return Err(());
            }
        } else {
            if let Some(cur) = current.take() {
                logical_count += 1;
                if logical_count > MAX_LOGICAL_LINES {
                    return Err(());
                }
                logical.push(cur);
            }
            let cur = line.to_vec();
            if cur.len() > MAX_LOGICAL_LINE_BYTES {
                return Err(());
            }
            current = Some(cur);
            continuations = 0;
        }
        pos = end + terminator_len;
        if terminator_len == 0 {
            break;
        }
    }
    if let Some(cur) = current.take() {
        logical_count += 1;
        if logical_count > MAX_LOGICAL_LINES {
            return Err(());
        }
        logical.push(cur);
    }
    Ok(logical)
}

fn validate_lines(logical: &[Vec<u8>]) -> ParseResult<Vec<&str>> {
    let mut lines = Vec::with_capacity(logical.len());
    for line in logical {
        if line.iter().any(|&b| b == 0x7F || (b < 0x20 && b != b'\t')) {
            return Err(());
        }
        lines.push(std::str::from_utf8(line).map_err(|_| ())?);
    }
    Ok(lines)
}

fn parse_content_line(line: &str) -> ParseResult<ContentLine<'_>> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && is_name_char(bytes[i]) {
        i += 1;
    }
    if i == 0 {
        return Err(());
    }
    let name = line[..i].to_ascii_uppercase();
    let mut params = Vec::new();
    while bytes.get(i) == Some(&b';') {
        i += 1;
        let param_start = i;
        while i < bytes.len() && is_name_char(bytes[i]) {
            i += 1;
        }
        if i == param_start || bytes.get(i) != Some(&b'=') {
            return Err(());
        }
        let param_name = line[param_start..i].to_ascii_uppercase();
        i += 1;
        let mut values = Vec::new();
        loop {
            values.push(parse_param_value(line, bytes, &mut i)?);
            match bytes.get(i) {
                Some(&b',') => {
                    i += 1;
                    if i >= bytes.len() {
                        return Err(());
                    }
                }
                Some(&b';') | Some(&b':') => break,
                _ => return Err(()),
            }
        }
        params.push(Param {
            name: param_name,
            values,
        });
    }
    if bytes.get(i) != Some(&b':') {
        return Err(());
    }
    let value = &line[i + 1..];
    Ok(ContentLine {
        name,
        params,
        value,
    })
}

fn parse_param_value(line: &str, bytes: &[u8], i: &mut usize) -> ParseResult<String> {
    let Some(&first) = bytes.get(*i) else {
        return Err(());
    };
    if first == b'"' {
        *i += 1;
        let start = *i;
        while *i < bytes.len() && bytes[*i] != b'"' {
            let b = bytes[*i];
            if b == b'\t' || b < 0x20 || b == 0x7F {
                return Err(());
            }
            *i += 1;
        }
        if *i >= bytes.len() || *i == start {
            return Err(());
        }
        let value = line[start..*i].to_string();
        *i += 1;
        Ok(value)
    } else {
        let start = *i;
        while *i < bytes.len() && is_param_value_char(bytes[*i]) {
            *i += 1;
        }
        if *i == start {
            return Err(());
        }
        Ok(line[start..*i].to_string())
    }
}

fn is_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn is_param_value_char(b: u8) -> bool {
    (0x21..=0x7E).contains(&b) && !matches!(b, b';' | b':' | b',' | b'"' | b'=')
}

fn is_component_name(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(is_name_char)
}

fn is_fbtype_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn parse_freebusy_line(
    parsed: &ContentLine<'_>,
    window_start_ms: u64,
    window_end_ms: u64,
    raw_periods: &mut usize,
    intervals: &mut Vec<(i128, i128)>,
) -> ParseResult<()> {
    let mut fbtype: Option<String> = None;
    let mut value_seen = false;
    for param in &parsed.params {
        match param.name.as_str() {
            "FBTYPE" => {
                if fbtype.is_some() || param.values.len() != 1 {
                    return Err(());
                }
                let value = &param.values[0];
                if value.is_empty() || !value.bytes().all(is_fbtype_char) {
                    return Err(());
                }
                fbtype = Some(value.to_ascii_uppercase());
            }
            "VALUE" => {
                if value_seen
                    || param.values.len() != 1
                    || !param.values[0].eq_ignore_ascii_case("PERIOD")
                {
                    return Err(());
                }
                value_seen = true;
            }
            "TZID" => return Err(()),
            _ => {}
        }
    }
    let is_free = fbtype.as_deref() == Some("FREE");
    let value = parsed.value;
    if value.is_empty() || value.bytes().any(|b| b == b' ' || b == b'\t' || b == b'\\') {
        return Err(());
    }
    for period in value.split(',') {
        if period.is_empty() {
            return Err(());
        }
        *raw_periods += 1;
        if *raw_periods > MAX_RAW_PERIODS {
            return Err(());
        }
        let (start_ms, end_ms) = parse_period(period)?;
        if !is_free {
            let start = i128::from(start_ms).max(i128::from(window_start_ms));
            let end = i128::from(end_ms).min(i128::from(window_end_ms));
            if start < end {
                intervals.push((start, end));
            }
        }
    }
    Ok(())
}

fn parse_period(token: &str) -> ParseResult<(i64, i64)> {
    let mut parts = token.split('/');
    let start = parts.next().ok_or(())?;
    let end_or_duration = parts.next().ok_or(())?;
    if parts.next().is_some() || start.is_empty() || end_or_duration.is_empty() {
        return Err(());
    }
    let start_secs = parse_utc_datetime(start).ok_or(())?;
    let start_ms = start_secs.checked_mul(1000).ok_or(())?;
    let end_ms = if end_or_duration.starts_with('P') || end_or_duration.starts_with('+') {
        let duration_secs = parse_duration_secs(end_or_duration).ok_or(())?;
        let duration_ms = duration_secs.checked_mul(1000).ok_or(())?;
        let end_ms = start_ms.checked_add(duration_ms).ok_or(())?;
        if end_ms <= start_ms || i128::from(end_ms) > MAX_UTC_MS_I128 {
            return Err(());
        }
        end_ms
    } else {
        let end_secs = parse_utc_datetime(end_or_duration).ok_or(())?;
        let end_ms = end_secs.checked_mul(1000).ok_or(())?;
        if end_ms <= start_ms {
            return Err(());
        }
        end_ms
    };
    Ok((start_ms, end_ms))
}

fn parse_digits(bytes: &[u8], i: &mut usize) -> Option<u64> {
    let start = *i;
    let mut value = 0u64;
    while *i < bytes.len() && bytes[*i].is_ascii_digit() {
        if *i - start >= 12 {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(u64::from(bytes[*i] - b'0'))?;
        *i += 1;
    }
    (*i != start).then_some(value)
}

fn parse_digits_slice(bytes: &[u8]) -> Option<u64> {
    let mut i = 0usize;
    let value = parse_digits(bytes, &mut i)?;
    (i == bytes.len()).then_some(value)
}

fn parse_duration_secs(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    if bytes.first() == Some(&b'+') {
        i = 1;
    }
    if bytes.get(i) != Some(&b'P') {
        return None;
    }
    i += 1;
    if i >= bytes.len() {
        return None;
    }

    let rest = &bytes[i..];
    if rest.len() >= 2 && rest[rest.len() - 1] == b'W' {
        let weeks = parse_digits_slice(&rest[..rest.len() - 1])?;
        let total = weeks.checked_mul(7)?.checked_mul(86_400)?;
        if total == 0 {
            return None;
        }
        return i64::try_from(total).ok();
    }

    let mut total = 0u64;
    let mut has_days = false;
    if bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
        let days = parse_digits(bytes, &mut i)?;
        if bytes.get(i) != Some(&b'D') {
            return None;
        }
        i += 1;
        total = days.checked_mul(86_400)?;
        has_days = true;
    }
    if bytes.get(i) == Some(&b'T') {
        i += 1;
        if i >= bytes.len() || !bytes[i].is_ascii_digit() {
            return None;
        }
        let first = parse_digits(bytes, &mut i)?;
        let time_secs = match bytes.get(i) {
            Some(&b'H') => {
                i += 1;
                let mut secs = first.checked_mul(3600)?;
                if i < bytes.len() && bytes[i].is_ascii_digit() {
                    let minutes = parse_digits(bytes, &mut i)?;
                    if bytes.get(i) != Some(&b'M') {
                        return None;
                    }
                    i += 1;
                    secs = secs.checked_add(minutes.checked_mul(60)?)?;
                    if i < bytes.len() && bytes[i].is_ascii_digit() {
                        let seconds = parse_digits(bytes, &mut i)?;
                        if bytes.get(i) != Some(&b'S') {
                            return None;
                        }
                        i += 1;
                        secs = secs.checked_add(seconds)?;
                    }
                }
                secs
            }
            Some(&b'M') => {
                i += 1;
                let mut secs = first.checked_mul(60)?;
                if i < bytes.len() && bytes[i].is_ascii_digit() {
                    let seconds = parse_digits(bytes, &mut i)?;
                    if bytes.get(i) != Some(&b'S') {
                        return None;
                    }
                    i += 1;
                    secs = secs.checked_add(seconds)?;
                }
                secs
            }
            Some(&b'S') => {
                i += 1;
                first
            }
            _ => return None,
        };
        if i != bytes.len() {
            return None;
        }
        total = total.checked_add(time_secs)?;
    } else if has_days {
        if i != bytes.len() {
            return None;
        }
    } else {
        return None;
    }
    if total == 0 {
        return None;
    }
    i64::try_from(total).ok()
}

fn parse_utc_datetime(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    if bytes.len() != 16 || bytes[8] != b'T' || bytes[15] != b'Z' {
        return None;
    }
    let year = i64::from(parse_fixed_digits(bytes, 0, 4)?);
    let month = parse_fixed_digits(bytes, 4, 2)?;
    let day = parse_fixed_digits(bytes, 6, 2)?;
    let hour = parse_fixed_digits(bytes, 9, 2)?;
    let minute = parse_fixed_digits(bytes, 11, 2)?;
    let second = parse_fixed_digits(bytes, 13, 2)?;
    if !(1..=9999).contains(&year)
        || !valid_date(year, month, day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?;
    Some(secs)
}

fn parse_fixed_digits(bytes: &[u8], start: usize, len: usize) -> Option<u32> {
    let slice = bytes.get(start..start + len)?;
    let mut value = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(value)
}

fn valid_date(year: i64, month: u32, day: u32) -> bool {
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    i64::from(day) <= days_in_month(year, month)
}

fn days_in_month(year: i64, month: u32) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn normalize_intervals(intervals: Vec<(i128, i128)>) -> ParseResult<Vec<FreeBusySlot>> {
    let mut intervals = intervals;
    intervals.sort_by_key(|&(start, end)| (start, end));
    let mut merged: Vec<(i128, i128)> = Vec::new();
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
        if merged.len() > MAX_COALESCED_INTERVALS {
            return Err(());
        }
    }
    let mut slots = Vec::with_capacity(merged.len());
    for (start, end) in merged {
        let start_ms = u64::try_from(start).map_err(|_| ())?;
        let end_ms = u64::try_from(end).map_err(|_| ())?;
        slots.push(FreeBusySlot {
            start_ms,
            end_ms,
            busy: true,
        });
    }
    Ok(slots)
}

/// Build a bounded RFC 4791 §7.10 `CALDAV:free-busy-query` REPORT body. Start
/// seconds are rounded down and end seconds up so the request covers the whole
/// millisecond window; only validated digits are interpolated into the template.
pub fn build_caldav_freebusy_query(start_ms: u64, end_ms: u64) -> ConnectorResult<String> {
    if start_ms >= end_ms {
        return Err(ConnectorError::new(ConnectorErrorCode::InvalidWindow));
    }
    let start = format_utc_datetime(start_ms, false).ok_or_else(invalid_window)?;
    let end = format_utc_datetime(end_ms, true).ok_or_else(invalid_window)?;
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"{start}\" end=\"{end}\"/></C:free-busy-query>"
    ))
}

fn invalid_window() -> ConnectorError {
    ConnectorError::new(ConnectorErrorCode::InvalidWindow)
}

fn format_utc_datetime(ms: u64, round_up: bool) -> Option<String> {
    let secs = if round_up {
        ms.div_ceil(1000)
    } else {
        ms / 1000
    };
    if secs > MAX_UTC_SECONDS {
        return None;
    }
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    Some(format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    ))
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn bad_response() -> ConnectorError {
    ConnectorError::new(ConnectorErrorCode::ProviderBadResponse)
}

/// CalDAV-only strict MIME Content-Type validation. Missing charset defaults
/// to UTF-8; optional `utf-8`/`us-ascii` (token or quoted) and syntactically
/// valid unknown parameters are accepted. Malformed/duplicate parameters and
/// other charsets fail closed.
pub(crate) fn validate_caldav_content_type(header: Option<&str>) -> ConnectorResult<()> {
    let Some(header) = header else {
        return Err(bad_response());
    };
    let (media, rest) = match header.split_once(';') {
        Some((media, rest)) => (media, Some(rest)),
        None => (header, None),
    };
    if !media
        .trim_matches(|c| c == ' ' || c == '\t')
        .eq_ignore_ascii_case("text/calendar")
    {
        return Err(bad_response());
    }
    let Some(rest) = rest else {
        return Ok(());
    };
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut charset_seen = false;
    loop {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(bad_response());
        }
        let name_start = i;
        while i < bytes.len() && is_mime_tchar(bytes[i]) {
            i += 1;
        }
        if i == name_start || bytes.get(i) != Some(&b'=') {
            return Err(bad_response());
        }
        let name = &rest[name_start..i];
        i += 1;
        let value;
        if bytes.get(i) == Some(&b'"') {
            i += 1;
            let value_start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                let b = bytes[i];
                if b < 0x20 || b == 0x7F {
                    return Err(bad_response());
                }
                i += 1;
            }
            if i >= bytes.len() || i == value_start {
                return Err(bad_response());
            }
            value = &rest[value_start..i];
            i += 1;
        } else {
            let value_start = i;
            while i < bytes.len() && is_mime_value_char(bytes[i]) {
                i += 1;
            }
            if i == value_start {
                return Err(bad_response());
            }
            value = &rest[value_start..i];
        }
        if name.eq_ignore_ascii_case("charset") {
            if charset_seen
                || (!value.eq_ignore_ascii_case("utf-8") && !value.eq_ignore_ascii_case("us-ascii"))
            {
                return Err(bad_response());
            }
            charset_seen = true;
        }
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i == bytes.len() {
            break;
        }
        if bytes[i] != b';' {
            return Err(bad_response());
        }
        i += 1;
        if i >= bytes.len() {
            return Err(bad_response());
        }
    }
    Ok(())
}

fn is_mime_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_mime_value_char(b: u8) -> bool {
    (0x21..=0x7E).contains(&b) && !matches!(b, b';' | b':' | b',' | b'"' | b'=')
}

/// Worker-internal CalDAV free-busy backend. Credentials and target come only
/// from the unlocked vault; response content is never logged or surfaced.
#[derive(Debug, Default)]
pub struct CalDavCalendarBackend;

impl CalDavCalendarBackend {
    /// Test-only loopback seam mirroring `HttpCalendarBackend::execute`.
    #[cfg(test)]
    pub(crate) fn execute(
        &self,
        target: &EndpointTarget,
        secret: &str,
        action: &ConnectorAction,
    ) -> ConnectorResult<Vec<FreeBusySlot>> {
        let ConnectorAction::CalendarFreebusyRead { start_ms, end_ms } = action else {
            return Err(ConnectorError::new(ConnectorErrorCode::ActionNotAllowed));
        };
        action
            .validate()
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::InvalidAction))?;
        let (username, password) = split_basic_credential(secret)?;
        let body = build_caldav_freebusy_query(*start_ms, *end_ms)?;
        self.execute_prepared(target, username, password, &body, *start_ms, *end_ms)
    }

    fn execute_prepared(
        &self,
        target: &EndpointTarget,
        username: &str,
        password: &str,
        body: &str,
        start_ms: u64,
        end_ms: u64,
    ) -> ConnectorResult<Vec<FreeBusySlot>> {
        let prepared = prepare_http(target)?;
        let raw = Zeroizing::new(format!("{username}:{password}"));
        let mut authorization = Zeroizing::new(String::from("Basic "));
        base64::engine::general_purpose::STANDARD.encode_string(raw.as_bytes(), &mut authorization);
        let response = match prepared
            .agent
            .request("REPORT", &target.canonical_url)
            .set("Depth", "1")
            .set("Content-Type", "application/xml; charset=utf-8")
            .set("Accept", "text/calendar")
            .set("User-Agent", "peergent-connector/1")
            .set("Authorization", authorization.as_str())
            .send_bytes(body.as_bytes())
        {
            Ok(response) => response,
            Err(ureq::Error::Status(status, _)) => return Err(map_status(status)),
            Err(ureq::Error::Transport(transport)) => {
                return Err(classify_transport_error(&prepared, transport));
            }
        };
        let status = response.status();
        if status != 200 {
            return Err(map_status(status));
        }
        validate_caldav_content_type(response.header("content-type"))?;
        check_identity_encoding(&response)?;
        let bytes = read_bounded_body(response, MAX_CALDAV_RESPONSE_BYTES)?;
        parse_caldav_freebusy_body(&bytes, start_ms, end_ms)
    }
}

impl CalendarBackend for CalDavCalendarBackend {
    fn query_freebusy(
        &self,
        account: &VaultAccount,
        action: &ConnectorAction,
    ) -> ConnectorResult<Vec<FreeBusySlot>> {
        if account.kind != CALENDAR_CALDAV_KIND {
            return Err(ConnectorError::new(ConnectorErrorCode::ActionUnavailable));
        }
        let ConnectorAction::CalendarFreebusyRead { start_ms, end_ms } = action else {
            return Err(ConnectorError::new(ConnectorErrorCode::ActionNotAllowed));
        };
        let (username, password) = split_basic_credential(&account.secret)?;
        action
            .validate()
            .map_err(|_| ConnectorError::new(ConnectorErrorCode::InvalidAction))?;
        let target = validate_endpoint_url(&account.endpoint_url)?;
        let body = build_caldav_freebusy_query(*start_ms, *end_ms)?;
        self.execute_prepared(&target, username, password, &body, *start_ms, *end_ms)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read as _, Write as _},
        net::TcpListener,
        process::Command,
        thread,
        time::Duration,
    };

    use peergent_core::ConnectorAction;

    use super::*;
    use crate::{
        backend::{BackendChoice, CalendarBackend, CalendarBackendRouter, HttpCalendarBackend},
        egress::test_loopback_target,
        vault::{CALENDAR_CALDAV_KIND, CALENDAR_HTTP_KIND, VaultAccount},
        worker,
    };

    const QUERY_OPEN: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start=""#;
    const QUERY_MID: &str = r#"" end=""#;
    const QUERY_CLOSE: &str = r#""/></C:free-busy-query>"#;

    fn expected_query(start: &str, end: &str) -> String {
        format!("{QUERY_OPEN}{start}{QUERY_MID}{end}{QUERY_CLOSE}")
    }

    fn built(start_ms: u64, end_ms: u64) -> String {
        build_caldav_freebusy_query(start_ms, end_ms).unwrap()
    }

    #[test]
    fn builder_emits_exact_bounded_xml_with_outward_rounding() {
        let query = built(0, 1000);
        assert_eq!(
            query,
            expected_query("19700101T000000Z", "19700101T000001Z")
        );
        assert_eq!(
            query,
            expected_query("19700101T000000Z", "19700101T000001Z")
        );
        assert!(query.len() <= 512);
        assert!(query.starts_with(r#"<?xml version="1.0" encoding="utf-8"?>"#));
        assert!(query.contains(r#"xmlns:C="urn:ietf:params:xml:ns:caldav""#));
        assert!(
            query.contains(r#"<C:time-range start="19700101T000000Z" end="19700101T000001Z"/>"#)
        );

        // Floor start and ceil end outward; 1ms/999ms/1001ms cases.
        assert_eq!(
            built(1, 2),
            expected_query("19700101T000000Z", "19700101T000001Z")
        );
        assert_eq!(
            built(1001, 2000),
            expected_query("19700101T000001Z", "19700101T000002Z")
        );
        assert_eq!(
            built(999, 1001),
            expected_query("19700101T000000Z", "19700101T000002Z")
        );
        assert_eq!(
            built(1136383200000, 1136404800000),
            expected_query("20060104T140000Z", "20060104T200000Z")
        );
        // Leap day 2024-02-29.
        assert_eq!(
            built(1_709_164_800_000, 1_709_164_801_000),
            expected_query("20240229T000000Z", "20240229T000001Z")
        );
        assert_eq!(
            built(1_709_208_000_000, 1_709_208_001_000),
            expected_query("20240229T120000Z", "20240229T120001Z")
        );
        // 31-day exact window.
        assert_eq!(
            built(0, 31 * 86_400 * 1000),
            expected_query("19700101T000000Z", "19700201T000000Z")
        );
        // Year-9999 maximum boundary.
        assert_eq!(
            built(0, 253_402_300_799_000),
            expected_query("19700101T000000Z", "99991231T235959Z")
        );
        assert_eq!(
            built(253_402_300_798_000, 253_402_300_799_000),
            expected_query("99991231T235958Z", "99991231T235959Z")
        );
        assert_eq!(
            built(253_402_300_798_500, 253_402_300_799_000),
            expected_query("99991231T235958Z", "99991231T235959Z")
        );
    }

    #[test]
    fn builder_rejects_invalid_and_out_of_range_windows() {
        for (start, end) in [
            (0, 0),
            (1000, 1000),
            (1001, 1000),
            (u64::MAX, u64::MAX),
            (u64::MAX, 0),
            (0, 253_402_300_799_001),
            (253_402_300_799_001, 253_402_300_799_002),
            (253_402_300_799_000, 253_402_300_799_001),
            (253_402_300_798_500, 253_402_300_799_001),
            (u64::MAX - 1, u64::MAX),
        ] {
            let err = build_caldav_freebusy_query(start, end).unwrap_err();
            assert_eq!(
                err.code(),
                ConnectorErrorCode::InvalidWindow,
                "{start}..{end}"
            );
        }
    }

    #[test]
    fn builder_handles_arbitrary_u64_pairs_without_panicking() {
        let values = [
            0u64,
            1,
            999,
            1000,
            1001,
            31 * 86_400 * 1000,
            253_402_300_799_000,
            253_402_300_799_001,
            i64::MAX as u64,
            u64::MAX - 1,
            u64::MAX,
        ];
        for &start in &values {
            for &end in &values {
                let result = build_caldav_freebusy_query(start, end);
                match result {
                    Ok(query) => {
                        assert!(start < end);
                        assert!(end <= 253_402_300_799_001);
                        assert!(query.len() <= 512);
                        assert!(query.starts_with("<?xml version=\"1.0\""));
                    }
                    Err(err) => assert_eq!(err.code(), ConnectorErrorCode::InvalidWindow),
                }
            }
        }
    }

    const ALL_MS: u64 = 253_402_300_799_000;

    fn wrap(inner: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Peergent Test//EN\r\nBEGIN:VFREEBUSY\r\n{inner}END:VFREEBUSY\r\nEND:VCALENDAR\r\n"
        )
    }

    fn wrap_bytes(inner: &[u8]) -> Vec<u8> {
        let mut body =
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Peergent Test//EN\r\nBEGIN:VFREEBUSY\r\n"
                .to_vec();
        body.extend_from_slice(inner);
        body.extend_from_slice(b"END:VFREEBUSY\r\nEND:VCALENDAR\r\n");
        body
    }

    fn parse(body: &str) -> ConnectorResult<Vec<FreeBusySlot>> {
        parse_window(body, 0, ALL_MS)
    }

    fn parse_window(body: &str, start_ms: u64, end_ms: u64) -> ConnectorResult<Vec<FreeBusySlot>> {
        parse_caldav_freebusy_body(body.as_bytes(), start_ms, end_ms)
    }

    fn parse_bytes(body: &[u8]) -> ConnectorResult<Vec<FreeBusySlot>> {
        parse_caldav_freebusy_body(body, 0, ALL_MS)
    }

    fn parse_bytes_window(
        body: &[u8],
        start_ms: u64,
        end_ms: u64,
    ) -> ConnectorResult<Vec<FreeBusySlot>> {
        parse_caldav_freebusy_body(body, start_ms, end_ms)
    }

    fn assert_bad(body: &str) {
        let err = parse(body).unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ProviderBadResponse);
    }

    fn assert_bad_code(body: &[u8], start_ms: u64, end_ms: u64, code: ConnectorErrorCode) {
        let err = parse_bytes_window(body, start_ms, end_ms).unwrap_err();
        assert_eq!(err.code(), code);
    }

    fn fold_ascii(line: &str, width: usize) -> String {
        assert!(line.is_ascii());
        assert!(width >= 2);
        let mut out = String::new();
        let mut rest = line;
        let mut first = true;
        while !rest.is_empty() {
            let cap = if first { width } else { width - 1 };
            let take = rest.len().min(cap);
            if !first {
                out.push(' ');
            }
            out.push_str(&rest[..take]);
            out.push_str("\r\n");
            rest = &rest[take..];
            first = false;
        }
        if line.is_empty() {
            out.push_str("\r\n");
        }
        out
    }

    fn epoch_hms(secs: u64) -> String {
        assert!(secs < 86_400);
        format!(
            "19700101T{:02}{:02}{:02}Z",
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        )
    }

    fn freebusy_line(periods: &[String]) -> String {
        let mut line = String::from("FREEBUSY:");
        line.push_str(&periods.join(","));
        fold_ascii(&line, 900)
    }

    fn repeated_periods(count: usize) -> Vec<String> {
        vec!["19700101T000000Z/PT1M".to_string(); count]
    }

    fn folded_comment_exact(total: usize) -> Option<String> {
        for logical_len in 8..=65_536usize {
            let rem = logical_len.saturating_sub(1000);
            let cont = if rem == 0 { 0 } else { rem.div_ceil(999) };
            if logical_len + 3 * cont + 2 != total {
                continue;
            }
            let line = format!("COMMENT:{}", "a".repeat(logical_len - 8));
            let bytes = line.as_bytes();
            let mut out = String::new();
            let mut i = 0;
            let mut first = true;
            while i < bytes.len() {
                let cap = if first { 1000 } else { 999 };
                let end = (i + cap).min(bytes.len());
                if !first {
                    out.push(' ');
                }
                out.push_str(std::str::from_utf8(&bytes[i..end]).unwrap());
                out.push_str("\r\n");
                i = end;
                first = false;
            }
            assert_eq!(out.len(), total);
            return Some(out);
        }
        None
    }

    fn body_with_exact_size(target: usize) -> String {
        let prefix =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Peergent Test//EN\r\nBEGIN:VFREEBUSY\r\n";
        let suffix = "END:VFREEBUSY\r\nEND:VCALENDAR\r\n";
        let mut remaining = target - prefix.len() - suffix.len();
        let mut fillers = String::new();
        while remaining > 0 {
            if let Some(line) = folded_comment_exact(remaining) {
                fillers.push_str(&line);
                break;
            }
            let take = remaining.min(60_000);
            if let Some(line) = folded_comment_exact(take)
                && line.len() <= remaining
            {
                remaining -= line.len();
                fillers.push_str(&line);
                continue;
            }
            assert!(remaining >= 10, "cannot pad remaining {remaining}");
            fillers.push_str("COMMENT:\r\n");
            remaining -= 10;
        }
        let body = format!("{prefix}{fillers}{suffix}");
        assert_eq!(body.len(), target);
        body
    }

    fn body_with_physical_lines(n: usize) -> String {
        assert!(n >= 6);
        let prefix =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Peergent Test//EN\r\nBEGIN:VFREEBUSY\r\n";
        let suffix = "END:VFREEBUSY\r\nEND:VCALENDAR\r\n";
        let mut filler = String::new();
        let mut remaining = n - 6;
        while remaining > 0 {
            let lines = remaining.min(2049);
            let cont = lines - 1;
            filler.push_str("COMMENT:");
            for _ in 0..cont {
                filler.push_str("\r\n a");
            }
            filler.push_str("\r\n");
            remaining -= lines;
        }
        format!("{prefix}{filler}{suffix}")
    }

    fn body_with_logical_lines(n: usize) -> String {
        assert!(n >= 6);
        let prefix =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Peergent Test//EN\r\nBEGIN:VFREEBUSY\r\n";
        let suffix = "END:VFREEBUSY\r\nEND:VCALENDAR\r\n";
        let filler = "COMMENT:a\r\n".repeat(n - 6);
        format!("{prefix}{filler}{suffix}")
    }

    #[test]
    fn parser_accepts_rfc_example_and_normalizes_busy_slots() {
        let response = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example Corp.//CalDAV Server//EN\r\nBEGIN:VFREEBUSY\r\nDTSTAMP:20050125T090000Z\r\nDTSTART:20060104T140000Z\r\nDTEND:20060105T220000Z\r\nFREEBUSY;FBTYPE=BUSY-TENTATIVE:20060104T150000Z/PT1H\r\nFREEBUSY:20060104T190000Z/PT1H\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
        let slots = parse_window(response, 1_136_383_200_000, 1_136_412_000_000).unwrap();
        assert_eq!(
            slots,
            vec![
                FreeBusySlot {
                    start_ms: 1_136_386_800_000,
                    end_ms: 1_136_390_400_000,
                    busy: true,
                },
                FreeBusySlot {
                    start_ms: 1_136_401_200_000,
                    end_ms: 1_136_404_800_000,
                    busy: true,
                },
            ]
        );
        assert!(parse(&wrap("")).unwrap().is_empty());
        assert!(parse(&wrap("FREEBUSY:20060104T150000Z/PT1H\r\n")).is_ok());
    }

    #[test]
    fn parser_accepts_period_forms_duration_grammar_and_lists() {
        // [2006-01-04 15:00, 16:00) via explicit end.
        let explicit = wrap("FREEBUSY:20060104T150000Z/20060104T160000Z\r\n");
        assert_eq!(
            parse(&explicit).unwrap(),
            vec![FreeBusySlot {
                start_ms: 1_136_386_800_000,
                end_ms: 1_136_390_400_000,
                busy: true,
            }]
        );
        let base = 1_136_386_800u64; // 2006-01-04T15:00:00Z in seconds
        let base_ms = base * 1000;
        for (duration, secs) in [
            ("PT1H", 3600u64),
            ("PT30M", 1800),
            ("PT30S", 30),
            ("PT1M30S", 90),
            ("PT1H30M", 5400),
            ("P1DT2H3M4S", 86_400 + 2 * 3600 + 3 * 60 + 4),
            ("P1DT0S", 86_400),
            ("P2W", 14 * 86_400),
            ("+PT30M", 1800),
            ("PT1H0M", 3600),
            ("PT1H0M1S", 3601),
            ("P0DT1S", 1),
        ] {
            let body = wrap(&format!("FREEBUSY:20060104T150000Z/{duration}\r\n"));
            let slots = parse(&body).unwrap_or_else(|e| panic!("{duration}: {e}"));
            assert_eq!(
                slots,
                vec![FreeBusySlot {
                    start_ms: base_ms,
                    end_ms: base_ms + secs * 1000,
                    busy: true,
                }],
                "{duration}"
            );
        }
        let leap = wrap("FREEBUSY:20240228T000000Z/P1D\r\n");
        assert_eq!(
            parse(&leap).unwrap(),
            vec![FreeBusySlot {
                start_ms: 1_709_078_400_000,
                end_ms: 1_709_164_800_000,
                busy: true,
            }]
        );
        let p1d = wrap("FREEBUSY:20060104T150000Z/P1D\r\n");
        assert_eq!(
            parse(&p1d).unwrap(),
            vec![FreeBusySlot {
                start_ms: base_ms,
                end_ms: base_ms + 86_400_000,
                busy: true,
            }]
        );
        // Comma-separated list sharing FBTYPE, plus multiple FREEBUSY lines.
        let list = wrap(
            "FREEBUSY;FBTYPE=BUSY:20060104T150000Z/PT1H,20060104T190000Z/PT30M\r\nFREEBUSY:20060104T210000Z/PT1S\r\n",
        );
        assert_eq!(
            parse(&list).unwrap(),
            vec![
                FreeBusySlot {
                    start_ms: 1_136_386_800_000,
                    end_ms: 1_136_390_400_000,
                    busy: true,
                },
                FreeBusySlot {
                    start_ms: 1_136_401_200_000,
                    end_ms: 1_136_403_000_000,
                    busy: true,
                },
                FreeBusySlot {
                    start_ms: 1_136_408_400_000,
                    end_ms: 1_136_408_401_000,
                    busy: true,
                },
            ]
        );
    }

    #[test]
    fn parser_maps_fbtype_values_and_drops_free_periods() {
        let base = 1_136_386_800_000u64;
        for (params, should_keep) in [
            ("", true),
            (";FBTYPE=BUSY", true),
            (";FBTYPE=BUSY-TENTATIVE", true),
            (";FBTYPE=BUSY-UNAVAILABLE", true),
            (";FBTYPE=X-CUSTOM", true),
            (";FBTYPE=IANA-TOKEN", true),
            (";FBTYPE=busy", true),
            (";FBTYPE=\"BUSY\"", true),
            (";FBTYPE=\"busy-tentative\"", true),
            (";FBTYPE=FREE", false),
            (";FBTYPE=free", false),
            (";FBTYPE=\"FREE\"", false),
            (";VALUE=PERIOD", true),
            (";VALUE=\"period\"", true),
            (";X-EXTRA=value", true),
            (";X-LIST=\"a\",\"b\"", true),
            (";FBTYPE=BUSY;X-MULTI=a,b", true),
        ] {
            let body = wrap(&format!("FREEBUSY{params}:20060104T150000Z/PT1H\r\n"));
            let slots = parse(&body).unwrap_or_else(|e| panic!("{params}: {e}"));
            if should_keep {
                assert_eq!(
                    slots,
                    vec![FreeBusySlot {
                        start_ms: base,
                        end_ms: base + 3_600_000,
                        busy: true,
                    }],
                    "{params}"
                );
            } else {
                assert!(slots.is_empty(), "{params}");
            }
        }
        // FREE periods are still syntactically parsed and counted toward caps.
        assert_bad(&wrap("FREEBUSY;FBTYPE=FREE:not-a-period\r\n"));
        assert_bad(&wrap("FREEBUSY;FBTYPE=FREE:20060104T150000Z/PT0S\r\n"));
    }

    #[test]
    fn parser_accepts_case_insensitive_names_ignored_props_and_param_lists() {
        let lower = "begin:vcalendar\r\nversion:2.0\r\nprodid:-//Test//EN\r\ncalscale:gregorian\r\nbegin:vfreebusy\r\ndtstamp:20050125T090000Z\r\ndtstart:20060104T140000Z\r\ndtend:20060104T220000Z\r\nfbtype-not-a-prop:ignored\r\nfreebusy;fbtype=busy:20060104T150000Z/PT1H\r\nend:vfreebusy\r\nend:vcalendar\r\n";
        assert_eq!(parse(lower).unwrap().len(), 1);

        let ignored = wrap(
            "UID:abc-123\r\nORGANIZER:mailto:a@example.com\r\nATTENDEE;MEMBER=\"mailto:a\",\"mailto:b\":mailto:x@example.com\r\nCONTACT:opaque\r\nURL:https://example.com/x:y\r\nCOMMENT:a\tb\r\nREQUEST-STATUS:2.0;Success\r\nX-CUSTOM;X=\"a=b;c:d,e\":opaque\r\nX-EMPTY:\r\n",
        );
        assert!(parse(&ignored).unwrap().is_empty());
        let quoted = wrap("COMMENT;X=\"a=b\":value\r\n");
        assert!(parse(&quoted).unwrap().is_empty());
        let upper = wrap("COMMENT;Charset=UTF-8:value\r\n");
        assert!(parse(&upper).unwrap().is_empty());
        let spaced_quote = wrap("ATTENDEE;CN=\"John Doe\":mailto:john@example.com\r\n");
        assert!(parse(&spaced_quote).unwrap().is_empty());
        let method = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nMETHOD:REQUEST\r\nX-CAL:a\tb\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
        assert!(parse(method).unwrap().is_empty());
        let calscale = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nCALSCALE:Gregorian\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
        assert!(parse(calscale).unwrap().is_empty());
    }

    #[test]
    fn parser_accepts_folding_line_endings_bom_and_opaque_htab() {
        // Folded FREEBUSY value with SP continuation and HTAB continuation.
        let folded_sp = wrap("FREEBUSY:20060104T150000Z/PT1\r\n H\r\n");
        assert_eq!(parse(&folded_sp).unwrap().len(), 1);
        let folded_tab = wrap("FREEBUSY:20060104T150000Z/PT1\r\n\tH\r\n");
        assert_eq!(parse(&folded_tab).unwrap().len(), 1);

        // A multibyte UTF-8 sequence may be split across a fold.
        let multibyte = wrap_bytes(b"COMMENT:caf\xc3\r\n \xa9\r\n");
        assert!(parse_bytes(&multibyte).unwrap().is_empty());
        let ht = wrap("COMMENT:a\tb\r\n");
        assert!(parse(&ht).unwrap().is_empty());

        // LF-only, mixed endings, and a final line ending at EOF.
        let lf_only = "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Test//EN\nBEGIN:VFREEBUSY\nFREEBUSY:19700101T000000Z/PT1S\nEND:VFREEBUSY\nEND:VCALENDAR";
        assert_eq!(
            parse(lf_only).unwrap(),
            vec![FreeBusySlot {
                start_ms: 0,
                end_ms: 1000,
                busy: true
            }]
        );
        let mixed = "BEGIN:VCALENDAR\r\nVERSION:2.0\nPRODID:-//Test//EN\r\nBEGIN:VFREEBUSY\nFREEBUSY:19700101T000000Z/PT1S\r\nEND:VFREEBUSY\nEND:VCALENDAR\r\n";
        assert_eq!(parse(mixed).unwrap().len(), 1);

        // One leading UTF-8 BOM is accepted.
        let body = wrap("FREEBUSY:19700101T000000Z/PT1S\r\n");
        let mut with_bom = b"\xEF\xBB\xBF".to_vec();
        with_bom.extend_from_slice(body.as_bytes());
        assert_eq!(parse_bytes(&with_bom).unwrap().len(), 1);

        // Trailing empty lines after END:VCALENDAR are accepted and counted.
        let mut trailing = body.clone();
        trailing.push_str("\r\n\n");
        assert_eq!(parse(&trailing).unwrap().len(), 1);
    }

    #[test]
    fn parser_rejects_bad_structure_and_component_order() {
        for bad in [
            "",
            " ",
            "\r\n",
            "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"/>",
            "{\"slots\":[]}",
            "<html>no</html>",
            "<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\"/>",
            "VERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nVERSION:2.0\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nPRODID:y\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:1.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nCALSCALE:JULIAN\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nCALSCALE:GREGORIAN\r\nCALSCALE:GREGORIAN\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nCALSCALE;X=1:GREGORIAN\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION;X=1:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID;X=1:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN;X=1:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND;X=1:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nEND:VEVENT\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VTODO\r\nEND:VTODO\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nBEGIN:VEVENT\r\nEND:VEVENT\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nBEGIN:VTODO\r\nEND:VTODO\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nBEGIN:VJOURNAL\r\nEND:VJOURNAL\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nBEGIN:VTIMEZONE\r\nEND:VTIMEZONE\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nBEGIN:VALARM\r\nEND:VALARM\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nBEGIN:STANDARD\r\nEND:STANDARD\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nBEGIN:DAYLIGHT\r\nEND:DAYLIGHT\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nBEGIN:X-FOO\r\nEND:X-FOO\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\nCOMMENT:x\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nCOMMENT:x\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nCOMMENT:a\r\n\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nFREEBUSY:19700101T000000Z/PT1S\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nDTSTART:20060104T140000Z\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nVERSION:2.0\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nPRODID:y\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nCALSCALE:GREGORIAN\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY;X=1\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:\r\nEND:VCALENDAR\r\n",
            "BEGIN:\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
        ] {
            assert_bad(bad);
        }
        for forbidden in [
            "RRULE:FREQ=DAILY",
            "RDATE:20060104T150000Z",
            "EXDATE:20060104T150000Z",
            "EXRULE:FREQ=DAILY",
            "DURATION:PT1H",
            "TRANSP:OPAQUE",
            "STATUS:CONFIRMED",
            "CLASS:PRIVATE",
            "SUMMARY:canary-title",
            "DESCRIPTION:canary-description",
            "LOCATION:canary-location",
            "PRIORITY:1",
            "SEQUENCE:0",
            "RECURRENCE-ID:20060104T150000Z",
            "ATTACH:https://example.com/x",
        ] {
            assert_bad(&wrap(&format!("{forbidden}\r\n")));
            let at_header = format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\n{forbidden}\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n"
            );
            assert_bad(&at_header);
        }
        for bad_dt in [
            "DTSTAMP:20060104T150000+0100",
            "DTSTAMP:20060104T150000",
            "DTSTAMP:20060104T150000z",
            "DTSTAMP:20060104",
            "DTSTAMP:20060104T150000Z;X=1",
            "DTSTAMP;X=1:20060104T150000Z",
            "DTSTAMP:20060104T150000Z\r\nDTSTAMP:20060104T150000Z",
            "DTSTART:20060104",
            "DTSTART;VALUE=DATE-TIME:20060104T150000Z",
            "DTSTART:20060104T150000Z\r\nDTSTART:20060104T150000Z",
            "DTEND:20060104T150000+0100",
            "DTEND:not-a-date",
            "DTEND:20060104T150000Z\r\nDTEND:20060104T150000Z",
        ] {
            assert_bad(&wrap(&format!("{bad_dt}\r\n")));
        }
    }

    #[test]
    fn parser_rejects_malformed_lines_params_and_freebusy_attributes() {
        let bad_inner = vec![
            "COMMENT\r\n".to_string(),
            ":value\r\n".to_string(),
            "BAD_NAME:x\r\n".to_string(),
            "item.COMMENT:x\r\n".to_string(),
            "_X:x\r\n".to_string(),
            "COMMENT;X:value\r\n".to_string(),
            "COMMENT;X=:value\r\n".to_string(),
            "COMMENT;X=\"\":value\r\n".to_string(),
            "COMMENT;X=\"unterminated:value\r\n".to_string(),
            "COMMENT;X=\"a\"b:value\r\n".to_string(),
            "COMMENT;X=a=b:value\r\n".to_string(),
            "COMMENT;X=a,b=c:value\r\n".to_string(),
            "COMMENT;X=a,:value\r\n".to_string(),
            "COMMENT;X=,a:value\r\n".to_string(),
            "COMMENT;X=a,,b:value\r\n".to_string(),
            "COMMENT;;X=a:value\r\n".to_string(),
            "COMMENT;X=a;:value\r\n".to_string(),
            "COMMENT; X=a:value\r\n".to_string(),
            "COMMENT;X= a:value\r\n".to_string(),
            "COMMENT;charset = utf-8:value\r\n".to_string(),
            "COMMENT;X=a b:value\r\n".to_string(),
            "COMMENT;X=a\tb:value\r\n".to_string(),
            "COMMENT;X=\"a\tb\":value\r\n".to_string(),
            "COMMENT;X=a\n".to_string(),
            "FREEBUSY;FBTYPE=BUSY;FBTYPE=FREE:19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY;FBTYPE=BUSY,FREE:19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY;FBTYPE=\"BUSY,FREE\":19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY;FBTYPE=BUSY_FREE:19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY;FBTYPE=:19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY;FBTYPE;X:19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY;TZID=UTC:19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY;TZID=\"Europe/Paris\":19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY;VALUE=DATE-TIME:19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY;VALUE=PERIOD;VALUE=PERIOD:19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY;VALUE=PERIOD,DATE-TIME:19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY;VALUE=:19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY:\r\n".to_string(),
            "FREEBUSY: \r\n".to_string(),
            "FREEBUSY:\t19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY:19700101T000000Z/PT1S \r\n".to_string(),
            "FREEBUSY:19700101T000000Z/PT1S\t\r\n".to_string(),
            "FREEBUSY:19700101T000000Z\\PT1S\r\n".to_string(),
            "FREEBUSY:,19700101T000000Z/PT1S\r\n".to_string(),
            "FREEBUSY:19700101T000000Z/PT1S,\r\n".to_string(),
            "FREEBUSY:19700101T000000Z/PT1S,,19700101T000001Z/PT1S\r\n".to_string(),
            "FREEBUSY:19700101T000000Z/PT1S,19700101T000001Z/PT1S,\r\n".to_string(),
            "FREEBUSY:19700101T000000Z\r\n".to_string(),
            "FREEBUSY:/PT1S\r\n".to_string(),
            "FREEBUSY:19700101T000000Z/\r\n".to_string(),
            "FREEBUSY:19700101T000000Z/PT1S/extra\r\n".to_string(),
            "FREEBUSY:19700101T000000Z/19700101T000000Z\r\n".to_string(),
            "FREEBUSY:19700101T000001Z/19700101T000000Z\r\n".to_string(),
        ];
        for inner in bad_inner {
            assert_bad(&wrap(&inner));
        }
        assert!(parse(&wrap("FREEBUSY:19700101T000000Z/PT1H\r\n")).is_ok());
    }

    #[test]
    fn parser_rejects_invalid_dates_durations_and_periods() {
        let invalid_dates = [
            "00000101T000000Z",
            "20230229T000000Z",
            "21000229T000000Z",
            "19000229T000000Z",
            "99991232T000000Z",
            "20060100T000000Z",
            "20060001T000000Z",
            "20061301T000000Z",
            "20060104T240000Z",
            "20060104T156000Z",
            "20060104T150060Z",
            "20061231T235960Z",
            "20060104t150000Z",
            "20060104T150000z",
            "20060104T150000+0100",
            "20060104T150000-0500",
            "20060104T150000.5Z",
            "20060104",
            "20060104T15000Z",
            "20060104T1500000Z",
            "20060104T150000",
            "20060104T150000Zx",
            "100000101T000000Z",
        ];
        for bad in invalid_dates {
            assert_bad(&wrap(&format!("FREEBUSY:{bad}/PT1H\r\n")));
            assert_bad(&wrap(&format!("FREEBUSY:20060104T150000Z/{bad}\r\n")));
        }

        let invalid_durations = [
            "P",
            "PT",
            "P1H",
            "PT1H30S",
            "P1W2D",
            "P1Y",
            "P1M",
            "-PT1H",
            "PT0S",
            "P0D",
            "P0W",
            "pt1h",
            "p1d",
            "PT1.5H",
            "P1DT",
            "P1D1H",
            "P1WT1H",
            "P1D2W",
            "+P",
            "++PT1H",
            "PT1H0S",
            "PT1M0M",
            "PT1S1S",
            "P1D ",
            "PT30M ",
            "PT0H0S",
            "P999999999999D",
            "PT999999999999H",
            "P99999999999999999999D",
            "P0000000000001D",
            "PT0H1S",
            "PT0M0S",
            "P01W2D",
        ];
        for bad in invalid_durations {
            assert_bad(&wrap(&format!("FREEBUSY:20060104T150000Z/{bad}\r\n")));
        }
        assert_bad(&wrap("FREEBUSY:99991231T235959Z/PT1S\r\n"));
        assert_bad(&wrap("FREEBUSY:99991231T235958Z/PT2S\r\n"));
        assert_bad(&wrap("FREEBUSY:99991231T235958Z/PT1H\r\n"));

        // Valid leaps, year-1 pre-epoch (dropped), and max year end.
        assert!(parse(&wrap("FREEBUSY:20000229T000000Z/PT1H\r\n")).is_ok());
        assert!(parse(&wrap("FREEBUSY:24000229T000000Z/PT1H\r\n")).is_ok());
        assert!(
            parse(&wrap("FREEBUSY:00010101T000000Z/PT1S\r\n"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            parse(&wrap("FREEBUSY:99991231T235958Z/PT1S\r\n")).unwrap(),
            vec![FreeBusySlot {
                start_ms: 253_402_300_798_000,
                end_ms: 253_402_300_799_000,
                busy: true,
            }]
        );
    }

    #[test]
    fn parser_rejects_control_bytes_boms_and_invalid_utf8() {
        for bad in [
            "COMMENT\rC:x\r\n",
            "COMMENT:a\x00b\r\n",
            "COMMENT:a\x07b\r\n",
            "COMMENT:a\x0bb\r\n",
            "COMMENT:a\x0cb\r\n",
            "COMMENT:a\x1bb\r\n",
            "COMMENT:a\x7fb\r\n",
            "PRODID:a\tb\r\n",
            "CALSCALE:GREGORIAN\t\r\n",
            "DTSTART:20060104T150000Z\t\r\n",
        ] {
            let body = if bad.starts_with("PRODID") || bad.starts_with("CALSCALE") {
                format!(
                    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{bad}BEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n"
                )
            } else {
                wrap(bad)
            };
            assert_bad(&body);
        }
        // Raw invalid UTF-8 byte inside an opaque value.
        let invalid_utf8 = wrap_bytes(b"COMMENT:a\xffb\r\n");
        assert_bad_code(
            &invalid_utf8,
            0,
            ALL_MS,
            ConnectorErrorCode::ProviderBadResponse,
        );

        let body = wrap("FREEBUSY:19700101T000000Z/PT1S\r\n");
        for prefix in [
            vec![0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF],
            vec![0xFF, 0xFE],
            vec![0xFE, 0xFF],
            vec![0x00, 0x00, 0xFE, 0xFF],
        ] {
            let mut with_bom = prefix;
            with_bom.extend_from_slice(body.as_bytes());
            assert_bad_code(
                &with_bom,
                0,
                ALL_MS,
                ConnectorErrorCode::ProviderBadResponse,
            );
        }
        // A continuation line cannot appear first or follow an empty line.
        let leading_continuation = b" BEGIN:VCALENDAR\r\n".to_vec();
        assert_bad_code(
            &leading_continuation,
            0,
            ALL_MS,
            ConnectorErrorCode::ProviderBadResponse,
        );
        let blank_then_continuation = b"\r\n BEGIN:VCALENDAR\r\n".to_vec();
        assert_bad_code(
            &blank_then_continuation,
            0,
            ALL_MS,
            ConnectorErrorCode::ProviderBadResponse,
        );
    }

    #[test]
    fn parser_clips_windows_normalizes_and_handles_extreme_u64() {
        let body = wrap(
            "FREEBUSY:19700101T000000Z/PT10S,19700101T000015Z/PT10S,19700101T000030Z/PT10S\r\n",
        );
        assert_eq!(
            parse_window(&body, 5_000, 20_000).unwrap(),
            vec![
                FreeBusySlot {
                    start_ms: 5_000,
                    end_ms: 10_000,
                    busy: true
                },
                FreeBusySlot {
                    start_ms: 15_000,
                    end_ms: 20_000,
                    busy: true
                },
            ]
        );
        assert_eq!(
            parse_window(&body, 9_000, 16_000).unwrap(),
            vec![
                FreeBusySlot {
                    start_ms: 9_000,
                    end_ms: 10_000,
                    busy: true
                },
                FreeBusySlot {
                    start_ms: 15_000,
                    end_ms: 16_000,
                    busy: true
                },
            ]
        );
        assert!(parse_window(&body, 50_000, 60_000).unwrap().is_empty());
        assert!(parse_window(&body, 40_000, 45_000).unwrap().is_empty());
        // Window edges clip a period that starts before start_ms and ends after.
        assert_eq!(
            parse_window(&body, 500, 1_500).unwrap(),
            vec![FreeBusySlot {
                start_ms: 500,
                end_ms: 1_500,
                busy: true
            }]
        );

        // Adjacent, overlapping, duplicate, unsorted, tentative/unavailable coalescing.
        let coalesce = wrap(
            "FREEBUSY:19700101T000000Z/PT1S\r\nFREEBUSY:19700101T000001Z/PT1S,19700101T000000Z/PT1S\r\nFREEBUSY;FBTYPE=BUSY-TENTATIVE:19700101T000030Z/PT10S\r\nFREEBUSY;FBTYPE=BUSY-UNAVAILABLE:19700101T000035Z/PT10S\r\n",
        );
        assert_eq!(
            parse_window(&coalesce, 0, 1_000_000).unwrap(),
            vec![
                FreeBusySlot {
                    start_ms: 0,
                    end_ms: 2_000,
                    busy: true
                },
                FreeBusySlot {
                    start_ms: 30_000,
                    end_ms: 45_000,
                    busy: true
                },
            ]
        );
        let disconnected = wrap("FREEBUSY:19700101T000020Z/PT1S,19700101T000000Z/PT1S\r\n");
        assert_eq!(
            parse_window(&disconnected, 0, 1_000_000).unwrap(),
            vec![
                FreeBusySlot {
                    start_ms: 0,
                    end_ms: 1_000,
                    busy: true
                },
                FreeBusySlot {
                    start_ms: 20_000,
                    end_ms: 21_000,
                    busy: true
                },
            ]
        );

        // Pre-1970 period overlapping epoch is clipped safely via i128.
        let pre_epoch = wrap("FREEBUSY:19691231T235900Z/PT2M\r\n");
        assert_eq!(
            parse_window(&pre_epoch, 0, 30_000).unwrap(),
            vec![FreeBusySlot {
                start_ms: 0,
                end_ms: 30_000,
                busy: true
            }]
        );
        assert_eq!(
            parse_window(&pre_epoch, 0, ALL_MS).unwrap(),
            vec![FreeBusySlot {
                start_ms: 0,
                end_ms: 60_000,
                busy: true
            }]
        );
        // Fully before epoch or ending at epoch is dropped.
        for before in [
            "19691231T235900Z/PT30S",
            "19691231T235959Z/PT1S",
            "00010101T000000Z/PT1S",
        ] {
            let before_body = wrap(&format!("FREEBUSY:{before}\r\n"));
            assert!(parse(&before_body).unwrap().is_empty(), "{before}");
        }

        // Windows equal/inverted are InvalidWindow regardless of body validity.
        let empty = wrap("");
        for (start, end) in [
            (0u64, 0u64),
            (1, 1),
            (100, 100),
            (200, 100),
            (u64::MAX, u64::MAX),
            (u64::MAX, 0),
        ] {
            let err = parse_window(&empty, start, end).unwrap_err();
            assert_eq!(err.code(), ConnectorErrorCode::InvalidWindow);
        }
        // Windows above i64::MAX are handled without truncation/wrap.
        let tiny = wrap("FREEBUSY:19700101T000000Z/PT1S\r\n");
        assert!(
            parse_window(&tiny, u64::MAX - 1_000, u64::MAX)
                .unwrap()
                .is_empty()
        );
        assert!(
            parse_window(&tiny, i64::MAX as u64, u64::MAX)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            parse_window(&tiny, 0, u64::MAX).unwrap(),
            vec![FreeBusySlot {
                start_ms: 0,
                end_ms: 1_000,
                busy: true
            }]
        );
        // Body cap wins even when the window is also invalid.
        let oversize = body_with_exact_size(MAX_CALDAV_RESPONSE_BYTES + 1);
        assert_bad_code(
            oversize.as_bytes(),
            10,
            10,
            ConnectorErrorCode::ResponseTooLarge,
        );
    }

    fn folded_comment_logical_len(logical_len: usize) -> String {
        assert!(logical_len >= 8);
        let line = format!("COMMENT:{}", "a".repeat(logical_len - 8));
        let bytes = line.as_bytes();
        let mut out = String::new();
        let mut i = 0usize;
        let mut first = true;
        while i < bytes.len() {
            let cap = if first { 1000 } else { 999 };
            let end = (i + cap).min(bytes.len());
            if !first {
                out.push(' ');
            }
            out.push_str(std::str::from_utf8(&bytes[i..end]).unwrap());
            out.push_str("\r\n");
            i = end;
            first = false;
        }
        out
    }

    #[test]
    fn parser_enforces_body_line_and_period_caps_exactly() {
        // Body: 262144 accepted; 262145 ResponseTooLarge.
        let exact_body = body_with_exact_size(MAX_CALDAV_RESPONSE_BYTES);
        assert_eq!(exact_body.len(), 262_144);
        assert!(parse(&exact_body).unwrap().is_empty());
        let over_body = body_with_exact_size(MAX_CALDAV_RESPONSE_BYTES + 1);
        assert_eq!(over_body.len(), 262_145);
        let err = parse(&over_body).unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ResponseTooLarge);

        // Physical lines 8192 accepted / 8193 rejected.
        assert!(parse(&body_with_physical_lines(8192)).unwrap().is_empty());
        assert_bad(&body_with_physical_lines(8193));

        // Physical line content bytes 1023 accepted / 1024 rejected.
        let line_1023 = format!("COMMENT:{}\r\n", "a".repeat(1023 - 8));
        assert_eq!(line_1023.trim_end_matches("\r\n").len(), 1023);
        assert!(parse(&wrap(&line_1023)).unwrap().is_empty());
        let line_1024 = format!("COMMENT:{}\r\n", "a".repeat(1024 - 8));
        assert_eq!(line_1024.trim_end_matches("\r\n").len(), 1024);
        assert_bad(&wrap(&line_1024));

        // Logical line bytes 65536 accepted / 65537 rejected (folded).
        let logical_ok = folded_comment_logical_len(65_536);
        assert!(parse(&wrap(&logical_ok)).unwrap().is_empty());
        let logical_bad = folded_comment_logical_len(65_537);
        assert_bad(&wrap(&logical_bad));

        // Continuations per logical line 2048 accepted / 2049 rejected.
        let cont_ok = format!("COMMENT:{}\r\n", "\r\n a".repeat(2048));
        assert!(parse(&wrap(&cont_ok)).unwrap().is_empty());
        let cont_bad = format!("COMMENT:{}\r\n", "\r\n a".repeat(2049));
        assert_bad(&wrap(&cont_bad));

        // Logical lines 4096 accepted / 4097 rejected; trailing blanks count.
        let logical_lines_ok = body_with_logical_lines(4096);
        assert!(parse(&logical_lines_ok).unwrap().is_empty());
        assert_bad(&body_with_logical_lines(4097));
        let mut with_trailing_blank = logical_lines_ok.clone();
        with_trailing_blank.push_str("\r\n");
        assert_bad(&with_trailing_blank);

        // Raw periods 1024/1025 global, including FREE and outside-window periods.
        let periods_1024 = freebusy_line(&repeated_periods(1024));
        assert_eq!(
            parse(&wrap(&periods_1024)).unwrap(),
            vec![FreeBusySlot {
                start_ms: 0,
                end_ms: 60_000,
                busy: true
            }]
        );
        let periods_1025 = freebusy_line(&repeated_periods(1025));
        assert_bad(&wrap(&periods_1025));

        let mut across_lines = String::new();
        for _ in 0..4 {
            across_lines.push_str(&freebusy_line(&repeated_periods(256)));
        }
        assert_eq!(
            parse(&wrap(&across_lines)).unwrap(),
            vec![FreeBusySlot {
                start_ms: 0,
                end_ms: 60_000,
                busy: true
            }]
        );

        let free_1024 = format!("FREEBUSY;FBTYPE=FREE:{}", repeated_periods(1024).join(","));
        let free_1024 = fold_ascii(&free_1024, 900);
        assert!(parse(&wrap(&free_1024)).unwrap().is_empty());
        let free_1025 = format!("FREEBUSY;FBTYPE=FREE:{}", repeated_periods(1025).join(","));
        assert_bad(&wrap(&fold_ascii(&free_1025, 900)));

        let outside = vec!["19700101T000010Z/PT1S".to_string(); 1024];
        let outside_1024 = freebusy_line(&outside);
        assert!(parse_window(&wrap(&outside_1024), 0, 1).unwrap().is_empty());
        let outside_1025 = freebusy_line(&vec!["19700101T000010Z/PT1S".to_string(); 1025]);
        let err = parse_window(&wrap(&outside_1025), 0, 1).unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ProviderBadResponse);

        // 256 explicit periods folded every 75 octets are accepted.
        let folded_75 = fold_ascii(&format!("FREEBUSY:{}", repeated_periods(256).join(",")), 75);
        assert_eq!(
            parse(&wrap(&folded_75)).unwrap(),
            vec![FreeBusySlot {
                start_ms: 0,
                end_ms: 60_000,
                busy: true
            }]
        );

        // Coalesced busy intervals 256 accepted / 257 rejected (fail closed).
        let make_intervals = |count: usize| -> Vec<String> {
            (0..count)
                .map(|i| format!("{}/PT1S", epoch_hms(i as u64 * 2)))
                .collect()
        };
        let intervals_256 = freebusy_line(&make_intervals(256));
        let slots = parse(&wrap(&intervals_256)).unwrap();
        assert_eq!(slots.len(), 256);
        assert_eq!(
            slots.first().unwrap(),
            &FreeBusySlot {
                start_ms: 0,
                end_ms: 1000,
                busy: true
            }
        );
        assert_eq!(
            slots.last().unwrap(),
            &FreeBusySlot {
                start_ms: 510_000,
                end_ms: 511_000,
                busy: true
            }
        );
        let intervals_257 = freebusy_line(&make_intervals(257));
        let err = parse(&wrap(&intervals_257)).unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ProviderBadResponse);
    }

    #[test]
    fn parser_seeded_random_and_canary_errors_are_closed() {
        struct XorShift64(u64);
        impl XorShift64 {
            fn next(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
        }
        const CANARY: &str = "CALDAV-CANARY-EVENT-TITLE-7f3a9b2c";
        let mut rng = XorShift64(0x0DDB_1A5E_5BAD_5EED);
        for i in 0..512usize {
            let len = (rng.next() % 512) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| (rng.next() & 0xff) as u8).collect();
            let start = match i % 5 {
                0 => 0,
                1 => u64::MAX,
                2 => rng.next(),
                3 => 1_000,
                _ => rng.next() % 1_000_000,
            };
            let end = match i % 4 {
                0 => start,
                1 => start.saturating_add(rng.next() % 100_000),
                2 => ALL_MS,
                _ => u64::MAX,
            };
            if let Err(err) = parse_caldav_freebusy_body(&bytes, start, end) {
                let rendered = format!("{err} {err:?}");
                assert!(!rendered.contains(CANARY));
                assert!(!rendered.contains("CALDAV-CANARY"));
            }
        }
        // Structured canary bodies fail closed and never leak into errors.
        let canary_bodies = [
            wrap(&format!("SUMMARY:{CANARY}\r\n")),
            wrap(&format!("DESCRIPTION:{CANARY}\r\n")),
            format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:{CANARY}\r\nBEGIN:VEVENT\r\nSUMMARY:{CANARY}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            ),
            format!(
                "<D:multistatus xmlns:D=\"DAV:\"><D:response>{CANARY}</D:response></D:multistatus>"
            ),
        ];
        for body in canary_bodies {
            let err = parse(&body).unwrap_err();
            assert_eq!(err.code(), ConnectorErrorCode::ProviderBadResponse);
            let rendered = format!("{err} {err:?}");
            assert!(!rendered.contains(CANARY));
        }
        for _ in 0..256 {
            let start = rng.next();
            let end = rng.next();
            let _ = build_caldav_freebusy_query(start, end);
        }
    }

    fn caldav_account(kind: &str, endpoint: &str, secret: &str) -> VaultAccount {
        VaultAccount {
            account_handle: peergent_core::new_account_handle(),
            kind: kind.to_string(),
            label: "Test".to_string(),
            endpoint_url: endpoint.to_string(),
            secret: secret.to_string(),
            scopes: vec!["calendar.freebusy.read".to_string()],
            created_at_ms: 1,
            revision: 1,
        }
    }

    fn canary_listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    fn assert_no_connection(listener: &TcpListener) {
        match listener.accept() {
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok(_) => panic!("unexpected canary connection"),
            Err(err) => panic!("canary accept failed: {err}"),
        }
        // A second check catches a duplicate queued connection too.
        match listener.accept() {
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok(_) => panic!("unexpected canary connection"),
            Err(err) => panic!("canary accept failed: {err}"),
        }
    }

    fn spawn_stub(response: Vec<u8>) -> (u16, thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0u8; 8192];
            let mut request = Vec::new();
            let mut header_end: Option<usize> = None;
            let mut content_length = 0usize;
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
                if header_end.is_none()
                    && let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let text = String::from_utf8_lossy(&request[..pos]).to_ascii_lowercase();
                    for line in text.split("\r\n") {
                        if let Some(value) = line.strip_prefix("content-length:") {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && request.len() >= end + content_length
                {
                    break;
                }
            }
            stream.write_all(&response).unwrap();
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            request
        });
        (port, handle)
    }

    fn http_response(
        status: &str,
        content_type: Option<&str>,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Vec<u8> {
        let mut raw = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        if let Some(content_type) = content_type {
            raw.push_str(&format!("Content-Type: {content_type}\r\n"));
        }
        for (name, value) in headers {
            raw.push_str(&format!("{name}: {value}\r\n"));
        }
        raw.push_str("\r\n");
        let mut bytes = raw.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    fn parse_http_request(raw: &[u8]) -> (String, Vec<(String, String)>, Vec<u8>) {
        let pos = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("request has headers");
        let text = std::str::from_utf8(&raw[..pos]).unwrap();
        let mut lines = text.split("\r\n");
        let request_line = lines.next().unwrap().to_string();
        let mut headers = Vec::new();
        for line in lines {
            let (name, value) = line.split_once(':').expect("header line");
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
        (request_line, headers, raw[pos + 4..].to_vec())
    }

    fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
        headers
            .iter()
            .filter(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }

    fn call_caldav_execute(
        response: Vec<u8>,
        secret: &str,
        action: ConnectorAction,
    ) -> (ConnectorResult<Vec<FreeBusySlot>>, Vec<u8>) {
        let (port, handle) = spawn_stub(response);
        let target = test_loopback_target(port, "/calendars/work/");
        let result = CalDavCalendarBackend.execute(&target, secret, &action);
        let request = handle.join().unwrap();
        (result, request)
    }

    fn valid_caldav_body() -> Vec<u8> {
        wrap("FREEBUSY:19700101T000000Z/PT1S,19700101T000002Z/PT1S\r\n").into_bytes()
    }

    #[test]
    fn caldav_content_type_validator_accepts_and_rejects_exact_headers() {
        for accepted in [
            "text/calendar",
            "text/calendar; charset=utf-8",
            "text/calendar; charset=\"utf-8\"",
            "text/calendar; charset=us-ascii",
            "text/calendar; charset=\"US-ASCII\"",
            "Text/Calendar; Charset=UTF-8",
            " text/calendar ; charset=utf-8 ",
            "text/calendar; component=vevent; method=REQUEST",
            "text/calendar; charset=utf-8; optinfo=\"a b;c=d\"",
            "text/calendar; X-LIST=\"one;two=three\"; X-LIST=\"again\"",
        ] {
            assert!(
                validate_caldav_content_type(Some(accepted)).is_ok(),
                "must accept {accepted:?}"
            );
        }
        for rejected in [
            "application/json",
            "text/plain",
            "text/calendar2",
            "",
            " text/calendar;",
            "text/calendar; ; charset=utf-8",
            "text/calendar;;charset=utf-8",
            "text/calendar; charset",
            "text/calendar; charset=",
            "text/calendar; charset=utf8",
            "text/calendar; charset=iso-8859-1",
            "text/calendar; charset=utf-16",
            "text/calendar; charset=utf-8; charset=us-ascii",
            "text/calendar; charset=utf-8; charset=utf-8",
            "text/calendar; charset = utf-8",
            "text/calendar; charset= utf-8",
            "text/calendar; charset=utf-8;",
            "text/calendar; charset=\"utf-8",
            "text/calendar; charset=\"\"",
            "text/calendar; charset=\"utf-8\"x",
            "text/calendar; charset=utf-8x",
            "text/calendar; charset=utf-8; foo",
            "text/calendar; charset=utf-8; foo=",
            "text/calendar; charset=utf-8; foo==bar",
            "text/calendar; charset=utf-8; foo=a=b",
            "text/calendar; bad name=x",
            "text/calendar; foo=bar baz",
            "text/calendar; foo=\"a\tb\"",
            "text/calendar; foo=\"a\nb\"",
            "text/calendar; foo=\"a\"b",
            "text/calendar\n; charset=utf-8",
        ] {
            let err = validate_caldav_content_type(Some(rejected)).unwrap_err();
            assert_eq!(
                err.code(),
                ConnectorErrorCode::ProviderBadResponse,
                "{rejected:?}"
            );
        }
        let err = validate_caldav_content_type(None).unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ProviderBadResponse);
    }

    #[test]
    fn caldav_execute_sends_exact_report_basic_request_and_parses_slots() {
        let (port, handle) = spawn_stub(http_response(
            "200 OK",
            Some("text/calendar"),
            &[],
            &valid_caldav_body(),
        ));
        let target = test_loopback_target(port, "/calendars/work/");
        let backend = CalDavCalendarBackend;
        let slots = backend
            .execute(&target, "alice:app-pass", &ConnectorAction::read(0, 10_000))
            .unwrap();
        assert_eq!(
            slots,
            vec![
                FreeBusySlot {
                    start_ms: 0,
                    end_ms: 1000,
                    busy: true
                },
                FreeBusySlot {
                    start_ms: 2000,
                    end_ms: 3000,
                    busy: true
                },
            ]
        );
        let request = handle.join().unwrap();
        let (line, headers, body) = parse_http_request(&request);
        assert_eq!(line, "REPORT /calendars/work/ HTTP/1.1");
        assert_eq!(header_values(&headers, "depth"), vec!["1"]);
        assert_eq!(
            header_values(&headers, "content-type"),
            vec!["application/xml; charset=utf-8"]
        );
        assert_eq!(header_values(&headers, "accept"), vec!["text/calendar"]);
        assert_eq!(
            header_values(&headers, "user-agent"),
            vec!["peergent-connector/1"]
        );
        assert_eq!(
            header_values(&headers, "authorization"),
            vec!["Basic YWxpY2U6YXBwLXBhc3M="]
        );
        assert_eq!(
            body,
            build_caldav_freebusy_query(0, 10_000).unwrap().into_bytes()
        );
        let text = String::from_utf8_lossy(&request);
        assert!(!text.contains("app-pass"));
        assert!(!format!("{backend:?}").contains("app-pass"));
    }

    #[test]
    fn caldav_execute_builds_basic_header_for_special_secrets_without_leaks() {
        for (secret, expected) in [
            ("alice:app-pass", "Basic YWxpY2U6YXBwLXBhc3M="),
            ("alice:p:a:s:s", "Basic YWxpY2U6cDphOnM6cw=="),
            (
                "a+b@example.com:p+a/s=s@word",
                "Basic YStiQGV4YW1wbGUuY29tOnArYS9zPXNAd29yZA==",
            ),
        ] {
            let response =
                http_response("200 OK", Some("text/calendar"), &[], &valid_caldav_body());
            let (result, request) =
                call_caldav_execute(response, secret, ConnectorAction::read(0, 10_000));
            assert!(result.is_ok(), "{secret}");
            let (_, headers, _) = parse_http_request(&request);
            assert_eq!(header_values(&headers, "authorization"), vec![expected]);
            assert_eq!(
                headers.iter().filter(|(n, _)| n == "authorization").count(),
                1
            );
        }

        let secret = "alice:supersecret-canary-pass-42";
        for status in ["401 Unauthorized", "500 Internal Server Error"] {
            let response = http_response(status, None, &[], b"");
            let (result, _) =
                call_caldav_execute(response, secret, ConnectorAction::read(0, 10_000));
            let err = result.unwrap_err();
            let rendered = format!("{err} {err:?}");
            assert!(!rendered.contains("supersecret-canary-pass-42"));
            assert!(!rendered.contains("alice:"));
            assert!(!rendered.contains("Basic "));
            assert!(!rendered.contains("YWxpY2U6c3VwZXJzZWNyZXQ="));
        }
    }

    #[test]
    fn caldav_guard_order_rejects_before_network_through_backend_and_router() {
        let (canary, canary_port) = canary_listener();
        let endpoint = format!("http://127.0.0.1:{canary_port}/cal");
        let backend = CalDavCalendarBackend;
        let router = CalendarBackendRouter::default();

        // Wrong kinds fail closed in both directions before endpoint/DNS.
        let http_account = caldav_account(CALENDAR_CALDAV_KIND, &endpoint, "secret-token");
        let err = HttpCalendarBackend
            .query_freebusy(&http_account, &ConnectorAction::read(0, 1000))
            .unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ActionUnavailable);
        let caldav_wrong_kind = caldav_account(CALENDAR_HTTP_KIND, &endpoint, "alice:app-pass");
        let err = backend
            .query_freebusy(&caldav_wrong_kind, &ConnectorAction::read(0, 1000))
            .unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ActionUnavailable);

        let caldav_account_valid =
            caldav_account(CALENDAR_CALDAV_KIND, &endpoint, "alice:app-pass");
        // Write actions are rejected before secret/endpoint validation.
        for write in [
            ConnectorAction::CalendarEventCreate,
            ConnectorAction::CalendarEventDelete,
        ] {
            for result in [
                backend.query_freebusy(&caldav_account_valid, &write),
                router.query_freebusy(&caldav_account_valid, &write),
            ] {
                assert_eq!(
                    result.unwrap_err().code(),
                    ConnectorErrorCode::ActionNotAllowed
                );
            }
        }
        // Malformed CalDAV secret.
        let bad_secret = caldav_account(CALENDAR_CALDAV_KIND, &endpoint, "no-colon-canary");
        for result in [
            backend.query_freebusy(&bad_secret, &ConnectorAction::read(0, 1000)),
            router.query_freebusy(&bad_secret, &ConnectorAction::read(0, 1000)),
        ] {
            assert_eq!(
                result.unwrap_err().code(),
                ConnectorErrorCode::InvalidAction
            );
        }
        // Invalid read window/span.
        for bad_action in [
            ConnectorAction::read(10, 5),
            ConnectorAction::read(0, u64::MAX),
        ] {
            for result in [
                backend.query_freebusy(&caldav_account_valid, &bad_action),
                router.query_freebusy(&caldav_account_valid, &bad_action),
            ] {
                assert_eq!(
                    result.unwrap_err().code(),
                    ConnectorErrorCode::InvalidAction
                );
            }
        }
        // Invalid endpoint (validation happens before any DNS/connection).
        let bad_endpoint = caldav_account(
            CALENDAR_CALDAV_KIND,
            "http://calendar.example.com/cal",
            "alice:app-pass",
        );
        for result in [
            backend.query_freebusy(&bad_endpoint, &ConnectorAction::read(0, 1000)),
            router.query_freebusy(&bad_endpoint, &ConnectorAction::read(0, 1000)),
        ] {
            assert_eq!(
                result.unwrap_err().code(),
                ConnectorErrorCode::EgressBlocked
            );
        }
        // Write actions win over malformed credentials and invalid endpoints.
        let combined_write = caldav_account(CALENDAR_CALDAV_KIND, &endpoint, "no-colon-canary");
        for result in [
            backend.query_freebusy(&combined_write, &ConnectorAction::CalendarEventCreate),
            router.query_freebusy(&combined_write, &ConnectorAction::CalendarEventDelete),
        ] {
            assert_eq!(
                result.unwrap_err().code(),
                ConnectorErrorCode::ActionNotAllowed
            );
        }
        // Out-of-year window fails builder before prepare_http.
        let public_account = caldav_account(
            CALENDAR_CALDAV_KIND,
            "https://calendar.example.com/cal",
            "alice:app-pass",
        );
        let out_of_year = ConnectorAction::read(253_402_300_799_000, 253_402_300_799_000 + 1000);
        for result in [
            backend.query_freebusy(&public_account, &out_of_year),
            router.query_freebusy(&public_account, &out_of_year),
        ] {
            assert_eq!(
                result.unwrap_err().code(),
                ConnectorErrorCode::InvalidWindow
            );
        }
        // Endpoint validation wins over builder year-range failure.
        for result in [
            backend.query_freebusy(&bad_endpoint, &out_of_year),
            router.query_freebusy(&bad_endpoint, &out_of_year),
        ] {
            assert_eq!(
                result.unwrap_err().code(),
                ConnectorErrorCode::EgressBlocked
            );
        }
        // Router unknown kind direct/choice/loopback fail closed.
        assert_eq!(
            router.choice("calendar_unknown").unwrap_err().code(),
            ConnectorErrorCode::ActionUnavailable
        );
        let unknown = caldav_account("calendar_unknown", &endpoint, "alice:app-pass");
        assert_eq!(
            router
                .query_freebusy(&unknown, &ConnectorAction::read(0, 1000))
                .unwrap_err()
                .code(),
            ConnectorErrorCode::ActionUnavailable
        );
        assert_eq!(
            router
                .execute_loopback(
                    "calendar_unknown",
                    &test_loopback_target(canary_port, "/cal"),
                    "alice:app-pass",
                    &ConnectorAction::read(0, 1000)
                )
                .unwrap_err()
                .code(),
            ConnectorErrorCode::ActionUnavailable
        );
        assert_no_connection(&canary);
    }

    #[test]
    fn caldav_execute_validates_content_type_status_encoding_and_body_caps() {
        let empty_body = wrap("").into_bytes();
        for content_type in [
            "text/calendar",
            "text/calendar; charset=utf-8",
            "text/calendar; charset=\"utf-8\"",
            "text/calendar; charset=us-ascii",
            "text/calendar; charset=\"US-ASCII\"",
            "Text/Calendar; Charset=UTF-8",
            "text/calendar; component=vevent",
            "text/calendar; charset=utf-8; method=REQUEST; optinfo=\"a b;c=d\"",
            "text/calendar; X-REPEAT=1; X-REPEAT=2",
        ] {
            let response = http_response("200 OK", Some(content_type), &[], &empty_body);
            let (result, _) =
                call_caldav_execute(response, "alice:app-pass", ConnectorAction::read(0, 1000));
            assert!(
                result.is_ok(),
                "accepted Content-Type failed: {content_type}: {:?}",
                result.err()
            );
        }
        for content_type in [
            None,
            Some("application/json"),
            Some("text/plain"),
            Some("text/calendar2"),
            Some("text/calendar; charset=iso-8859-1"),
            Some("text/calendar; charset=utf-16"),
            Some("text/calendar; charset=utf8"),
            Some("text/calendar; charset=utf-8; charset=us-ascii"),
            Some("text/calendar; charset"),
            Some("text/calendar; charset="),
            Some("text/calendar; charset=\"\""),
            Some("text/calendar; charset = utf-8"),
            Some("text/calendar; charset= utf-8"),
            Some("text/calendar; charset=\"utf-8"),
            Some("text/calendar; charset=\"utf-8\"x"),
            Some("text/calendar; charset=utf-8;"),
            Some("text/calendar; bad name=x"),
            Some("text/calendar; foo=a=b"),
            Some("text/calendar; foo=\"a\"b"),
            Some("text/calendar;; charset=utf-8"),
            Some("text/calendar; component"),
        ] {
            let response = http_response("200 OK", content_type, &[], &empty_body);
            let (result, _) =
                call_caldav_execute(response, "alice:app-pass", ConnectorAction::read(0, 1000));
            let err = result.unwrap_err();
            assert_eq!(
                err.code(),
                ConnectorErrorCode::ProviderBadResponse,
                "rejected Content-Type {content_type:?}"
            );
        }

        for (status, expected) in [
            ("204 No Content", ConnectorErrorCode::ProviderRejected),
            ("207 Multi-Status", ConnectorErrorCode::ProviderRejected),
            ("201 Created", ConnectorErrorCode::ProviderRejected),
            ("202 Accepted", ConnectorErrorCode::ProviderRejected),
            ("401 Unauthorized", ConnectorErrorCode::ProviderAuthFailed),
            ("403 Forbidden", ConnectorErrorCode::ProviderAuthFailed),
            (
                "429 Too Many Requests",
                ConnectorErrorCode::ProviderRateLimited,
            ),
            ("404 Not Found", ConnectorErrorCode::ProviderRejected),
            ("400 Bad Request", ConnectorErrorCode::ProviderRejected),
            ("409 Conflict", ConnectorErrorCode::ProviderRejected),
            (
                "412 Precondition Failed",
                ConnectorErrorCode::ProviderRejected,
            ),
            (
                "500 Internal Server Error",
                ConnectorErrorCode::ProviderRejected,
            ),
            ("501 Not Implemented", ConnectorErrorCode::ProviderRejected),
            (
                "503 Service Unavailable",
                ConnectorErrorCode::ProviderRejected,
            ),
            (
                "507 Insufficient Storage",
                ConnectorErrorCode::ProviderRejected,
            ),
        ] {
            let response = http_response(status, Some("text/calendar"), &[], &[][..]);
            let (result, _) =
                call_caldav_execute(response, "alice:app-pass", ConnectorAction::read(0, 1000));
            assert_eq!(result.unwrap_err().code(), expected, "status {status}");
        }

        for encoding in ["gzip", "br", "deflate"] {
            let response = http_response(
                "200 OK",
                Some("text/calendar"),
                &[("Content-Encoding", encoding)],
                &empty_body,
            );
            let (result, _) =
                call_caldav_execute(response, "alice:app-pass", ConnectorAction::read(0, 1000));
            assert_eq!(
                result.unwrap_err().code(),
                ConnectorErrorCode::ProviderBadResponse
            );
        }
        for encoding in ["identity", "Identity"] {
            let response = http_response(
                "200 OK",
                Some("text/calendar"),
                &[("Content-Encoding", encoding)],
                &empty_body,
            );
            let (result, _) =
                call_caldav_execute(response, "alice:app-pass", ConnectorAction::read(0, 1000));
            assert!(result.is_ok(), "encoding {encoding}");
        }

        let cap_body = body_with_exact_size(MAX_CALDAV_RESPONSE_BYTES);
        let response = http_response("200 OK", Some("text/calendar"), &[], cap_body.as_bytes());
        let (result, _) =
            call_caldav_execute(response, "alice:app-pass", ConnectorAction::read(0, 1000));
        assert_eq!(result.unwrap(), Vec::<FreeBusySlot>::new());
        let over_body = body_with_exact_size(MAX_CALDAV_RESPONSE_BYTES + 1);
        let response = http_response("200 OK", Some("text/calendar"), &[], over_body.as_bytes());
        let (result, _) =
            call_caldav_execute(response, "alice:app-pass", ConnectorAction::read(0, 1000));
        assert_eq!(
            result.unwrap_err().code(),
            ConnectorErrorCode::ResponseTooLarge
        );

        let canary = "CALDAV-HTTP-CANARY-TITLE-7f3a9b2c";
        for body in [
            format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nSUMMARY:{canary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            ),
            format!(
                "<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\">{canary}</D:multistatus>"
            ),
            format!("{{\"slots\":[],\"canary\":\"{canary}\"}}"),
            wrap(&format!("SUMMARY:{canary}\r\n")),
        ] {
            let response = http_response("200 OK", Some("text/calendar"), &[], body.as_bytes());
            let (result, _) =
                call_caldav_execute(response, "alice:app-pass", ConnectorAction::read(0, 1000));
            let err = result.unwrap_err();
            assert_eq!(err.code(), ConnectorErrorCode::ProviderBadResponse);
            let rendered = format!("{err} {err:?}");
            assert!(!rendered.contains(canary));
        }
    }

    #[test]
    fn caldav_redirect_statuses_never_follow_and_never_contact_location() {
        for status in [
            "301 Moved Permanently",
            "302 Found",
            "303 See Other",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
            let (canary, canary_port) = canary_listener();
            let location = format!("http://127.0.0.1:{canary_port}/redirect-target");
            let response = http_response(status, None, &[("Location", &location)], &[]);
            let (result, request) =
                call_caldav_execute(response, "alice:app-pass", ConnectorAction::read(0, 1000));
            assert_eq!(
                result.unwrap_err().code(),
                ConnectorErrorCode::EgressBlocked,
                "{status}"
            );
            let (line, _, _) = parse_http_request(&request);
            assert!(line.starts_with("REPORT /calendars/work/ HTTP/1.1"));
            assert_no_connection(&canary);
        }
    }

    #[test]
    fn proxy_environment_is_ignored_for_caldav_requests() {
        if std::env::var_os("PEERGENT_CALDAV_PROXY_CHILD").is_some() {
            let response =
                http_response("200 OK", Some("text/calendar"), &[], &valid_caldav_body());
            let (port, handle) = spawn_stub(response);
            let target = test_loopback_target(port, "/calendars/work/");
            let slots = CalDavCalendarBackend
                .execute(&target, "alice:app-pass", &ConnectorAction::read(0, 10_000))
                .unwrap();
            assert_eq!(slots.len(), 2);
            let _ = handle.join();
            return;
        }
        let (canary, canary_port) = canary_listener();
        let proxy = format!("http://127.0.0.1:{canary_port}");
        let exe = std::env::current_exe().unwrap();
        let output = Command::new(exe)
            .arg("--exact")
            .arg("caldav::tests::proxy_environment_is_ignored_for_caldav_requests")
            .arg("--nocapture")
            .env("PEERGENT_CALDAV_PROXY_CHILD", "1")
            .env("HTTP_PROXY", &proxy)
            .env("HTTPS_PROXY", &proxy)
            .env("http_proxy", &proxy)
            .env("https_proxy", &proxy)
            .env("ALL_PROXY", &proxy)
            .env("all_proxy", &proxy)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "proxy child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_no_connection(&canary);
    }

    #[test]
    fn default_worker_backend_routes_selected_caldav_and_http_loopback_backends() {
        let backend = worker::default_backend();
        assert_eq!(
            backend.choice(CALENDAR_CALDAV_KIND).unwrap(),
            BackendChoice::CalDav
        );
        assert_eq!(
            backend.choice(CALENDAR_HTTP_KIND).unwrap(),
            BackendChoice::Http
        );

        let (port, handle) = spawn_stub(http_response(
            "200 OK",
            Some("text/calendar"),
            &[],
            &valid_caldav_body(),
        ));
        let target = test_loopback_target(port, "/calendars/work/");
        let slots = backend
            .execute_loopback(
                CALENDAR_CALDAV_KIND,
                &target,
                "alice:app-pass",
                &ConnectorAction::read(0, 10_000),
            )
            .unwrap();
        assert_eq!(slots.len(), 2);
        let request = handle.join().unwrap();
        let (line, headers, body) = parse_http_request(&request);
        assert_eq!(line, "REPORT /calendars/work/ HTTP/1.1");
        assert_eq!(
            header_values(&headers, "authorization"),
            vec!["Basic YWxpY2U6YXBwLXBhc3M="]
        );
        assert_eq!(
            body,
            build_caldav_freebusy_query(0, 10_000).unwrap().into_bytes()
        );

        let json_body = br#"{"slots":[{"start_ms":0,"end_ms":1000,"busy":true}]}"#;
        let (port, handle) = spawn_stub(http_response(
            "200 OK",
            Some("application/json"),
            &[],
            json_body,
        ));
        let target = test_loopback_target(port, "/freebusy");
        let slots = backend
            .execute_loopback(
                CALENDAR_HTTP_KIND,
                &target,
                "http-secret-token",
                &ConnectorAction::read(0, 10_000),
            )
            .unwrap();
        assert_eq!(
            slots,
            vec![FreeBusySlot {
                start_ms: 0,
                end_ms: 1000,
                busy: true
            }]
        );
        let request = handle.join().unwrap();
        let (line, headers, _) = parse_http_request(&request);
        assert_eq!(line, "POST /freebusy HTTP/1.1");
        assert_eq!(
            header_values(&headers, "authorization"),
            vec!["Bearer http-secret-token"]
        );
        assert_eq!(
            header_values(&headers, "content-type"),
            vec!["application/json"]
        );

        let (canary, canary_port) = canary_listener();
        let unknown = caldav_account(
            "calendar_unknown",
            &format!("http://127.0.0.1:{canary_port}/cal"),
            "alice:app-pass",
        );
        assert_eq!(
            backend
                .query_freebusy(&unknown, &ConnectorAction::read(0, 1000))
                .unwrap_err()
                .code(),
            ConnectorErrorCode::ActionUnavailable
        );
        assert_eq!(
            backend.choice("calendar_unknown").unwrap_err().code(),
            ConnectorErrorCode::ActionUnavailable
        );
        assert_no_connection(&canary);
    }
}
