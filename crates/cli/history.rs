use crate::Result;
use jiff::Zoned;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params, types::ValueRef};
use serde::Serialize;
use std::{fs, path::Path};
use wirepulse_core::{
    Diagnostics, MAX_LOADED_PROBES_PER_DIRECTION, MAX_STREAMS, Measurement, Profile, Route,
};

#[derive(Clone, Debug, Serialize)]
pub struct Run {
    pub id: i64,
    pub tested_at: String,
    /// Distinguish a measured zero from a missing legacy value.
    #[serde(skip)]
    pub jitter_recorded: bool,
    #[serde(flatten)]
    pub data: Measurement,
}

impl Run {
    pub fn now(data: Measurement) -> Self {
        Self {
            id: 0,
            tested_at: Zoned::now().strftime("%Y-%m-%d %H:%M").to_string(),
            jitter_recorded: true,
            data,
        }
    }
    pub fn redact(&mut self) {
        self.data.profile = Profile::default()
    }
}

const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

pub struct History(Connection);

impl History {
    /// Read preferences without creating files or migrating an older results table.
    pub fn preferences(path: &Path) -> Result<Option<Self>> {
        if path.is_symlink() {
            return Err("The history database cannot be a symbolic link".into());
        }
        if !path.try_exists()? {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let found: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='preferences')",
            [],
            |r| r.get(0),
        )?;
        Ok(found.then_some(Self(conn)))
    }

    pub fn open(path: &Path) -> Result<Self> {
        if path.is_symlink() {
            return Err("The history database cannot be a symbolic link".into());
        }
        if let Some(parent) = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && !p.exists())
        {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(parent)?;
        }
        if !path.exists() {
            let mut opts = fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(path)?;
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.execute_batch("PRAGMA secure_delete = ON;
            CREATE TABLE IF NOT EXISTS results (
            id INTEGER PRIMARY KEY AUTOINCREMENT, tested_at TEXT NOT NULL,
            ping_ms REAL NOT NULL, download_mbps REAL NOT NULL, upload_mbps REAL NOT NULL,
            isp TEXT, location TEXT, ip TEXT, iface TEXT, vpn TEXT, down_mb REAL, up_mb REAL, edge TEXT,
            jitter_ms REAL, server TEXT, protocol TEXT, lan_ip TEXT, diagnostics TEXT);
            CREATE TABLE IF NOT EXISTS preferences(key TEXT PRIMARY KEY, value TEXT NOT NULL);")?;
        let names = columns(&conn)?;
        for (name, migration) in [
            ("isp", "ALTER TABLE results ADD COLUMN isp TEXT"),
            ("location", "ALTER TABLE results ADD COLUMN location TEXT"),
            ("ip", "ALTER TABLE results ADD COLUMN ip TEXT"),
            ("iface", "ALTER TABLE results ADD COLUMN iface TEXT"),
            ("vpn", "ALTER TABLE results ADD COLUMN vpn TEXT"),
            ("down_mb", "ALTER TABLE results ADD COLUMN down_mb REAL"),
            ("up_mb", "ALTER TABLE results ADD COLUMN up_mb REAL"),
            ("edge", "ALTER TABLE results ADD COLUMN edge TEXT"),
            ("jitter_ms", "ALTER TABLE results ADD COLUMN jitter_ms REAL"),
            ("server", "ALTER TABLE results ADD COLUMN server TEXT"),
            ("protocol", "ALTER TABLE results ADD COLUMN protocol TEXT"),
            ("lan_ip", "ALTER TABLE results ADD COLUMN lan_ip TEXT"),
            (
                "diagnostics",
                "ALTER TABLE results ADD COLUMN diagnostics TEXT",
            ),
        ] {
            if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                conn.execute(migration, [])?;
            }
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_results_route_size ON results(server, down_mb, up_mb, id DESC);
             CREATE INDEX IF NOT EXISTS idx_results_tested_at ON results(tested_at);",
        )?;
        Ok(Self(conn))
    }
    pub fn save(&self, run: &Run) -> Result<i64> {
        let m = &run.data;
        let p = &m.profile;
        let diagnostics = m
            .diagnostics
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        self.0.execute(
            "INSERT INTO results(tested_at,ping_ms,download_mbps,upload_mbps,down_mb,up_mb,
                jitter_ms,isp,location,ip,iface,vpn,edge,server,protocol,lan_ip,diagnostics)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                run.tested_at,
                m.ping_ms,
                m.download_mbps,
                m.upload_mbps,
                m.down_mb,
                m.up_mb,
                run.jitter_recorded.then_some(m.jitter_ms),
                p.isp,
                p.location,
                p.ip,
                p.iface,
                p.vpn,
                p.edge,
                p.server,
                p.protocol,
                p.lan_ip,
                diagnostics
            ],
        )?;
        Ok(self.0.last_insert_rowid())
    }
    #[cfg(any(feature = "tui", test))]
    pub fn delete(&self, id: i64) -> Result<()> {
        if self.0.execute("DELETE FROM results WHERE id=?", [id])? != 1 {
            return Err("Record no longer exists".into());
        }
        Ok(())
    }
    #[cfg(test)]
    pub fn result_count(&self) -> Result<usize> {
        let count: i64 = self
            .0
            .query_row("SELECT COUNT(*) FROM results", [], |r| r.get(0))?;
        Ok(count.try_into()?)
    }
    #[cfg(any(feature = "tui", test))]
    pub fn clear_preview(&mut self) -> Result<(i64, usize, Vec<Run>)> {
        // Count and visible rows must describe the same snapshot, including
        // replacements committed before the operator pressed X.
        let tx = self.0.transaction()?;
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM results", [], |row| row.get(0))?;
        let version = tx.query_row("PRAGMA data_version", [], |row| row.get(0))?;
        let rows = query(&tx, 500, false)?;
        tx.commit()?;
        Ok((version, count.try_into()?, rows))
    }
    #[cfg(any(feature = "tui", test))]
    pub fn clear_results(&mut self, count: usize, version: i64) -> Result<()> {
        // Lock before checking for external commits. Legacy SQLite tables can
        // reuse IDs, so neither a matching count nor the last ID proves identity.
        let tx = self
            .0
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current: i64 = tx.query_row("PRAGMA data_version", [], |row| row.get(0))?;
        if current != version || tx.execute("DELETE FROM results", [])? != count {
            return Err("History changed. Reopen before clearing results.".into());
        }
        tx.commit()?;
        // Rows are already deleted and zeroed via secure_delete = ON; a busy reader
        // during page compaction must not report clear as failed.
        drop(self.0.execute_batch("VACUUM;"));
        Ok(())
    }
    pub fn pref(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .0
            .query_row("SELECT value FROM preferences WHERE key=?", [key], |row| {
                row.get(0)
            })
            .optional()?)
    }
    #[cfg(any(feature = "tui", test))]
    pub fn set_pref(&self, key: &str, value: &str) -> Result<()> {
        self.0.execute("INSERT INTO preferences VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[key,value])?;
        Ok(())
    }
    #[cfg(any(feature = "tui", test))]
    pub fn latest(&self) -> Result<Vec<Run>> {
        query(&self.0, 500, false)
    }
}

fn columns(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    conn.prepare("PRAGMA table_info(results)")?
        .query_map([], |r| r.get(1))?
        .collect()
}

fn display_text(row: &rusqlite::Row<'_>, index: Option<usize>) -> rusqlite::Result<String> {
    let Some(index) = index else {
        return Ok(String::new());
    };
    let cleaned: String = row
        .get::<_, Option<String>>(index)?
        .unwrap_or_default()
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{061c}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .collect();
    Ok(cleaned.trim().chars().take(160).collect())
}

const MAX_DIAGNOSTICS_BYTES: usize = 2048;
const MB: u64 = 1_000_000;
const BASE_REPLY_BYTES: u64 = 64 * 1024;
// The engine counts generated upload blocks, not bytes on the wire.
const UPLOAD_BLOCK_BYTES: u64 = 16 * 1024;

fn valid_upload_only_prior(d: &Diagnostics, up_mb: f64) -> bool {
    if d.prior_download_bytes != 0 {
        return false;
    }
    if !d.retry {
        return true;
    }
    if up_mb == 10.0 {
        d.prior_upload_bytes <= 10 * MB
            && (d.streams.is_some()
                || d.prior_upload_bytes == 10 * MB
                || d.prior_upload_bytes.is_multiple_of(UPLOAD_BLOCK_BYTES))
    } else if up_mb == 15.0 {
        d.prior_upload_bytes <= 25 * MB
            && (d.streams.is_some()
                || d.prior_upload_bytes == 20 * MB
                || d.prior_upload_bytes == 25 * MB
                || d.prior_upload_bytes.is_multiple_of(UPLOAD_BLOCK_BYTES))
    } else {
        false
    }
}

fn valid_prior_bytes(d: &Diagnostics, down_mb: f64, up_mb: f64) -> bool {
    let down_only = down_mb > 0.0 && up_mb == 0.0;
    let up_only = down_mb == 0.0 && up_mb > 0.0;
    if !down_only && !up_only && !(down_mb > 0.0 && up_mb > 0.0) {
        return false;
    }
    if (!d.retry && (d.prior_download_bytes != 0 || d.prior_upload_bytes != 0))
        || (d.retry && d.loaded.is_some())
    {
        return false;
    }
    if down_only {
        // Download-only never runs upload and only records downloaded bytes after 200 OK.
        return d.prior_download_bytes == 0 && d.prior_upload_bytes == 0;
    }
    if up_only {
        return valid_upload_only_prior(d, up_mb);
    }
    let Some(size) = [25_u32, 50, 100]
        .into_iter()
        .find(|&mb| f64::from(mb) == down_mb)
    else {
        return false;
    };
    let Ok((_, primary_up)) = Route::Cloudflare.payload(size) else {
        return false;
    };
    let primary_down_bytes = u64::from(size) * MB;
    let primary_up_bytes = u64::from(primary_up) * MB;
    // Only a complete primary download can precede an upload refusal.
    (d.prior_download_bytes == 0 || d.prior_download_bytes == primary_down_bytes)
        && d.prior_upload_bytes <= primary_up_bytes
        && (d.streams.is_some()
            || d.prior_upload_bytes == primary_up_bytes
            || d.prior_upload_bytes.is_multiple_of(UPLOAD_BLOCK_BYTES))
        && (d.prior_upload_bytes == 0 || d.prior_download_bytes > 0)
}

// Borrow the SQLite value so an oversized import never becomes an owned JSON string.
// A bad optional value must not hide the rest of the measurement.
fn read_diagnostics(
    row: &rusqlite::Row<'_>,
    index: Option<usize>,
    server: Option<usize>,
    down_mb: f64,
    up_mb: f64,
) -> Option<Diagnostics> {
    let ValueRef::Text(bytes) = row.get_ref(index?).ok()? else {
        return None;
    };
    if bytes.len() > MAX_DIAGNOSTICS_BYTES || !bytes.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    let d: Diagnostics = serde_json::from_slice(bytes).ok()?;
    if !valid_prior_bytes(&d, down_mb, up_mb) {
        return None;
    }
    // A redacted row can omit its host. Accept numeric data only if a route could
    // have produced it; never infer or expose a host for that row.
    let host = match server {
        Some(i) => row
            .get_ref(i)
            .ok()?
            .as_str_or_null()
            .ok()?
            .unwrap_or_default(),
        None => "",
    };
    let valid_route = peer_accepts_diagnostics(host, down_mb, up_mb, &d)
        || Route::ALL
            .into_iter()
            .any(|route| route_accepts_diagnostics(route, host, down_mb, up_mb, &d));
    (valid_route
        && valid_timings(&d, down_mb, up_mb)
        && valid_utc_fields(&d)
        && valid_stream_and_trace_fields(&d))
    .then_some(d)
}

fn valid_trace_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && s.bytes().any(|b| b != b'0')
}

fn valid_stream_and_trace_fields(d: &Diagnostics) -> bool {
    d.streams.is_none_or(|s| (2..=MAX_STREAMS).contains(&s))
        && d.trace_id.as_deref().is_none_or(valid_trace_id)
}

fn peer_accepts_diagnostics(host: &str, down_mb: f64, up_mb: f64, d: &Diagnostics) -> bool {
    if host != "peer" || d.retry {
        return false;
    }
    let matching_up = [25_u32, 50, 100].into_iter().find_map(|s| {
        let (d_mb, u_mb) = wirepulse_core::payload(s).ok()?;
        if (f64::from(d_mb) == down_mb && f64::from(u_mb) == up_mb)
            || (down_mb == 0.0 && f64::from(u_mb) == up_mb)
        {
            Some(u64::from(u_mb))
        } else if f64::from(d_mb) == down_mb && up_mb == 0.0 {
            Some(0)
        } else {
            None
        }
    });
    let Some(up) = matching_up else {
        return false;
    };
    let stream_count = u64::from(d.streams.unwrap_or(1));
    let reply_budget = if up == 0 {
        0
    } else {
        BASE_REPLY_BYTES.saturating_mul(stream_count)
    };
    d.echo_bytes <= reply_budget
}

fn valid_utc_timestamp(s: &str) -> bool {
    (20..=32).contains(&s.len())
        && s.ends_with('Z')
        && s.as_bytes().get(10) == Some(&b'T')
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b':' | b'T' | b'.' | b'Z'))
        && s.parse::<jiff::Timestamp>().is_ok()
}

fn valid_utc_fields(d: &Diagnostics) -> bool {
    d.started_at_utc.as_deref().is_none_or(valid_utc_timestamp)
        && d.finished_at_utc.as_deref().is_none_or(valid_utc_timestamp)
}

#[derive(serde::Deserialize)]
struct ProxiedFlag {
    #[serde(default)]
    proxied: bool,
}

fn raw_proxied_flag(row: &rusqlite::Row<'_>, index: usize) -> bool {
    let Ok(ValueRef::Text(bytes)) = row.get_ref(index) else {
        return false;
    };
    if bytes.len() > MAX_DIAGNOSTICS_BYTES || !bytes.trim_ascii_start().starts_with(b"{") {
        return false;
    }
    serde_json::from_slice::<ProxiedFlag>(bytes)
        .map(|flag| flag.proxied)
        .unwrap_or(false)
}

fn route_accepts_diagnostics(
    route: Route,
    host: &str,
    down_mb: f64,
    up_mb: f64,
    d: &Diagnostics,
) -> bool {
    const LEGACY_UPLOAD_HOST: &str = "postman-echo.com";
    let cloudflare = route == Route::Cloudflare;
    let legacy_echo = if host.is_empty() {
        !cloudflare
    } else {
        let pair = host.split_once(" / ").unwrap_or((host, host));
        if pair == (route.download_host(), route.upload_host()) {
            false
        } else if !cloudflare && pair == (route.download_host(), LEGACY_UPLOAD_HOST) {
            true
        } else {
            return false;
        }
    };
    let matching_up = [25_u32, 50, 100].into_iter().find_map(|s| {
        let (d_mb, u_mb) = route.payload(s).ok()?;
        if (f64::from(d_mb) == down_mb && f64::from(u_mb) == up_mb)
            || (down_mb == 0.0 && f64::from(u_mb) == up_mb)
        {
            Some(u64::from(u_mb))
        } else if f64::from(d_mb) == down_mb && up_mb == 0.0 {
            Some(0)
        } else {
            None
        }
    });
    let Some(up) = matching_up else {
        return false;
    };
    let stream_count = u64::from(d.streams.unwrap_or(1));
    let reply_budget = if up == 0 {
        0
    } else {
        BASE_REPLY_BYTES.saturating_mul(stream_count) + if legacy_echo { 2 * up * MB } else { 0 }
    };
    d.echo_bytes <= reply_budget
        && (!d.retry || route == Route::Nuremberg)
        && (d.loaded.is_none() || cloudflare)
}

fn valid_timings(d: &Diagnostics, down_mb: f64, up_mb: f64) -> bool {
    let valid_ms = |ms: f64| (0.0..=120_000.0).contains(&ms);
    // One probe warms the connection. A median needs at least three scored samples.
    let valid_loaded = |ms: Option<f64>, count: u32, duration: f64, active: bool| {
        if !active {
            return ms.is_none() && count == 0;
        }
        // Every scored request follows a 50 ms gap. For 2k samples the
        // middle pair sums to twice the median and the k-1 above them
        // are at least that median. For 2k+1 the upper k+1 suffice.
        count < MAX_LOADED_PROBES_PER_DIRECTION
            && ms.is_some() == (count >= 3)
            && ms.is_none_or(valid_ms)
            && f64::from(count) * 50.0 + f64::from(count / 2 + 1) * ms.unwrap_or_default()
                <= duration
    };
    let down_ok = if down_mb > 0.0 {
        d.download_ms > 0.0 && valid_ms(d.download_ms)
    } else {
        d.download_ms == 0.0
    };
    let up_ok = if up_mb > 0.0 {
        d.upload_ms > 0.0 && valid_ms(d.upload_ms)
    } else {
        d.upload_ms == 0.0
    };
    down_ok
        && up_ok
        && d.loaded.as_ref().is_none_or(|loaded| {
            valid_loaded(
                loaded.download_ms,
                loaded.download_samples,
                d.download_ms,
                down_mb > 0.0,
            ) && valid_loaded(
                loaded.upload_ms,
                loaded.upload_samples,
                d.upload_ms,
                up_mb > 0.0,
            )
        })
}

#[derive(Clone, Debug, Default)]
pub struct Filter {
    pub since: Option<String>,
    pub until: Option<String>,
    pub route: Option<Route>,
    pub offset: usize,
}

fn parse_u32_part(s: &str, min: u32, max: u32) -> Option<u32> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok().filter(|v| (min..=max).contains(v))
}

/// Validate `YYYY-MM-DD`, `YYYY-MM-DD HH:MM`, or `YYYY-MM-DD HH:MM:SS`
/// (also accepting a `T` separator) and normalize to `tested_at` lexical order.
pub fn validate_timestamp(input: &str, end_of_day: bool) -> Result<String> {
    let trimmed = input.trim();
    let (date, time) = if let Some((d, t)) = trimmed.split_once([' ', 'T']) {
        (d, Some(t))
    } else {
        (trimmed, None)
    };
    let mut dparts = date.split('-');
    let (Some(y), Some(m), Some(day), None) =
        (dparts.next(), dparts.next(), dparts.next(), dparts.next())
    else {
        return Err(
            format!("Invalid timestamp {input:?}: use YYYY-MM-DD or YYYY-MM-DD HH:MM").into(),
        );
    };
    let (Some(year), Some(month), Some(day_num)) = (
        (y.len() == 4)
            .then(|| parse_u32_part(y, 1970, 9999))
            .flatten(),
        (m.len() == 2).then(|| parse_u32_part(m, 1, 12)).flatten(),
        (day.len() == 2)
            .then(|| parse_u32_part(day, 1, 31))
            .flatten(),
    ) else {
        return Err(format!("Invalid date in timestamp {input:?}").into());
    };
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let max_day = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day_num > max_day {
        return Err(format!("Invalid calendar day in timestamp {input:?}").into());
    }
    let Some(t) = time else {
        return Ok(if end_of_day {
            format!("{date} 23:59:59")
        } else {
            format!("{date} 00:00")
        });
    };
    let mut tparts = t.split(':');
    let (Some(hh), Some(mm), ss, extra) =
        (tparts.next(), tparts.next(), tparts.next(), tparts.next())
    else {
        return Err(format!("Invalid time in timestamp {input:?}: use HH:MM").into());
    };
    if extra.is_some()
        || hh.len() != 2
        || mm.len() != 2
        || parse_u32_part(hh, 0, 23).is_none()
        || parse_u32_part(mm, 0, 59).is_none()
    {
        return Err(format!("Invalid time in timestamp {input:?}").into());
    }
    if let Some(sec) = ss {
        if sec.len() != 2 || parse_u32_part(sec, 0, 59).is_none() {
            return Err(format!("Invalid seconds in timestamp {input:?}").into());
        }
        if sec == "00" {
            Ok(format!("{date} {hh}:{mm}"))
        } else {
            Ok(format!("{date} {hh}:{mm}:{sec}"))
        }
    } else {
        Ok(format!("{date} {hh}:{mm}"))
    }
}

fn route_server_pair(route: Route) -> (String, String) {
    if route == Route::Cloudflare {
        let host = route.download_host().to_owned();
        (host.clone(), host)
    } else {
        (
            format!("{} / {}", route.download_host(), route.upload_host()),
            format!("{} / postman-echo.com", route.download_host()),
        )
    }
}

struct PreparedFilter {
    since: Option<String>,
    until: Option<String>,
    servers: Option<(String, String)>,
    empty_match: bool,
}

fn prepare_filter(conn: &Connection, filter: &Filter) -> Result<PreparedFilter> {
    let since = match &filter.since {
        Some(ts) => Some(validate_timestamp(ts, false)?),
        None => None,
    };
    let until = match &filter.until {
        Some(ts) => Some(validate_timestamp(ts, true)?),
        None => None,
    };
    let (servers, empty_match) = if let Some(route) = filter.route {
        let has_server = columns(conn)?
            .iter()
            .any(|name| name.eq_ignore_ascii_case("server"));
        if has_server {
            (Some(route_server_pair(route)), false)
        } else {
            (None, true)
        }
    } else {
        (None, false)
    };
    Ok(PreparedFilter {
        since,
        until,
        servers,
        empty_match,
    })
}

fn query(conn: &Connection, limit: i64, private: bool) -> Result<Vec<Run>> {
    let empty = PreparedFilter {
        since: None,
        until: None,
        servers: None,
        empty_match: false,
    };
    query_filtered(conn, &empty, limit, 0, private)
}

fn query_filtered(
    conn: &Connection,
    filter: &PreparedFilter,
    limit: i64,
    offset: i64,
    private: bool,
) -> Result<Vec<Run>> {
    if filter.empty_match {
        return Ok(Vec::new());
    }
    // Older databases can omit optional columns. Resolve names once, using
    // SQLite's case-insensitive matching, without migrating read-only files.
    const SQL_NO_ROUTE: &str = "SELECT * FROM results WHERE (?1 IS NULL OR tested_at >= ?1) AND (?2 IS NULL OR tested_at <= ?2) ORDER BY id DESC LIMIT ?3 OFFSET ?4";
    const SQL_WITH_ROUTE: &str = "SELECT * FROM results WHERE (?1 IS NULL OR tested_at >= ?1) AND (?2 IS NULL OR tested_at <= ?2) AND server IN (?3, ?4) ORDER BY id DESC LIMIT ?5 OFFSET ?6";
    let sql = if filter.servers.is_some() {
        SQL_WITH_ROUTE
    } else {
        SQL_NO_ROUTE
    };
    let mut stmt = conn.prepare(sql)?;
    let id = stmt.column_index("id")?;
    let tested_at = stmt.column_index("tested_at")?;
    let ping = stmt.column_index("ping_ms")?;
    let download = stmt.column_index("download_mbps")?;
    let upload = stmt.column_index("upload_mbps")?;
    let optional = |name: &str| stmt.column_index(name).ok();
    let down = optional("down_mb");
    let up = optional("up_mb");
    let jitter = optional("jitter_ms");
    let diagnostics = optional("diagnostics");
    let isp = optional("isp");
    let location = optional("location");
    let ip = optional("ip");
    let iface = optional("iface");
    let vpn = optional("vpn");
    let edge = optional("edge");
    let server = optional("server");
    let protocol = optional("protocol");
    let lan_ip = optional("lan_ip");
    use rusqlite::types::Value as SqlVal;
    let opt_text = |s: &Option<String>| match s {
        Some(v) => SqlVal::Text(v.clone()),
        None => SqlVal::Null,
    };
    let mut all_args = Vec::with_capacity(6);
    all_args.push(opt_text(&filter.since));
    all_args.push(opt_text(&filter.until));
    if let Some((h1, h2)) = &filter.servers {
        all_args.push(SqlVal::Text(h1.clone()));
        all_args.push(SqlVal::Text(h2.clone()));
    }
    all_args.push(SqlVal::Integer(limit));
    all_args.push(SqlVal::Integer(offset));
    let rows = stmt.query_map(rusqlite::params_from_iter(all_args.iter()), |r| {
        let number = |index: Option<usize>| match index {
            Some(i) => r.get::<_, Option<f64>>(i),
            None => Ok(None),
        };
        let text = |index| display_text(r, index);
        let profile = if private {
            Profile::default()
        } else {
            Profile {
                isp: text(isp)?,
                location: text(location)?,
                ip: text(ip)?,
                iface: text(iface)?,
                vpn: text(vpn)?,
                edge: text(edge)?,
                server: text(server)?,
                protocol: text(protocol)?,
                lan_ip: text(lan_ip)?,
            }
        };
        let down_mb = number(down)?.unwrap_or_default();
        let up_mb = number(up)?.unwrap_or_default();
        let jitter_ms = number(jitter)?;
        Ok(Run {
            id: r.get(id)?,
            tested_at: text(Some(tested_at))?,
            jitter_recorded: jitter_ms.is_some(),
            data: Measurement {
                ping_ms: r.get(ping)?,
                download_mbps: r.get(download)?,
                upload_mbps: r.get(upload)?,
                down_mb,
                up_mb,
                jitter_ms: jitter_ms.unwrap_or_default(),
                diagnostics: read_diagnostics(r, diagnostics, server, down_mb, up_mb),
                profile,
            },
        })
    })?;
    let mut out = Vec::with_capacity(usize::try_from(limit).unwrap_or(32).min(256));
    for item in rows {
        out.push(item?);
    }
    Ok(out)
}

pub fn read(path: &Path, limit: usize, private: bool) -> Result<(usize, Vec<Run>)> {
    let (total, _, rows) = read_filtered(path, limit, private, &Filter::default())?;
    Ok((total, rows))
}

pub fn read_filtered(
    path: &Path,
    limit: usize,
    private: bool,
    filter: &Filter,
) -> Result<(usize, usize, Vec<Run>)> {
    if path.is_symlink() {
        return Err("The history database cannot be a symbolic link".into());
    }
    // Validate filter timestamps even when the database does not yet exist.
    if let Some(since) = &filter.since {
        validate_timestamp(since, false)?;
    }
    if let Some(until) = &filter.until {
        validate_timestamp(until, true)?;
    }
    if !path.try_exists()? {
        return Ok((0, 0, Vec::new()));
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    if empty_schema(&conn)? {
        return Ok((0, 0, Vec::new()));
    }
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM results", [], |r| r.get(0))?;
    let prepared = prepare_filter(&conn, filter)?;
    let matched: i64 = if prepared.empty_match {
        0
    } else if prepared.since.is_none() && prepared.until.is_none() && prepared.servers.is_none() {
        total
    } else if let Some((h1, h2)) = &prepared.servers {
        conn.query_row(
            "SELECT COUNT(*) FROM results WHERE (?1 IS NULL OR tested_at >= ?1) AND (?2 IS NULL OR tested_at <= ?2) AND server IN (?3, ?4)",
            params![prepared.since.as_deref(), prepared.until.as_deref(), h1, h2],
            |r| r.get(0),
        )?
    } else {
        conn.query_row(
            "SELECT COUNT(*) FROM results WHERE (?1 IS NULL OR tested_at >= ?1) AND (?2 IS NULL OR tested_at <= ?2)",
            params![prepared.since.as_deref(), prepared.until.as_deref()],
            |r| r.get(0),
        )?
    };
    let lim: i64 = if limit == 0 { -1 } else { limit.try_into()? };
    let off: i64 = filter.offset.try_into()?;
    let rows = query_filtered(&conn, &prepared, lim, off, private)?;
    Ok((total.try_into()?, matched.try_into()?, rows))
}

pub fn prune_preview(path: &Path, before: &str) -> Result<usize> {
    let cutoff = validate_timestamp(before, false)?;
    if path.is_symlink() {
        return Err("The history database cannot be a symbolic link".into());
    }
    if !path.try_exists()? {
        return Ok(0);
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    if empty_schema(&conn)? {
        return Ok(0);
    }
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM results WHERE tested_at < ?1",
        [cutoff],
        |r| r.get(0),
    )?;
    Ok(count.try_into()?)
}

pub fn prune_before(path: &Path, before: &str) -> Result<usize> {
    let cutoff = validate_timestamp(before, false)?;
    if path.is_symlink() {
        return Err("The history database cannot be a symbolic link".into());
    }
    if !path.try_exists()? {
        return Ok(0);
    }
    let mut db = History::open(path)?;
    let tx =
        db.0.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let deleted = tx.execute("DELETE FROM results WHERE tested_at < ?1", [cutoff])?;
    tx.commit()?;
    if deleted > 0 && db.0.execute_batch("VACUUM;").is_err() {
        // Rows are already committed and zeroed via secure_delete = ON; a busy reader
        // during VACUUM must not report prune as failed.
    }
    Ok(deleted)
}

/// Fetch up to `limit` older direct runs matching the target run's server and
/// payload budget so small `--history N` exports still compute full personal
/// baselines. Proxied runs are isolated from direct baselines.
pub fn prior_matching(path: &Path, target: &Run, limit: usize) -> Result<Vec<Run>> {
    if limit == 0 || path.is_symlink() || !path.try_exists()? {
        return Ok(Vec::new());
    }
    let m = &target.data;
    if m.diagnostics.as_ref().is_some_and(|d| d.proxied)
        || m.profile.server.is_empty()
        || m.profile.server == "peer"
        || !m.down_mb.is_finite()
        || !m.up_mb.is_finite()
        || m.down_mb <= 0.0
        || m.up_mb <= 0.0
    {
        return Ok(Vec::new());
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    if empty_schema(&conn)? {
        return Ok(Vec::new());
    }
    let names = columns(&conn)?;
    let has = |col: &str| names.iter().any(|n| n.eq_ignore_ascii_case(col));
    if !has("server") || !has("down_mb") || !has("up_mb") {
        return Ok(Vec::new());
    }
    let has_diag = has("diagnostics");
    let sql = if has_diag {
        "SELECT id, tested_at, ping_ms, download_mbps, upload_mbps, down_mb, up_mb, server, diagnostics \
         FROM results WHERE server = ?1 AND down_mb = ?2 AND up_mb = ?3 AND (?4 = 0 OR id < ?4) \
         AND ping_ms >= 0 AND download_mbps >= 0 AND upload_mbps >= 0 \
         ORDER BY id DESC LIMIT ?5"
    } else {
        "SELECT id, tested_at, ping_ms, download_mbps, upload_mbps, down_mb, up_mb, server, NULL \
         FROM results WHERE server = ?1 AND down_mb = ?2 AND up_mb = ?3 AND (?4 = 0 OR id < ?4) \
         AND ping_ms >= 0 AND download_mbps >= 0 AND upload_mbps >= 0 \
         ORDER BY id DESC LIMIT ?5"
    };
    let mut stmt = conn.prepare(sql)?;
    // Fetch extra rows in case many recent rows are proxied and skipped.
    let fetch_limit: i64 = limit.saturating_mul(20).max(200).try_into()?;
    let rows = stmt.query_map(
        params![m.profile.server, m.down_mb, m.up_mb, target.id, fetch_limit],
        |r| {
            let down_mb: f64 = r.get(5)?;
            let up_mb: f64 = r.get(6)?;
            let diag = if has_diag {
                read_diagnostics(r, Some(8), Some(7), down_mb, up_mb)
            } else {
                None
            };
            let raw_proxied = has_diag && raw_proxied_flag(r, 8);
            let mut data = Measurement {
                ping_ms: r.get(2)?,
                download_mbps: r.get(3)?,
                upload_mbps: r.get(4)?,
                down_mb,
                up_mb,
                diagnostics: diag,
                ..Measurement::default()
            };
            data.profile.server = display_text(r, Some(7))?;
            Ok((
                raw_proxied || data.diagnostics.as_ref().is_some_and(|d| d.proxied),
                Run {
                    id: r.get(0)?,
                    tested_at: display_text(r, Some(1))?,
                    jitter_recorded: false,
                    data,
                },
            ))
        },
    )?;
    let mut direct = Vec::with_capacity(limit);
    for item in rows {
        let (is_proxied, row) = item?;
        if !is_proxied {
            direct.push(row);
            if direct.len() >= limit {
                break;
            }
        }
    }
    Ok(direct)
}

fn empty_schema(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row("SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema)", [], |r| {
        r.get(0)
    })
}

pub fn check(path: &Path) -> Result<&'static str> {
    if path.is_symlink() {
        return Err("The history database cannot be a symbolic link".into());
    }
    if !path.try_exists()? {
        return Ok("not created");
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    let outcome: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    if outcome != "ok" {
        return Err("SQLite integrity check failed".into());
    }
    if empty_schema(&conn)? {
        return Ok("not initialized");
    }
    query(&conn, 1, false)?;
    Ok("ok")
}

#[cfg(test)]
mod tests;
