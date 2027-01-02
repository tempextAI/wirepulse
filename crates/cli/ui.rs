use crate::{
    Result,
    harness::{self, HarnessKind},
    history::{self, History, Run},
    options::{SaveMode, Settings},
    probe::status_cell,
    quality::{self, Insights, Ranges},
    routes,
};
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinHandle};
use wirepulse_core::{
    DEFAULT_PROBE_SAMPLES, Grant, MAX_PROBE_TARGETS, Measurement, ProbeGrant, ProbeOutcome,
    ProbePolicy, ProbePreset, ProbeReport, ProbeTarget, Profile, Progress, QosBand, Route,
};
use wirepulse_dashboard::{
    Dashboard, EndpointProbeRow, EndpointsDrill, EndpointsOverlay, Key, Phase, Row, THEMES, View,
};

struct Active {
    task: JoinHandle<std::result::Result<Measurement, String>>,
    progress: watch::Receiver<Progress>,
    private: bool,
}
impl Drop for Active {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct HarnessDiscovered {
    summary: String,
    targets: Vec<ProbeTarget>,
}

struct ProbeTaskOutput {
    report: ProbeReport,
    discovered: Option<HarnessDiscovered>,
}

struct ActiveProbe {
    task: JoinHandle<std::result::Result<ProbeTaskOutput, String>>,
    private: bool,
}
impl Drop for ActiveProbe {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn profile(p: &Profile, private: bool) -> Vec<(String, String)> {
    if private {
        return vec![("Profile".into(), "Hidden by privacy mode".into())];
    }
    [
        ("Provider", &p.isp),
        ("Location", &p.location),
        ("Public IP", &p.ip),
        ("LAN IP", &p.lan_ip),
        ("Interface", &p.iface),
        ("VPN", &p.vpn),
        ("Edge", &p.edge),
        ("Server", &p.server),
        ("Protocol", &p.protocol),
    ]
    .into_iter()
    .filter(|(_, v)| !v.is_empty())
    .map(|(k, v)| (k.to_owned(), v.clone()))
    .collect()
}

fn row(run: &Run, private: bool) -> Row {
    let m = &run.data;
    let valid_payload =
        m.down_mb.is_finite() && m.up_mb.is_finite() && m.down_mb > 0.0 && m.up_mb > 0.0;
    let mut details = Vec::new();
    let size = if valid_payload {
        details.push((
            "Payload".into(),
            format!("{:.1} MB down / {:.1} MB up", m.down_mb, m.up_mb),
        ));
        format!("{:.0}/{:.0}", m.down_mb, m.up_mb)
    } else {
        String::new()
    };
    let mut route = String::new();
    if !private && let Some((down, up)) = quality::hosts(m) {
        if let Some(found) = Route::ALL
            .into_iter()
            .find(|r| r.download_host() == down && r.upload_host() == up)
        {
            route = found.id().to_owned();
        }
        details.push(("Down host".into(), down.into()));
        details.push(("Up host".into(), up.into()));
        details.extend(
            profile(&m.profile, false)
                .into_iter()
                .filter(|(key, _)| key != "Server"),
        );
    } else {
        details.extend(profile(&m.profile, private));
    }
    if let Some(d) = &m.diagnostics
        && d.download_ms.is_finite()
        && d.upload_ms.is_finite()
    {
        details.push((
            "Duration".into(),
            format!(
                "{:.2} s down / {:.2} s up",
                d.download_ms / 1000.0,
                d.upload_ms / 1000.0
            ),
        ));
    }
    Row {
        tested_at: run.tested_at.clone(),
        ping_ms: m.ping_ms,
        download_mbps: m.download_mbps,
        upload_mbps: m.upload_mbps,
        // Charts leave a gap for a non-finite value; text displays `--`.
        jitter_ms: if run.jitter_recorded {
            m.jitter_ms
        } else {
            f64::NAN
        },
        route,
        size,
        details,
    }
}

struct App {
    view: View,
    db: Option<History>,
    clear_version: Option<i64>,
    settings: Settings,
    history: Vec<Run>,
    unsaved: Option<Run>,
    last: Profile,
    active: Option<Active>,
    active_probe: Option<ActiveProbe>,
    feed_targets: Vec<ProbeTarget>,
    harness_kind: Option<HarnessKind>,
    harness_targets: Vec<ProbeTarget>,
    harness_summary: Option<String>,
    endpoint_sets: Vec<String>,
    endpoint_set_idx: usize,
    endpoint_hops: bool,
    last_probe_rows: Vec<EndpointProbeRow>,
}

impl App {
    #[cfg(test)]
    fn open(settings: Settings) -> Result<Self> {
        Self::open_with_feed(settings, Vec::new(), None)
    }

    fn open_with_feed(
        settings: Settings,
        feed_targets: Vec<ProbeTarget>,
        harness_kind: Option<HarnessKind>,
    ) -> Result<Self> {
        let db = if settings.save == SaveMode::Automatic {
            Some(History::open(&settings.path)?)
        } else {
            None
        };
        let history = if let Some(store) = &db {
            store.latest()?
        } else {
            history::read(&settings.path, 500, false)?.1
        };
        let (down_mb, up_mb) = settings.route.payload(settings.size)?;
        let view = View {
            offline: settings.offline,
            read_only: db.is_none(),
            manual_save: settings.save == SaveMode::Manual,
            theme: settings.theme,
            privacy: settings.private,
            latency_trends: settings.latency,
            ascii: settings.ascii,
            no_color: settings.no_color,
            down_mb,
            up_mb,
            phase: Phase::Idle,
            status: Self::idle_status(&settings),
            route_label: settings.route.label().to_owned(),
            fallback: settings.fallback,
            regional: settings.route != Route::Cloudflare,
            loaded_latency: settings.loaded_latency,
            ..View::default()
        };
        let mut endpoint_sets = Vec::new();
        if !feed_targets.is_empty() {
            endpoint_sets.push("feed".to_owned());
        }
        if harness_kind.is_some() {
            endpoint_sets.push("harness".to_owned());
            endpoint_sets.push("ai".to_owned());
        } else {
            endpoint_sets.push("ai".to_owned());
            endpoint_sets.push("harness".to_owned());
        }
        endpoint_sets.push("dev".to_owned());
        for name in settings.probe_sets.keys() {
            if name != "feed" && name != "harness" && !endpoint_sets.contains(name) {
                endpoint_sets.push(name.clone());
            }
        }
        let mut app = Self {
            db,
            clear_version: None,
            settings,
            history,
            unsaved: None,
            view,
            active: None,
            active_probe: None,
            feed_targets,
            harness_kind,
            harness_targets: Vec::new(),
            harness_summary: None,
            endpoint_sets,
            endpoint_set_idx: 0,
            endpoint_hops: false,
            last_probe_rows: Vec::new(),
            last: Profile::default(),
        };
        app.refresh();
        Ok(app)
    }
    fn idle_status(settings: &Settings) -> String {
        if settings.route != Route::Cloudflare {
            format!(
                "Next: {} / LibreSpeed · N providers",
                settings.route.label()
            )
        } else if settings.offline {
            "Browse local history · N providers".into()
        } else if settings.fallback {
            "Cloudflare + fallback · N providers".into()
        } else {
            "R test · E routes · N providers".into()
        }
    }
    fn refresh(&mut self) {
        self.view.pending_save = self.unsaved.as_ref().map(|run| run.tested_at.clone());
        self.view.history = self
            .history
            .iter()
            .map(|r| row(r, self.view.privacy))
            .collect();
        self.view.selected = self.view.selected.min(self.history.len().saturating_sub(1));
        self.select();
    }
    fn selection(&self) -> Option<(&Run, &[Run])> {
        if self.view.phase == Phase::Done
            && let Some(run) = &self.unsaved
        {
            return Some((run, &self.history));
        }
        self.history.get(self.view.selected..)?.split_first()
    }
    fn show_insights(&mut self) {
        let mut lines = Vec::new();
        if let Some((run, prior)) = self.selection() {
            let report = Insights::new(&run.data, prior, self.view.privacy);
            lines = report.lines(&run.data);
        }
        if !self.history.is_empty() {
            lines.extend(Ranges::history(&self.history).lines());
        }
        if !lines.is_empty() {
            self.view.insights = Some(wirepulse_dashboard::Insights { lines, offset: 0 });
        }
    }
    fn select(&mut self) {
        self.view.typical =
            if self.view.privacy || !matches!(self.view.phase, Phase::Idle | Phase::Done) {
                None
            } else {
                self.selection()
                    .and_then(|(run, prior)| quality::baseline(&run.data, prior))
                    .map(|b| [b.ping_ms, b.download_mbps, b.upload_mbps])
            };
        let view = &mut self.view;
        if matches!(view.phase, Phase::Idle | Phase::Done) {
            let showing_unsaved = view.phase == Phase::Done && self.unsaved.is_some();
            view.current = if showing_unsaved {
                self.unsaved.as_ref().map(|r| row(r, view.privacy))
            } else {
                None
            };
            let selected = if showing_unsaved {
                self.unsaved.as_ref()
            } else {
                self.history.get(view.selected)
            };
            if let Some(run) = selected {
                self.last = run.data.profile.clone();
                view.ping_ms = Some(run.data.ping_ms);
                view.jitter_ms = run.jitter_recorded.then_some(run.data.jitter_ms);
                view.download_mbps = Some(run.data.download_mbps);
                view.upload_mbps = Some(run.data.upload_mbps);
            } else {
                self.last = Profile::default();
                view.ping_ms = None;
                view.jitter_ms = None;
                view.download_mbps = None;
                view.upload_mbps = None;
            }
        }
        view.profile = profile(&self.last, view.privacy);
    }
    fn browse(&mut self, selected: usize) {
        if self.active.is_none() {
            self.view.phase = Phase::Idle;
            self.view.progress = 0.0;
            self.view.status = Self::idle_status(&self.settings);
        }
        self.view.details_offset = 0;
        self.view.selected = selected.min(self.history.len().saturating_sub(1));
        self.select();
    }
    fn show_unsaved(&mut self) {
        let Some(run) = &self.unsaved else {
            return;
        };
        let hint = if self.view.manual_save {
            "W to save"
        } else {
            "Not saved"
        };
        self.view.phase = Phase::Done;
        self.view.progress = 1.0;
        self.view.status = format!("{hint} · Jitter {:.1} ms", run.data.jitter_ms);
        self.view.details_offset = 0;
        self.select();
    }
    fn pref(&self, k: &str, v: &str) -> Result<()> {
        if let Some(db) = &self.db {
            db.set_pref(k, v)?;
        }
        Ok(())
    }
    fn start(&mut self) -> Result<()> {
        if self.active.is_some() {
            return Ok(());
        }
        if self.settings.offline {
            self.view.status = "Restart without --offline".into();
            return Ok(());
        }
        let private = self.view.privacy;
        let route = self.settings.route;
        let grant = Grant::for_route(
            self.view.down_mb,
            private,
            self.settings.fallback && route == Route::Cloudflare,
            self.settings.timeout,
            route,
        )?
        .with_ip_family(self.settings.ip_family)
        .with_transport(self.settings.transport.clone());
        let grant = if self.view.loaded_latency {
            grant.with_loaded_latency()?
        } else {
            grant
        };
        self.unsaved = None;
        self.view.pending_save = None;
        let (tx, progress) = watch::channel(Progress::default());
        self.active = Some(Active {
            task: tokio::spawn(grant.run(tx)),
            progress,
            private,
        });
        self.view.phase = Phase::Ping;
        self.view.status = format!("Connecting to {}", route.label());
        self.clear_readings();
        Ok(())
    }
    fn clear_readings(&mut self) {
        self.view.typical = None;
        self.view.current = None;
        self.view.details_offset = 0;
        self.view.progress = 0.0;
        self.view.ping_ms = None;
        self.view.jitter_ms = None;
        self.view.download_mbps = None;
        self.view.upload_mbps = None;
        self.view.down_samples.clear();
        self.view.up_samples.clear();
        self.last = Profile::default();
        self.view.profile = profile(&self.last, self.view.privacy);
    }
    fn finish(&mut self, data: Measurement, private: bool) -> Result<()> {
        let mut run = Run::now(data);
        if private || self.view.privacy {
            run.redact();
        }
        if let Some(db) = &self.db {
            run.id = db.save(&run)?;
        }
        self.view.progress = 1.0;
        self.view.phase = Phase::Done;
        if self.db.is_some() {
            self.view.status = format!("Saved · Jitter {:.1} ms", run.data.jitter_ms);
            self.record(run);
        } else {
            let hint = if self.view.manual_save {
                "W to save"
            } else {
                "Not saved"
            };
            self.view.status = format!("{hint} · Jitter {:.1} ms", run.data.jitter_ms);
            self.unsaved = Some(run);
            self.view.selected = 0;
        }
        self.refresh();
        Ok(())
    }
    fn record(&mut self, run: Run) {
        self.history.insert(0, run);
        self.history.truncate(500);
        self.history.shrink_to(500);
        self.view.selected = 0;
    }
    fn request_save(&mut self) {
        if self.settings.save != SaveMode::Manual || self.active.is_some() || self.unsaved.is_none()
        {
            return;
        }
        self.show_unsaved();
        self.view.confirm_save = true;
    }
    fn save_once(&mut self) -> Result<()> {
        let Some(unsaved) = self.unsaved.as_ref() else {
            return Ok(());
        };
        // Keep the session read-only. Only this confirmed insert gets a writer.
        let (id, mut run) = if self.view.privacy {
            let mut copy = unsaved.clone();
            copy.redact();
            let id = History::open(&self.settings.path)?.save(&copy)?;
            self.unsaved = None;
            (id, copy)
        } else {
            let id = History::open(&self.settings.path)?.save(unsaved)?;
            let run = self.unsaved.take().ok_or("Missing unsaved result")?;
            (id, run)
        };
        run.id = id;
        self.record(run);
        self.clear_readings();
        self.browse(0);
        self.refresh();
        self.view.status = "Result saved".into();
        Ok(())
    }
    async fn tick(&mut self) -> Result<bool> {
        let mut dirty = self.tick_probe().await?;
        let Some(active) = self.active.as_mut() else {
            return Ok(dirty);
        };
        if active.task.is_finished() {
            let mut finished = self.active.take().ok_or("Missing completed transfer")?;
            let result = match (&mut finished.task).await {
                Ok(inner) => inner,
                Err(_) => Err("Transfer task stopped unexpectedly".into()),
            };
            match result {
                Ok(data) => {
                    self.finish(data, finished.private)?;
                    let samples = finished.progress.borrow();
                    self.view.down_samples.clone_from(&samples.down_samples);
                    self.view.up_samples.clone_from(&samples.up_samples);
                }
                Err(err) => {
                    self.view.phase = Phase::Error;
                    self.view.status = err;
                    self.clear_readings();
                }
            }
            return Ok(true);
        }
        if active.progress.has_changed().unwrap_or(true) {
            let p = active.progress.borrow_and_update().clone();
            self.last = p.profile;
            self.view.profile = profile(&self.last, self.view.privacy);
            let next_phase = Phase::from_engine(&p.phase);
            if next_phase != Phase::Done {
                self.view.phase = next_phase;
            }
            self.view.status = p.status;
            self.view.progress = p.progress;
            self.view.ping_ms = p.ping_ms;
            self.view.download_mbps = p.download_mbps;
            self.view.upload_mbps = p.upload_mbps;
            self.view.down_samples = p.down_samples;
            self.view.up_samples = p.up_samples;
            dirty = true;
        }
        Ok(dirty)
    }
    fn request_clear(&mut self) -> Result<()> {
        if self.active.is_some() {
            return Ok(());
        }
        let count = if let Some(db) = &mut self.db {
            let (version, total, rows) = db.clear_preview()?;
            self.history = rows;
            self.clear_readings();
            self.browse(self.view.selected);
            self.refresh();
            self.clear_version = (total > 0).then_some(version);
            total
        } else {
            self.history.len() + usize::from(self.unsaved.is_some())
        };
        if count > 0 {
            self.view.confirm_clear = Some(count);
        } else {
            self.clear_readings();
            self.browse(0);
        }
        Ok(())
    }
    fn clear_results(&mut self, count: usize) -> Result<()> {
        if let Some(db) = &mut self.db {
            let version = self
                .clear_version
                .take()
                .ok_or("Missing clear confirmation")?;
            if db.clear_results(count, version).is_err() {
                self.history = db.latest()?;
                self.clear_readings();
                self.browse(0);
                self.refresh();
                self.view.status = "Clear failed. Review rows".into();
                return Ok(());
            }
        }
        self.history.clear();
        self.history.shrink_to_fit();
        self.unsaved = None;
        self.clear_readings();
        self.view.phase = Phase::Idle;
        self.view.status = if self.db.is_some() {
            "Results cleared"
        } else {
            "View cleared. History kept"
        }
        .into();
        self.refresh();
        Ok(())
    }
    fn modal(&mut self, key: &Key) -> Result<bool> {
        if self.view.confirm_save {
            self.view.confirm_save = false;
            if matches!(key, Key::Enter) && self.save_once().is_err() {
                self.view.status = "Save failed. W to retry".into();
            }
        } else if let Some(count) = self.view.confirm_clear.take() {
            if matches!(key, Key::Enter) {
                self.clear_results(count)?;
            } else {
                self.clear_version = None;
            }
        } else if let Some(up) = self.view.confirm_load.take() {
            if matches!(key, Key::Enter) {
                self.settings.route = Route::Cloudflare;
                self.settings.fallback = false;
                self.view.route_label = Route::Cloudflare.label().to_owned();
                self.view.fallback = false;
                self.view.regional = false;
                self.view.up_mb = up;
                self.toggle_load()?;
            }
        } else if self.view.endpoints.is_some() {
            self.endpoints_key(key)?;
        } else if self.view.waterfall.is_some() {
            return Ok(self.waterfall_key(key));
        } else if let Some(insights) = &mut self.view.insights {
            if !Self::insights_key(insights, key) {
                self.view.insights = None;
                return Ok(!matches!(key, Key::Privacy));
            }
        } else if self.view.routes.is_some() {
            self.route_key(key)?;
        } else if self.view.confirm_delete {
            if matches!(key, Key::Enter)
                && let Some(db) = &self.db
                && let Some(run) = self.history.get(self.view.selected)
            {
                db.delete(run.id)?;
                self.history.remove(self.view.selected);
                self.browse(self.view.selected);
                self.refresh();
            }
            self.view.confirm_delete = false;
        } else if self.view.help {
            self.view.help = false;
        } else if self.view.details && matches!(key, Key::PageUp | Key::PageDown) {
            self.scroll_details(matches!(key, Key::PageUp));
        } else if self.view.details
            && !matches!(
                key,
                Key::Up | Key::Down | Key::Home | Key::End | Key::Privacy
            )
        {
            self.view.details = false;
            self.view.details_offset = 0;
        } else {
            return Ok(false);
        }
        Ok(true)
    }
    fn insights_key(insights: &mut wirepulse_dashboard::Insights, key: &Key) -> bool {
        let last = insights.lines.len().saturating_sub(1);
        match key {
            Key::Up => insights.offset = insights.offset.saturating_sub(1),
            Key::Down => insights.offset = (insights.offset + 1).min(last),
            Key::PageUp => insights.offset = insights.offset.saturating_sub(5),
            Key::PageDown => insights.offset = (insights.offset + 5).min(last),
            Key::Home => insights.offset = 0,
            Key::End => insights.offset = last,
            Key::Escape | Key::Insights | Key::Enter | Key::Privacy => return false,
            _ => {}
        }
        true
    }
    fn route_key(&mut self, key: &Key) -> Result<()> {
        let Some(menu) = &mut self.view.routes else {
            return Ok(());
        };
        let last = menu.choices.len().saturating_sub(1);
        match key {
            Key::Up => menu.cursor = menu.cursor.saturating_sub(1),
            Key::Down => menu.cursor = (menu.cursor + 1).min(last),
            Key::Home | Key::PageUp => menu.cursor = 0,
            Key::End | Key::PageDown => menu.cursor = last,
            Key::Enter => {
                let endpoint = menu.choices.get(menu.cursor).ok_or("Unknown route")?;
                let route = endpoint.id.parse::<Route>()?;
                let up_mb = endpoint.up_mb;
                self.settings.route = route;
                self.view.route_label = route.label().to_owned();
                self.view.regional = route != Route::Cloudflare;
                if self.view.regional {
                    self.view.loaded_latency = false;
                    self.settings.loaded_latency = false;
                }
                self.view.up_mb = up_mb;
                self.view.routes = None;
                if self.unsaved.is_some() && self.view.phase == Phase::Done {
                    self.view.status = Self::idle_status(&self.settings);
                } else {
                    self.browse(self.view.selected);
                }
            }
            Key::Escape | Key::Routes => self.view.routes = None,
            _ => {}
        }
        Ok(())
    }
    fn scroll_details(&mut self, up: bool) {
        if up {
            self.view.details_offset = self.view.details_offset.saturating_sub(5);
            return;
        }
        let private = self.view.privacy;
        let limit = self
            .view
            .current
            .as_ref()
            .or_else(|| self.view.history.get(self.view.selected))
            .map_or(0, |r| {
                r.details
                    .iter()
                    .filter(|(label, _)| {
                        !private || matches!(label.as_str(), "Payload" | "Duration" | "Profile")
                    })
                    .count()
                    .saturating_sub(1)
            });
        self.view.details_offset = (self.view.details_offset + 5).min(limit);
    }
    fn toggle_load(&mut self) -> Result<()> {
        if self.view.regional || self.settings.fallback {
            self.view.confirm_load = Some(Route::Cloudflare.payload(self.view.down_mb)?.1);
            return Ok(());
        }
        if self.view.phase == Phase::Error {
            self.browse(self.view.selected);
        }
        self.view.loaded_latency = !self.view.loaded_latency;
        self.settings.loaded_latency = self.view.loaded_latency;
        self.view.status = if self.view.loaded_latency {
            format!(
                "Load: up to {} extra probes",
                2 * wirepulse_core::MAX_LOADED_PROBES_PER_DIRECTION
            )
        } else {
            "Loaded latency off".into()
        };
        Ok(())
    }
    fn cycle_size(&mut self) -> Result<()> {
        let next = match self.view.down_mb {
            25 => 50,
            50 => 100,
            _ => 25,
        };
        let budget = self.settings.route.payload(next)?;
        self.pref("size", &next.to_string())?;
        self.settings.size = next;
        (self.view.down_mb, self.view.up_mb) = budget;
        if self.view.phase == Phase::Error {
            self.browse(self.view.selected);
        }
        self.view.status = if self.unsaved.is_some() && self.view.phase == Phase::Done {
            let hint = if self.view.manual_save {
                "W to save"
            } else {
                "Not saved"
            };
            format!("Size: ↓{} ↑{} MB · {hint}", budget.0, budget.1)
        } else {
            format!("Size: ↓{} MB ↑{} MB", budget.0, budget.1)
        };
        Ok(())
    }
    fn navigate(&mut self, key: Key) {
        let on_unsaved =
            self.active.is_none() && self.view.phase == Phase::Done && self.unsaved.is_some();
        let return_unsaved = self.active.is_none()
            && self.view.phase == Phase::Idle
            && self.view.selected == 0
            && self.unsaved.is_some();
        if return_unsaved && matches!(key, Key::Up | Key::Home) {
            self.show_unsaved();
            return;
        }
        if self.history.is_empty() {
            return;
        }
        let target = match key {
            Key::Up => self.view.selected.saturating_sub(1),
            Key::Down if on_unsaved => 0,
            Key::Down => self.view.selected + 1,
            Key::PageUp => self.view.selected.saturating_sub(10),
            Key::PageDown => self.view.selected.saturating_add(10),
            Key::Home => 0,
            Key::End => self.history.len().saturating_sub(1),
            _ => return,
        };
        self.browse(target);
    }
    fn input(&mut self, key: Key) -> Result<bool> {
        if matches!(key, Key::Interrupt | Key::Quit) {
            return Ok(false);
        }
        if self.modal(&key)? {
            return Ok(true);
        }
        match key {
            Key::Quit | Key::Interrupt => return Ok(false),
            Key::Run => self.start()?,
            Key::Insights if self.active.is_none() => self.show_insights(),
            Key::LoadedLatency if self.active.is_none() => self.toggle_load()?,
            Key::Routes if self.active.is_none() => {
                self.view.routes = Some(routes::menu(
                    self.settings.route,
                    self.view.down_mb,
                    self.view.privacy,
                )?);
            }
            Key::Endpoints if self.active.is_none() => self.open_endpoints(),
            Key::Waterfall if self.active.is_none() => self.open_waterfall(),
            Key::Escape if self.active.take().is_some() => {
                self.browse(self.view.selected);
                self.view.status = "Cancelled · Press R to try again".into();
            }
            Key::Size if self.active.is_none() => self.cycle_size()?,
            Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Home | Key::End => {
                self.navigate(key);
            }
            Key::Enter => {
                self.view.details = self.selection().is_some();
                self.view.details_offset = 0;
            }
            Key::Save => self.request_save(),
            Key::Clear => self.request_clear()?,
            Key::Delete => {
                self.view.confirm_delete =
                    self.db.is_some() && !self.history.is_empty() && self.active.is_none();
            }
            Key::Help => self.view.help = true,
            Key::Privacy => self.toggle_privacy()?,
            Key::Trends => self.toggle_trends()?,
            Key::Theme => self.cycle_theme()?,
            Key::Insights
            | Key::LoadedLatency
            | Key::Routes
            | Key::Endpoints
            | Key::Waterfall
            | Key::Harness
            | Key::Models
            | Key::Back
            | Key::Tab
            | Key::Hops
            | Key::Size
            | Key::Escape => {}
        }
        Ok(true)
    }

    fn current_endpoint_set(&self) -> &str {
        self.endpoint_sets
            .get(self.endpoint_set_idx)
            .map_or("ai", String::as_str)
    }

    fn endpoint_targets(&self, set_name: &str) -> Vec<ProbeTarget> {
        let policy = ProbePolicy::default();
        let mut list = Vec::new();
        let mut seen = HashSet::new();
        let mut push_unique = |target: ProbeTarget| {
            if list.len() < MAX_PROBE_TARGETS && seen.insert(target.url.clone()) {
                list.push(target);
            }
        };
        match set_name {
            "feed" if !self.feed_targets.is_empty() => {
                for t in &self.feed_targets {
                    push_unique(t.clone());
                }
            }
            "harness" => {
                for t in &self.harness_targets {
                    push_unique(t.clone());
                }
            }
            "ai" => {
                for &(label, url) in ProbePreset::Ai.targets() {
                    if let Ok(t) = ProbeTarget::parse(url, Some(label), policy) {
                        push_unique(t);
                    }
                }
            }
            "dev" => {
                for &(label, url) in ProbePreset::Dev.targets() {
                    if let Ok(t) = ProbeTarget::parse(url, Some(label), policy) {
                        push_unique(t);
                    }
                }
            }
            custom => {
                if let Some(urls) = self.settings.probe_sets.get(custom) {
                    for raw in urls {
                        if let Ok(t) = ProbeTarget::parse(raw, None, policy) {
                            push_unique(t);
                        }
                    }
                }
            }
        }
        list
    }

    fn format_models_line(
        active: Option<bool>,
        auth_note: Option<&str>,
        models: &[String],
    ) -> String {
        let auth_prefix = if let Some(note) = auth_note {
            Some(note.to_owned())
        } else {
            match active {
                Some(true) => Some("Harness auth: active".into()),
                Some(false) => Some("Harness auth: inactive".into()),
                None => None,
            }
        };
        if models.is_empty() {
            return auth_prefix.unwrap_or_default();
        }
        let shown: Vec<&str> = models.iter().take(4).map(String::as_str).collect();
        let extra = models.len().saturating_sub(shown.len());
        let models_part = if extra > 0 {
            format!(
                "Models ({}): {}, +{extra} more",
                models.len(),
                shown.join(", ")
            )
        } else {
            format!("Models ({}): {}", models.len(), shown.join(", "))
        };
        match auth_prefix {
            Some(prefix) => format!("{prefix} · {models_part}"),
            None => models_part,
        }
    }

    fn preview_endpoint_rows(targets: &[ProbeTarget]) -> Vec<EndpointProbeRow> {
        targets
            .iter()
            .map(|t| {
                let status: String = match t.active {
                    Some(true) => "active · preview".into(),
                    Some(false) => {
                        if t.auth_note
                            .as_deref()
                            .is_some_and(|n| n.to_ascii_lowercase().contains("expired"))
                        {
                            "expired · preview".into()
                        } else {
                            "inactive · preview".into()
                        }
                    }
                    None => "preview".into(),
                };
                let models = Self::format_models_line(t.active, t.auth_note.as_deref(), &t.models);
                let model_rows = models::build_model_rows(
                    &models::ProviderContext {
                        label: &t.label,
                        status: &status,
                        qos: None,
                        warm_ms: None,
                        auth_note: t.auth_note.as_deref(),
                    },
                    &t.models,
                    &t.model_specs,
                );
                EndpointProbeRow {
                    label: t.label.clone(),
                    host: t.host.clone(),
                    status,
                    detail: format!("Preview only · {}", t.url),
                    models,
                    active: t.active,
                    model_rows,
                    ..EndpointProbeRow::default()
                }
            })
            .collect()
    }

    pub(crate) fn outcome_to_row(item: &ProbeOutcome) -> EndpointProbeRow {
        let band_short = match item.qos.band {
            QosBand::Excellent => "EXC",
            QosBand::Good => "GOOD",
            QosBand::Fair => "FAIR",
            QosBand::Poor => "POOR",
        };
        let status = status_cell(item);
        let fmt_opt = |v: Option<f64>| v.map_or_else(|| "--".into(), |x| format!("{x:.1}"));
        let hops_part = item.hops.as_ref().map_or_else(String::new, |h| {
            format!(
                " · hops:{}{}",
                h.hop_count,
                if h.reached_target { "" } else { "+" }
            )
        });
        let http_part = if item.transport_ok {
            match (item.http_status, item.status_class) {
                (Some(code), Some(cls)) => format!(" · {}", cls.edge_detail_note(code)),
                _ => String::new(),
            }
        } else {
            item.error
                .as_deref()
                .map_or_else(String::new, |e| format!(" · {e}"))
        };
        let detail = format!(
            "DNS {} · TCP {} · TLS {} · HDR {} ms · loss {:.0}%{hops_part}{http_part}",
            fmt_opt(item.dns_ms),
            fmt_opt(item.tcp_ms),
            fmt_opt(item.tls_ms),
            fmt_opt(item.http_header_ms),
            item.loss_pct,
        );
        let models = Self::format_models_line(item.active, item.auth_note.as_deref(), &item.models);
        let warm_ms = item.warm_median_ms.or(item.cold_ms);
        let model_rows = models::build_model_rows(
            &models::ProviderContext {
                label: &item.label,
                status: &status,
                qos: Some((item.qos.score, item.qos.band)),
                warm_ms,
                auth_note: item.auth_note.as_deref(),
            },
            &item.models,
            &item.model_specs,
        );
        EndpointProbeRow {
            label: item.label.clone(),
            host: item.host.clone(),
            qos_score: Some(item.qos.score),
            qos_band: band_short.into(),
            dns_ms: item.dns_ms,
            tcp_ms: item.tcp_ms,
            tls_ms: item.tls_ms,
            ttfb_ms: item.http_header_ms,
            warm_ms,
            p95_ms: item.p95_ms,
            jitter_ms: item.jitter_ms,
            loss_pct: Some(item.loss_pct),
            hops: item.hops.as_ref().map(|h| h.hop_count),
            status,
            detail,
            models,
            active: item.active,
            model_rows,
        }
    }

    fn open_endpoints(&mut self) {
        let set_name = self.current_endpoint_set().to_owned();
        let targets = self.endpoint_targets(&set_name);
        let status = if self.settings.offline {
            "Offline preview · restart without --offline to probe".into()
        } else if set_name == "harness" && targets.is_empty() {
            let detected: Vec<&'static str> = harness::detect_installed()
                .into_iter()
                .map(HarnessKind::as_str)
                .collect();
            if detected.is_empty() {
                "No harness on PATH · press Tab for ai/dev or pass --targets-json".into()
            } else {
                format!(
                    "Detected {} · press A or R/Enter to check auth, models & probe",
                    detected.join(", ")
                )
            }
        } else if set_name == "harness" {
            let summary = self
                .harness_summary
                .as_deref()
                .unwrap_or("installed harness");
            format!(
                "{summary} ({} providers) · Enter/M models · R/A refresh",
                targets.len()
            )
        } else {
            format!(
                "Preview ({} targets) · R edge probe · A harness auth",
                targets.len()
            )
        };
        self.view.endpoints = Some(EndpointsOverlay {
            set_name,
            running: false,
            hops_enabled: self.endpoint_hops && !self.settings.offline,
            status,
            cursor: 0,
            rows: Self::preview_endpoint_rows(&targets),
            drill: EndpointsDrill::Providers,
            model_cursor: 0,
            model_detail_offset: 0,
        });
    }

    fn start_harness_probe(&mut self) -> Result<()> {
        if self.active_probe.is_some() {
            return Ok(());
        }
        if self.settings.offline {
            if let Some(ep) = &mut self.view.endpoints {
                ep.status = "Offline: restart without --offline to query installed harness".into();
            }
            return Ok(());
        }
        if let Some(idx) = self.endpoint_sets.iter().position(|s| s == "harness") {
            self.endpoint_set_idx = idx;
        }
        let kind = self.harness_kind.unwrap_or(HarnessKind::Auto);
        let timeout = self.settings.timeout.min(Duration::from_secs(60));
        let ip_family = self.settings.ip_family;
        let transport = self.settings.transport.clone();
        let private = self.view.privacy;
        let with_hops = self.endpoint_hops;

        let task = tokio::spawn(async move {
            let discovered = harness::discover(kind, ProbePolicy::default())
                .await
                .map_err(|e| e.to_string())?;
            let mut summary = if discovered.harnesses_used.is_empty() {
                kind.as_str().to_owned()
            } else {
                discovered.harnesses_used.join("+")
            };
            if discovered.skipped_unmapped > 0 {
                summary.push_str(&format!(" ({} skipped)", discovered.skipped_unmapped));
            }
            let grant = ProbeGrant::new(
                discovered.targets.clone(),
                DEFAULT_PROBE_SAMPLES,
                ip_family,
                ProbePolicy::default(),
                timeout,
            )?
            .with_transport(transport)
            .with_privacy(private)
            .with_hops(with_hops);
            let report = grant.run().await?;
            Ok(ProbeTaskOutput {
                report,
                discovered: Some(HarnessDiscovered {
                    summary,
                    targets: discovered.targets,
                }),
            })
        });

        self.active_probe = Some(ActiveProbe { task, private });
        if let Some(ep) = &mut self.view.endpoints {
            ep.set_name = "harness".into();
            ep.running = true;
            ep.drill = EndpointsDrill::Providers;
            ep.cursor = 0;
            ep.model_cursor = 0;
            ep.model_detail_offset = 0;
            ep.rows = Self::preview_endpoint_rows(&self.harness_targets);
            ep.status = format!(
                "Discovering auth & models ({}) and probing endpoints...",
                kind.as_str()
            );
        }
        Ok(())
    }

    fn start_endpoints_probe(&mut self) -> Result<()> {
        if self.active_probe.is_some() {
            return Ok(());
        }
        if self.settings.offline {
            if let Some(ep) = &mut self.view.endpoints {
                ep.status = "Offline: restart without --offline to run probes".into();
            }
            return Ok(());
        }
        let set_name = self.current_endpoint_set().to_owned();
        if set_name == "harness" {
            return self.start_harness_probe();
        }
        let targets = self.endpoint_targets(&set_name);
        if targets.is_empty() {
            if let Some(ep) = &mut self.view.endpoints {
                ep.status = format!("No valid targets in set `{set_name}`");
            }
            return Ok(());
        }
        let timeout = self.settings.timeout.min(Duration::from_secs(60));
        let private = self.view.privacy;
        let grant = match ProbeGrant::new(
            targets,
            DEFAULT_PROBE_SAMPLES,
            self.settings.ip_family,
            ProbePolicy::default(),
            timeout,
        ) {
            Ok(grant) => grant
                .with_transport(self.settings.transport.clone())
                .with_privacy(private)
                .with_hops(self.endpoint_hops),
            Err(err) => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.status = format!("Cannot start probe: {err}");
                }
                return Ok(());
            }
        };
        self.active_probe = Some(ActiveProbe {
            task: tokio::spawn(async move {
                let report = grant.run().await?;
                Ok(ProbeTaskOutput {
                    report,
                    discovered: None,
                })
            }),
            private,
        });
        if let Some(ep) = &mut self.view.endpoints {
            ep.running = true;
            ep.drill = EndpointsDrill::Providers;
            ep.model_cursor = 0;
            ep.model_detail_offset = 0;
            ep.status = format!("Probing `{set_name}` (DNS/TCP/TLS/HEAD + QoS)...");
        }
        Ok(())
    }

    async fn tick_probe(&mut self) -> Result<bool> {
        let Some(active) = self.active_probe.as_ref() else {
            return Ok(false);
        };
        if !active.task.is_finished() {
            return Ok(false);
        }
        let mut finished = self
            .active_probe
            .take()
            .ok_or("Missing completed endpoint probe")?;
        let outcome = match (&mut finished.task).await {
            Ok(inner) => inner,
            Err(_) => Err("Probe task stopped unexpectedly".into()),
        };
        let Some(ep) = &mut self.view.endpoints else {
            return Ok(false);
        };
        ep.running = false;
        match outcome {
            Ok(mut output) => {
                if finished.private || self.view.privacy {
                    output.report.redact();
                }
                if let Some(discovered) = output.discovered {
                    self.harness_targets = discovered.targets;
                    self.harness_summary = Some(discovered.summary);
                }
                let ok_count = output
                    .report
                    .results
                    .iter()
                    .filter(|r| r.transport_ok)
                    .count();
                let active_count = output
                    .report
                    .results
                    .iter()
                    .filter(|r| r.active == Some(true))
                    .count();
                ep.rows = output
                    .report
                    .results
                    .iter()
                    .map(Self::outcome_to_row)
                    .collect();
                self.last_probe_rows = ep.rows.clone();
                ep.cursor = ep.cursor.min(ep.rows.len().saturating_sub(1));
                ep.drill = EndpointsDrill::Providers;
                ep.model_cursor = 0;
                ep.model_detail_offset = 0;
                ep.status = if ep.set_name == "harness" {
                    let src = self.harness_summary.as_deref().unwrap_or("harness");
                    format!(
                        "Done · {ok_count}/{} reachable · {active_count} active · {src}",
                        ep.rows.len()
                    )
                } else {
                    format!(
                        "Done · {ok_count}/{} reachable · {} samples/target",
                        ep.rows.len(),
                        output.report.samples_per_target
                    )
                };
            }
            Err(err) => {
                ep.status = format!("Probe failed: {err}");
            }
        }
        Ok(true)
    }

    fn open_provider_models(&mut self) -> bool {
        let Some(ep) = &mut self.view.endpoints else {
            return false;
        };
        if ep.running {
            return false;
        }
        let has_models = ep
            .rows
            .get(ep.cursor)
            .is_some_and(|row| !row.model_rows.is_empty());
        if has_models {
            ep.drill = EndpointsDrill::Models;
            ep.model_cursor = 0;
            ep.model_detail_offset = 0;
            true
        } else {
            false
        }
    }

    fn endpoints_key(&mut self, key: &Key) -> Result<()> {
        let drill = self
            .view
            .endpoints
            .as_ref()
            .map_or(EndpointsDrill::Providers, |ep| ep.drill);
        match drill {
            EndpointsDrill::ModelDetail => self.endpoints_detail_key(key),
            EndpointsDrill::Models => self.endpoints_models_key(key),
            EndpointsDrill::Providers => self.endpoints_providers_key(key),
        }
    }

    fn endpoints_detail_key(&mut self, key: &Key) -> Result<()> {
        let max_off = self
            .view
            .endpoints
            .as_ref()
            .and_then(|ep| ep.rows.get(ep.cursor))
            .and_then(|row| {
                row.model_rows
                    .get(self.view.endpoints.as_ref().map_or(0, |e| e.model_cursor))
            })
            .map_or(0, |model| model.detail_lines.len().saturating_sub(1));
        match key {
            Key::Up => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_detail_offset = ep.model_detail_offset.saturating_sub(1);
                }
            }
            Key::Down => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_detail_offset = (ep.model_detail_offset + 1).min(max_off);
                }
            }
            Key::PageUp => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_detail_offset = ep.model_detail_offset.saturating_sub(8);
                }
            }
            Key::PageDown => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_detail_offset = (ep.model_detail_offset + 8).min(max_off);
                }
            }
            Key::Home => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_detail_offset = 0;
                }
            }
            Key::End => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_detail_offset = max_off;
                }
            }
            Key::Escape | Key::Back => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.drill = EndpointsDrill::Models;
                    ep.model_detail_offset = 0;
                }
            }
            Key::Endpoints => {
                self.active_probe = None;
                self.view.endpoints = None;
            }
            _ => {}
        }
        Ok(())
    }

    fn endpoints_models_key(&mut self, key: &Key) -> Result<()> {
        let count = self
            .view
            .endpoints
            .as_ref()
            .and_then(|ep| ep.rows.get(ep.cursor))
            .map_or(0, |row| row.model_rows.len());
        let last = count.saturating_sub(1);
        match key {
            Key::Up => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_cursor = ep.model_cursor.saturating_sub(1);
                }
            }
            Key::Down => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_cursor = (ep.model_cursor + 1).min(last);
                }
            }
            Key::PageUp => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_cursor = ep.model_cursor.saturating_sub(10);
                }
            }
            Key::PageDown => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_cursor = (ep.model_cursor + 10).min(last);
                }
            }
            Key::Home => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_cursor = 0;
                }
            }
            Key::End => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_cursor = last;
                }
            }
            Key::Enter if count > 0 => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.model_cursor = ep.model_cursor.min(last);
                    ep.drill = EndpointsDrill::ModelDetail;
                    ep.model_detail_offset = 0;
                }
            }
            Key::Escape | Key::Back => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.drill = EndpointsDrill::Providers;
                }
            }
            Key::Endpoints => {
                self.active_probe = None;
                self.view.endpoints = None;
            }
            _ => {}
        }
        Ok(())
    }

    fn endpoints_providers_key(&mut self, key: &Key) -> Result<()> {
        match key {
            Key::Up => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.cursor = ep.cursor.saturating_sub(1);
                }
            }
            Key::Down => {
                if let Some(ep) = &mut self.view.endpoints {
                    let last = ep.rows.len().saturating_sub(1);
                    ep.cursor = (ep.cursor + 1).min(last);
                }
            }
            Key::PageUp | Key::Home => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.cursor = 0;
                }
            }
            Key::PageDown | Key::End => {
                if let Some(ep) = &mut self.view.endpoints {
                    ep.cursor = ep.rows.len().saturating_sub(1);
                }
            }
            Key::Tab if self.active_probe.is_none() => {
                if !self.endpoint_sets.is_empty() {
                    self.endpoint_set_idx = (self.endpoint_set_idx + 1) % self.endpoint_sets.len();
                    self.open_endpoints();
                }
            }
            Key::Hops if self.active_probe.is_none() => self.toggle_endpoint_hops(),
            Key::Models => self.handle_models_key(),
            Key::Enter => {
                if !self.open_provider_models() {
                    self.start_endpoints_probe()?;
                }
            }
            Key::Run => self.start_endpoints_probe()?,
            Key::Harness => self.start_harness_probe()?,
            Key::Escape => self.handle_endpoints_escape(),
            Key::Endpoints => {
                self.active_probe = None;
                self.view.endpoints = None;
            }
            _ => {}
        }
        Ok(())
    }

    fn open_waterfall(&mut self) {
        let source_rows: Vec<EndpointProbeRow> = if !self.last_probe_rows.is_empty() {
            self.last_probe_rows.clone()
        } else if let Some(ep) = &self.view.endpoints {
            ep.rows.clone()
        } else {
            let set_name = self.current_endpoint_set().to_owned();
            let targets = self.endpoint_targets(&set_name);
            Self::preview_endpoint_rows(&targets)
        };
        let measured = source_rows.iter().any(|r| {
            r.dns_ms.is_some() || r.tcp_ms.is_some() || r.tls_ms.is_some() || r.ttfb_ms.is_some()
        });
        let rows: Vec<wirepulse_dashboard::WaterfallRow> = source_rows
            .iter()
            .map(|r| {
                let parts = [r.dns_ms, r.tcp_ms, r.tls_ms, r.ttfb_ms];
                let sum: f64 = parts
                    .iter()
                    .flatten()
                    .copied()
                    .filter(|v| v.is_finite() && *v > 0.0)
                    .sum();
                let total_ms = if sum > 0.0 { Some(sum) } else { r.warm_ms };
                wirepulse_dashboard::WaterfallRow {
                    label: r.label.clone(),
                    host: r.host.clone(),
                    qos_band: r.qos_band.clone(),
                    dns_ms: r.dns_ms,
                    tcp_ms: r.tcp_ms,
                    tls_ms: r.tls_ms,
                    ttfb_ms: r.ttfb_ms,
                    total_ms,
                    status: r.status.clone(),
                }
            })
            .collect();
        let status = if measured {
            format!(
                "Offline phase view · {} endpoint(s) · press N to probe providers",
                rows.len()
            )
        } else {
            "Offline preview · press N then R to probe providers for [DNS][TCP][TLS][TTFB] timings"
                .into()
        };
        self.view.waterfall = Some(wirepulse_dashboard::WaterfallOverlay {
            title: "Phase waterfall & SSE strip".into(),
            rows,
            cursor: 0,
            sse: None,
            status,
        });
    }

    fn waterfall_key(&mut self, key: &Key) -> bool {
        let Some(wf) = &mut self.view.waterfall else {
            return false;
        };
        let last = wf.rows.len().saturating_sub(1);
        match key {
            Key::Up => wf.cursor = wf.cursor.saturating_sub(1),
            Key::Down => wf.cursor = wf.cursor.saturating_add(1).min(last),
            Key::PageUp => wf.cursor = wf.cursor.saturating_sub(5),
            Key::PageDown => wf.cursor = wf.cursor.saturating_add(5).min(last),
            Key::Home => wf.cursor = 0,
            Key::End => wf.cursor = last,
            Key::Endpoints => {
                self.view.waterfall = None;
                self.open_endpoints();
            }
            Key::Privacy => return false,
            Key::Escape | Key::Waterfall => {
                self.view.waterfall = None;
            }
            _ => {}
        }
        true
    }

    fn toggle_endpoint_hops(&mut self) {
        if self.settings.offline {
            if let Some(ep) = &mut self.view.endpoints {
                ep.status = "Hops tracing disabled in --offline mode".into();
            }
            return;
        }
        self.endpoint_hops = !self.endpoint_hops;
        if let Some(ep) = &mut self.view.endpoints {
            ep.hops_enabled = self.endpoint_hops;
            ep.status = if self.endpoint_hops {
                "Hops tracing enabled (press R/Enter to probe)".into()
            } else {
                "Hops tracing off".into()
            };
        }
    }

    fn handle_models_key(&mut self) {
        if !self.open_provider_models()
            && let Some(ep) = &mut self.view.endpoints
            && !ep.running
        {
            ep.status = if self.settings.offline {
                "No models listed on this provider".into()
            } else {
                "No models listed · press A to load authenticated models from harness".into()
            };
        }
    }

    fn handle_endpoints_escape(&mut self) {
        if self.active_probe.take().is_some() {
            if let Some(ep) = &mut self.view.endpoints {
                ep.running = false;
                ep.status = "Probe cancelled · press R to retry or Esc to close".into();
            }
        } else {
            self.view.endpoints = None;
        }
    }
    fn toggle_status(&mut self, msg: &str) {
        if self.view.phase == Phase::Error {
            self.browse(self.view.selected);
        }
        self.view.status = if self.unsaved.is_some() && self.view.phase == Phase::Done {
            let hint = if self.view.manual_save {
                "W to save"
            } else {
                "Not saved"
            };
            format!("{msg} · {hint}")
        } else {
            msg.to_owned()
        };
    }
    fn toggle_privacy(&mut self) -> Result<()> {
        let private = !self.view.privacy;
        self.pref("privacy", &private.to_string())?;
        self.settings.private = private;
        self.view.privacy = private;
        if let Some(active) = &mut self.active {
            active.private |= private;
        }
        self.refresh();
        self.toggle_status(if private {
            "Privacy on · profile hidden"
        } else {
            "Privacy off"
        });
        Ok(())
    }
    fn toggle_trends(&mut self) -> Result<()> {
        let latency = !self.view.latency_trends;
        self.pref("trends_mode", if latency { "latency" } else { "speed" })?;
        self.settings.latency = latency;
        self.view.latency_trends = latency;
        self.toggle_status(if latency {
            "Trends: latency & jitter"
        } else {
            "Trends: download & upload"
        });
        Ok(())
    }
    fn cycle_theme(&mut self) -> Result<()> {
        let next = (self.view.theme + 1) % THEMES.len();
        let theme = THEMES.get(next).ok_or("Unknown dashboard theme")?;
        self.pref("theme", theme)?;
        self.settings.theme = next;
        self.view.theme = next;
        self.toggle_status(&format!("Theme: {theme}"));
        Ok(())
    }
}

// Interactive TUI event loop exits on operator quit or I/O error.
pub async fn run(
    settings: Settings,
    feed_targets: Vec<ProbeTarget>,
    harness_kind: Option<HarnessKind>,
) -> Result<()> {
    let mut app = App::open_with_feed(settings, feed_targets, harness_kind)?;
    const MAX_QUEUED_KEYS_PER_FRAME: usize = 32;
    const IDLE_TRIM_INTERVAL: Duration = Duration::from_secs(60);
    let mut dashboard = Dashboard::open()?;
    let mut dirty = true;
    let mut idle_since = Instant::now();
    loop {
        dashboard.poll_output()?;
        if app.tick().await? || dashboard.needs_resize() {
            dirty = true;
        }
        if dirty {
            dashboard.draw(&app.view)?;
            dirty = false;
            idle_since = Instant::now();
        } else if idle_since.elapsed() >= IDLE_TRIM_INTERVAL {
            dashboard.trim_idle();
            wirepulse_core::trim_idle_caches();
            idle_since = Instant::now();
        }
        let delay = Duration::from_millis(if app.active.is_some() || app.active_probe.is_some() {
            50
        } else {
            100
        });
        if let Some(first) = tokio::task::block_in_place(|| dashboard.poll(delay))? {
            if !app.input(first)? {
                return Ok(());
            }
            dirty = true;
            for _ in 0..MAX_QUEUED_KEYS_PER_FRAME {
                let Some(next) = tokio::task::block_in_place(|| dashboard.poll(Duration::ZERO))?
                else {
                    break;
                };
                if !app.input(next)? {
                    return Ok(());
                }
            }
        }
    }
}

mod models;

#[cfg(test)]
mod save_tests;

#[cfg(test)]
mod tests;
