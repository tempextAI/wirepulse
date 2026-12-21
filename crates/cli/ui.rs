use crate::{
    Result,
    history::{self, History, Run},
    options::{SaveMode, Settings},
    quality::{self, Insights, Ranges},
    routes,
};
use std::time::Duration;
use tokio::{sync::watch, task::JoinHandle};
use wirepulse_core::{Grant, Measurement, Profile, Progress, Route};
use wirepulse_dashboard::{Dashboard, Key, Phase, Row, THEMES, View};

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
}

impl App {
    fn open(settings: Settings) -> Result<Self> {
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
        let mut app = Self {
            db,
            clear_version: None,
            settings,
            history,
            unsaved: None,
            view,
            active: None,
            last: Profile::default(),
        };
        app.refresh();
        Ok(app)
    }
    fn idle_status(settings: &Settings) -> String {
        if settings.route != Route::Cloudflare {
            format!("Next: {} / LibreSpeed", settings.route.label())
        } else if settings.offline {
            "Browse local history".into()
        } else if settings.fallback {
            "Cloudflare with fallback".into()
        } else {
            "R to test · E for routes".into()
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
    async fn tick(&mut self) -> Result<()> {
        let Some(active) = self.active.as_mut() else {
            return Ok(());
        };
        if active.task.is_finished() {
            let mut finished = self.active.take().ok_or("Missing completed transfer")?;
            match (&mut finished.task).await? {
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
            return Ok(());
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
        }
        Ok(())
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
            Key::Insights | Key::LoadedLatency | Key::Routes | Key::Size | Key::Escape => {}
        }
        Ok(true)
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

// P10R-02-EXC: interactive TUI event loop exits only on operator quit or I/O error
pub async fn run(settings: Settings) -> Result<()> {
    let mut app = App::open(settings)?;
    let mut dashboard = Dashboard::open()?;
    loop {
        app.tick().await?;
        dashboard.draw(&app.view)?;
        let delay = Duration::from_millis(if app.active.is_some() { 50 } else { 1000 });
        if let Some(key) = tokio::task::block_in_place(|| dashboard.poll(delay))?
            && !app.input(key)?
        {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod save_tests;

#[cfg(test)]
mod tests;
