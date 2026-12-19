use crate::{Result, history::Run};
use clap::Args;
use serde::Serialize;

/// Optional CI / SLA threshold assertions evaluated against one completed or saved run.
#[derive(Args, Clone, Copy, Debug, Default)]
pub struct Thresholds {
    /// Fail with exit code 1 if download throughput (Mbps) is below this value.
    #[arg(long, global = true, value_name = "MBPS")]
    pub min_down: Option<f64>,
    /// Fail with exit code 1 if upload throughput (Mbps) is below this value.
    #[arg(long, global = true, value_name = "MBPS")]
    pub min_up: Option<f64>,
    /// Fail with exit code 1 if median idle latency (ms) exceeds this value.
    #[arg(long, global = true, value_name = "MS")]
    pub max_ping: Option<f64>,
    /// Fail with exit code 1 if jitter (ms) exceeds this value or is unavailable.
    #[arg(long, global = true, value_name = "MS")]
    pub max_jitter: Option<f64>,
    /// Fail with exit code 1 if max loaded-latency added delay (ms) exceeds this value or is unavailable.
    #[arg(long, global = true, value_name = "MS")]
    pub max_loaded_delta: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Check {
    pub metric: &'static str,
    pub op: &'static str,
    pub threshold: f64,
    pub actual: Option<f64>,
    pub passed: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Assertions {
    pub passed: bool,
    pub checks: Vec<Check>,
}

fn check_non_negative(flag: &str, value: Option<f64>) -> Result<()> {
    if let Some(v) = value
        && (!v.is_finite() || v < 0.0)
    {
        return Err(format!("{flag} must be a finite non-negative number").into());
    }
    Ok(())
}

fn loaded_delta_ms(run: &Run) -> Option<f64> {
    let ping = run.data.ping_ms;
    if !ping.is_finite() || ping < 0.0 {
        return None;
    }
    let loaded = run.data.diagnostics.as_ref()?.loaded.as_ref()?;
    let down = loaded
        .download_ms
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| (v - ping).max(0.0));
    let up = loaded
        .upload_ms
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| (v - ping).max(0.0));
    match (down, up) {
        (Some(d), Some(u)) => Some(d.max(u)),
        (Some(d), None) => Some(d),
        (None, Some(u)) => Some(u),
        (None, None) => None,
    }
}

impl Thresholds {
    pub fn any(&self) -> bool {
        self.min_down.is_some()
            || self.min_up.is_some()
            || self.max_ping.is_some()
            || self.max_jitter.is_some()
            || self.max_loaded_delta.is_some()
    }

    pub fn validate(&self) -> Result<()> {
        check_non_negative("--min-down", self.min_down)?;
        check_non_negative("--min-up", self.min_up)?;
        check_non_negative("--max-ping", self.max_ping)?;
        check_non_negative("--max-jitter", self.max_jitter)?;
        check_non_negative("--max-loaded-delta", self.max_loaded_delta)?;
        Ok(())
    }

    pub fn evaluate(&self, run: Option<&Run>) -> Assertions {
        let mut checks = Vec::new();
        if let Some(threshold) = self.min_down {
            let actual = run
                .map(|r| r.data.download_mbps)
                .filter(|v| v.is_finite() && *v >= 0.0);
            checks.push(Check {
                metric: "download_mbps",
                op: ">=",
                threshold,
                actual,
                passed: actual.is_some_and(|v| v >= threshold),
            });
        }
        if let Some(threshold) = self.min_up {
            let actual = run
                .map(|r| r.data.upload_mbps)
                .filter(|v| v.is_finite() && *v >= 0.0);
            checks.push(Check {
                metric: "upload_mbps",
                op: ">=",
                threshold,
                actual,
                passed: actual.is_some_and(|v| v >= threshold),
            });
        }
        if let Some(threshold) = self.max_ping {
            let actual = run
                .map(|r| r.data.ping_ms)
                .filter(|v| v.is_finite() && *v >= 0.0);
            checks.push(Check {
                metric: "ping_ms",
                op: "<=",
                threshold,
                actual,
                passed: actual.is_some_and(|v| v <= threshold),
            });
        }
        if let Some(threshold) = self.max_jitter {
            let actual = run
                .filter(|r| r.jitter_recorded)
                .map(|r| r.data.jitter_ms)
                .filter(|v| v.is_finite() && *v >= 0.0);
            checks.push(Check {
                metric: "jitter_ms",
                op: "<=",
                threshold,
                actual,
                passed: actual.is_some_and(|v| v <= threshold),
            });
        }
        if let Some(threshold) = self.max_loaded_delta {
            let actual = run.and_then(loaded_delta_ms);
            checks.push(Check {
                metric: "loaded_delta_ms",
                op: "<=",
                threshold,
                actual,
                passed: actual.is_some_and(|v| v <= threshold),
            });
        }
        let passed = checks.iter().all(|c| c.passed);
        Assertions { passed, checks }
    }
}

impl Assertions {
    pub fn summary_line(&self) -> String {
        let total = self.checks.len();
        let passed = self.checks.iter().filter(|c| c.passed).count();
        if self.passed {
            format!("PASS ({passed}/{total})")
        } else {
            let failed: Vec<String> = self
                .checks
                .iter()
                .filter(|c| !c.passed)
                .map(|c| match c.actual {
                    Some(v) => format!("{}={v:.1} (need {} {:.1})", c.metric, c.op, c.threshold),
                    None => format!("{}=missing (need {} {:.1})", c.metric, c.op, c.threshold),
                })
                .collect();
            format!("FAIL ({passed}/{total}): {}", failed.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wirepulse_core::{Diagnostics, LoadedLatency, Measurement};

    fn sample_run() -> Run {
        Run::now(Measurement {
            ping_ms: 15.0,
            jitter_ms: 2.0,
            download_mbps: 250.0,
            upload_mbps: 80.0,
            diagnostics: Some(Diagnostics {
                loaded: Some(LoadedLatency {
                    download_ms: Some(27.0),
                    upload_ms: Some(45.0),
                    download_samples: 5,
                    upload_samples: 6,
                }),
                ..Diagnostics::default()
            }),
            ..Measurement::default()
        })
    }

    #[test]
    fn rejects_negative_and_non_finite_thresholds() {
        for bad in [
            Thresholds {
                min_down: Some(-1.0),
                ..Default::default()
            },
            Thresholds {
                min_up: Some(f64::NAN),
                ..Default::default()
            },
            Thresholds {
                max_ping: Some(f64::INFINITY),
                ..Default::default()
            },
            Thresholds {
                max_jitter: Some(-0.1),
                ..Default::default()
            },
            Thresholds {
                max_loaded_delta: Some(f64::NEG_INFINITY),
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }

    #[test]
    fn evaluates_passing_failing_and_missing_metrics_accurately() -> Result<()> {
        let run = sample_run();
        let strict = Thresholds {
            min_down: Some(200.0),
            min_up: Some(50.0),
            max_ping: Some(20.0),
            max_jitter: Some(3.0),
            max_loaded_delta: Some(35.0),
        };
        strict.validate()?;
        let ok = strict.evaluate(Some(&run));
        assert!(ok.passed);
        assert_eq!(ok.checks.len(), 5);
        assert_eq!(ok.summary_line(), "PASS (5/5)");

        let tighter = Thresholds {
            max_loaded_delta: Some(20.0),
            ..strict
        };
        let fail = tighter.evaluate(Some(&run));
        assert!(!fail.passed);
        assert!(fail.summary_line().contains("FAIL (4/5)"));
        assert!(fail.summary_line().contains("loaded_delta_ms"));

        let missing = strict.evaluate(None);
        assert!(!missing.passed);
        assert!(missing.checks.iter().all(|c| c.actual.is_none()));
        assert!(missing.summary_line().contains("missing"));

        let mut no_jitter = run;
        no_jitter.jitter_recorded = false;
        let jitter_only = Thresholds {
            max_jitter: Some(5.0),
            ..Default::default()
        };
        assert!(!jitter_only.evaluate(Some(&no_jitter)).passed);
        Ok(())
    }
}
