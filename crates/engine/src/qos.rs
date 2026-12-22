//! Transparent, auditable transport Quality of Service (QoS) scoring.
//!
//! Scores strictly network transport quality (`0..=100` plus band) from measured
//! edge RTT, tail latency (`p95`), jitter, cold handshake (`tcp + tls`), request
//! loss, and keep-alive reconnects. Never scores or claims model inference speed.

use serde::{Deserialize, Serialize};

/// Coarse transport quality tier paired with the numeric `0..=100` score.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QosBand {
    Excellent,
    Good,
    Fair,
    Poor,
}

impl QosBand {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Excellent => "excellent",
            Self::Good => "good",
            Self::Fair => "fair",
            Self::Poor => "poor",
        }
    }

    pub fn from_score(score: u8) -> Self {
        match score {
            85..=100 => Self::Excellent,
            65..=84 => Self::Good,
            40..=64 => Self::Fair,
            _ => Self::Poor,
        }
    }
}

fn transport_only_scope() -> String {
    "transport_only".to_owned()
}

/// Auditable breakdown of every factor contributing to `TransportQos.score`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransportQosFactors {
    /// Always `"transport_only"` to distinguish from model inference benchmarks.
    #[serde(default = "transport_only_scope")]
    pub scope: String,
    /// Latency sub-score (`0..=40`) from warm median RTT (or cold RTT if 1 sample).
    pub latency_score: u8,
    /// Tail latency sub-score (`0..=25`) from `p95_ms`.
    pub tail_score: u8,
    /// Jitter sub-score (`0..=20`) from warm inter-sample jitter.
    pub jitter_score: u8,
    /// Handshake sub-score (`0..=15`) from `tcp_ms + tls_ms` (or cold RTT).
    pub handshake_score: u8,
    /// Penalty (`0..=100`) applied for failed probe samples (`loss_pct`).
    pub loss_penalty: u8,
    /// Penalty (`0..=25`) applied for mid-probe keep-alive reconnects.
    pub reconnect_penalty: u8,
}

/// Transparent transport Quality of Service summary for a probed endpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransportQos {
    pub score: u8,
    pub band: QosBand,
    pub factors: TransportQosFactors,
}

/// Measured transport metrics fed into [`compute_transport_qos`].
#[derive(Clone, Copy, Debug, Default)]
pub struct QosInput {
    pub transport_ok: bool,
    pub rtt_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub handshake_ms: Option<f64>,
    pub loss_pct: f64,
    pub reconnects: u8,
}

/// Bounded linear decay from `max_pts` at `<= best_ms` down to `0` at `>= worst_ms`.
/// Uses integer binary search so no lossy float-to-int `as` casts occur.
fn score_band(value_ms: Option<f64>, best_ms: f64, worst_ms: f64, max_pts: u8) -> u8 {
    let Some(v) = value_ms.filter(|x| x.is_finite() && *x >= 0.0) else {
        return 0;
    };
    if v <= best_ms {
        return max_pts;
    }
    if v >= worst_ms || worst_ms <= best_ms {
        return 0;
    }
    let ratio = (worst_ms - v) / (worst_ms - best_ms);
    round_u8(ratio * f64::from(max_pts), max_pts)
}

fn round_u8(value: f64, max: u8) -> u8 {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    let rounded = value.round();
    if rounded >= f64::from(max) {
        return max;
    }
    let (mut lo, mut hi) = (0_u8, max);
    for _ in 0..u8::BITS {
        if lo >= hi {
            break;
        }
        let mid = lo + (hi - lo).div_ceil(2);
        if f64::from(mid) <= rounded {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Compute a transparent, bounded transport QoS score (`0..=100`) and factor breakdown.
pub fn compute_transport_qos(input: &QosInput) -> TransportQos {
    if !input.transport_ok {
        return TransportQos {
            score: 0,
            band: QosBand::Poor,
            factors: TransportQosFactors {
                scope: transport_only_scope(),
                latency_score: 0,
                tail_score: 0,
                jitter_score: 0,
                handshake_score: 0,
                loss_penalty: 100,
                reconnect_penalty: 0,
            },
        };
    }

    // 40 pts: <= 25 ms full score, >= 425 ms -> 0
    let latency_score = score_band(input.rtt_ms, 25.0, 425.0, 40);
    // 25 pts: <= 40 ms full score, >= 540 ms -> 0 (falls back to rtt_ms if p95 absent)
    let tail_score = score_band(input.p95_ms.or(input.rtt_ms), 40.0, 540.0, 25);
    // 20 pts: <= 2 ms full score, >= 62 ms -> 0. Neutral 14 pts ONLY when single-sample (None);
    // invalid/negative/non-finite jitter fails closed to 0.
    let jitter_score = match input.jitter_ms {
        Some(j) => score_band(Some(j), 2.0, 62.0, 20),
        None => 14,
    };
    // 15 pts: <= 80 ms full score, >= 680 ms -> 0 (falls back to rtt_ms if absent)
    let handshake_score = score_band(input.handshake_ms.or(input.rtt_ms), 80.0, 680.0, 15);

    // Non-finite loss_pct fails closed to 100% loss.
    let clamped_loss = if !input.loss_pct.is_finite() {
        100.0
    } else if input.loss_pct > 0.0 {
        input.loss_pct.min(100.0)
    } else {
        0.0
    };
    let loss_penalty = round_u8(clamped_loss * 2.5, 100);
    let reconnect_penalty = input.reconnects.saturating_mul(5).min(25);

    let raw = latency_score
        .saturating_add(tail_score)
        .saturating_add(jitter_score)
        .saturating_add(handshake_score)
        .saturating_sub(loss_penalty)
        .saturating_sub(reconnect_penalty)
        .min(100);

    // Hard ceilings: lossy links cannot score Excellent/Good regardless of low RTT.
    let score = if clamped_loss >= 10.0 {
        raw.min(39)
    } else if clamped_loss > 0.0 {
        raw.min(64)
    } else {
        raw
    };

    TransportQos {
        score,
        band: QosBand::from_score(score),
        factors: TransportQosFactors {
            scope: transport_only_scope(),
            latency_score,
            tail_score,
            jitter_score,
            handshake_score,
            loss_penalty,
            reconnect_penalty,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_qos_rewards_low_latency_and_penalizes_loss_jitter_and_failure() {
        let ideal = compute_transport_qos(&QosInput {
            transport_ok: true,
            rtt_ms: Some(15.0),
            p95_ms: Some(22.0),
            jitter_ms: Some(1.0),
            handshake_ms: Some(50.0),
            loss_pct: 0.0,
            reconnects: 0,
        });
        assert_eq!(ideal.score, 100);
        assert_eq!(ideal.band, QosBand::Excellent);
        assert_eq!(ideal.factors.scope, "transport_only");

        let single_sample = compute_transport_qos(&QosInput {
            transport_ok: true,
            rtt_ms: Some(20.0),
            p95_ms: None,
            jitter_ms: None,
            handshake_ms: Some(60.0),
            loss_pct: 0.0,
            reconnects: 0,
        });
        assert_eq!(single_sample.score, 94);
        assert_eq!(single_sample.factors.jitter_score, 14);

        let slightly_lossy = compute_transport_qos(&QosInput {
            transport_ok: true,
            rtt_ms: Some(15.0),
            p95_ms: Some(20.0),
            jitter_ms: Some(1.0),
            handshake_ms: Some(40.0),
            loss_pct: 5.0,
            reconnects: 0,
        });
        assert!(slightly_lossy.score <= 64);
        assert_eq!(slightly_lossy.band, QosBand::Fair);

        let heavily_lossy = compute_transport_qos(&QosInput {
            transport_ok: true,
            rtt_ms: Some(15.0),
            p95_ms: Some(20.0),
            jitter_ms: Some(1.0),
            handshake_ms: Some(40.0),
            loss_pct: 12.0,
            reconnects: 2,
        });
        assert!(heavily_lossy.score <= 39);
        assert_eq!(heavily_lossy.band, QosBand::Poor);
        assert_eq!(heavily_lossy.factors.reconnect_penalty, 10);

        let slow = compute_transport_qos(&QosInput {
            transport_ok: true,
            rtt_ms: Some(500.0),
            p95_ms: Some(700.0),
            jitter_ms: Some(80.0),
            handshake_ms: Some(900.0),
            loss_pct: 0.0,
            reconnects: 0,
        });
        assert_eq!(slow.score, 0);
        assert_eq!(slow.band, QosBand::Poor);

        let failed = compute_transport_qos(&QosInput {
            transport_ok: false,
            rtt_ms: Some(10.0),
            p95_ms: Some(10.0),
            jitter_ms: Some(0.0),
            handshake_ms: Some(10.0),
            loss_pct: 100.0,
            reconnects: 0,
        });
        assert_eq!(failed.score, 0);
        assert_eq!(failed.band, QosBand::Poor);
        assert_eq!(failed.factors.loss_penalty, 100);
    }

    #[test]
    fn qos_band_boundaries_and_non_finite_inputs_stay_bounded() {
        assert_eq!(QosBand::from_score(0), QosBand::Poor);
        assert_eq!(QosBand::from_score(39), QosBand::Poor);
        assert_eq!(QosBand::from_score(40), QosBand::Fair);
        assert_eq!(QosBand::from_score(64), QosBand::Fair);
        assert_eq!(QosBand::from_score(65), QosBand::Good);
        assert_eq!(QosBand::from_score(84), QosBand::Good);
        assert_eq!(QosBand::from_score(85), QosBand::Excellent);
        assert_eq!(QosBand::from_score(100), QosBand::Excellent);
        assert_eq!(QosBand::Excellent.as_str(), "excellent");
        assert_eq!(QosBand::Good.as_str(), "good");
        assert_eq!(QosBand::Fair.as_str(), "fair");
        assert_eq!(QosBand::Poor.as_str(), "poor");

        let bad_jitter = compute_transport_qos(&QosInput {
            transport_ok: true,
            rtt_ms: Some(f64::NAN),
            p95_ms: Some(f64::INFINITY),
            jitter_ms: Some(-5.0),
            handshake_ms: Some(f64::NEG_INFINITY),
            loss_pct: 0.0,
            reconnects: 0,
        });
        assert_eq!(bad_jitter.score, 0);
        assert_eq!(bad_jitter.factors.jitter_score, 0);
        assert_eq!(bad_jitter.factors.loss_penalty, 0);

        for non_finite_loss in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let loss_fail = compute_transport_qos(&QosInput {
                transport_ok: true,
                rtt_ms: Some(10.0),
                p95_ms: Some(12.0),
                jitter_ms: Some(1.0),
                handshake_ms: Some(20.0),
                loss_pct: non_finite_loss,
                reconnects: u8::MAX,
            });
            assert_eq!(loss_fail.score, 0);
            assert_eq!(loss_fail.band, QosBand::Poor);
            assert_eq!(loss_fail.factors.loss_penalty, 100);
            assert_eq!(loss_fail.factors.reconnect_penalty, 25);
        }
    }
}
