// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📊 Configuration-bound labels and precomputed handles for TCP and UDP sessions.

use crate::observation::Outcome;
use pingclair_runtime::metrics::REGISTRY;
use prometheus::{
    Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Opts,
};
use std::sync::LazyLock;

struct Collectors {
    completed: IntCounterVec,
    rejected: IntCounterVec,
    active: IntGaugeVec,
    preread: IntCounterVec,
    connect: IntCounterVec,
    attempts: IntCounterVec,
    bytes: IntCounterVec,
    duration: HistogramVec,
}

static COLLECTORS: LazyLock<Collectors> = LazyLock::new(|| {
    let counters =
        |name, help, labels: &[&str]| IntCounterVec::new(Opts::new(name, help), labels).unwrap();
    let collectors = Collectors {
        rejected: counters(
            "l4_admission_rejections_total",
            "Stream or datagram sessions refused before session allocation.",
            &["listener"],
        ),
        completed: counters(
            "l4_connections_total",
            "Completed stream or datagram sessions by configured route and outcome.",
            &["listener", "route", "outcome"],
        ),
        active: IntGaugeVec::new(
            Opts::new(
                "l4_active_connections",
                "Accepted stream or datagram sessions still in progress.",
            ),
            &["listener"],
        )
        .unwrap(),
        preread: counters(
            "l4_preread_failures_total",
            "Preread failures and declined TLS-shaped input.",
            &["listener", "reason"],
        ),
        connect: counters(
            "l4_upstream_connect_failures_total",
            "Sessions ending in an upstream connection failure.",
            &["listener", "reason"],
        ),
        attempts: counters(
            "l4_upstream_connect_attempts_total",
            "Upstream connection attempts, including address fallback, by configured route.",
            &["listener", "route"],
        ),
        bytes: counters(
            "l4_bytes_total",
            "Payload bytes successfully written to the destination, including replayed preread bytes and excluding proxy-generated headers.",
            &["listener", "direction"],
        ),
        duration: HistogramVec::new(
            HistogramOpts::new(
                "l4_connection_duration_seconds",
                "Session lifetime, including preread and connection time.",
            )
            .buckets(vec![0.01, 0.1, 1.0, 10.0, 60.0, 300.0, 3600.0]),
            &["listener"],
        )
        .unwrap(),
    };
    for collector in [
        Box::new(collectors.completed.clone()) as Box<dyn prometheus::core::Collector>,
        Box::new(collectors.active.clone()),
        Box::new(collectors.rejected.clone()),
        Box::new(collectors.preread.clone()),
        Box::new(collectors.connect.clone()),
        Box::new(collectors.attempts.clone()),
        Box::new(collectors.bytes.clone()),
        Box::new(collectors.duration.clone()),
    ] {
        REGISTRY
            .register(collector)
            .expect("L4 metric names are unique");
    }
    collectors
});

pub(crate) struct Metrics {
    completed: Vec<[IntCounter; Outcome::ALL.len()]>,
    pub active: IntGauge,
    pub rejected: IntCounter,
    pub duration: Histogram,
    pub to_client: IntCounter,
    pub to_upstream: IntCounter,
    pub declined: IntCounter,
    pub(crate) preread: [IntCounter; 4],
    connect: [IntCounter; 2],
    attempts: Vec<IntCounter>,
}

impl Metrics {
    pub fn prepare(listener: &str, routes: usize) -> Self {
        let c = &*COLLECTORS;
        Self {
            // 🏷️ Slot zero means no selected route; route labels are one-based ordinals.
            completed: (0..=routes)
                .map(|index| {
                    let route = if index == 0 {
                        "none".into()
                    } else {
                        index.to_string()
                    };
                    Outcome::ALL.map(|outcome| {
                        c.completed
                            .with_label_values(&[listener, &route, outcome.name()])
                    })
                })
                .collect(),
            active: c.active.with_label_values(&[listener]),
            rejected: c.rejected.with_label_values(&[listener]),
            duration: c.duration.with_label_values(&[listener]),
            to_client: c.bytes.with_label_values(&[listener, "upstream_to_client"]),
            to_upstream: c.bytes.with_label_values(&[listener, "client_to_upstream"]),
            declined: c.preread.with_label_values(&[listener, "declined_tls"]),
            preread: ["timeout", "overflow", "io_error", "proxy_protocol"]
                .map(|reason| c.preread.with_label_values(&[listener, reason])),
            connect: ["timeout", "io_error"]
                .map(|reason| c.connect.with_label_values(&[listener, reason])),
            attempts: (1..=routes)
                .map(|route| {
                    c.attempts
                        .with_label_values(&[listener, &route.to_string()])
                })
                .collect(),
        }
    }

    pub fn attempts(&self, route: usize) -> &IntCounter {
        &self.attempts[route]
    }

    pub fn record_connect_failure(&self, timeout: bool) {
        self.connect[usize::from(!timeout)].inc();
    }

    pub fn finish(&self, route: Option<usize>, outcome: Outcome, seconds: f64) {
        self.active.dec();
        self.duration.observe(seconds);
        self.completed[route.map_or(0, |index| index + 1)][outcome as usize].inc();
        match outcome {
            Outcome::PrereadTimeout => self.preread[0].inc(),
            Outcome::PrereadOverflow => self.preread[1].inc(),
            Outcome::PrereadError => self.preread[2].inc(),
            Outcome::ProxyProtocolTimeout | Outcome::ProxyProtocolError => self.preread[3].inc(),
            Outcome::ConnectTimeout => self.connect[0].inc(),
            Outcome::ConnectError => self.connect[1].inc(),
            Outcome::Completed
            | Outcome::Blocked
            | Outcome::PrereadEof
            | Outcome::NoRoute
            | Outcome::RelayTimeout
            | Outcome::RelayError
            | Outcome::Cancelled
            | Outcome::InternalError => {}
        }
    }
}
