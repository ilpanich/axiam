//! SB-18 (N17) — a reactor gate double that answers per event and records what
//! it was asked, shared by the token-endpoint grant tests.
//!
//! What is under test in those files is the *call site*: that a grant which
//! mints an access token asks the gate, with the right event and payload, and
//! honours the answer. The gate itself (routing, transport, fail policy) is
//! covered by `reactor_dispatch_e2e_test`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axiam_core::models::reactor::{DynReactorGate, ReactorOutcome, SharedReactorGate};
use serde_json::Value;
use uuid::Uuid;

pub type GateLog = Arc<Mutex<Vec<(&'static str, Value)>>>;

/// Denies the events it is told to, demands step-up on `mfa`, patches
/// `patched` with `patch`, and allows everything else.
pub struct EventGate {
    deny: Vec<&'static str>,
    mfa: Vec<&'static str>,
    patched: &'static str,
    patch: BTreeMap<String, String>,
    /// Runs while the event waits for its answer.
    meanwhile: Option<(&'static str, Meanwhile)>,
    seen: GateLog,
}

type Wait = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
type Meanwhile = Box<dyn Fn() -> Wait + Send + Sync>;

impl DynReactorGate for EventGate {
    fn intercept_dyn<'a>(
        &'a self,
        _tenant_id: Uuid,
        event: &'static str,
        payload: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ReactorOutcome> + Send + 'a>> {
        self.seen.lock().unwrap().push((event, payload));
        let outcome = if self.deny.contains(&event) {
            ReactorOutcome::Deny {
                reason: "refused by the SB-18 test reactor".into(),
            }
        } else if self.mfa.contains(&event) {
            ReactorOutcome::RequireMfa
        } else if event == self.patched && !self.patch.is_empty() {
            ReactorOutcome::Mutate {
                patch: self.patch.clone(),
            }
        } else {
            ReactorOutcome::Allow
        };
        Box::pin(async move {
            if let Some((during, run)) = &self.meanwhile
                && *during == event
            {
                run().await;
            }
            outcome
        })
    }

    fn can_dispatch_dyn(&self) -> bool {
        true
    }
}

/// Allows everything, and runs `what` while `event` waits for its answer.
pub fn meanwhile<F>(
    event: &'static str,
    what: impl Fn() -> F + Send + Sync + 'static,
) -> (SharedReactorGate, GateLog)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let seen: GateLog = Arc::default();
    let gate = EventGate {
        deny: Vec::new(),
        mfa: Vec::new(),
        patched: "",
        patch: BTreeMap::new(),
        meanwhile: Some((event, Box::new(move || Box::pin(what())))),
        seen: Arc::clone(&seen),
    };
    (Arc::new(gate), seen)
}

fn build(
    deny: &[&'static str],
    mfa: &[&'static str],
    patched: &'static str,
    patch: &[(&str, &str)],
) -> (SharedReactorGate, GateLog) {
    let seen: GateLog = Arc::default();
    (
        Arc::new(EventGate {
            deny: deny.to_vec(),
            mfa: mfa.to_vec(),
            patched,
            patch: patch
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            meanwhile: None,
            seen: Arc::clone(&seen),
        }),
        seen,
    )
}

/// Refuses exactly `events`; allows the rest.
pub fn denying(events: &[&'static str]) -> (SharedReactorGate, GateLog) {
    build(events, &[], "", &[])
}

/// Demands step-up on `events`; allows the rest.
pub fn requiring_mfa(events: &[&'static str]) -> (SharedReactorGate, GateLog) {
    build(&[], events, "", &[])
}

/// Allows everything and writes `patch` into `token.pre_issue`.
pub fn enriching(patch: &[(&str, &str)]) -> (SharedReactorGate, GateLog) {
    build(&[], &[], "token.pre_issue", patch)
}

/// Allows everything and answers `event` with `patch`.
pub fn patching(event: &'static str, patch: &[(&str, &str)]) -> (SharedReactorGate, GateLog) {
    build(&[], &[], event, patch)
}

/// Allows everything; records the calls.
pub fn allowing() -> (SharedReactorGate, GateLog) {
    build(&[], &[], "", &[])
}

/// The payloads the gate saw for `event`, oldest first.
pub fn calls(seen: &GateLog, event: &str) -> Vec<Value> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|(e, _)| *e == event)
        .map(|(_, p)| p.clone())
        .collect()
}

/// The events the gate saw, in order.
pub fn events(seen: &GateLog) -> Vec<&'static str> {
    seen.lock().unwrap().iter().map(|(e, _)| *e).collect()
}
