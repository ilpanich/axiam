//! Which queued mail is sent next (V-01, T-582).
//!
//! A tenant chooses its own mail server, so a send can take as long as the
//! deadline allows. A few sends run at a time, and at most one per tenant: a
//! slow server delays its own tenant's mail and no other's. Shared by the AMQP
//! consumer and the in-process worker.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

use uuid::Uuid;

/// Sends that may run at once.
pub(crate) const MAIL_CONCURRENT_SENDS: usize = 8;

struct Waiting<T> {
    since: Instant,
    item: T,
}

/// The mail a worker holds: what waits for its tenant's turn, what is being
/// sent, and how much each tenant holds. Tenants take turns.
pub(crate) struct Schedule<T> {
    waiting: HashMap<Uuid, VecDeque<Waiting<T>>>,
    /// Tenants with mail waiting and no send running, in the order of their turn.
    turn: VecDeque<Uuid>,
    sending: HashSet<Uuid>,
    /// Per tenant, everything accepted and not yet released.
    held: HashMap<Uuid, usize>,
}

impl<T> Schedule<T> {
    pub(crate) fn new() -> Self {
        Self {
            waiting: HashMap::new(),
            turn: VecDeque::new(),
            sending: HashSet::new(),
            held: HashMap::new(),
        }
    }

    /// How much `tenant` holds: waiting, being sent, or not yet released.
    pub(crate) fn held(&self, tenant: Uuid) -> usize {
        self.held.get(&tenant).copied().unwrap_or(0)
    }

    pub(crate) fn total_held(&self) -> usize {
        self.held.values().sum()
    }

    /// Count a delivery of `tenant` that is on its way back without waiting.
    pub(crate) fn hold(&mut self, tenant: Uuid) {
        *self.held.entry(tenant).or_default() += 1;
    }

    /// Accept `item` of `tenant`; it counts until [`Self::release`].
    pub(crate) fn push(&mut self, tenant: Uuid, item: T) {
        self.hold(tenant);
        let queue = self.waiting.entry(tenant).or_default();
        queue.push_back(Waiting {
            since: Instant::now(),
            item,
        });
        if queue.len() == 1 && !self.sending.contains(&tenant) {
            self.turn.push_back(tenant);
        }
    }

    /// The next item to send, if a send may start now.
    pub(crate) fn start(&mut self) -> Option<(Uuid, T)> {
        if self.sending.len() >= MAIL_CONCURRENT_SENDS {
            return None;
        }
        while let Some(tenant) = self.turn.pop_front() {
            if let Some(next) = self.waiting.get_mut(&tenant).and_then(VecDeque::pop_front) {
                self.sending.insert(tenant);
                return Some((tenant, next.item));
            }
        }
        None
    }

    /// `tenant`'s send is over. The item stays held until [`Self::release`].
    pub(crate) fn sent(&mut self, tenant: Uuid) {
        self.sending.remove(&tenant);
        match self.waiting.get(&tenant) {
            Some(queue) if !queue.is_empty() => self.turn.push_back(tenant),
            _ => {
                self.waiting.remove(&tenant);
            }
        }
    }

    /// One item of `tenant` is done with.
    pub(crate) fn release(&mut self, tenant: Uuid) {
        if let Some(held) = self.held.get_mut(&tenant) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                self.held.remove(&tenant);
            }
        }
    }

    pub(crate) fn has_waiting(&self) -> bool {
        self.waiting.values().any(|queue| !queue.is_empty())
    }

    /// Take out everything that has waited since before `before` (all of it
    /// with `None`). The items stay held until [`Self::release`].
    pub(crate) fn take_waiting(&mut self, before: Option<Instant>) -> Vec<(Uuid, T)> {
        let mut taken = Vec::new();
        for (tenant, queue) in &mut self.waiting {
            while let Some(front) = queue.front()
                && before.is_none_or(|before| front.since < before)
            {
                if let Some(waiting) = queue.pop_front() {
                    taken.push((*tenant, waiting.item));
                }
            }
        }
        self.waiting.retain(|_, queue| !queue.is_empty());
        let waiting = &self.waiting;
        self.turn.retain(|tenant| waiting.contains_key(tenant));
        taken
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tenant_sends_one_at_a_time_and_tenants_take_turns() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let mut schedule = Schedule::new();
        schedule.push(a, 1);
        schedule.push(a, 2);
        schedule.push(a, 3);
        schedule.push(b, 4);
        assert_eq!(schedule.start(), Some((a, 1)));
        assert_eq!(schedule.start(), Some((b, 4)));
        assert_eq!(schedule.start(), None, "a's second waits for its first");
        assert_eq!(schedule.held(a), 3);
        schedule.sent(a);
        schedule.release(a);
        assert_eq!(schedule.start(), Some((a, 2)));
        assert_eq!(schedule.held(a), 2);
        assert_eq!(schedule.total_held(), 3);
    }

    #[test]
    fn no_more_sends_run_than_the_limit() {
        let mut schedule = Schedule::new();
        let tenants: Vec<Uuid> = (0..=MAIL_CONCURRENT_SENDS)
            .map(|_| Uuid::new_v4())
            .collect();
        for tenant in &tenants {
            schedule.push(*tenant, ());
        }
        let started: Vec<_> = std::iter::from_fn(|| schedule.start()).collect();
        assert_eq!(started.len(), MAIL_CONCURRENT_SENDS);
        schedule.sent(tenants[0]);
        schedule.release(tenants[0]);
        assert_eq!(schedule.start(), Some((tenants[MAIL_CONCURRENT_SENDS], ())));
    }

    #[test]
    fn what_waits_can_be_taken_back_and_the_turns_stay_right() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let mut schedule = Schedule::new();
        schedule.push(a, 1);
        schedule.push(a, 2);
        schedule.push(b, 3);
        assert_eq!(schedule.start(), Some((a, 1)));
        let mut taken = schedule.take_waiting(None);
        taken.sort_by_key(|(_, item)| *item);
        assert_eq!(taken, [(a, 2), (b, 3)]);
        assert!(!schedule.has_waiting());
        assert_eq!(schedule.start(), None);
        schedule.sent(a);
        schedule.push(b, 4);
        assert_eq!(schedule.start(), Some((b, 4)));
    }
}
