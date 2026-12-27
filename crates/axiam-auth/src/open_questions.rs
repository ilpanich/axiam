//! How many reactor questions one account may have open at a time (H-152,
//! S5 review B1).
//!
//! A reactor may take seconds to answer, and the gate holds one of the
//! tenant's places (`max_in_flight_per_tenant`) for as long as it does. A
//! refresh token stays valid while its question is open, and after a veto, so
//! without a bound one account could hold every place of its tenant and have
//! the questions about everybody else's sign-in left unanswered.
//!
//! The bound is this process's: each replica counts its own.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use uuid::Uuid;

/// The questions about one account that may be open at a time, sign-ins and
/// refreshes together.
pub const MAX_OPEN_QUESTIONS_PER_ACCOUNT: usize = 4;

/// The open questions of this process, shared by every clone.
#[derive(Clone, Default)]
pub(crate) struct OpenQuestions {
    accounts: Arc<Mutex<HashMap<(Uuid, Uuid), usize>>>,
    refresh_tokens: Arc<Mutex<HashSet<(Uuid, String)>>>,
}

/// A place taken. Dropping it, with a caller that went away for one, gives it
/// back.
pub(crate) struct Place(Box<dyn FnMut() + Send>);

impl Drop for Place {
    fn drop(&mut self) {
        (self.0)();
    }
}

impl OpenQuestions {
    /// A place for one more question about the account, or `None` when it has
    /// [`MAX_OPEN_QUESTIONS_PER_ACCOUNT`] open.
    pub(crate) fn for_account(&self, tenant_id: Uuid, account_id: Uuid) -> Option<Place> {
        let key = (tenant_id, account_id);
        let mut accounts = lock(&self.accounts);
        let open = accounts.entry(key).or_default();
        if *open >= MAX_OPEN_QUESTIONS_PER_ACCOUNT {
            tracing::info!(
                target: "axiam::reactor",
                %tenant_id,
                %account_id,
                limit = MAX_OPEN_QUESTIONS_PER_ACCOUNT,
                "the account has too many reactor questions open; refusing without asking"
            );
            return None;
        }
        *open += 1;
        let shared = Arc::clone(&self.accounts);
        Some(Place(Box::new(move || give_back(&shared, &key))))
    }

    /// The place for the one question about a refresh token, or `None` while
    /// another request with the same token has it.
    pub(crate) fn for_refresh_token(&self, tenant_id: Uuid, token_hash: &str) -> Option<Place> {
        let key = (tenant_id, token_hash.to_owned());
        if !lock(&self.refresh_tokens).insert(key.clone()) {
            return None;
        }
        let shared = Arc::clone(&self.refresh_tokens);
        Some(Place(Box::new(move || {
            lock(&shared).remove(&key);
        })))
    }
}

/// One question less; an account with none has no entry.
fn give_back<K: Eq + Hash>(open: &Mutex<HashMap<K, usize>>, key: &K) {
    let mut open = lock(open);
    if let Some(count) = open.get_mut(key) {
        *count -= 1;
        if *count == 0 {
            open.remove(key);
        }
    }
}

/// Nothing panics while holding either lock, and a count is right after every
/// statement.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_counted_per_account_and_given_back() {
        let questions = OpenQuestions::default();
        let (tenant, account) = (Uuid::new_v4(), Uuid::new_v4());
        let mut places: Vec<_> = (0..MAX_OPEN_QUESTIONS_PER_ACCOUNT)
            .map(|_| questions.for_account(tenant, account).expect("a place"))
            .collect();
        assert!(questions.for_account(tenant, account).is_none());
        assert!(questions.for_account(tenant, Uuid::new_v4()).is_some());
        assert!(questions.for_account(Uuid::new_v4(), account).is_some());

        places.pop();
        assert!(questions.clone().for_account(tenant, account).is_some());
        places.clear();
        assert!(
            questions.accounts.lock().unwrap().is_empty(),
            "no leftovers"
        );
    }

    #[test]
    fn a_refresh_token_has_one_place() {
        let questions = OpenQuestions::default();
        let tenant = Uuid::new_v4();
        let place = questions.for_refresh_token(tenant, "a").expect("free");
        assert!(questions.for_refresh_token(tenant, "a").is_none());
        assert!(questions.for_refresh_token(tenant, "b").is_some());
        assert!(questions.for_refresh_token(Uuid::new_v4(), "a").is_some());
        drop(place);
        assert!(questions.for_refresh_token(tenant, "a").is_some());
        assert!(questions.refresh_tokens.lock().unwrap().is_empty());
    }
}
