//! Mutex access without a panic path. Every mutex in the daemon guards plain state (maps, counters, an optional
//! channel): no invariant spans a panic, so a poisoned lock is taken as it is and the daemon keeps serving instead
//! of crashing on the next access.
use std::sync::{Mutex, MutexGuard, PoisonError};

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
