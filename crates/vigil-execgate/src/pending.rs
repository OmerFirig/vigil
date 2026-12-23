// SPDX-License-Identifier: Apache-2.0
//! Requests waiting for a verdict, each with a deadline. Removing an entry
//! transfers ownership of its item, so exactly one party answers it.

use std::collections::HashMap;
use std::time::Instant;

pub struct PendingTable<T> {
    entries: HashMap<u64, (Instant, T)>,
}

impl<T> Default for PendingTable<T> {
    fn default() -> Self {
        Self { entries: HashMap::new() }
    }
}

impl<T> PendingTable<T> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, id: u64, deadline: Instant, item: T) {
        self.entries.insert(id, (deadline, item));
    }

    /// Takes the item if it is still pending.
    pub fn resolve(&mut self, id: u64) -> Option<T> {
        self.entries.remove(&id).map(|(_, item)| item)
    }

    /// Gives a pending item a later deadline; false when it is answered.
    pub fn extend(&mut self, id: u64, deadline: Instant) -> bool {
        self.entries.get_mut(&id).map(|e| e.0 = e.0.max(deadline)).is_some()
    }

    /// The earliest deadline.
    pub fn next(&self) -> Option<Instant> {
        self.entries.values().map(|e| e.0).min()
    }

    /// Removes and returns every entry whose deadline is at or before `now`.
    pub fn expired(&mut self, now: Instant) -> Vec<(u64, T)> {
        let ids: Vec<u64> = self.entries.iter().filter(|(_, (d, _))| *d <= now).map(|(id, _)| *id).collect();
        ids.into_iter().filter_map(|id| self.entries.remove(&id).map(|(_, item)| (id, item))).collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn expired_returns_only_past_deadlines() {
        let now = Instant::now();
        let ms = Duration::from_millis;
        let mut t = PendingTable::new();
        t.insert(1, now + ms(10), "a");
        t.insert(2, now + ms(500), "b");
        t.insert(3, now + ms(20), "c");
        assert_eq!(t.next(), Some(now + ms(10)));
        assert!(t.extend(3, now + ms(900)) && t.extend(3, now + ms(30)) && !t.extend(9, now));
        assert_eq!(t.expired(now + ms(100)), vec![(1, "a")]);
        assert_eq!((t.len(), t.next()), (2, Some(now + ms(500))));
    }

    #[test]
    fn an_item_is_given_out_once() {
        let now = Instant::now();
        let mut t = PendingTable::new();
        t.insert(7, now, 1);
        assert_eq!(t.expired(now + Duration::from_millis(1)).len(), 1);
        assert_eq!(t.resolve(7), None);
        t.insert(3, now, 30);
        assert_eq!((t.resolve(3), t.resolve(3)), (Some(30), None));
        assert!(t.is_empty() && t.next().is_none());
    }
}
