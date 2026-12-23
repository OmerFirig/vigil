// SPDX-License-Identifier: Apache-2.0
//! Bounded ring of the most recent events (for `vigil events`).

use std::collections::VecDeque;
use vigil_proto::Event;

pub struct RecentEvents {
    cap: usize,
    events: VecDeque<Event>,
}

impl RecentEvents {
    pub fn new(cap: usize) -> Self {
        Self { cap, events: VecDeque::with_capacity(cap.min(1024)) }
    }

    pub fn push(&mut self, ev: Event) {
        if self.events.len() == self.cap {
            self.events.pop_front();
        }
        self.events.push_back(ev);
    }

    /// The last `n` events, oldest first.
    pub fn last(&self, n: usize) -> Vec<&Event> {
        let skip = self.events.len().saturating_sub(n);
        self.events.iter().skip(skip).collect()
    }
}
