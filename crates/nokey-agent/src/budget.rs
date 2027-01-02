//! Keeps an agent from filling its log with refused requests.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

pub(crate) const WINDOW: Duration = Duration::from_secs(3600);

/// Refusals recorded one by one in an hour; the rest are summed up.
const MAX_SINGLE: u32 = 30;

/// Different targets listed in a summary.
const MAX_TARGETS: usize = 50;

#[derive(Default)]
pub(crate) struct DenialBudget {
    since: Option<Instant>,
    single: u32,
    extra: u64,
    targets: BTreeSet<String>,
    more_targets: bool,
    /// When a revoked or expired agent was last recorded.
    closed: Option<Instant>,
}

impl DenialBudget {
    /// Counts a refusal. Returns whether it gets an entry of its own, and the
    /// summary of an hour that just ended.
    pub(crate) fn count(&mut self, target: &str, now: Instant) -> (bool, Option<String>) {
        let summary = self.roll(now);
        self.since.get_or_insert(now);
        if self.single < MAX_SINGLE {
            self.single += 1;
            return (true, summary);
        }
        self.extra += 1;
        if self.targets.len() < MAX_TARGETS {
            self.targets.insert(target.to_string());
        } else if !self.targets.contains(target) {
            self.more_targets = true;
        }
        (false, summary)
    }

    /// Reports whether to record an attempt by a revoked or expired agent.
    pub(crate) fn count_closed(&mut self, now: Instant) -> bool {
        let due = self.closed.is_none_or(|last| now - last >= WINDOW);
        if due {
            self.closed = Some(now);
        }
        due
    }

    /// Starts a new hour if this one is over.
    pub(crate) fn roll(&mut self, now: Instant) -> Option<String> {
        if now - self.since? < WINDOW {
            return None;
        }
        self.close()
    }

    /// Ends the hour and returns its summary, if anything was left out.
    pub(crate) fn close(&mut self) -> Option<String> {
        self.since = None;
        self.single = 0;
        let extra = std::mem::take(&mut self.extra);
        let targets = std::mem::take(&mut self.targets);
        let more = std::mem::take(&mut self.more_targets);
        (extra > 0).then(|| {
            format!(
                "{extra} more refused requests: {}{}",
                targets.into_iter().collect::<Vec<_>>().join(", "),
                if more { ", and others" } else { "" }
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_up_what_goes_over_the_budget() {
        let mut budget = DenialBudget::default();
        let start = Instant::now();
        for _ in 0..MAX_SINGLE {
            assert_eq!(budget.count("a", start), (true, None));
        }
        assert_eq!(budget.count("b", start), (false, None));
        assert_eq!(budget.count("b", start), (false, None));
        let (single, summary) = budget.count("c", start + WINDOW);
        assert!(single);
        assert_eq!(summary.unwrap(), "2 more refused requests: b");
        assert_eq!(budget.close(), None);

        for i in 0..MAX_SINGLE as usize + MAX_TARGETS + 5 {
            budget.count(&i.to_string(), start);
        }
        assert!(budget.close().unwrap().ends_with(", and others"));
    }

    #[test]
    fn a_stopped_agent_is_recorded_once_an_hour() {
        let mut budget = DenialBudget::default();
        let start = Instant::now();
        assert!(budget.count_closed(start));
        assert!(!budget.count_closed(start + WINDOW / 2));
        assert!(budget.count_closed(start + WINDOW));
    }
}
