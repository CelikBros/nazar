//! Pauses between updates that keep their length when the clock was wrong.
//! Saat yanlış olsa da uzunluğunu koruyan bekleme süreleri.
//!
//! Every pause is an end by the clock of its time. A clock that was far ahead and is right again
//! would make it last almost for ever, so each one is brought to the present time before use.

/// Our own pause after a refused or missing patch, in seconds.
const OWN_LENGTH: u64 = 4 * 60 * 60;

/// All times are seconds since 1970.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Pauses {
    /// The end of our own.
    pub own: Option<u64>,
    /// When the server's was noticed and when it ends. A second entry is the same pause counted
    /// from the moment at which the clock was found earlier than the first; that one stays, in
    /// case it was right.
    pub server: Vec<(u64, u64)>,
}

impl Pauses {
    pub(super) fn begin_own(&mut self, now: u64) {
        self.own = Some(now + OWN_LENGTH);
    }

    /// `until` as the updater's state names it now.
    pub(super) fn note_server(&mut self, until: Option<u64>, now: u64) {
        if let Some(until) = until.filter(|until| *until > now)
            && !self.server.iter().any(|(_, known)| *known == until)
        {
            self.server = vec![(now, until)];
        }
    }

    /// Our own is never longer than its full length from now. The server's is never shortened:
    /// when the clock is earlier than the moment at which it was noticed, nobody knows how much
    /// of it has passed, and it begins again. What is over is forgotten.
    pub(super) fn settle(&mut self, now: u64) {
        self.own = self
            .own
            .map(|until| until.min(now.saturating_add(OWN_LENGTH)))
            .filter(|until| *until > now);
        if self.server.iter().all(|(from, _)| now < *from)
            && let Some((from, until)) = self.server.last().copied()
        {
            self.server.truncate(1);
            self.server.push((now, now.saturating_add(until - from)));
        }
        if self.server_until(now).is_none() {
            self.server.clear();
        }
    }

    fn server_until(&self, now: u64) -> Option<u64> {
        self.server
            .iter()
            .filter(|(from, until)| (*from..*until).contains(&now))
            .map(|(_, until)| *until)
            .max()
    }

    /// The later one, if any is still to come. For settled pauses.
    pub(super) fn until(&self, now: u64) -> Option<u64> {
        self.own
            .filter(|until| *until > now)
            .max(self.server_until(now))
    }
}
