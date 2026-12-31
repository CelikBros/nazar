//! How a scan is divided: into parts that the content engine examines one after the other, and into
//! the time for the work and the time for its report.
//! Taramanın bölünmesi: içerik motorunun art arda incelediği parçalar; işin ve raporun süresi.
//!
//! The engine proves its work only by ending properly, so a run that is stopped proves nothing.
//! Smaller parts lose less then, but each one loads the signatures again.

#[cfg(windows)]
use nazar_protocol::QuickPlace;
use std::time::{Duration, Instant};

/// All numbers of the division. They were measured on one computer on 31 December 2026: programs gave
/// 0.8 MB in a second, other files about 1 MB. They are to be corrected here when there are better
/// ones.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BatchPlan {
    /// The estimated time that one part should take.
    pub(crate) target: Duration,
    /// Up to this estimate all that is left is one part; a second start would cost more.
    pub(crate) stretch: Duration,
    /// What the engine reads in a second.
    pub(crate) bytes_per_second: u64,
    /// What a file costs whatever its size. This also bounds the number of files in one part.
    pub(crate) per_file: Duration,
    /// What a start of the engine costs before it reads the first file.
    pub(crate) engine_start: Duration,
    /// After so many failed runs the engine is given up, because every try costs a start.
    pub(crate) max_failed_runs: u32,
}

impl Default for BatchPlan {
    fn default() -> Self {
        Self {
            target: Duration::from_secs(75),
            stretch: Duration::from_secs(90),
            bytes_per_second: 1_000_000,
            per_file: Duration::from_millis(10),
            engine_start: Duration::from_secs(13),
            max_failed_runs: 2,
        }
    }
}

impl BatchPlan {
    /// The engine does not look into more than `engine_limit` bytes of a file.
    pub(crate) fn cost(&self, size: u64, engine_limit: u64) -> Duration {
        let bytes = u128::from(size.min(engine_limit));
        let nanos = bytes * 1_000_000_000 / u128::from(self.bytes_per_second.max(1));
        self.per_file + Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }

    /// How many of the files that are left, given with their costs, are the next part. `room` is
    /// the time there is for it. Never none while there are files.
    pub(crate) fn next(
        &self,
        costs: impl Iterator<Item = Duration>,
        rest: Duration,
        room: Option<Duration>,
    ) -> usize {
        let room = room.unwrap_or(Duration::MAX);
        let budget = if rest <= self.stretch {
            self.stretch
        } else {
            self.target
        }
        .min(room);
        let mut used = Duration::ZERO;
        let fitting = costs
            .take_while(|cost| {
                used = used.saturating_add(*cost);
                used <= budget
            })
            .count();
        fitting.max(1)
    }
}

/// The numbers of a quick scan.
#[cfg(windows)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct QuickPlan {
    /// The places in their order, each with its share of the time in percent. What a place leaves
    /// over goes to the later ones.
    pub(crate) shares: [(QuickPlace, u32); 5],
    /// In the folders a larger file is left out. What starts with the system or is running is
    /// examined whatever its size.
    pub(crate) max_folder_file: u64,
    /// How much of the time of a place is planned, in percent.
    pub(crate) planned: u32,
    /// The first part gets no more than this of the time of the first place, in percent. It shows how
    /// fast this computer is before a large part depends on it.
    pub(crate) first_part: u32,
    /// The time of a place is what its parts are planned with. A run that is stopped proves nothing,
    /// so one that began in time may go on for so long after it, or for as long as it was estimated
    /// if that is more. The later places share what is left then.
    pub(crate) grace: Duration,
}

#[cfg(windows)]
impl Default for QuickPlan {
    fn default() -> Self {
        Self {
            shares: [
                (QuickPlace::Downloads, 35),
                (QuickPlace::Startup, 15),
                (QuickPlace::Desktop, 15),
                (QuickPlace::Temporary, 10),
                (QuickPlace::Programs, 25),
            ],
            max_folder_file: 100_000_000,
            planned: 80,
            first_part: 25,
            grace: Duration::from_secs(30),
        }
    }
}

#[cfg(windows)]
impl QuickPlan {
    /// When each place has to end if the time from `start` to `end` is divided by the shares of the
    /// places from `first` on. The ones before it are over.
    pub(crate) fn ends(&self, first: usize, start: Instant, end: Instant) -> [Instant; 5] {
        let time = end.saturating_duration_since(start);
        let shares = self.shares.map(|(_, share)| share);
        let whole: u32 = shares[first..].iter().sum();
        std::array::from_fn(|index| {
            let until: u32 = shares.get(first..=index).unwrap_or_default().iter().sum();
            start + time * until / whole.max(1)
        })
    }
}

/// The ends of the phases of a scan. The last one leaves time to write and send the report before
/// the limit that the desktop named.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Phases {
    /// For the list of files. A place that takes longer is examined as far as it was listed.
    pub(crate) listing: Instant,
    /// For reading files and for the engine.
    pub(crate) work: Instant,
    /// For looking whether the files that the engine examined last are still the same.
    pub(crate) checking: Instant,
}

impl Phases {
    const MAX_RESERVE: Duration = Duration::from_secs(20);

    pub(crate) fn new(start: Instant, limit: Duration) -> Self {
        let reserve = (limit / 10).min(Self::MAX_RESERVE);
        let work = limit - reserve;
        Self {
            listing: start + work / 3,
            work: start + work,
            checking: start + limit - reserve / 4,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BatchPlan, Phases};
    use std::time::{Duration, Instant};

    const MEGABYTE: u64 = 1_000_000;

    fn next(plan: &BatchPlan, sizes: &[u64], room: Option<Duration>) -> usize {
        let costs: Vec<_> = sizes
            .iter()
            .map(|size| plan.cost(*size, 100 * MEGABYTE))
            .collect();
        plan.next(costs.iter().copied(), costs.iter().sum(), room)
    }

    #[test]
    fn a_small_scan_is_one_part_and_a_large_one_is_divided_by_bytes_and_files() {
        let plan = BatchPlan::default();
        assert_eq!(next(&plan, &[MEGABYTE; 89], None), 89);
        assert_eq!(next(&plan, &[0; 8_500], None), 8_500);
        // 75 MB in 75 seconds, less what each file costs.
        assert_eq!(next(&plan, &[MEGABYTE; 1_000], None), 74);
        assert_eq!(next(&plan, &[0; 40_000], None), 7_500);
        // One huge file is a part of its own, and only its examined beginning counts.
        assert_eq!(next(&plan, &[u64::MAX, 1, u64::MAX], None), 1);
        assert_eq!(plan.cost(u64::MAX, 100 * MEGABYTE).as_secs(), 100);
        let slow = BatchPlan {
            bytes_per_second: 1,
            ..plan
        };
        assert_eq!(next(&slow, &[MEGABYTE, MEGABYTE], None), 1);
        assert_eq!(next(&plan, &[], None), 1);
    }

    #[test]
    fn a_part_fits_into_the_time_that_is_left() {
        let plan = BatchPlan::default();
        let room = |seconds| Some(Duration::from_secs(seconds));
        assert_eq!(next(&plan, &[0; 40_000], room(10)), 1_000);
        assert_eq!(next(&plan, &[0; 5_000], room(10)), 1_000);
        assert_eq!(next(&plan, &[0; 5_000], room(60)), 5_000);
    }

    #[cfg(windows)]
    #[test]
    fn every_place_of_a_quick_scan_has_its_share_and_all_together_the_whole_time() {
        let plan = super::QuickPlan::default();
        let start = Instant::now();
        let ends = |first, seconds| {
            plan.ends(first, start, start + Duration::from_secs(seconds))
                .map(|end| (end - start).as_secs())
        };
        assert_eq!(ends(0, 100), [35, 50, 65, 75, 100]);
        // After the second place took too long, the others share what is left.
        assert_eq!(ends(2, 50), [0, 0, 15, 25, 50]);
        assert_eq!(ends(4, 50), [0, 0, 0, 0, 50]);
        // Without any time left nothing runs backwards.
        let past = start - Duration::from_secs(1);
        assert_eq!(plan.ends(0, start, past), [start; 5]);
    }

    #[test]
    fn the_work_ends_before_the_limit_and_the_report_has_its_time() {
        let start = Instant::now();
        let seconds = |instant: Instant| (instant - start).as_secs_f64().round();
        let phases = Phases::new(start, Duration::from_secs(900));
        assert_eq!(seconds(phases.work), 880.0);
        assert_eq!(seconds(phases.checking), 895.0);
        assert_eq!(seconds(phases.listing), 293.0);
        let phases = Phases::new(start, Duration::from_secs(40));
        assert_eq!(seconds(phases.work), 36.0);
        assert_eq!(seconds(phases.checking), 39.0);
        let phases = Phases::new(start, Duration::from_nanos(1));
        assert!(phases.listing <= phases.work && phases.work <= phases.checking);
    }
}
