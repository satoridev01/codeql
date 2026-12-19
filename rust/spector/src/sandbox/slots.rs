//! How many of the adapter's containers run at once on this host, across every engine process
//! (an online pass's lanes, the target passes beside it, a scan by hand), and how many of them
//! download at once.
//!
//! Three counting semaphores, each a directory of lock files under the host's directory
//! (`~/.cache/codeql-spector/slots/<pool>/<n>.lock`, `sandbox::host`): a slot is held while its
//! file is locked, and a process that dies lets go of its slots with its files.
//!
//! * `deterministic` and `ai` share the cap on running containers (`SPECTOR_CONTAINERS`, 12):
//!   `ai` (`SPECTOR_AI_CONTAINERS`, 2) is for sandboxes whose program a model planned or whose
//!   containers prove a model's fix, `deterministic` the rest. A unit (a scan, a sandbox) takes,
//!   before its first container, as many slots as it runs containers at once, all or none, and
//!   keeps them until its containers are removed.
//! * `downloads` (`SPECTOR_DOWNLOADS`, 1) is taken by a container that downloads dependencies,
//!   only while it runs, and by the online controller's clones (`rsonline/resources.py`, which
//!   reads the same files): on a slow link, parallel downloads all crawl.
//!
//! The slots of a unit are tried in ascending order; when not all of them are free, every one
//! taken is let go before waiting, so no two units each hold part of what the other needs. Units
//! take slots of a pool in turn (`turn.lock`): one that needs several is not passed over by the
//! ones that need one.
//!
//! A unit of low priority (`SPECTOR_SLOT_PRIORITY=low`: the target passes beside the online one)
//! takes only the lower slots of the container pools, a third of each kept for the others, and
//! takes its turn apart (`turn-low.lock`): in one 8-hour online pass, a third of the verification
//! time waited for slots the targets held, or for a target's turn.

use std::fs::File;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::sandbox::host;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pool {
    Deterministic,
    Ai,
    Downloads,
}

impl Pool {
    pub fn name(self) -> &'static str {
        match self {
            Pool::Deterministic => "deterministic",
            Pool::Ai => "ai",
            Pool::Downloads => "downloads",
        }
    }

    /// What a unit waits for, as the wait is told.
    fn slot(self) -> &'static str {
        match self {
            Pool::Downloads => "a download slot",
            _ => "a container slot",
        }
    }
}

/// How many slots each pool has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sizes {
    pub deterministic: usize,
    pub ai: usize,
    pub downloads: usize,
}

impl Sizes {
    /// `total` containers, `ai` of them for AI work, `downloads` downloads; at least one of each.
    pub fn new(total: usize, ai: usize, downloads: usize) -> Sizes {
        let total = total.max(2);
        let ai = ai.clamp(1, total - 1);
        Sizes { deterministic: total - ai, ai, downloads: downloads.max(1) }
    }

    /// `SPECTOR_CONTAINERS` (12), `SPECTOR_AI_CONTAINERS` (2) and `SPECTOR_DOWNLOADS` (1).
    pub fn from_env() -> Sizes {
        let number = |name: &str, default: usize| -> usize {
            std::env::var(name).ok().and_then(|value| value.trim().parse().ok()).unwrap_or(default)
        };
        Sizes::new(number("SPECTOR_CONTAINERS", 12), number("SPECTOR_AI_CONTAINERS", 2), number("SPECTOR_DOWNLOADS", 1))
    }

    pub fn of(&self, pool: Pool) -> usize {
        match pool {
            Pool::Deterministic => self.deterministic,
            Pool::Ai => self.ai,
            Pool::Downloads => self.downloads,
        }
    }
}

/// The host's slots.
pub struct Slots {
    root: PathBuf,
    sizes: Sizes,
    /// A unit of low priority: the upper third of each container pool is not its own.
    low: bool,
}

/// Slots taken: let go of when dropped.
#[derive(Debug)]
pub struct Held {
    pool: Pool,
    files: Vec<File>,
    /// How long taking them waited.
    waited: Duration,
}

impl Held {
    /// How many slots are held: none when the host's slots could not be used.
    pub fn count(&self) -> usize {
        self.files.len()
    }

    pub fn waited(&self) -> Duration {
        self.waited
    }
}

impl Slots {
    pub fn host() -> Slots {
        let low = std::env::var("SPECTOR_SLOT_PRIORITY").is_ok_and(|value| value.trim().eq_ignore_ascii_case("low"));
        if low {
            Slots::with_priority(host::dir().join("slots"), Sizes::from_env(), true)
        } else {
            Slots::new(host::dir().join("slots"), Sizes::from_env())
        }
    }

    pub fn new(root: PathBuf, sizes: Sizes) -> Slots {
        Slots { root, sizes, low: false }
    }

    pub fn with_priority(root: PathBuf, sizes: Sizes, low: bool) -> Slots {
        Slots { root, sizes, low }
    }

    pub fn size(&self, pool: Pool) -> usize {
        self.sizes.of(pool)
    }

    /// The slots of `pool` this unit may take: all of them, or for a unit of low priority the
    /// lower ones, a third of a container pool (at least one) kept for the others.
    pub fn reach(&self, pool: Pool) -> usize {
        let size = self.sizes.of(pool);
        if !self.low || pool == Pool::Downloads || size < 2 {
            return size;
        }
        size - (size / 3).max(1)
    }

    /// How many slots a unit of `weight` takes in `pool`: at least one, at most its reach.
    pub fn clamp(&self, pool: Pool, weight: usize) -> usize {
        weight.clamp(1, self.reach(pool))
    }

    /// Takes `weight` slots of `pool` (clamped) when that many are free, else none:
    /// `Ok(Err(busy))` says how many were held by others.
    pub fn try_acquire(&self, pool: Pool, weight: usize) -> std::io::Result<Result<Held, usize>> {
        let wanted = self.clamp(pool, weight);
        let directory = self.root.join(pool.name());
        let mut files = Vec::new();
        let mut busy = 0;
        for slot in 0..self.reach(pool) {
            let file = host::open(&directory.join(format!("{slot}.lock")))?;
            if host::try_lock(&file)? {
                files.push(file);
                if files.len() == wanted {
                    return Ok(Ok(Held { pool, files, waited: Duration::ZERO }));
                }
            } else {
                busy += 1;
            }
        }
        // Not all of them: every one taken is let go (the files close) before anyone waits.
        drop(files);
        Ok(Err(busy))
    }

    /// Takes `weight` slots of `pool` (clamped), waiting until that many are free at once.
    ///
    /// Units take their turn: one at a time takes slots of a pool (the pool's `turn.lock`), and
    /// the others wait behind it, so a unit that needs several slots is not passed over forever
    /// by units that need one. The unit whose turn it is holds no slot while it waits, and a
    /// unit's slots are let go without a turn: no unit waits for one that waits for it.
    ///
    /// The wait is said on standard error and, with `SPECTOR_PROGRESS`, as `waiting` and `waited`
    /// events. Slots that cannot be used at all (no writable cache directory) limit nothing:
    /// what is returned then holds none.
    pub fn acquire(&self, pool: Pool, weight: usize) -> Held {
        let mut wait = Wait { pool, size: self.sizes.of(pool), wanted: self.clamp(pool, weight), started: Instant::now(), told: None };
        let turn_name = if self.low && pool != Pool::Downloads { "turn-low.lock" } else { "turn.lock" };
        let turn = match host::open(&self.root.join(pool.name()).join(turn_name)) {
            Ok(turn) => turn,
            Err(error) => return wait.unusable(error),
        };
        match host::try_lock(&turn) {
            Ok(true) => {}
            Ok(false) => {
                wait.tell(self.in_use(pool), true);
                if let Err(error) = host::lock(&turn) {
                    return wait.unusable(error);
                }
            }
            Err(error) => return wait.unusable(error),
        }
        let mut pause = Duration::from_millis(500);
        loop {
            match self.try_acquire(pool, weight) {
                // The turn goes to the next unit when `turn` closes.
                Ok(Ok(held)) => return wait.done(held),
                Ok(Err(busy)) => {
                    wait.tell(busy, false);
                    let jitter = Duration::from_millis(crate::util::random_between(0, 750));
                    std::thread::sleep(pause + jitter);
                    pause = (pause * 3 / 2).min(Duration::from_secs(10));
                }
                Err(error) => return wait.unusable(error),
            }
        }
    }

    /// Makes `held` a unit's slots in `pool`: kept when they are of that pool already, else let
    /// go of first (a unit moving to the other pool holds nothing while it waits) and taken
    /// there. Returns how long it waited.
    pub fn hold(&self, held: &mut Option<Held>, pool: Pool, weight: usize) -> Duration {
        if held.as_ref().is_some_and(|held| held.pool == pool) {
            return Duration::ZERO;
        }
        *held = None;
        let taken = self.acquire(pool, weight);
        let waited = taken.waited;
        *held = Some(taken);
        waited
    }

    /// How many slots of `pool` are held now, by any process.
    pub fn in_use(&self, pool: Pool) -> usize {
        let directory = self.root.join(pool.name());
        (0..self.sizes.of(pool))
            .filter(|slot| {
                host::open(&directory.join(format!("{slot}.lock"))).and_then(|file| host::try_lock(&file)).is_ok_and(|free| !free)
            })
            .count()
    }
}

/// One unit's wait for slots, as it is told.
struct Wait {
    pool: Pool,
    size: usize,
    wanted: usize,
    started: Instant,
    told: Option<Instant>,
}

impl Wait {
    /// Says that the unit waits (`behind`: for another unit's turn), once and then every five
    /// minutes.
    fn tell(&mut self, busy: usize, behind: bool) {
        if self.told.is_some_and(|at| at.elapsed() < Duration::from_secs(300)) {
            return;
        }
        let (pool, size) = (self.pool.name(), self.size);
        eprintln!(
            "[slots] waiting for {} ({pool} {busy}/{size} in use{}{})",
            self.pool.slot(),
            if self.wanted > 1 { format!(", {} wanted", self.wanted) } else { String::new() },
            if behind { ", after another unit's turn" } else { "" }
        );
        if self.told.is_none() {
            crate::progress::announce("waiting", Some(&format!("{pool} {busy}/{size}")), None);
        }
        self.told = Some(Instant::now());
    }

    fn done(self, mut held: Held) -> Held {
        held.waited = self.started.elapsed();
        if self.told.is_some() {
            eprintln!("[slots] took {} {} slot(s) after waiting {} s", held.count(), self.pool.name(), held.waited.as_secs());
            crate::progress::announce("waited", Some(self.pool.name()), Some(held.waited));
        }
        held
    }

    fn unusable(self, error: std::io::Error) -> Held {
        let pool = self.pool;
        eprintln!("[slots] the host's {} slots cannot be used ({error}); this unit runs without them", pool.name());
        self.done(Held { pool, files: Vec::new(), waited: Duration::ZERO })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slots(sizes: Sizes) -> (Slots, PathBuf) {
        let root = crate::util::temp_dir("codeql-spector-slots").unwrap();
        (Slots::new(root.clone(), sizes), root)
    }

    #[test]
    fn the_pools_split_the_cap_and_each_keeps_a_slot() {
        assert_eq!(Sizes::new(12, 2, 1), Sizes { deterministic: 10, ai: 2, downloads: 1 });
        assert_eq!(Sizes::new(12, 20, 0), Sizes { deterministic: 1, ai: 11, downloads: 1 });
        assert_eq!(Sizes::new(0, 0, 3), Sizes { deterministic: 1, ai: 1, downloads: 3 });
    }

    #[test]
    fn a_unit_of_low_priority_leaves_a_third_of_the_pool_and_its_own_turn() {
        let (slots, root) = slots(Sizes::new(18, 6, 3));
        let low = Slots::with_priority(root.clone(), Sizes::new(18, 6, 3), true);
        assert_eq!((low.reach(Pool::Deterministic), low.reach(Pool::Ai), low.reach(Pool::Downloads)), (8, 4, 3));
        assert_eq!(slots.reach(Pool::Deterministic), 12);
        // The targets take every slot they may: the online pass still gets its third.
        let targets = low.try_acquire(Pool::Deterministic, 8).unwrap().unwrap();
        assert_eq!(low.try_acquire(Pool::Deterministic, 1).unwrap().unwrap_err(), 8, "no slot left within its reach");
        let online = slots.try_acquire(Pool::Deterministic, 4).unwrap().unwrap();
        assert_eq!(online.count(), 4);
        // A unit of low priority asking for more than its reach takes its reach.
        assert_eq!(low.clamp(Pool::Ai, 6), 4);
        // A low unit waiting for its turn does not hold the others' turn.
        let low_turn = host::open(&root.join("deterministic").join("turn-low.lock")).unwrap();
        assert!(host::try_lock(&low_turn).unwrap());
        drop(online);
        let again = slots.acquire(Pool::Deterministic, 2);
        assert_eq!(again.count(), 2);
        drop((targets, again, low_turn));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_unit_takes_all_its_slots_or_none() {
        let (slots, root) = slots(Sizes::new(5, 1, 1));
        let first = slots.try_acquire(Pool::Deterministic, 3).unwrap().unwrap();
        assert_eq!(first.count(), 3);
        // One free slot is not two: the one it could take is let go again.
        assert_eq!(slots.try_acquire(Pool::Deterministic, 2).unwrap().unwrap_err(), 3);
        assert_eq!(slots.in_use(Pool::Deterministic), 3);
        let second = slots.try_acquire(Pool::Deterministic, 1).unwrap().unwrap();
        assert_eq!(slots.in_use(Pool::Deterministic), 4);
        // The other pools are apart.
        assert_eq!(slots.try_acquire(Pool::Ai, 1).unwrap().unwrap().count(), 1);
        assert_eq!(slots.try_acquire(Pool::Downloads, 1).unwrap().unwrap().count(), 1);
        drop((first, second));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn slots_are_let_go_when_dropped() {
        let (slots, root) = slots(Sizes::new(3, 1, 1));
        let held = slots.acquire(Pool::Deterministic, 2);
        assert_eq!((held.pool, held.count()), (Pool::Deterministic, 2));
        assert!(slots.try_acquire(Pool::Deterministic, 1).unwrap().is_err());
        let download = slots.acquire(Pool::Downloads, 1);
        assert!(slots.try_acquire(Pool::Downloads, 1).unwrap().is_err(), "one download at a time");
        drop(held);
        drop(download);
        // A process another test forks in the meantime holds a lock file's descriptor until it
        // execs (it closes on exec): the slots are free again within moments.
        let started = std::time::Instant::now();
        while slots.in_use(Pool::Deterministic) > 0 && started.elapsed() < std::time::Duration::from_secs(2) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(slots.in_use(Pool::Deterministic), 0);
        assert_eq!(slots.acquire(Pool::Deterministic, 2).count(), 2);
        assert_eq!(slots.acquire(Pool::Downloads, 1).count(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_unit_larger_than_its_pool_takes_the_whole_pool() {
        let (slots, root) = slots(Sizes::new(12, 2, 1));
        assert_eq!(slots.clamp(Pool::Ai, 5), 2);
        assert_eq!(slots.clamp(Pool::Deterministic, 0), 1);
        let held = slots.acquire(Pool::Ai, 5);
        assert_eq!(held.count(), 2);
        assert!(slots.try_acquire(Pool::Ai, 1).unwrap().is_err());
        drop(held);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_waiting_unit_gets_its_slots_when_they_are_let_go() {
        let (slots, root) = slots(Sizes::new(4, 1, 1));
        let held = slots.acquire(Pool::Deterministic, 3);
        let waiter = {
            let root = root.clone();
            std::thread::spawn(move || {
                let slots = Slots::new(root, Sizes::new(4, 1, 1));
                let held = slots.acquire(Pool::Deterministic, 2);
                (held.count(), held.waited())
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        drop(held);
        let (count, waited) = waiter.join().unwrap();
        assert_eq!(count, 2);
        assert!(waited >= Duration::from_millis(250), "{waited:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_unit_that_needs_several_slots_is_not_passed_over() {
        let sizes = Sizes::new(4, 1, 1);
        let (slots, root) = slots(sizes);
        let first = slots.acquire(Pool::Deterministic, 2);
        let (sent, received) = std::sync::mpsc::channel();
        let large = {
            let (root, sent) = (root.clone(), sent.clone());
            std::thread::spawn(move || {
                let held = Slots::new(root, sizes).acquire(Pool::Deterministic, 3);
                sent.send("large").unwrap();
                std::thread::sleep(Duration::from_millis(300));
                drop(held);
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        let small = {
            let root = root.clone();
            std::thread::spawn(move || {
                let held = Slots::new(root, sizes).acquire(Pool::Deterministic, 1);
                sent.send("small").unwrap();
                drop(held);
            })
        };
        std::thread::sleep(Duration::from_millis(400));
        assert!(received.try_recv().is_err(), "a slot is free, but the unit that waits for three has its turn first");
        drop(first);
        assert_eq!(received.recv().unwrap(), "large");
        assert_eq!(received.recv().unwrap(), "small");
        large.join().unwrap();
        small.join().unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_unit_moves_pools_by_letting_go_then_taking() {
        let (slots, root) = slots(Sizes::new(4, 1, 1));
        let mut held = None;
        slots.hold(&mut held, Pool::Deterministic, 3);
        assert_eq!(slots.in_use(Pool::Deterministic), 3);
        // The same pool again: nothing is let go or taken.
        assert_eq!(slots.hold(&mut held, Pool::Deterministic, 3), Duration::ZERO);
        assert_eq!(slots.in_use(Pool::Deterministic), 3);
        // A convention did not build and the model planned again: its sandbox is AI work now,
        // and the AI pool's one slot is held by another unit until it is done.
        let other = slots.acquire(Pool::Ai, 1);
        let letting_go = {
            let root = root.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                // While the unit waits for the AI slot, it holds no deterministic one.
                let during = Slots::new(root, Sizes::new(4, 1, 1)).in_use(Pool::Deterministic);
                drop(other);
                during
            })
        };
        let waited = slots.hold(&mut held, Pool::Ai, 3);
        assert_eq!(letting_go.join().unwrap(), 0, "the deterministic slots were let go before the wait");
        assert!(waited >= Duration::from_millis(250), "{waited:?}");
        let held = held.unwrap();
        assert_eq!((held.pool, held.count()), (Pool::Ai, 1));
        assert_eq!(slots.in_use(Pool::Deterministic), 0);
        assert_eq!(slots.in_use(Pool::Ai), 1);
        drop(held);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn slots_that_cannot_be_used_limit_nothing() {
        let root = crate::util::temp_dir("codeql-spector-slots").unwrap();
        let blocked = root.join("file");
        std::fs::write(&blocked, "").unwrap();
        // A file where the directory should be.
        let slots = Slots::new(blocked, Sizes::new(2, 1, 1));
        assert_eq!(slots.acquire(Pool::Deterministic, 1).count(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }
}
