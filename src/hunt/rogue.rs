//! Memory discovery and stat read/write for `AzerothSurvivors` (`wenilla_rogue`).
//!
//! Unlike Reborn 0.8.5+, `wenilla_rogue` does not contain a sticky tamper latch
//! or `Guard::seal`. Its `Game` struct holds `Stats` (`0x5c` bytes of `f32`/`u32`
//! fields) at `+0x298`, alongside `level` (`+0x230`), `health` (`+0x238`),
//! `gold` (`+0x248`), `rerolls` (`+0x2fc`), `cached_run_speed` (`+0x308`),
//! unit-field map (`+0x1100`), and `run_time` (`+0x11b0`).
//!
//! `Game::recompute_stats` rebuilds `Stats` from modifier vectors, but the game
//! only calls it on upgrades and some buff changes, not on every tick. Combat
//! stats are therefore changed by folding entries into those vectors (the
//! upgrade picks `Vec<(content::Stat, f32)>` at `+0x108` and the talent effects
//! vector at `+0xc20`, luck only) and then calling the native
//! `recompute_stats` ourselves. A full vector is grown with the game's own
//! `RawVec::grow_one`. All of this runs on a helper pthread inside the game
//! while it holds the local server's mutex, so the server tick cannot touch
//! the vectors concurrently.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    sync::atomic::AtomicBool,
    time::SystemTime,
};

use sha2::{Digest, Sha256};

use crate::{
    diagnostic_log::event,
    process::{Reader, RemoteCalls, RemoteMutexPlan, Session, StatWriter},
};

use super::{
    ApplyOutcome, Character, MatchStatus, Snapshot, Targets, Values, cancelled, plausible_pointer,
};

const GAME_GUID_OFFSET: usize = 0x208;
const GAME_LEVEL_OFFSET: usize = 0x230;
const GAME_HEALTH_OFFSET: usize = 0x238;
const GAME_GOLD_OFFSET: usize = 0x248;

const GAME_MAX_HEALTH_OFFSET: usize = 0x298;
const GAME_DAMAGE_OFFSET: usize = 0x29c;
const GAME_COOLDOWN_OFFSET: usize = 0x2a0;
const GAME_CRIT_OFFSET: usize = 0x2a4;
const GAME_CRIT_DAMAGE_OFFSET: usize = 0x2a8;
const GAME_SPEED_OFFSET: usize = 0x2ac;
const GAME_PICKUP_OFFSET: usize = 0x2b0;
const GAME_ARMOR_OFFSET: usize = 0x2b8;
const GAME_ARMOR_CAP_OFFSET: usize = 0x2bc;
const GAME_REGEN_OFFSET: usize = 0x2c0;
const GAME_AREA_OFFSET: usize = 0x2c4;
const GAME_LUCK_OFFSET: usize = 0x2c8;
const GAME_GOLD_BONUS_OFFSET: usize = 0x2cc;
const GAME_TARGETS_OFFSET: usize = 0x2d0;
const GAME_ECHO_OFFSET: usize = 0x2d4;

const GAME_REROLLS_OFFSET: usize = 0x2fc;
const GAME_REROLLS_BOUGHT_OFFSET: usize = 0x300;
const GAME_RUN_SPEED_CACHE_OFFSET: usize = 0x308;
const GAME_UNIT_FIELDS_PTR_OFFSET: usize = 0x1100;
const GAME_RUN_TIME_OFFSET: usize = 0x11b0;

const GAME_WINDOW_START: usize = GAME_GUID_OFFSET;
const GAME_WINDOW_END: usize = GAME_RUN_SPEED_CACHE_OFFSET + 4;
const GAME_WINDOW_LEN: usize = GAME_WINDOW_END - GAME_WINDOW_START;
const BASE_RUN_SPEED: f32 = 7.0;
const BASE_PICKUP_RANGE: f32 = 9.0;
const SPEED_CAP: f32 = 2.2;
const DEFAULT_ARMOR_CAP: f32 = 0.6;

const UPGRADES_VEC_OFFSET: usize = 0x108;
const TALENT_EFFECTS_VEC_OFFSET: usize = 0xc20;
const MOD_ENTRY_LEN: usize = 8;
const MAX_MOD_ENTRIES: usize = 4096;
const UPGRADE_KIND_LIMIT: u8 = 15;
const TALENT_EFFECT_KIND_LIMIT: u8 = 64;
const CORRECTION_ROUNDS: usize = 3;
const SUPPORTED_BUILD: &str = "0da44cc5b45c";

// Offsets from the module base of the supported build, with the opcodes they
// must still hold before anything is called.
const RVA_RECOMPUTE_STATS: usize = 0x0511_d274;
const RVA_GROW_ONE_8_ALIGN_4: usize = 0x0520_3bd8;
const RVA_MUTEX_UNLOCK: usize = 0x0567_173c;
const RVA_MUTEX_TRY_LOCK: usize = 0x0567_1740;
const RVA_RETURN: usize = 0x0567_1758;
const RVA_IDLE: usize = 0x0528_2a58;
const NATIVE_FINGERPRINTS: [(usize, &[u32]); 6] = [
    (RVA_RECOMPUTE_STATS, &[0xd104_43ff, 0x6d07_3bef]),
    (RVA_GROW_ONE_8_ALIGN_4, &[0xd101_03ff, 0xa902_4ff4]),
    (RVA_MUTEX_UNLOCK, &[0x1401_1021]),
    (RVA_MUTEX_TRY_LOCK, &[0xa9bf_7bfd, 0x9100_03fd]),
    (RVA_RETURN, &[0xd65f_03c0]),
    (RVA_IDLE, &[0x1400_0000]),
];
const MUTEX_SIGNATURE: u64 = 0x4d55_545a;

/// Native entry points and the local server mutex, verified for this build.
struct NativePlan {
    remote: RemoteMutexPlan,
    mutex_slot: usize,
    grow: usize,
    recompute: usize,
}

impl NativePlan {
    fn open(reader: &Reader, proof: &RogueProof) -> io::Result<Self> {
        if proof.build != SUPPORTED_BUILD {
            return Err(io::Error::other(
                "This Azeroth Survivors build has no verified native write support.",
            ));
        }
        let base = reader.module_base(&proof.session)?;
        for (rva, words) in NATIVE_FINGERPRINTS {
            let mut bytes = vec![0u8; words.len() * 4];
            reader.read(base + rva, &mut bytes)?;
            let matches = bytes.chunks_exact(4).zip(words).all(|(bytes, word)| {
                u32::from_le_bytes(bytes.try_into().expect("4 bytes")) == *word
            });
            if !matches {
                return Err(io::Error::other(
                    "Native game code changed; refusing to call into the game.",
                ));
            }
        }
        // `Arc<Mutex<LocalServer>>`: the Game sits 0x30 bytes into the allocation.
        let mutex_slot = proof
            .game_addr
            .checked_sub(0x20)
            .ok_or_else(|| io::Error::other("Invalid local server address."))?;
        let mutex = read_mutex_pointer(reader, mutex_slot)?;
        let mut poison = [0u8; 1];
        reader.read(proof.game_addr - 0x18, &mut poison)?;
        if poison[0] != 0 {
            return Err(io::Error::other("The local server mutex is poisoned."));
        }
        Ok(Self {
            remote: RemoteMutexPlan {
                mutex,
                try_lock: base + RVA_MUTEX_TRY_LOCK,
                unlock: base + RVA_MUTEX_UNLOCK,
                return_pc: base + RVA_RETURN,
                idle_pc: base + RVA_IDLE,
            },
            mutex_slot,
            grow: base + RVA_GROW_ONE_8_ALIGN_4,
            recompute: base + RVA_RECOMPUTE_STATS,
        })
    }
}

fn read_mutex_pointer(reader: &Reader, slot: usize) -> io::Result<usize> {
    let mut bytes = [0u8; 8];
    reader.read(slot, &mut bytes)?;
    let mutex = usize::from_le_bytes(bytes);
    if !plausible_pointer(mutex) {
        return Err(io::Error::other(
            "The local server mutex could not be verified.",
        ));
    }
    reader.read(mutex, &mut bytes)?;
    if u64::from_le_bytes(bytes) != MUTEX_SIGNATURE {
        return Err(io::Error::other(
            "The local server mutex signature changed.",
        ));
    }
    Ok(mutex)
}

/// Native calls made while the server mutex is held.
struct Native<'a, 'b> {
    calls: &'a mut RemoteCalls<'b>,
    plan: &'a NativePlan,
}

impl Native<'_, '_> {
    fn recompute(&mut self, game: usize) -> io::Result<()> {
        self.calls.call(self.plan.recompute, game, 0).map(|_| ())
    }

    /// Doubles a full modifier vector through the game's own allocator.
    fn grow(&mut self, vec_addr: usize) -> io::Result<()> {
        self.calls.call(self.plan.grow, vec_addr, 0).map(|_| ())
    }
}

pub const MAPPED_KEYS: [&str; 17] = [
    "damage",
    "crit",
    "crit_damage",
    "cooldown",
    "area",
    "targets",
    "echo",
    "health",
    "max_health",
    "armor",
    "regen",
    "speed",
    "pickup",
    "gold_bonus",
    "luck",
    "run_gold",
    "rerolls",
];

#[derive(Clone, Debug)]
pub(crate) struct RogueProof {
    pub(super) session: Session,
    pub(super) build: String,
    pub(super) game_addr: usize,
    pub(super) guid: u64,
    pub(super) stamp: (u64, Option<SystemTime>),
}

fn read_u32_le(window: &[u8], game_offset: usize) -> Option<u32> {
    let off = game_offset.checked_sub(GAME_WINDOW_START)?;
    Some(u32::from_le_bytes(
        window.get(off..off + 4)?.try_into().ok()?,
    ))
}

fn read_u64_le(window: &[u8], game_offset: usize) -> Option<u64> {
    let off = game_offset.checked_sub(GAME_WINDOW_START)?;
    Some(u64::from_le_bytes(
        window.get(off..off + 8)?.try_into().ok()?,
    ))
}

fn read_f32_le(window: &[u8], game_offset: usize) -> Option<f32> {
    Some(f32::from_bits(read_u32_le(window, game_offset)?))
}

fn is_plausible_game_window(window: &[u8]) -> Option<u64> {
    if window.len() < GAME_WINDOW_LEN {
        return None;
    }
    let guid = read_u64_le(window, GAME_GUID_OFFSET)?;
    if guid == 0 {
        return None;
    }
    let level = read_u32_le(window, GAME_LEVEL_OFFSET)?;
    if !(1..=200).contains(&level) {
        return None;
    }
    let health = read_f32_le(window, GAME_HEALTH_OFFSET)?;
    let max_health = read_f32_le(window, GAME_MAX_HEALTH_OFFSET)?;
    if !health.is_finite()
        || !max_health.is_finite()
        || !(20.0..=1_000_000.0).contains(&max_health)
        || !(0.0..=max_health * 1.5).contains(&health)
    {
        return None;
    }
    let damage = read_f32_le(window, GAME_DAMAGE_OFFSET)?;
    let cooldown = read_f32_le(window, GAME_COOLDOWN_OFFSET)?;
    let crit = read_f32_le(window, GAME_CRIT_OFFSET)?;
    let crit_damage = read_f32_le(window, GAME_CRIT_DAMAGE_OFFSET)?;
    let speed = read_f32_le(window, GAME_SPEED_OFFSET)?;
    let pickup = read_f32_le(window, GAME_PICKUP_OFFSET)?;
    let armor = read_f32_le(window, GAME_ARMOR_OFFSET)?;
    let regen = read_f32_le(window, GAME_REGEN_OFFSET)?;
    let area = read_f32_le(window, GAME_AREA_OFFSET)?;
    let luck = read_f32_le(window, GAME_LUCK_OFFSET)?;
    let gold_bonus = read_f32_le(window, GAME_GOLD_BONUS_OFFSET)?;
    let echo = read_f32_le(window, GAME_ECHO_OFFSET)?;
    let run_speed = read_f32_le(window, GAME_RUN_SPEED_CACHE_OFFSET)?;
    for value in [
        damage,
        cooldown,
        crit,
        crit_damage,
        speed,
        pickup,
        armor,
        regen,
        area,
        luck,
        gold_bonus,
        echo,
        run_speed,
    ] {
        if !value.is_finite() {
            return None;
        }
    }
    if !(0.5..=200.0).contains(&damage)
        || !(0.05..=20.0).contains(&cooldown)
        || !(0.0..=1.0).contains(&crit)
        || !(1.0..=200.0).contains(&crit_damage)
        || !(0.2..=10.0).contains(&speed)
        || !(1.0..=1000.0).contains(&pickup)
        || !(0.0..=1.0).contains(&armor)
        || !(0.0..=100_000.0).contains(&regen)
        || !(0.2..=20.0).contains(&area)
        || !(0.0..=200.0).contains(&luck)
        || !(0.5..=200.0).contains(&gold_bonus)
        || !(0.0..=1.0).contains(&echo)
    {
        return None;
    }
    if (run_speed - speed * BASE_RUN_SPEED).abs() > 0.05 {
        return None;
    }
    let gold = read_u32_le(window, GAME_GOLD_OFFSET)?;
    let targets = read_u32_le(window, GAME_TARGETS_OFFSET)?;
    let rerolls = read_u32_le(window, GAME_REROLLS_OFFSET)?;
    let rerolls_bought = read_u32_le(window, GAME_REROLLS_BOUGHT_OFFSET)?;
    if gold > 100_000_000 || targets > 100 || rerolls > 10_000 || rerolls_bought > 10_000 {
        return None;
    }
    Some(guid)
}

fn read_values_from_window(window: &[u8]) -> Option<Values> {
    let mut values = Values::new();
    let damage = read_f32_le(window, GAME_DAMAGE_OFFSET)?;
    let cooldown = read_f32_le(window, GAME_COOLDOWN_OFFSET)?;
    let crit = read_f32_le(window, GAME_CRIT_OFFSET)?;
    let crit_damage = read_f32_le(window, GAME_CRIT_DAMAGE_OFFSET)?;
    let speed = read_f32_le(window, GAME_SPEED_OFFSET)?;
    let pickup = read_f32_le(window, GAME_PICKUP_OFFSET)?;
    let armor = read_f32_le(window, GAME_ARMOR_OFFSET)?;
    let regen = read_f32_le(window, GAME_REGEN_OFFSET)?;
    let area = read_f32_le(window, GAME_AREA_OFFSET)?;
    let luck = read_f32_le(window, GAME_LUCK_OFFSET)?;
    let gold_bonus = read_f32_le(window, GAME_GOLD_BONUS_OFFSET)?;
    let targets = read_u32_le(window, GAME_TARGETS_OFFSET)?;
    let echo = read_f32_le(window, GAME_ECHO_OFFSET)?;
    let health = read_f32_le(window, GAME_HEALTH_OFFSET)?;
    let max_health = read_f32_le(window, GAME_MAX_HEALTH_OFFSET)?;
    let gold = read_u32_le(window, GAME_GOLD_OFFSET)?;
    let rerolls = read_u32_le(window, GAME_REROLLS_OFFSET)?;

    values.insert("damage", ((damage - 1.0).max(0.0) * 100.0).round() as u64);
    values.insert("crit", (crit.clamp(0.0, 1.0) * 100.0).round() as u64);
    values.insert("crit_damage", (crit_damage.max(0.0) * 100.0).round() as u64);
    // The game stores the cooldown multiplier `1 / (1 + haste)`.
    values.insert(
        "cooldown",
        ((1.0 / cooldown - 1.0).max(0.0) * 100.0).round() as u64,
    );
    values.insert("area", ((area - 1.0).max(0.0) * 100.0).round() as u64);
    values.insert("targets", u64::from(targets));
    values.insert("echo", (echo.clamp(0.0, 1.0) * 100.0).round() as u64);
    values.insert("health", health.max(0.0).round() as u64);
    values.insert("max_health", max_health.max(0.0).round() as u64);
    values.insert("armor", (armor.clamp(0.0, 1.0) * 100.0).round() as u64);
    values.insert("regen", regen.max(0.0).round() as u64);
    values.insert("speed", ((speed - 1.0).max(0.0) * 100.0).round() as u64);
    values.insert(
        "pickup",
        (((pickup / BASE_PICKUP_RANGE) - 1.0).max(0.0) * 100.0).round() as u64,
    );
    values.insert(
        "gold_bonus",
        ((gold_bonus - 1.0).max(0.0) * 100.0).round() as u64,
    );
    values.insert("luck", (luck.max(0.0) * 100.0).round() as u64);
    values.insert("run_gold", u64::from(gold));
    values.insert("rerolls", u64::from(rerolls));
    Some(values)
}

fn build_id(path: &std::path::Path) -> io::Result<(String, (u64, Option<SystemTime>))> {
    let meta = fs::metadata(path)?;
    let blob = fs::read(path)?;
    let digest = format!("{:x}", Sha256::digest(&blob));
    Ok((digest[..12].to_owned(), (meta.len(), meta.modified().ok())))
}

struct Candidate {
    game_addr: usize,
    guid: u64,
    window: Vec<u8>,
    has_unit_fields: bool,
    run_time: f32,
    level: u32,
}

pub(super) fn find(session: &Session, stop: &AtomicBool) -> io::Result<Snapshot> {
    cancelled(stop)?;
    let (build, stamp) = build_id(&session.path)?;
    let reader = Reader::open(session)?;
    let mut raw_matches = Vec::new();
    reader.scan_readable(stop, |base, chunk| {
        if chunk.len() < GAME_WINDOW_LEN {
            return;
        }
        let mut offset = 0usize;
        while offset + GAME_WINDOW_LEN <= chunk.len() {
            let window = &chunk[offset..offset + GAME_WINDOW_LEN];
            if let Some(guid) = is_plausible_game_window(window) {
                let game_addr = (base + offset).saturating_sub(GAME_WINDOW_START);
                raw_matches.push((game_addr, guid, window.to_vec()));
            }
            offset += 8;
        }
    })?;
    cancelled(stop)?;

    let stacks = reader.stacks(session).unwrap_or_default();
    let mut candidates = Vec::new();
    for (game_addr, guid, window) in raw_matches {
        if stacks.iter().any(|range| range.contains(&game_addr)) {
            event(
                "hunt.rogue.reject",
                format_args!("pid={} game={game_addr:#x} reason=stack_copy", session.pid),
            );
            continue;
        }
        if let Err(error) = read_mod_vec(&reader, game_addr, ModList::Upgrades)
            .and_then(|_| read_mod_vec(&reader, game_addr, ModList::TalentEffects))
        {
            event(
                "hunt.rogue.reject",
                format_args!(
                    "pid={} game={game_addr:#x} reason=modifiers error={error}",
                    session.pid
                ),
            );
            continue;
        }
        let mut ptr_buf = [0u8; 8];
        let has_unit_fields = reader
            .read(game_addr + GAME_UNIT_FIELDS_PTR_OFFSET, &mut ptr_buf)
            .is_ok()
            && plausible_pointer(usize::from_le_bytes(ptr_buf));
        let mut time_buf = [0u8; 4];
        let run_time = reader
            .read(game_addr + GAME_RUN_TIME_OFFSET, &mut time_buf)
            .ok()
            .map(|()| f32::from_le_bytes(time_buf))
            .filter(|t| t.is_finite() && *t >= 0.0)
            .unwrap_or(0.0);
        let level = read_u32_le(&window, GAME_LEVEL_OFFSET).unwrap_or(0);
        event(
            "hunt.rogue.candidate",
            format_args!(
                "pid={} game={game_addr:#x} guid={guid:#x} level={level} unit_fields={has_unit_fields} time={run_time:.1}",
                session.pid
            ),
        );
        candidates.push(Candidate {
            game_addr,
            guid,
            window,
            has_unit_fields,
            run_time,
            level,
        });
    }

    // Prefer the active heap Game that owns a live unit-fields BTreeMap and highest run_time/level.
    candidates.sort_by(|a, b| {
        b.has_unit_fields
            .cmp(&a.has_unit_fields)
            .then_with(|| b.run_time.total_cmp(&a.run_time))
            .then_with(|| b.level.cmp(&a.level))
    });

    let mapped_stats: BTreeSet<&'static str> = MAPPED_KEYS.into_iter().collect();
    let Some(best) = candidates.into_iter().next() else {
        event(
            "hunt.rogue.none",
            format_args!("pid={} build={build}", session.pid),
        );
        return Ok(Snapshot {
            build,
            character: None,
            stats: None,
            values: Values::new(),
            stat_layout: MatchStatus::Verified,
            mapped_stats,
        });
    };

    let values = read_values_from_window(&best.window).unwrap_or_default();
    let proof = RogueProof {
        session: session.clone(),
        build: build.clone(),
        game_addr: best.game_addr,
        guid: best.guid,
        stamp,
    };
    event(
        "hunt.rogue.found",
        format_args!(
            "pid={} build={build} game={:#x} guid={:#x} level={} unit_fields={} time={:.1}",
            session.pid, best.game_addr, best.guid, best.level, best.has_unit_fields, best.run_time
        ),
    );
    Ok(Snapshot {
        build,
        character: Some(Character {
            name: "Azeroth Survivors".into(),
            count: 1,
            index: 0,
            health_candidate: [GAME_HEALTH_OFFSET, GAME_MAX_HEALTH_OFFSET],
            game: best.game_addr,
            identity: best.game_addr + GAME_GUID_OFFSET,
            identity_offset: GAME_GUID_OFFSET,
        }),
        stats: Some(super::VerifiedStats::from_rogue(proof)),
        values,
        stat_layout: MatchStatus::Verified,
        mapped_stats,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModList {
    Upgrades,
    TalentEffects,
}

impl ModList {
    fn offset(self) -> usize {
        match self {
            Self::Upgrades => UPGRADES_VEC_OFFSET,
            Self::TalentEffects => TALENT_EFFECTS_VEC_OFFSET,
        }
    }

    fn kind_limit(self) -> u8 {
        match self {
            Self::Upgrades => UPGRADE_KIND_LIMIT,
            Self::TalentEffects => TALENT_EFFECT_KIND_LIMIT,
        }
    }
}

/// How `recompute_stats` folds entries of one kind into the final stat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Combine {
    /// `f32` values are summed.
    Add,
    /// `f32` values multiply the stat by `1 + value`.
    Scale,
    /// `u32` values are summed.
    Count,
}

struct InjectedStat {
    key: &'static str,
    list: ModList,
    kind: u8,
    combine: Combine,
    field: usize,
    tolerance: f32,
}

const fn injected(
    key: &'static str,
    list: ModList,
    kind: u8,
    combine: Combine,
    field: usize,
    tolerance: f32,
) -> InjectedStat {
    InjectedStat {
        key,
        list,
        kind,
        combine,
        field,
        tolerance,
    }
}

// Kinds come from the `recompute_stats` jump tables (upgrades: `0x105ba3e20`,
// talent effects: `0x105ba3e43`) of the shipped `wenilla_rogue` binary.
static INJECTED_STATS: [InjectedStat; 14] = [
    injected(
        "damage",
        ModList::Upgrades,
        0,
        Combine::Add,
        GAME_DAMAGE_OFFSET,
        0.004,
    ),
    injected(
        "cooldown",
        ModList::Upgrades,
        1,
        Combine::Add,
        GAME_COOLDOWN_OFFSET,
        0.004,
    ),
    injected(
        "max_health",
        ModList::Upgrades,
        2,
        Combine::Add,
        GAME_MAX_HEALTH_OFFSET,
        0.5,
    ),
    injected(
        "crit",
        ModList::Upgrades,
        3,
        Combine::Add,
        GAME_CRIT_OFFSET,
        0.004,
    ),
    injected(
        "crit_damage",
        ModList::Upgrades,
        4,
        Combine::Add,
        GAME_CRIT_DAMAGE_OFFSET,
        0.004,
    ),
    injected(
        "speed",
        ModList::Upgrades,
        5,
        Combine::Add,
        GAME_SPEED_OFFSET,
        0.004,
    ),
    injected(
        "armor",
        ModList::Upgrades,
        6,
        Combine::Add,
        GAME_ARMOR_OFFSET,
        0.004,
    ),
    injected(
        "regen",
        ModList::Upgrades,
        7,
        Combine::Add,
        GAME_REGEN_OFFSET,
        0.5,
    ),
    injected(
        "pickup",
        ModList::Upgrades,
        8,
        Combine::Scale,
        GAME_PICKUP_OFFSET,
        0.04,
    ),
    injected(
        "gold_bonus",
        ModList::Upgrades,
        9,
        Combine::Add,
        GAME_GOLD_BONUS_OFFSET,
        0.004,
    ),
    injected(
        "area",
        ModList::Upgrades,
        10,
        Combine::Add,
        GAME_AREA_OFFSET,
        0.004,
    ),
    injected(
        "targets",
        ModList::Upgrades,
        11,
        Combine::Count,
        GAME_TARGETS_OFFSET,
        0.5,
    ),
    injected(
        "echo",
        ModList::Upgrades,
        12,
        Combine::Add,
        GAME_ECHO_OFFSET,
        0.004,
    ),
    injected(
        "luck",
        ModList::TalentEffects,
        12,
        Combine::Add,
        GAME_LUCK_OFFSET,
        0.004,
    ),
];

/// Current stat in the units its modifiers are summed in.
fn source_value(stat: &InjectedStat, window: &[u8]) -> Option<f32> {
    let value = match stat.combine {
        Combine::Count => read_u32_le(window, stat.field)? as f32,
        _ if stat.field == GAME_COOLDOWN_OFFSET => {
            let multiplier = read_f32_le(window, stat.field)?;
            (multiplier > 0.0).then(|| 1.0 / multiplier - 1.0)?
        }
        _ => read_f32_le(window, stat.field)?,
    };
    value.is_finite().then_some(value)
}

/// Requested UI value converted to modifier units and clamped to the game's caps.
fn desired_value(stat: &InjectedStat, target: u32, window: &[u8]) -> f32 {
    let raw = target as f32;
    let pct = raw / 100.0;
    match stat.key {
        "damage" | "area" | "gold_bonus" => 1.0 + pct,
        "cooldown" | "crit_damage" | "luck" => pct,
        "crit" | "echo" => pct.min(1.0),
        "speed" => (1.0 + pct).min(SPEED_CAP),
        "pickup" => BASE_PICKUP_RANGE * (1.0 + pct),
        "armor" => {
            let cap = read_f32_le(window, GAME_ARMOR_CAP_OFFSET)
                .filter(|cap| cap.is_finite() && *cap > 0.0)
                .unwrap_or(DEFAULT_ARMOR_CAP);
            pct.min(cap)
        }
        "max_health" => raw.max(1.0),
        _ => raw,
    }
}

/// Modifier change that moves `current` to `desired`; `slope` is the observed
/// stat change per unit of additive modifier.
fn change_for(combine: Combine, current: f32, desired: f32, slope: f32) -> Option<f64> {
    match combine {
        Combine::Scale => (current > 0.0).then(|| f64::from(desired) / f64::from(current)),
        Combine::Add | Combine::Count => {
            (slope.abs() > 1e-4).then(|| f64::from(desired - current) / f64::from(slope))
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ModVec {
    cap: usize,
    ptr: usize,
    entries: Vec<(u8, u32)>,
}

fn parse_mod_header(header: &[u8; 24]) -> Option<(usize, usize, usize)> {
    let word = |index: usize| {
        usize::from_le_bytes(
            header[index * 8..index * 8 + 8]
                .try_into()
                .expect("8 bytes"),
        )
    };
    let (cap, ptr, len) = (word(0), word(1), word(2));
    if len > cap || cap > MAX_MOD_ENTRIES || (cap > 0 && !plausible_pointer(ptr)) {
        return None;
    }
    Some((cap, ptr, len))
}

fn parse_mod_entries(bytes: &[u8], kind_limit: u8) -> Option<Vec<(u8, u32)>> {
    bytes
        .chunks_exact(MOD_ENTRY_LEN)
        .map(|entry| {
            let kind = entry[0];
            (kind < kind_limit).then(|| {
                (
                    kind,
                    u32::from_le_bytes(entry[4..8].try_into().expect("4 bytes")),
                )
            })
        })
        .collect()
}

fn read_mod_vec(reader: &Reader, game: usize, list: ModList) -> io::Result<ModVec> {
    let mut header = [0u8; 24];
    reader.read(game + list.offset(), &mut header)?;
    let (cap, ptr, len) = parse_mod_header(&header).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Modifier vector header is implausible.",
        )
    })?;
    let mut bytes = vec![0u8; len * MOD_ENTRY_LEN];
    if len > 0 {
        reader.read(ptr, &mut bytes)?;
    }
    let entries = parse_mod_entries(&bytes, list.kind_limit()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Modifier vector holds unknown kinds.",
        )
    })?;
    Ok(ModVec { cap, ptr, entries })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fold {
    Update { index: usize, bits: u32 },
    Append { bits: u32 },
    Full,
    Blocked,
}

/// Folds `change` into the first entry of `kind`, or appends a new entry when
/// the vector has spare capacity.
fn fold(entries: &[(u8, u32)], cap: usize, kind: u8, combine: Combine, change: f64) -> Fold {
    let existing = entries
        .iter()
        .position(|&(entry_kind, _)| entry_kind == kind);
    let appended = |bits: u32| {
        if entries.len() < cap {
            Fold::Append { bits }
        } else {
            Fold::Full
        }
    };
    match combine {
        Combine::Add => match existing {
            Some(index) => Fold::Update {
                index,
                bits: (f32::from_bits(entries[index].1) + change as f32).to_bits(),
            },
            None => appended((change as f32).to_bits()),
        },
        Combine::Scale => match existing {
            Some(index) => Fold::Update {
                index,
                bits: (((1.0 + f64::from(f32::from_bits(entries[index].1))) * change - 1.0) as f32)
                    .to_bits(),
            },
            None => appended(((change - 1.0) as f32).to_bits()),
        },
        Combine::Count => {
            let delta = change.round() as i64;
            match existing {
                Some(index) => Fold::Update {
                    index,
                    bits: (i64::from(entries[index].1) + delta).clamp(0, i64::from(u32::MAX))
                        as u32,
                },
                None if delta > 0 => appended(u32::try_from(delta).unwrap_or(u32::MAX)),
                None => Fold::Blocked,
            }
        }
    }
}

/// Restores the modifier vector state from before the first write for a stat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Undo {
    Restore { index: usize, bits: u32 },
    Pop { index: usize },
}

fn write_change(
    reader: &Reader,
    writer: &StatWriter,
    game: usize,
    stat: &InjectedStat,
    change: f64,
    native: &mut Native<'_, '_>,
) -> io::Result<Undo> {
    let mut vec = read_mod_vec(reader, game, stat.list)?;
    if fold(&vec.entries, vec.cap, stat.kind, stat.combine, change) == Fold::Full {
        // `grow_one` assumes the vector is full, which `Full` guarantees.
        if vec.cap > MAX_MOD_ENTRIES / 2 || vec.entries.len() != vec.cap {
            return Err(io::Error::other(
                "The modifier vector cannot be grown safely.",
            ));
        }
        native.grow(game + stat.list.offset())?;
        let grown = read_mod_vec(reader, game, stat.list)?;
        if grown.entries != vec.entries || grown.cap <= vec.cap {
            return Err(io::Error::other(
                "The game did not grow the modifier vector as expected.",
            ));
        }
        vec = grown;
    }
    match fold(&vec.entries, vec.cap, stat.kind, stat.combine, change) {
        Fold::Update { index, bits } => {
            writer.write_value(vec.ptr + index * MOD_ENTRY_LEN + 4, &bits.to_le_bytes())?;
            Ok(Undo::Restore {
                index,
                bits: vec.entries[index].1,
            })
        }
        Fold::Append { bits } => {
            let index = vec.entries.len();
            let mut entry = [0u8; MOD_ENTRY_LEN];
            entry[0] = stat.kind;
            entry[4..].copy_from_slice(&bits.to_le_bytes());
            // Fill the spare slot before publishing it through `len`.
            writer.write_value(vec.ptr + index * MOD_ENTRY_LEN, &entry)?;
            writer.write_value(game + stat.list.offset() + 16, &(index + 1).to_le_bytes())?;
            Ok(Undo::Pop { index })
        }
        Fold::Full => Err(io::Error::other(
            "No free modifier slot after growing the vector.",
        )),
        Fold::Blocked => Err(io::Error::other(
            "The game has no modifier to lower this stat with.",
        )),
    }
}

fn rollback(
    reader: &Reader,
    writer: &StatWriter,
    game: usize,
    stat: &InjectedStat,
    undo: Undo,
) -> io::Result<()> {
    read_mod_vec(reader, game, stat.list).and_then(|vec| {
        let owned = |index: usize| vec.entries.get(index).is_some_and(|e| e.0 == stat.kind);
        match undo {
            Undo::Restore { index, bits } if owned(index) => {
                writer.write_value(vec.ptr + index * MOD_ENTRY_LEN + 4, &bits.to_le_bytes())
            }
            Undo::Pop { index } if owned(index) && vec.entries.len() == index + 1 => {
                writer.write_value(game + stat.list.offset() + 16, &index.to_le_bytes())
            }
            // Something was appended after our entry; neutralise it in place.
            Undo::Pop { index } if owned(index) => {
                writer.write_value(vec.ptr + index * MOD_ENTRY_LEN + 4, &0u32.to_le_bytes())
            }
            _ => Err(io::Error::other("The modifier changed before rollback.")),
        }
    })
}

fn read_window(reader: &Reader, proof: &RogueProof) -> io::Result<Vec<u8>> {
    let mut window = vec![0u8; GAME_WINDOW_LEN];
    reader.read(proof.game_addr + GAME_WINDOW_START, &mut window)?;
    if read_u64_le(&window, GAME_GUID_OFFSET) != Some(proof.guid) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Active run changed; find the character again.",
        ));
    }
    Ok(window)
}

struct Pending {
    stat: &'static InjectedStat,
    desired: f32,
    before: f32,
    change: f64,
    undo: Undo,
}

fn record(outcome: &mut ApplyOutcome, key: &'static str, result: io::Result<()>) {
    match result {
        Ok(()) => {
            outcome.applied.insert(key);
        }
        Err(error) => {
            outcome.skipped.insert(key, error.to_string());
        }
    }
}

/// Recomputes through the game, then corrects each modifier once per round
/// using the observed slope (max health and speed have hidden multipliers).
/// Runs under the server mutex, so every read sees a fully recomputed state.
fn settle(
    reader: &Reader,
    proof: &RogueProof,
    writer: &StatWriter,
    mut pending: Vec<Pending>,
    outcome: &mut ApplyOutcome,
    native: &mut Native<'_, '_>,
) -> io::Result<()> {
    let mut dirty = true;
    for round in 0..CORRECTION_ROUNDS {
        if pending.is_empty() {
            break;
        }
        native.recompute(proof.game_addr)?;
        dirty = false;
        let window = read_window(reader, proof)?;
        let last_round = round + 1 == CORRECTION_ROUNDS;
        let mut next = Vec::new();
        for mut item in pending {
            let key = item.stat.key;
            let Some(now) = source_value(item.stat, &window) else {
                outcome
                    .skipped
                    .insert(key, "Stat value became unreadable.".into());
                continue;
            };
            event(
                "apply.rogue.settle",
                format_args!(
                    "stat={key} round={round} before={:.4} now={now:.4} desired={:.4}",
                    item.before, item.desired
                ),
            );
            if (now - item.desired).abs() <= item.stat.tolerance {
                outcome.applied.insert(key);
                continue;
            }
            if (now - item.before).abs() < item.stat.tolerance * 0.25 {
                let reason = match rollback(reader, writer, proof.game_addr, item.stat, item.undo) {
                    Ok(()) => {
                        dirty = true;
                        "The game did not respond; the change was rolled back.".to_owned()
                    }
                    Err(error) => {
                        event(
                            "apply.rogue.rollback_failed",
                            format_args!("stat={key} error={error}"),
                        );
                        format!(
                            "The game did not respond and rollback failed; the modifier may remain: {error}"
                        )
                    }
                };
                outcome.skipped.insert(key, reason);
                continue;
            }
            if last_round {
                outcome.skipped.insert(
                    key,
                    format!("Stat settled at {now:.3} instead of {:.3}.", item.desired),
                );
                continue;
            }
            let slope = ((f64::from(now) - f64::from(item.before)) / item.change) as f32;
            let Some(change) = change_for(item.stat.combine, now, item.desired, slope) else {
                outcome
                    .skipped
                    .insert(key, "Stat did not respond linearly.".into());
                continue;
            };
            match write_change(reader, writer, proof.game_addr, item.stat, change, native) {
                Ok(_) => {
                    dirty = true;
                    item.before = now;
                    item.change = change;
                    next.push(item);
                }
                Err(error) => {
                    outcome.skipped.insert(key, error.to_string());
                }
            }
        }
        pending = next;
    }
    if dirty {
        native.recompute(proof.game_addr)?;
    }
    Ok(())
}

pub(super) fn apply_stats(
    proof: &RogueProof,
    targets: &Targets,
    cancel: &AtomicBool,
    notify_waiting: &mut dyn FnMut(),
) -> io::Result<ApplyOutcome> {
    // Writes happen immediately under the server mutex, even while the game is
    // paused, so there is nothing to wait for.
    let _ = notify_waiting;
    cancelled(cancel)?;
    let current = fs::metadata(&proof.session.path)?;
    if proof.stamp.1.is_none() || (current.len(), current.modified().ok()) != proof.stamp {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Game executable changed on disk; find the character again.",
        ));
    }

    let reader = Reader::open(&proof.session)?;
    read_window(&reader, proof)?;
    let mut outcome = ApplyOutcome {
        values: Values::new(),
        applied: BTreeSet::new(),
        skipped: BTreeMap::new(),
        integrity: None,
    };

    let mut injections = Vec::new();
    for (&key, &target) in targets {
        if matches!(key, "health" | "run_gold" | "rerolls") {
            continue;
        }
        match INJECTED_STATS.iter().find(|stat| stat.key == key) {
            Some(stat) => injections.push(Injection { key, stat, target }),
            None => {
                outcome
                    .skipped
                    .insert(key, "Stat is not mapped for Azeroth Survivors.".into());
            }
        }
    }

    if !injections.is_empty() {
        let result = NativePlan::open(&reader, proof).and_then(|plan| {
            apply_injections(&reader, proof, &plan, &injections, &mut outcome, cancel)
        });
        if let Err(error) = result {
            if error.kind() == io::ErrorKind::Interrupted && outcome.applied.is_empty() {
                return Err(error);
            }
            event("apply.rogue.native_failed", format_args!("{error}"));
            for injection in &injections {
                if !outcome.applied.contains(injection.key)
                    && !outcome.skipped.contains_key(injection.key)
                {
                    outcome.skipped.insert(injection.key, error.to_string());
                }
            }
        }
    }
    cancelled(cancel)?;

    let writer = StatWriter::open(&proof.session)?;
    for (&key, &target) in targets {
        match key {
            "run_gold" => record(
                &mut outcome,
                key,
                writer.write_value(proof.game_addr + GAME_GOLD_OFFSET, &target.to_le_bytes()),
            ),
            "rerolls" => record(
                &mut outcome,
                key,
                writer.write_value(proof.game_addr + GAME_REROLLS_OFFSET, &target.to_le_bytes()),
            ),
            _ => {}
        }
    }
    if let Some(&target) = targets.get("health") {
        let window = read_window(&reader, proof)?;
        let max_health = read_f32_le(&window, GAME_MAX_HEALTH_OFFSET)
            .filter(|value| value.is_finite() && *value > 0.0)
            .unwrap_or(target as f32);
        let value = (target as f32).clamp(1.0, max_health);
        record(
            &mut outcome,
            "health",
            writer.write_value(proof.game_addr + GAME_HEALTH_OFFSET, &value.to_le_bytes()),
        );
    }

    let window = read_window(&reader, proof)?;
    outcome.values = read_values_from_window(&window).unwrap_or_default();
    Ok(outcome)
}

struct Injection {
    key: &'static str,
    stat: &'static InjectedStat,
    target: u32,
}

/// Writes every injected modifier and recomputes while holding the server mutex.
fn apply_injections(
    reader: &Reader,
    proof: &RogueProof,
    plan: &NativePlan,
    injections: &[Injection],
    outcome: &mut ApplyOutcome,
    cancel: &AtomicBool,
) -> io::Result<()> {
    let writer = StatWriter::open(&proof.session)?;
    let original_mutex = plan.remote.mutex;
    reader.with_remote_mutex(&plan.remote, cancel, |calls| {
        // The server could have been replaced between planning and locking.
        if read_mutex_pointer(reader, plan.mutex_slot)? != original_mutex {
            return Err(io::Error::other("The local server changed; try again."));
        }
        let mut native = Native { calls, plan };
        let window = read_window(reader, proof)?;
        let mut pending = Vec::new();
        for injection in injections {
            let (key, stat) = (injection.key, injection.stat);
            let Some(before) = source_value(stat, &window) else {
                outcome
                    .skipped
                    .insert(key, "Stat value is unreadable.".into());
                continue;
            };
            let desired = desired_value(stat, injection.target, &window);
            if (before - desired).abs() <= stat.tolerance {
                outcome.applied.insert(key);
                continue;
            }
            let Some(change) = change_for(stat.combine, before, desired, 1.0) else {
                outcome
                    .skipped
                    .insert(key, "Stat cannot be scaled from zero.".into());
                continue;
            };
            event(
                "apply.rogue.inject",
                format_args!(
                    "stat={key} list={:?} kind={} before={before:.4} desired={desired:.4} change={change:.4}",
                    stat.list, stat.kind
                ),
            );
            match write_change(reader, &writer, proof.game_addr, stat, change, &mut native) {
                Ok(undo) => pending.push(Pending {
                    stat,
                    desired,
                    before,
                    change,
                    undo,
                }),
                Err(error) => {
                    outcome.skipped.insert(key, error.to_string());
                }
            }
        }
        settle(reader, proof, &writer, pending, outcome, &mut native)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(buf: &mut [u8], off: usize, val: u32) {
        let i = off - GAME_WINDOW_START;
        buf[i..i + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn put_f32(buf: &mut [u8], off: usize, val: f32) {
        put_u32(buf, off, val.to_bits());
    }

    fn stat(key: &str) -> &'static InjectedStat {
        INJECTED_STATS
            .iter()
            .find(|stat| stat.key == key)
            .expect("injected stat")
    }

    #[test]
    fn plausible_window_and_value_conversion_round_trip() {
        let mut window = vec![0u8; GAME_WINDOW_LEN];
        let i = GAME_GUID_OFFSET - GAME_WINDOW_START;
        window[i..i + 8].copy_from_slice(&0x1234_5678u64.to_le_bytes());
        put_u32(&mut window, GAME_LEVEL_OFFSET, 12);
        put_f32(&mut window, GAME_HEALTH_OFFSET, 314.0);
        put_u32(&mut window, GAME_GOLD_OFFSET, 420);
        put_f32(&mut window, GAME_MAX_HEALTH_OFFSET, 314.0);
        put_f32(&mut window, GAME_DAMAGE_OFFSET, 1.59);
        put_f32(&mut window, GAME_COOLDOWN_OFFSET, 1.0 / 1.16);
        put_f32(&mut window, GAME_CRIT_OFFSET, 0.05);
        put_f32(&mut window, GAME_CRIT_DAMAGE_OFFSET, 2.0);
        put_f32(&mut window, GAME_SPEED_OFFSET, 1.2);
        put_f32(&mut window, GAME_PICKUP_OFFSET, 18.0);
        put_f32(&mut window, GAME_ARMOR_OFFSET, 0.08);
        put_f32(&mut window, GAME_REGEN_OFFSET, 2.0);
        put_f32(&mut window, GAME_AREA_OFFSET, 1.25);
        put_f32(&mut window, GAME_LUCK_OFFSET, 0.89);
        put_f32(&mut window, GAME_GOLD_BONUS_OFFSET, 1.60);
        put_u32(&mut window, GAME_TARGETS_OFFSET, 2);
        put_f32(&mut window, GAME_ECHO_OFFSET, 0.15);
        put_u32(&mut window, GAME_REROLLS_OFFSET, 3);
        put_u32(&mut window, GAME_REROLLS_BOUGHT_OFFSET, 1);
        put_f32(
            &mut window,
            GAME_RUN_SPEED_CACHE_OFFSET,
            1.2 * BASE_RUN_SPEED,
        );

        assert_eq!(is_plausible_game_window(&window), Some(0x1234_5678));
        let values = read_values_from_window(&window).expect("values");
        assert_eq!(values.get("damage"), Some(&59));
        assert_eq!(values.get("crit"), Some(&5));
        assert_eq!(values.get("crit_damage"), Some(&200));
        assert_eq!(values.get("cooldown"), Some(&16));
        assert_eq!(values.get("area"), Some(&25));
        assert_eq!(values.get("targets"), Some(&2));
        assert_eq!(values.get("echo"), Some(&15));
        assert_eq!(values.get("health"), Some(&314));
        assert_eq!(values.get("max_health"), Some(&314));
        assert_eq!(values.get("armor"), Some(&8));
        assert_eq!(values.get("regen"), Some(&2));
        assert_eq!(values.get("speed"), Some(&20));
        assert_eq!(values.get("pickup"), Some(&100));
        assert_eq!(values.get("gold_bonus"), Some(&60));
        assert_eq!(values.get("luck"), Some(&89));
        assert_eq!(values.get("run_gold"), Some(&420));
        assert_eq!(values.get("rerolls"), Some(&3));

        let cooldown = source_value(stat("cooldown"), &window).expect("haste");
        assert!((cooldown - 0.16).abs() < 1e-4);
    }

    #[test]
    fn desired_values_respect_game_caps() {
        let mut window = vec![0u8; GAME_WINDOW_LEN];
        put_f32(&mut window, GAME_ARMOR_CAP_OFFSET, 0.75);
        assert_eq!(desired_value(stat("speed"), 200, &window), SPEED_CAP);
        assert_eq!(desired_value(stat("armor"), 90, &window), 0.75);
        assert_eq!(desired_value(stat("crit"), 150, &window), 1.0);
        assert_eq!(desired_value(stat("pickup"), 100, &window), 18.0);
        put_f32(&mut window, GAME_ARMOR_CAP_OFFSET, f32::NAN);
        assert_eq!(desired_value(stat("armor"), 90, &window), DEFAULT_ARMOR_CAP);
    }

    #[test]
    fn folds_into_existing_entry_or_spare_capacity() {
        let entries = [(0u8, 0.5f32.to_bits()), (8, 0.25f32.to_bits())];
        assert_eq!(
            fold(&entries, 2, 0, Combine::Add, 0.25),
            Fold::Update {
                index: 0,
                bits: 0.75f32.to_bits()
            }
        );
        assert_eq!(
            fold(&entries, 4, 3, Combine::Add, 0.1),
            Fold::Append {
                bits: 0.1f32.to_bits()
            }
        );
        assert_eq!(fold(&entries, 2, 3, Combine::Add, 0.1), Fold::Full);
        // (1 + 0.25) * 2 - 1
        assert_eq!(
            fold(&entries, 2, 8, Combine::Scale, 2.0),
            Fold::Update {
                index: 1,
                bits: 1.5f32.to_bits()
            }
        );
        assert_eq!(
            fold(&[], 1, 8, Combine::Scale, 1.5),
            Fold::Append {
                bits: 0.5f32.to_bits()
            }
        );
    }

    #[test]
    fn count_modifiers_stay_non_negative() {
        let entries = [(11u8, 2u32)];
        assert_eq!(
            fold(&entries, 1, 11, Combine::Count, 3.0),
            Fold::Update { index: 0, bits: 5 }
        );
        assert_eq!(
            fold(&entries, 1, 11, Combine::Count, -5.0),
            Fold::Update { index: 0, bits: 0 }
        );
        assert_eq!(fold(&[], 1, 11, Combine::Count, -1.0), Fold::Blocked);
    }

    #[test]
    fn modifier_vectors_are_validated() {
        let header = |cap: usize, ptr: usize, len: usize| {
            let mut bytes = [0u8; 24];
            bytes[..8].copy_from_slice(&cap.to_le_bytes());
            bytes[8..16].copy_from_slice(&ptr.to_le_bytes());
            bytes[16..].copy_from_slice(&len.to_le_bytes());
            bytes
        };
        assert_eq!(
            parse_mod_header(&header(4, 0x0060_0000_0010, 2)),
            Some((4, 0x0060_0000_0010, 2))
        );
        assert_eq!(parse_mod_header(&header(0, 4, 0)), Some((0, 4, 0)));
        assert_eq!(parse_mod_header(&header(2, 0x0060_0000_0010, 3)), None);
        assert_eq!(parse_mod_header(&header(4, 0x1234, 1)), None);
        assert_eq!(
            parse_mod_header(&header(MAX_MOD_ENTRIES + 1, 0x0060_0000_0010, 0)),
            None
        );

        let mut entries = [0u8; 16];
        entries[0] = 5;
        entries[4..8].copy_from_slice(&1.5f32.to_bits().to_le_bytes());
        entries[8] = 14;
        assert_eq!(
            parse_mod_entries(&entries, UPGRADE_KIND_LIMIT),
            Some(vec![(5, 1.5f32.to_bits()), (14, 0)])
        );
        entries[8] = UPGRADE_KIND_LIMIT;
        assert_eq!(parse_mod_entries(&entries, UPGRADE_KIND_LIMIT), None);
    }

    #[test]
    fn slope_correction_targets_hidden_multipliers() {
        // Max health doubled by a hidden multiplier: +50 flat moved it by +100.
        let change = change_for(Combine::Add, 300.0, 400.0, 2.0).expect("change");
        assert!((change - 50.0).abs() < 1e-6);
        assert_eq!(change_for(Combine::Add, 1.0, 2.0, 0.0), None);
        assert_eq!(change_for(Combine::Scale, 0.0, 9.0, 1.0), None);
    }
}
