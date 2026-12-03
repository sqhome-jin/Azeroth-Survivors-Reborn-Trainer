//! Read-only diagnostics for the game's sticky integrity latch.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::process::{Reader, Session};
use serde::Serialize;

pub const BUILD_085: &str = "9bef919bebf6";
const TAMPER_LATCH_RVA_085: usize = 0x0b5a_223c;
pub const GUARD_OFFSET_085: usize = 0x30;
pub const SEAL_RVA_085: usize = 0x063c_1378;
pub const SEAL_RETURN_RVA_085: usize = 0x063c_1458;
pub const SEAL_MODE_A_OFFSET_085: usize = 0x1710;
pub const RUN_OFFSET_085: usize = 0x1768;
pub const SEAL_DISABLED_MODE: u64 = 2;
pub const SEAL_RETURN_INSTRUCTION: u32 = 0xd65f_03c0;

const GUARD_TWIN_ARMED_OFFSET_085: usize = 0x88;
const GUARD_TWIN_VEC_OFFSET_085: usize = 0x98;
const GUARD_TWIN_MIRROR_OFFSET_085: usize = 0x10d0;
const GUARD_TWIN_SELECTED_OFFSET_085: usize = 0x16d8;
const POLL_INTERVAL: Duration = Duration::from_millis(50);
pub const OBSERVATION_WINDOW: Duration = Duration::from_secs(3);

const FIELD_NAMES: [&str; 16] = [
    "config",
    "health",
    "max_health",
    "level",
    "xp",
    "next_xp",
    "gold",
    "rerolls",
    "rerolls_bought",
    "banishes",
    "pending_levels",
    "talent_points",
    "stats",
    "kit",
    "checks",
    "twin",
];

const REWARD_BLOCKING_MASK: u32 = 0xb0c5;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    pub build: String,
    pub raw_mask: u32,
    pub active_fields: Vec<&'static str>,
    pub reward_blocking_fields: Vec<&'static str>,
    pub reward_blocked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub before: State,
    pub after: State,
    pub new_fields: Vec<&'static str>,
    pub new_reward_blocking_fields: Vec<&'static str>,
    pub elapsed_ms: u64,
}

fn fields(mask: u32) -> Vec<&'static str> {
    let mut active = Vec::new();
    for (bit, name) in FIELD_NAMES.iter().enumerate() {
        let bit_mask = 1_u32.wrapping_shl(bit as u32);
        if mask & bit_mask != 0 {
            active.push(*name);
        }
    }
    active
}

fn state(build: &str, mask: u32) -> State {
    let reward_mask = mask & REWARD_BLOCKING_MASK;
    State {
        build: build.to_owned(),
        raw_mask: mask,
        active_fields: fields(mask),
        reward_blocking_fields: fields(reward_mask),
        reward_blocked: reward_mask != 0,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealRequest {
    pub function: usize,
    pub guard: usize,
    pub source: usize,
    pub return_pc: usize,
}

/// Selects the guard and source object hashed by the 0.8.5 simulation loop.
///
/// The simulation container keeps `Guard` at `+0x30`, `mode_a` at `+0x1710`,
/// and the live `Run` (`VerifiedStats.game`) at `+0x1768`. Either mode word
/// being 2 makes the game hash no player data; otherwise it hashes `Run`.
pub fn seal_request(base: usize, run: usize, mode_a: u64, mode_b: u64) -> Option<SealRequest> {
    let container = run.checked_sub(RUN_OFFSET_085)?;
    let source = if mode_a == SEAL_DISABLED_MODE || mode_b == SEAL_DISABLED_MODE {
        0
    } else {
        run
    };
    Some(SealRequest {
        function: base + SEAL_RVA_085,
        guard: container + GUARD_OFFSET_085,
        source,
        return_pc: base + SEAL_RETURN_RVA_085,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GuardSnapshot {
    armed: u64,
    twin_armed: u64,
    mode_a: u64,
    mode_b: u64,
    twin_vec: [usize; 3],
    twin_mirror: [usize; 3],
    twin_selected: usize,
}

fn guard_matches_live_run(
    snapshot: &GuardSnapshot,
    hero: usize,
    count: usize,
    selected: usize,
) -> bool {
    let [cap, ptr, len] = snapshot.twin_vec;
    snapshot.armed == 1
        && snapshot.twin_armed == 1
        && snapshot.mode_a != SEAL_DISABLED_MODE
        && snapshot.mode_b != SEAL_DISABLED_MODE
        && (1..=64).contains(&cap)
        && cap >= count
        && ptr >= 0x1_0000_0000
        && ptr.is_multiple_of(8)
        && ptr != hero
        && len == count
        && snapshot.twin_mirror == snapshot.twin_vec
        && snapshot.twin_selected == selected
}

fn read_guard_snapshot(reader: &Reader, run: usize) -> io::Result<GuardSnapshot> {
    let container = run
        .checked_sub(RUN_OFFSET_085)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid Run address."))?;
    let guard = container + GUARD_OFFSET_085;
    let mut armed = [0u8; 8];
    let mut twin_armed = [0u8; 8];
    let mut mode_a = [0u8; 8];
    let mut mode_b = [0u8; 8];
    let mut twin_vec_raw = [0u8; 24];
    let mut twin_mirror_raw = [0u8; 24];
    let mut twin_selected = [0u8; 8];
    reader.read(guard, &mut armed)?;
    reader.read(guard + GUARD_TWIN_ARMED_OFFSET_085, &mut twin_armed)?;
    reader.read(container + SEAL_MODE_A_OFFSET_085, &mut mode_a)?;
    reader.read(run, &mut mode_b)?;
    reader.read(guard + GUARD_TWIN_VEC_OFFSET_085, &mut twin_vec_raw)?;
    reader.read(guard + GUARD_TWIN_MIRROR_OFFSET_085, &mut twin_mirror_raw)?;
    reader.read(guard + GUARD_TWIN_SELECTED_OFFSET_085, &mut twin_selected)?;
    let words = |raw: [u8; 24]| {
        [
            usize::from_le_bytes(raw[..8].try_into().unwrap()),
            usize::from_le_bytes(raw[8..16].try_into().unwrap()),
            usize::from_le_bytes(raw[16..24].try_into().unwrap()),
        ]
    };
    Ok(GuardSnapshot {
        armed: u64::from_le_bytes(armed),
        twin_armed: u64::from_le_bytes(twin_armed),
        mode_a: u64::from_le_bytes(mode_a),
        mode_b: u64::from_le_bytes(mode_b),
        twin_vec: words(twin_vec_raw),
        twin_mirror: words(twin_mirror_raw),
        twin_selected: usize::from_le_bytes(twin_selected),
    })
}

/// Confirms that `run` is the live `Session + 0x1768` instance backed by an
/// initialized `Guard` at `Session + 0x30`, rather than a stale stack copy or
/// the `Guard`'s own twin player array.
pub fn verify_live_run_085(
    reader: &Reader,
    run: usize,
    hero: usize,
    count: usize,
    selected: usize,
) -> bool {
    for attempt in 0..3 {
        let Ok(snapshot) = read_guard_snapshot(reader, run) else {
            return false;
        };
        if guard_matches_live_run(&snapshot, hero, count, selected) {
            return true;
        }
        if snapshot.armed != 1 || attempt == 2 {
            return false;
        }
        thread::sleep(Duration::from_millis(1));
    }
    false
}

/// Returns true when `pc` is inside `Guard::seal`, `Guard::check`, `seal_of`,
/// or one of their check-and-latch call sites in 0.8.5.
pub fn pc_in_guard_critical_section_085(base: usize, pc: usize) -> bool {
    let Some(rva) = pc.checked_sub(base) else {
        return false;
    };
    (0x063c_0da4..0x063e_2a00).contains(&rva)
        || (0x05f5_596c..0x05f5_59d0).contains(&rva)
        || (0x05f5_5c10..0x05f5_5c38).contains(&rva)
        || (0x05f7_9064..0x05f7_90f4).contains(&rva)
}

pub fn allows_write(state: &State) -> bool {
    state.raw_mask == 0
}

pub fn read_for_build(reader: &Reader, base: usize, build: &str) -> io::Result<State> {
    let rva = match build {
        BUILD_085 => TAMPER_LATCH_RVA_085,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Build {build} has no verified integrity-latch mapping."),
            ));
        }
    };
    let address = base
        .checked_add(rva)
        .ok_or_else(|| io::Error::other("Invalid integrity-latch address."))?;
    let mut raw = [0; 4];
    reader.read(address, &mut raw)?;
    Ok(state(build, u32::from_le_bytes(raw)))
}

pub fn observe(
    session: &Session,
    base: usize,
    build: &str,
    before: State,
    stop: &AtomicBool,
) -> io::Result<Observation> {
    let reader = Reader::open(session)?;
    let started = Instant::now();
    let mut after = before.clone();
    while started.elapsed() < OBSERVATION_WINDOW {
        if stop.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Integrity observation stopped.",
            ));
        }
        after = read_for_build(&reader, base, build)?;
        if after.raw_mask != before.raw_mask {
            break;
        }
        thread::sleep(POLL_INTERVAL);
    }
    let new_mask = after.raw_mask & !before.raw_mask;
    let new_reward_mask = new_mask & REWARD_BLOCKING_MASK;
    Ok(Observation {
        before,
        after,
        new_fields: fields(new_mask),
        new_reward_blocking_fields: fields(new_reward_mask),
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_fields_and_reward_blocking_mask() {
        let value = state(BUILD_085, (1 << 12) | (1 << 14) | (1 << 15));
        assert_eq!(value.active_fields, vec!["stats", "checks", "twin"]);
        assert_eq!(value.reward_blocking_fields, vec!["stats", "twin"]);
        assert!(value.reward_blocked);
    }

    #[test]
    fn reports_only_new_bits() {
        let before = 1 << 12;
        let after = before | (1 << 14);
        assert_eq!(fields(after & !before), vec!["checks"]);
        assert!(after & REWARD_BLOCKING_MASK != 0);
    }

    #[test]
    fn keeps_latch_field_order_stable() {
        assert_eq!(FIELD_NAMES.len(), 16);
        assert_eq!(FIELD_NAMES[0], "config");
        assert_eq!(FIELD_NAMES[15], "twin");
    }

    #[test]
    fn seal_request_follows_the_periodic_check() {
        let base = 0x1000_0000_0000;
        let container = 0x2000_0000_0000;
        let run = container + RUN_OFFSET_085;
        let live = seal_request(base, run, 0, 1).unwrap();
        assert_eq!(live.function, base + SEAL_RVA_085);
        assert_eq!(live.guard, container + GUARD_OFFSET_085);
        assert_eq!(live.source, run);
        assert_eq!(live.return_pc, base + SEAL_RETURN_RVA_085);
        assert_eq!(
            seal_request(base, run, SEAL_DISABLED_MODE, 0)
                .unwrap()
                .source,
            0
        );
        assert_eq!(
            seal_request(base, run, 0, SEAL_DISABLED_MODE)
                .unwrap()
                .source,
            0
        );
        assert!(seal_request(base, RUN_OFFSET_085 - 1, 0, 1).is_none());
    }

    #[test]
    fn live_run_guard_rejects_twin_and_unsealed_copies() {
        let hero = 0x357e_fb15_0000;
        let twin = 0x357e_fb12_8000;
        let valid = GuardSnapshot {
            armed: 1,
            twin_armed: 1,
            mode_a: 0,
            mode_b: 1,
            twin_vec: [4, twin, 1],
            twin_mirror: [4, twin, 1],
            twin_selected: 0,
        };
        assert!(guard_matches_live_run(&valid, hero, 1, 0));

        let mut twin_alias = valid;
        twin_alias.twin_vec[1] = hero;
        twin_alias.twin_mirror[1] = hero;
        assert!(!guard_matches_live_run(&twin_alias, hero, 1, 0));

        let mut unsealed = valid;
        unsealed.armed = 0;
        assert!(!guard_matches_live_run(&unsealed, hero, 1, 0));

        let mut disabled = valid;
        disabled.mode_a = SEAL_DISABLED_MODE;
        assert!(!guard_matches_live_run(&disabled, hero, 1, 0));
    }

    #[test]
    fn marked_process_rejects_another_write() {
        let clean = state(BUILD_085, 0);
        let marked = state(BUILD_085, 1 << 12);
        assert!(allows_write(&clean));
        assert!(!allows_write(&marked));
        assert!(marked.reward_blocked);
    }
}
