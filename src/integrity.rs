//! Read-only diagnostics for the game's sticky integrity latch.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::process::{Reader, Session};
use serde::Serialize;

pub const BUILD_085: &str = "9bef919bebf6";
const TAMPER_LATCH_RVA_085: usize = 0x0b5a_223c;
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
}
