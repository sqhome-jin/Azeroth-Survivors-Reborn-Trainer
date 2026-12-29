//! Discover the selected character and prepare independently verified fields.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant, SystemTime},
};

use sha2::{Digest, Sha256};

use crate::{
    diagnostic_log::event,
    integrity,
    process::{FrozenThreads, GameTarget, Reader, RemoteCalls, Session, StatWriter},
    stat_fields::{self, FIELDS},
};

mod arm64;
mod guard_transaction;
mod rogue;

type Array = [usize; 4]; // selected index, count, vector pointer, stride
type Guard = (usize, Vec<u8>);

#[derive(Clone, Debug)]
struct Plan {
    build: String,
    array: Array,
    name: usize,
    stats: usize,
    guards: Vec<Guard>,
    guard: integrity::GuardSupport,
}

fn live_run_layout(plan: &Plan) -> Option<integrity::LiveRunLayout> {
    if let Some(guard) = plan.guard.reseal_plan() {
        return Some(guard.into());
    }
    if let integrity::GuardSupport::Lifecycle(guard) = &plan.guard {
        let (array, name, stats, expected) = match plan.build.as_str() {
            integrity::BUILD_5D717F80DF5F => (
                [0x2150, 0x1468, 0x1460, 0x2e98],
                0x25a8,
                0x2d40,
                integrity::plan_5d717f80df5f(),
            ),
            integrity::BUILD_FC52CE1EC9F8 => (
                [0x2190, 0x1928, 0x1920, 0x2f78],
                0x2658,
                0x2e20,
                integrity::plan_fc52ce1ec9f8(),
            ),
            integrity::BUILD_82B2B36BB44D => (
                [0x21b0, 0x1948, 0x1940, 0x3000],
                0x26d0,
                0x2ea0,
                integrity::plan_82b2b36bb44d(),
            ),
            integrity::BUILD_EF6845C3703D => (
                [0x21b0, 0x1948, 0x1940, 0x3140],
                0x2808,
                0x2fd8,
                integrity::plan_ef6845c3703d(),
            ),
            _ if guard.lifecycle.is_some() && guard.masked_key_rva.is_some() => {
                return Some(guard.into());
            }
            _ => return None,
        };
        if plan.array == array && plan.name == name && plan.stats == stats && *guard == expected {
            return Some(guard.into());
        }
    }
    None
}

#[derive(Debug)]
pub struct Snapshot {
    pub build: String,
    pub character: Option<Character>,
    pub stats: Option<VerifiedStats>,
    pub values: Values,
    pub stat_layout: MatchStatus,
    pub mapped_stats: BTreeSet<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchStatus {
    DifferentLayout,
    MissingInstructionProof,
    Verified,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Character {
    pub name: String,
    pub count: usize,
    pub index: usize,
    pub health_candidate: [usize; 2],
    game: usize,
    identity: usize,
    identity_offset: usize,
}

fn machine_word(raw: &[u8], offset: usize) -> Option<usize> {
    Some(usize::from_le_bytes(
        raw.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn scalar(raw: &[u8], offset: usize, width: usize) -> Option<usize> {
    let bytes = raw.get(offset..offset.checked_add(width)?)?;
    Some(
        bytes
            .iter()
            .rev()
            .fold(0, |value, &byte| (value << 8) | usize::from(byte)),
    )
}

fn cancelled(stop: &AtomicBool) -> io::Result<()> {
    if stop.load(Ordering::Relaxed) {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Search stopped.",
        ))
    } else {
        Ok(())
    }
}
/// Candidate routines found by an instruction-set specific scan, keyed by the
/// player array layout they reference.
#[derive(Default)]
struct Candidates {
    /// Routines that copy the 64-byte stat block: `(array, stats offset)`.
    arrays: BTreeMap<(Array, usize), Vec<Guard>>,
    /// Routines that compare the name capacity against the empty marker.
    checks: BTreeMap<(Array, usize), Vec<Guard>>,
    /// Routines that drop the name allocation: `(array, name offset)`.
    drops: BTreeMap<(Array, usize), Vec<Guard>>,
}

#[derive(Clone, Debug)]
pub struct PlanSummary {
    pub build: String,
    pub array: [usize; 4],
    pub name: usize,
    pub stats: usize,
    pub guards: usize,
    pub reseal: bool,
    pub tamper_latch_rva: Option<usize>,
}

#[cfg(test)]
pub(crate) fn text_section_for_test(blob: &[u8]) -> Option<(usize, &[u8])> {
    arm64::text_section(blob)
}

/// Offline analysis of a game image for diagnostics and smoke tools.
pub fn analyze_image(blob: &[u8]) -> io::Result<PlanSummary> {
    let plan = analyze(blob, &AtomicBool::new(false))?;
    Ok(PlanSummary {
        build: plan.build,
        array: plan.array,
        name: plan.name,
        stats: plan.stats,
        guards: plan.guards.len(),
        reseal: plan.guard.supports_reseal(),
        tamper_latch_rva: plan.guard.tamper_latch_rva(),
    })
}

fn append_code_guard(
    guards: &mut Vec<Guard>,
    text_rva: usize,
    text: &[u8],
    rva: usize,
    len: usize,
) -> io::Result<()> {
    let offset = rva
        .checked_sub(text_rva)
        .ok_or_else(|| io::Error::other("Guard profile code range is outside executable text."))?;
    let end = offset
        .checked_add(len)
        .ok_or_else(|| io::Error::other("Invalid guard profile code range."))?;
    let bytes = text
        .get(offset..end)
        .ok_or_else(|| io::Error::other("Guard profile code range is outside executable text."))?;
    guards.push((rva, bytes.to_vec()));
    Ok(())
}

fn append_lifecycle_guards(
    guards: &mut Vec<Guard>,
    text_rva: usize,
    text: &[u8],
    lifecycle: &integrity::GuardLifecycle,
) -> io::Result<()> {
    for rva in [lifecycle.check_rva, lifecycle.hide_rva, lifecycle.idle_rva] {
        append_code_guard(guards, text_rva, text, rva, 16)?;
    }
    for range in &lifecycle.code_ranges {
        let len = range
            .end
            .checked_sub(range.start)
            .ok_or_else(|| io::Error::other("Invalid guard profile code range."))?;
        append_code_guard(guards, text_rva, text, range.start, len)?;
    }
    Ok(())
}

fn analyze(blob: &[u8], stop: &AtomicBool) -> io::Result<Plan> {
    let candidates = if blob.starts_with(&arm64::MH_MAGIC_64.to_le_bytes()) {
        arm64::scan(blob, stop)?
    } else {
        return Err(io::Error::other(
            "Expected a macOS arm64 Mach-O game image.",
        ));
    };
    let (text_rva, text) = arm64::text_section(blob).ok_or_else(|| {
        io::Error::other("Expected a macOS arm64 game image with one code section.")
    })?;
    let Candidates {
        arrays,
        checks,
        drops,
    } = candidates;
    if arrays.len() != 1 {
        return Err(io::Error::other(format!(
            "Player array unavailable. Expected one consistent layout, found {}.",
            arrays.len()
        )));
    }
    let ((array, stats), primary) = arrays.into_iter().next().unwrap();
    let names: Vec<_> = checks
        .iter()
        .filter_map(|(&(owner, name), guard)| {
            (owner == array && (0x160..=array[3] - 24).contains(&name) && name.is_multiple_of(8))
                .then(|| drops.get(&(owner, name)).map(|drop| (name, guard, drop)))
                .flatten()
        })
        .collect();
    let [(name, check, drop)] = names.as_slice() else {
        return Err(io::Error::other(
            "Player identity unavailable. The character routines did not identify one field.",
        ));
    };
    let mut guards: Vec<Guard> = primary
        .into_iter()
        .chain(check.iter().cloned())
        .chain(drop.iter().cloned())
        .collect();
    let digest = format!("{:x}", Sha256::digest(blob));
    let build: String = digest[..12].into();
    let expected_hash = match build.as_str() {
        integrity::BUILD_5D717F80DF5F => Some(integrity::SHA256_5D717F80DF5F),
        integrity::BUILD_FC52CE1EC9F8 => Some(integrity::SHA256_FC52CE1EC9F8),
        integrity::BUILD_82B2B36BB44D => Some(integrity::SHA256_82B2B36BB44D),
        integrity::BUILD_EF6845C3703D => Some(integrity::SHA256_EF6845C3703D),
        _ => None,
    };
    if expected_hash.is_some_and(|expected| digest != expected) {
        return Err(io::Error::other(
            "Game build hash does not match the Guard profile.",
        ));
    }
    let guard = integrity::analyze_mach_o(&build, text_rva, text, array);
    if let Some(guard_plan) = guard.reseal_plan() {
        if let Some(off) = guard_plan.seal_rva.checked_sub(text_rva)
            && let Some(bytes) = text.get(off..off + 16)
        {
            guards.push((guard_plan.seal_rva, bytes.to_vec()));
        }
        if let Some(off) = guard_plan.seal_return_rva.checked_sub(text_rva)
            && let Some(bytes) = text.get(off..off + 4)
        {
            guards.push((guard_plan.seal_return_rva, bytes.to_vec()));
        }
    }
    if let Some(lifecycle) = guard.lifecycle() {
        append_lifecycle_guards(&mut guards, text_rva, text, &lifecycle)?;
    }
    Ok(Plan {
        build,
        array,
        name: *name,
        stats,
        guards,
        guard,
    })
}

fn plausible_pointer(address: usize) -> bool {
    (0x10000..0x7fff_ffff_f000).contains(&address) && address.is_multiple_of(8)
}

#[derive(Clone, Copy, Debug, Default)]
struct RejectCounts {
    bad_header: u32,
    bad_selected: u32,
    bad_hero_read: u32,
    bad_identity: u32,
    bad_stats_range: u32,
    bad_health: u32,
    bad_name: u32,
    header_drift: u32,
}

impl RejectCounts {
    fn record(&mut self, reason: RejectReason) {
        match reason {
            RejectReason::BadHeader => self.bad_header += 1,
            RejectReason::BadSelected => self.bad_selected += 1,
            RejectReason::BadHeroRead => self.bad_hero_read += 1,
            RejectReason::BadIdentity => self.bad_identity += 1,
            RejectReason::BadStatsRange => self.bad_stats_range += 1,
            RejectReason::BadHealth => self.bad_health += 1,
            RejectReason::BadName => self.bad_name += 1,
            RejectReason::HeaderDrift => self.header_drift += 1,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum RejectReason {
    BadHeader,
    BadSelected,
    BadHeroRead,
    BadIdentity,
    BadStatsRange,
    BadHealth,
    BadName,
    HeaderDrift,
}

/// Player identity word on 0.7.x builds. 0.8.x shifted the prefix by 0x18, so
/// discovery also probes the newer handle/health slots below.
const IDENTITY_OFFSET: usize = 0xF0;
const IDENTITY_OFFSET_V085: usize = 0x108;
const HEALTH_OFFSET: usize = 0xF8;
const MAX_HEALTH_OFFSET: usize = 0x100;
const HEALTH_OFFSET_V085: usize = 0x110;
const MAX_HEALTH_OFFSET_V085: usize = 0x118;

fn snapshot_reject_detail(
    reader: &Reader,
    plan: &Plan,
    game: usize,
    header: &[u8],
) -> Option<String> {
    let [index_offset, _, _, stride] = plan.array;
    let pointer = machine_word(header, 8)?;
    let count = machine_word(header, 16)?;
    let mut index = [0; 8];
    reader
        .read(game.checked_add(index_offset)?, &mut index)
        .ok()?;
    let selected = usize::from_le_bytes(index);
    let hero = pointer.checked_add(selected.checked_mul(stride)?)?;
    let mut raw = vec![0; stride.min(plan.stats + 64).max(plan.name + 24)];
    reader.read(hero, &mut raw).ok()?;
    let identity = machine_word(&raw, IDENTITY_OFFSET).unwrap_or(0);
    let health = machine_word(&raw, HEALTH_OFFSET).unwrap_or(0);
    let max_health = machine_word(&raw, MAX_HEALTH_OFFSET).unwrap_or(0);
    let capacity = machine_word(&raw, plan.name).unwrap_or(0);
    let name_ptr = machine_word(&raw, plan.name + 8).unwrap_or(0);
    let name_len = machine_word(&raw, plan.name + 16).unwrap_or(0);
    let mut stats = [0usize; 16];
    for (slot, value) in stats.iter_mut().enumerate() {
        *value = scalar(&raw, plan.stats + 4 * slot, 4).unwrap_or(usize::MAX);
    }
    let mut name_note = String::from("unread");
    if name_len > 0 && name_len <= 128 && plausible_pointer(name_ptr) {
        let mut bytes = vec![0; name_len];
        name_note = match reader.read(name_ptr, &mut bytes) {
            Err(_) => "read_fail".into(),
            Ok(()) => match String::from_utf8(bytes.clone()) {
                Ok(text) => format!("utf8={text:?}"),
                Err(_) => format!("bad_utf8={bytes:02x?}"),
            },
        };
    } else if name_len == 0 {
        name_note = "empty_len".into();
    } else if capacity < name_len {
        name_note = "cap_lt_len".into();
    } else if capacity > 1 << 20 {
        name_note = "cap_huge".into();
    } else if !plausible_pointer(name_ptr) {
        name_note = "bad_ptr".into();
    } else if name_len > 128 {
        name_note = "len_huge".into();
    }
    Some(format!(
        "selected={selected}/{count} identity={identity:#x} health={health}/{max_health} name_cap={capacity} name_ptr={name_ptr:#x} name_len={name_len} name={name_note} stats={stats:?}"
    ))
}

fn combat_stats_plausible(raw: &[u8], stats: usize) -> bool {
    // Only the known combat slots inside the analysed block must look like small
    // scalars. Padding / unused words in the 64-byte block may hold large junk.
    const BLOCK_SCALARS: &[usize] = &[8, 16, 20, 24, 28, 32, 44, 48, 52, 56, 60];
    if BLOCK_SCALARS
        .iter()
        .any(|&relative| scalar(raw, stats + relative, 4).is_none_or(|n| n > 1_000_000))
    {
        return false;
    }
    // Reject empty / zeroed player slots that survive the range check.
    BLOCK_SCALARS
        .iter()
        .any(|&relative| scalar(raw, stats + relative, 4).is_some_and(|n| n > 0))
}

fn health_at(raw: &[u8], current: usize, maximum: usize) -> Option<[usize; 2]> {
    let current_health = machine_word(raw, current)?;
    let max_health = machine_word(raw, maximum)?;
    ((1..=1_000_000_000).contains(&max_health) && current_health <= max_health)
        .then_some([current_health, max_health])
}

fn discover_health(raw: &[u8], identity_offset: Option<usize>) -> Option<[usize; 2]> {
    let mut best: Option<[usize; 2]> = None;
    fn consider(best: &mut Option<[usize; 2]>, health: [usize; 2]) {
        let replace = match *best {
            None => true,
            // Prefer real hit-point ranges over tiny sentinel-looking pairs.
            Some(current) => health[1] > current[1],
        };
        if replace {
            *best = Some(health);
        }
    }
    let overlaps_identity = |current: usize, maximum: usize| {
        identity_offset.is_some_and(|id| current == id || maximum == id)
    };
    for (current, maximum) in [
        // 0.8.10 Decimal.lo mantissa slots (`health` at 0xf8+8, `max_health` at 0x108+8).
        (0x100, 0x110),
        // 0.8.5 Decimal.lo mantissa slots (`health` at 0x110+8, `max_health` at 0x120+8).
        (0x118, 0x128),
        (HEALTH_OFFSET_V085, MAX_HEALTH_OFFSET_V085),
        (HEALTH_OFFSET, MAX_HEALTH_OFFSET),
    ] {
        if !overlaps_identity(current, maximum)
            && let Some(health) = health_at(raw, current, maximum)
        {
            consider(&mut best, health);
        }
    }
    if best.is_none() {
        for offset in (0x80..0x180).step_by(8) {
            if matches!(offset, HEALTH_OFFSET | HEALTH_OFFSET_V085)
                || overlaps_identity(offset, offset + 8)
            {
                continue;
            }
            if let Some(health) = health_at(raw, offset, offset + 8) {
                consider(&mut best, health);
            }
        }
    }
    best.filter(|health| health[1] >= 10 || health[0] > 0)
        .or(best)
}

fn discover_identity(raw: &[u8], preferred_offset: Option<usize>) -> Option<(usize, usize)> {
    if let Some(offset) = preferred_offset
        && let Some(identity) = machine_word(raw, offset).filter(|value| *value != 0)
    {
        return Some((offset, identity));
    }
    for offset in [
        IDENTITY_OFFSET,
        IDENTITY_OFFSET_V085,
        0xE0,
        0xE8,
        0x100,
        0x110,
        0x118,
    ] {
        if Some(offset) == preferred_offset {
            continue;
        }
        if let Some(identity) = machine_word(raw, offset).filter(|value| *value != 0) {
            return Some((offset, identity));
        }
    }
    None
}

fn snapshot(
    reader: &Reader,
    plan: &Plan,
    base: usize,
    game: usize,
    header: &[u8],
) -> Result<(usize, Character), RejectReason> {
    let [index_offset, _, vector_pointer, stride] = plan.array;
    let Some(cap) = machine_word(header, 0) else {
        return Err(RejectReason::BadHeader);
    };
    let Some(pointer) = machine_word(header, 8) else {
        return Err(RejectReason::BadHeader);
    };
    let Some(count) = machine_word(header, 16) else {
        return Err(RejectReason::BadHeader);
    };
    if !(1..=4).contains(&count) || !(count..=64).contains(&cap) || !plausible_pointer(pointer) {
        return Err(RejectReason::BadHeader);
    }
    let mut index = [0; 8];
    if reader
        .read(
            game.checked_add(index_offset)
                .ok_or(RejectReason::BadSelected)?,
            &mut index,
        )
        .is_err()
    {
        return Err(RejectReason::BadSelected);
    }
    let selected = usize::from_le_bytes(index);
    if selected >= count {
        return Err(RejectReason::BadSelected);
    }
    let Some(hero) = pointer.checked_add(selected * stride) else {
        return Err(RejectReason::BadHeroRead);
    };
    let mut raw = vec![0; stride];
    if reader.read(hero, &mut raw).is_err() {
        return Err(RejectReason::BadHeroRead);
    }
    if let Some(profile) = stat_profile(plan, base)
        && stat_fields::decode_combat_block(profile, reader, hero, &mut raw).is_err()
    {
        return Err(RejectReason::BadStatsRange);
    }
    // Prefer code-derived stats/name before hard-coded identity/health offsets so a
    // layout shift in the player prefix does not hide a real live character.
    if !combat_stats_plausible(&raw, plan.stats) {
        return Err(RejectReason::BadStatsRange);
    }
    let Some(capacity) = machine_word(&raw, plan.name) else {
        return Err(RejectReason::BadName);
    };
    let Some(name_address) = machine_word(&raw, plan.name + 8) else {
        return Err(RejectReason::BadName);
    };
    let Some(length) = machine_word(&raw, plan.name + 16) else {
        return Err(RejectReason::BadName);
    };
    // Capacity is an allocation size and is often larger than the visible name.
    // Keep the readable length bounded; only reject absurd capacities.
    if length == 0
        || length > 128
        || capacity < length
        || capacity > 1 << 20
        || !plausible_pointer(name_address)
    {
        return Err(RejectReason::BadName);
    }
    let mut name = vec![0; length];
    if reader.read(name_address, &mut name).is_err() {
        return Err(RejectReason::BadName);
    }
    let Ok(name) = String::from_utf8(name) else {
        return Err(RejectReason::BadName);
    };
    let name = name.trim();
    // Allow common name punctuation; reject only NUL-like / ASCII controls.
    if name.is_empty() || name.chars().any(|ch| ch.is_control() && ch != '\t') {
        return Err(RejectReason::BadName);
    }
    let name = name.to_owned();
    let preferred_identity = live_run_layout(plan).and_then(|guard| guard.player_identity_offset);
    let Some((identity_offset, identity)) = discover_identity(&raw, preferred_identity) else {
        return Err(RejectReason::BadIdentity);
    };
    let Some(health_candidate) = discover_health(&raw, Some(identity_offset)) else {
        return Err(RejectReason::BadHealth);
    };
    let mut observed_header = [0; 24];
    let mut observed_index = [0; 8];
    let mut observed_name = [0; 24];
    if reader
        .read(
            game.checked_add(vector_pointer - 8)
                .ok_or(RejectReason::HeaderDrift)?,
            &mut observed_header,
        )
        .is_err()
        || reader
            .read(
                game.checked_add(index_offset)
                    .ok_or(RejectReason::HeaderDrift)?,
                &mut observed_index,
            )
            .is_err()
        || reader
            .read(
                hero.checked_add(plan.name)
                    .ok_or(RejectReason::HeaderDrift)?,
                &mut observed_name,
            )
            .is_err()
    {
        return Err(RejectReason::HeaderDrift);
    }
    if observed_header != header
        || observed_index != index
        || observed_name != raw[plan.name..plan.name + 24]
    {
        return Err(RejectReason::HeaderDrift);
    }
    Ok((
        hero,
        Character {
            name,
            count,
            index: selected,
            health_candidate,
            game,
            identity,
            identity_offset,
        },
    ))
}

fn header_prefilter(header: &[u8]) -> bool {
    header.len() >= 24
        && (1..=64).contains(&header[0])
        && header[1..8] == [0; 7]
        && (1..=4).contains(&header[16])
        && header[17..24] == [0; 7]
}

#[allow(clippy::too_many_arguments)]
fn try_candidate(
    reader: &Reader,
    plan: &Plan,
    session: &Session,
    base: usize,
    game: usize,
    header: &[u8],
    seen: &mut BTreeSet<usize>,
    found: &mut BTreeMap<usize, Character>,
    rejects: &mut RejectCounts,
) -> io::Result<()> {
    if !seen.insert(game) {
        return Ok(());
    }
    match snapshot(reader, plan, base, game, header) {
        Ok((address, character)) => {
            if let Some(guard_plan) = live_run_layout(plan)
                && !integrity::verify_live_run_layout(
                    reader,
                    &guard_plan,
                    game,
                    address,
                    character.count,
                    character.index,
                )
            {
                event(
                    "hunt.guard_reject",
                    format_args!("game_pid={} game={game:#x} hero={address:#x}", session.pid),
                );
                return Ok(());
            }
            event(
                "hunt.character_candidate",
                format_args!(
                    "game_pid={} slot={} participants={} name={:?} game={game:#x} hero={address:#x} identity={:#x}@{:#x} health={}/{}",
                    session.pid,
                    character.index + 1,
                    character.count,
                    character.name,
                    character.identity,
                    character.identity_offset,
                    character.health_candidate[0],
                    character.health_candidate[1]
                ),
            );
            if let Some((existing_hero, existing)) = found.iter().next() {
                let same = *existing_hero == address
                    && existing.name == character.name
                    && existing.identity == character.identity
                    && existing.index == character.index;
                if same {
                    // Pointer chase and inline stack hits can surface the same live Game.
                    return Ok(());
                }
                return Err(io::Error::other(format!(
                    "Multiple live character allocations matched ({:?} @ {existing_hero:#x}, {:?} @ {address:#x}).",
                    existing.name, character.name
                )));
            }
            found.insert(address, character);
        }
        Err(reason) => {
            let log_detail = match reason {
                RejectReason::BadName if rejects.bad_name < 4 => true,
                RejectReason::BadHealth if rejects.bad_health < 4 => true,
                RejectReason::BadStatsRange if rejects.bad_stats_range < 4 => true,
                RejectReason::BadIdentity if rejects.bad_identity < 2 => true,
                _ => false,
            };
            if log_detail && let Some(detail) = snapshot_reject_detail(reader, plan, game, header) {
                event(
                    "hunt.snapshot_reject",
                    format_args!("game_pid={} reason={reason:?} {detail}", session.pid),
                );
            }
            rejects.record(reason);
        }
    }
    Ok(())
}

pub fn find(session: &Session, stop: &AtomicBool) -> io::Result<Snapshot> {
    if session.target == GameTarget::AzerothSurvivors {
        return rogue::find(session, stop);
    }
    let started = Instant::now();
    event(
        "hunt.opening_process",
        format_args!("game_pid={}", session.pid),
    );
    let reader = Reader::open(session)?;
    event(
        "hunt.locating_module",
        format_args!("game_pid={}", session.pid),
    );
    let base = reader.module_base(session)?;
    let file = fs::metadata(&session.path)?;
    event(
        "hunt.reading_image",
        format_args!("game_pid={} bytes={}", session.pid, file.len()),
    );
    let bytes = fs::read(&session.path)?;
    event(
        "hunt.analyzing_image",
        format_args!("game_pid={}", session.pid),
    );
    let plan = analyze(&bytes, stop).map_err(|error| {
        if error.kind() == io::ErrorKind::Interrupted {
            return error;
        }
        let digest = format!("{:x}", Sha256::digest(&bytes));
        io::Error::new(error.kind(), format!("Build {}: {error}", &digest[..12]))
    })?;
    event(
        "hunt.plan_ready",
        format_args!(
            "game_pid={} build={} guards={} reseal={} elapsed_ms={}",
            session.pid,
            plan.build,
            plan.guards.len(),
            plan.guard.supports_reseal(),
            started.elapsed().as_millis()
        ),
    );
    let verify = || -> io::Result<()> {
        let current = fs::metadata(&session.path)?;
        if current.len() != file.len() || current.modified()? != file.modified()? {
            return Err(io::Error::other(
                "Game executable changed during discovery.",
            ));
        }
        for (rva, expected) in &plan.guards {
            let mut raw = vec![0; expected.len()];
            reader.read(
                base.checked_add(*rva)
                    .ok_or_else(|| io::Error::other("Invalid module address."))?,
                &mut raw,
            )?;
            if raw != *expected {
                return Err(io::Error::other("Loaded game instructions changed."));
            }
        }
        Ok(())
    };
    verify()?;
    event(
        "hunt.code_verified",
        format_args!("game_pid={} build={}", session.pid, plan.build),
    );
    let stacks = reader.stacks(session)?;
    let total = stacks.len();
    event(
        "hunt.scanning_stacks",
        format_args!("game_pid={} stacks={total}", session.pid),
    );
    let mut seen = BTreeSet::new();
    let mut found = BTreeMap::new();
    let mut rejects = RejectCounts::default();
    let mut bytes_examined = 0;
    let mut next_report = Instant::now() + Duration::from_secs(1);
    for (stack_index, stack) in stacks.into_iter().enumerate() {
        for start in (stack.start..stack.end).step_by(256 * 1024) {
            cancelled(stop)?;
            let length = (stack.end - start).min(256 * 1024 + 16);
            bytes_examined += (stack.end - start).min(256 * 1024);
            if Instant::now() >= next_report {
                event(
                    "hunt.scan_progress",
                    format_args!(
                        "game_pid={} stack={}/{} bytes_examined={} candidate_headers={} matched_allocations={}",
                        session.pid,
                        stack_index + 1,
                        total,
                        bytes_examined,
                        seen.len(),
                        found.len()
                    ),
                );
                next_report = Instant::now() + Duration::from_secs(1);
            }
            let mut raw = vec![0; length];
            if reader.read(start, &mut raw).is_err() {
                // A guard page can split this chunk. Scan readable pages separately.
                for page in (start..(start + length).min(stack.end)).step_by(4096) {
                    let offset = page - start;
                    let read_length = (length - offset).min(4096);
                    if reader
                        .read(page, &mut raw[offset..offset + read_length])
                        .is_err()
                    {
                        raw[offset..offset + read_length].fill(0);
                    }
                }
            }
            let vector = plan.array[2] - 8;
            for offset in (0..raw.len().saturating_sub(23)).step_by(8) {
                if header_prefilter(&raw[offset..offset + 24]) {
                    let Some(game) = (start + offset).checked_sub(vector) else {
                        continue;
                    };
                    if game >= stack.start && game + plan.array[0] + 8 <= stack.end {
                        try_candidate(
                            &reader,
                            &plan,
                            session,
                            base,
                            game,
                            &raw[offset..offset + 24],
                            &mut seen,
                            &mut found,
                            &mut rejects,
                        )?;
                    }
                }
                // 0.8.x may keep Game on the heap with only a pointer on the stack.
                let Some(game) = machine_word(&raw, offset) else {
                    continue;
                };
                if !plausible_pointer(game) || seen.contains(&game) {
                    continue;
                }
                let mut header = [0u8; 24];
                let Some(header_address) = game.checked_add(vector) else {
                    continue;
                };
                if reader.read(header_address, &mut header).is_err() || !header_prefilter(&header) {
                    continue;
                }
                try_candidate(
                    &reader,
                    &plan,
                    session,
                    base,
                    game,
                    &header,
                    &mut seen,
                    &mut found,
                    &mut rejects,
                )?;
            }
        }
    }
    verify()?;
    event(
        "hunt.scan_complete",
        format_args!(
            "game_pid={} stacks={total} bytes_examined={} candidate_headers={} matched_allocations={} bad_header={} bad_selected={} bad_hero_read={} bad_identity={} bad_stats_range={} bad_health={} bad_name={} header_drift={}",
            session.pid,
            bytes_examined,
            seen.len(),
            found.len(),
            rejects.bad_header,
            rejects.bad_selected,
            rejects.bad_hero_read,
            rejects.bad_identity,
            rejects.bad_stats_range,
            rejects.bad_health,
            rejects.bad_name,
            rejects.header_drift
        ),
    );
    let found = found.into_iter().next();
    let profile = stat_profile(&plan, base);
    let (stat_layout, groups) = if let Some(profile) = profile {
        let groups = stat_fields::groups(&reader, base, profile);
        let status = if groups.combat || groups.resource {
            MatchStatus::Verified
        } else {
            MatchStatus::MissingInstructionProof
        };
        (status, groups)
    } else {
        (MatchStatus::DifferentLayout, stat_fields::Groups::default())
    };
    event(
        "hunt.stat_mapping",
        format_args!(
            "build={} result={stat_layout:?} combat={} resource={}",
            plan.build, groups.combat, groups.resource
        ),
    );
    let stats = found.as_ref().and_then(|(address, character)| {
        (stat_layout == MatchStatus::Verified).then(|| VerifiedStats {
            session: session.clone(),
            plan: plan.clone(),
            hero: *address,
            game: character.game,
            identity: character.identity,
            identity_offset: character.identity_offset,
            count: character.count,
            index: character.index,
            name: character.name.clone(),
            stamp: (file.len(), file.modified().ok()),
            rogue: None,
        })
    });
    let mapped_stats = profile
        .filter(|_| stats.is_some())
        .into_iter()
        .flat_map(|profile| groups.fields(profile).map(|field| field.key))
        .collect();
    let values = stats
        .as_ref()
        .zip(profile)
        .map(|(stats, profile)| {
            groups
                .fields(profile)
                .filter_map(|field| {
                    let location = field.locate(&reader, stats.hero).ok()?;
                    Some((
                        field.key,
                        field.display(field.read(&reader, &location).ok()?),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Snapshot {
        build: plan.build,
        character: found.map(|(_, character)| character),
        stats,
        values,
        stat_layout,
        mapped_stats,
    })
}

pub type Targets = BTreeMap<&'static str, u32>;
pub type Values = BTreeMap<&'static str, u64>;

#[derive(Clone, Debug)]
pub struct VerifiedStats {
    session: Session,
    plan: Plan,
    hero: usize,
    game: usize,
    identity: usize,
    identity_offset: usize,
    count: usize,
    index: usize,
    name: String,
    stamp: (u64, Option<SystemTime>),
    rogue: Option<rogue::RogueProof>,
}

impl VerifiedStats {
    pub fn write_supported(&self) -> bool {
        self.rogue.is_some()
            || match &self.plan.guard {
                integrity::GuardSupport::UnsupportedLatch { .. } => false,
                integrity::GuardSupport::Lifecycle(_) => live_run_layout(&self.plan).is_some(),
                _ => true,
            }
    }

    pub(super) fn from_rogue(proof: rogue::RogueProof) -> Self {
        Self {
            session: proof.session.clone(),
            plan: Plan {
                build: proof.build.clone(),
                array: [0; 4],
                name: 0,
                stats: 0,
                guards: Vec::new(),
                guard: integrity::GuardSupport::Absent,
            },
            hero: proof.game_addr,
            game: proof.game_addr,
            identity: proof.game_addr,
            identity_offset: 0,
            count: 1,
            index: 0,
            name: "Azeroth Survivors".into(),
            stamp: proof.stamp,
            rogue: Some(proof),
        }
    }

    pub fn session_ref(&self) -> &Session {
        &self.session
    }
}

pub struct ApplyOutcome {
    pub values: Values,
    pub applied: BTreeSet<&'static str>,
    pub skipped: BTreeMap<&'static str, String>,
    pub integrity: Option<integrity::Observation>,
}

fn stat_profile(plan: &Plan, base: usize) -> Option<stat_fields::Profile> {
    match (plan.array, plan.stats) {
        ([0x2190, 0x1928, 0x1920, 0x2f78], 0x2e20)
            if plan.build == integrity::BUILD_FC52CE1EC9F8 && plan.name == 0x2658 =>
        {
            Some(stat_fields::Profile::MaskedBlock {
                stats: plan.stats,
                key_address: base.checked_add(0x0b55_8450)?,
            })
        }
        ([0x21b0, 0x1948, 0x1940, 0x3000], 0x2ea0)
            if plan.build == integrity::BUILD_82B2B36BB44D && plan.name == 0x26d0 =>
        {
            Some(stat_fields::Profile::MaskedBlock {
                stats: plan.stats,
                key_address: base.checked_add(0x0918_7840)?,
            })
        }
        ([0x21b0, 0x1948, 0x1940, 0x3140], 0x2fd8)
            if plan.build == integrity::BUILD_EF6845C3703D && plan.name == 0x2808 =>
        {
            Some(stat_fields::Profile::MaskedBlock {
                stats: plan.stats,
                key_address: base.checked_add(0x0922_7d60)?,
            })
        }
        ([0x2150, 0x1468, 0x1460, 0x2e98], 0x2d40)
            if plan.build == integrity::BUILD_5D717F80DF5F && plan.name == 0x25a8 =>
        {
            Some(stat_fields::Profile::MaskedBlock {
                stats: plan.stats,
                key_address: base.checked_add(0x0b4a_7480)?,
            })
        }
        _ if matches!(
            plan.build.as_str(),
            integrity::BUILD_5D717F80DF5F
                | integrity::BUILD_FC52CE1EC9F8
                | integrity::BUILD_82B2B36BB44D
                | integrity::BUILD_EF6845C3703D
        ) =>
        {
            None
        }
        ([0x2160, 0x1478, 0x1470, 0x2bc0], 0x2a70)
            if plan.build == integrity::BUILD_6E694918ECD1 =>
        {
            Some(stat_fields::Profile::MaskedBlock {
                stats: plan.stats,
                key_address: base + 0x0b40_cfa0,
            })
        }
        ([4768, 3520, 3512, 6800], 6520) if plan.name == 4880 => {
            Some(stat_fields::Profile::Original)
        }
        ([4928, 3576, 3568, 7648], 7368) => Some(stat_fields::Profile::Current),
        (_, stats)
            if stats.is_multiple_of(4)
                && (0x100..0x10000).contains(&stats)
                && plan.guard.masked_key_rva().is_some() =>
        {
            Some(stat_fields::Profile::MaskedBlock {
                stats,
                key_address: base.checked_add(plan.guard.masked_key_rva()?)?,
            })
        }
        // Any other build: the stat block was found by code analysis, so its combat fields follow it.
        (_, stats) if stats.is_multiple_of(4) && (0x100..0x10000).contains(&stats) => {
            Some(stat_fields::Profile::Block { stats })
        }
        _ => None,
    }
}

impl VerifiedStats {
    fn verify_owner(&self, reader: &Reader, base: usize) -> io::Result<[u8; 24]> {
        let current = fs::metadata(&self.session.path)?;
        if self.stamp.1.is_none() || (current.len(), current.modified().ok()) != self.stamp {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Game executable changed. Click Find again.",
            ));
        }
        for (rva, expected) in &self.plan.guards {
            let mut bytes = vec![0; expected.len()];
            reader.read(base + rva, &mut bytes)?;
            if bytes != *expected {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Player identity code changed. Click Find again.",
                ));
            }
        }
        let mut header = [0; 24];
        reader.read(self.game + self.plan.array[2] - 8, &mut header)?;
        let current = snapshot(reader, &self.plan, base, self.game, &header);
        if !current.is_ok_and(|(address, character)| {
            address == self.hero
                && character.identity == self.identity
                && character.name == self.name
                && character.count == self.count
                && character.index == self.index
        }) || live_run_layout(&self.plan).is_some_and(|guard_plan| {
            !integrity::verify_live_run_layout(
                reader,
                &guard_plan,
                self.game,
                self.hero,
                self.count,
                self.index,
            )
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Selected character changed. Click Find again.",
            ));
        }
        Ok(header)
    }

    fn verify_before_write(
        &self,
        reader: &Reader,
        header: [u8; 24],
        cancel: &AtomicBool,
    ) -> io::Result<()> {
        let mut current_header = [0; 24];
        let mut identity = [0; 8];
        let mut index = [0; 8];
        reader.read(self.game + self.plan.array[2] - 8, &mut current_header)?;
        reader.read(self.hero + self.identity_offset, &mut identity)?;
        reader.read(self.game + self.plan.array[0], &mut index)?;
        if current_header != header
            || usize::from_le_bytes(identity) != self.identity
            || usize::from_le_bytes(index) != self.index
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Selected character changed. Click Find again.",
            ));
        }
        cancelled(cancel)
    }
}

fn freeze_for_reseal<'a>(
    session: &Session,
    reader: &'a Reader,
    base: usize,
    guard_plan: &integrity::IntegrityPlan,
    helper: Option<&RemoteCalls<'_>>,
    cancel: &AtomicBool,
) -> io::Result<FrozenThreads<'a>> {
    for _ in 0..32 {
        cancelled(cancel)?;
        let frozen = if let Some(helper) = helper {
            FrozenThreads::acquire_excluding(session, reader, helper)?
        } else {
            FrozenThreads::acquire(session, reader)?
        };
        if !frozen.any_execution_addr(|addr| {
            integrity::addr_in_guard_critical_section(guard_plan, base, addr)
        })? {
            return Ok(frozen);
        }
        drop(frozen);
        thread::sleep(Duration::from_millis(1));
    }
    Err(io::Error::other(
        "Game guard remained busy during Apply. Try again.",
    ))
}

fn reseal_guard(
    reader: &Reader,
    base: usize,
    guard_plan: &integrity::IntegrityPlan,
    proof: &VerifiedStats,
) -> io::Result<()> {
    let run = proof.game;
    if !integrity::verify_live_run(
        reader,
        guard_plan,
        run,
        proof.hero,
        proof.count,
        proof.index,
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Selected character changed. Click Find again.",
        ));
    }
    let container = run
        .checked_sub(guard_plan.session_run_offset)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid Run address."))?;
    let mode_a_disabled =
        integrity::read_session_mode_disabled(reader, container, guard_plan.session_mode)?;
    let mut mode_b = [0u8; 8];
    reader.read(run, &mut mode_b)?;
    let request = integrity::seal_request(
        guard_plan,
        base,
        run,
        mode_a_disabled,
        u64::from_le_bytes(mode_b),
    )
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid Run address."))?;
    let mut instruction = [0u8; 4];
    reader.read(request.return_pc, &mut instruction)?;
    if u32::from_le_bytes(instruction) != integrity::SEAL_RETURN_INSTRUCTION {
        return Err(io::Error::other(
            "Game guard return point changed. Click Find again.",
        ));
    }
    event(
        "apply.reseal",
        format_args!("guard={:#x} source={:#x}", request.guard, request.source),
    );
    reader.remote_call(
        request.function,
        request.guard,
        request.source,
        request.return_pc,
    )
}

struct RebornGuardTransaction<'a> {
    proof: &'a VerifiedStats,
    reader: &'a Reader,
    base: usize,
    plan: integrity::IntegrityPlan,
    lifecycle: integrity::GuardLifecycle,
    header: [u8; 24],
    cancel: &'a AtomicBool,
    calls: Option<RemoteCalls<'a>>,
    frozen: Option<FrozenThreads<'a>>,
    changes: Vec<(stat_fields::Field, u64, u32)>,
}

impl RebornGuardTransaction<'_> {
    fn call(&mut self, rva: usize) -> io::Result<()> {
        let container = self
            .proof
            .game
            .checked_sub(self.plan.session_run_offset)
            .ok_or_else(|| io::Error::other("Invalid Run address."))?;
        let guard = container
            .checked_add(self.plan.session_guard_offset)
            .ok_or_else(|| io::Error::other("Invalid Guard address."))?;
        let function = self
            .base
            .checked_add(rva)
            .ok_or_else(|| io::Error::other("Invalid Guard function address."))?;
        self.calls
            .as_mut()
            .ok_or_else(|| io::Error::other("Guard helper is unavailable."))?
            .call(function, guard, self.proof.game)?;
        Ok(())
    }

    fn clean_latch(&self) -> io::Result<()> {
        let state = integrity::read_latch(
            self.reader,
            self.base,
            &self.proof.plan.build,
            self.plan.tamper_latch_rva,
        )?;
        if !integrity::allows_write(&state) {
            return Err(io::Error::other("The game integrity latch is not clean."));
        }
        Ok(())
    }
}

impl guard_transaction::GuardTransaction for RebornGuardTransaction<'_> {
    fn check(&mut self) -> io::Result<()> {
        self.call(self.lifecycle.check_rva)?;
        self.clean_latch()
    }

    fn write(&mut self) -> io::Result<()> {
        self.proof
            .verify_before_write(self.reader, self.header, self.cancel)?;
        for (field, expected, target) in &self.changes {
            let position = field.locate(self.reader, self.proof.hero)?;
            let before = field.read(self.reader, &position)?;
            if field.display(before) != *expected {
                return Err(io::Error::other("A stat changed during Guard check."));
            }
            let after = field.encode(*target, before, 0)?;
            self.reader.write_value(position.address, after.bytes())?;
            if field.read(self.reader, &position)?.bytes() != after.bytes() {
                return Err(io::Error::other("Stat write verification failed."));
            }
        }
        Ok(())
    }

    fn seal(&mut self) -> io::Result<()> {
        self.call(self.plan.seal_rva)
    }

    fn hide(&mut self) -> io::Result<()> {
        self.call(self.lifecycle.hide_rva)
    }

    fn verify(&mut self) -> io::Result<()> {
        self.clean_latch()?;
        self.proof.verify_owner(self.reader, self.base)?;
        let container = self.proof.game - self.plan.session_run_offset;
        let guard = container + self.plan.session_guard_offset;
        let mut raw = [0; 8];
        self.reader
            .read(guard + self.plan.twin_vec_offset + 8, &mut raw)?;
        let twin = usize::from_le_bytes(raw)
            .checked_add(
                self.proof
                    .index
                    .checked_mul(self.proof.plan.array[3])
                    .ok_or_else(|| io::Error::other("Invalid twin player address."))?,
            )
            .ok_or_else(|| io::Error::other("Invalid twin player address."))?;
        self.reader
            .read(twin + self.proof.identity_offset, &mut raw)?;
        if usize::from_le_bytes(raw) != self.proof.identity {
            return Err(io::Error::other("Guard twin identity changed."));
        }
        for (field, _, target) in &self.changes {
            for hero in [self.proof.hero, twin] {
                let position = field.locate(self.reader, hero)?;
                let value = field.display(field.read(self.reader, &position)?);
                if value != u64::from(*target) {
                    return Err(io::Error::other(format!(
                        "Guard stat verification failed for {}.",
                        field.key
                    )));
                }
            }
        }
        Ok(())
    }

    fn isolate(&mut self) -> io::Result<()> {
        let result = self.reader.isolate(&self.proof.session);
        if let Some(calls) = self.calls.take() {
            std::mem::forget(calls);
        }
        if result.is_err()
            && let Some(frozen) = self.frozen.take()
        {
            std::mem::forget(frozen);
        }
        result
    }
}

fn apply_reborn_guard_transaction(
    proof: &VerifiedStats,
    targets: &Targets,
    cancel: &AtomicBool,
) -> io::Result<ApplyOutcome> {
    if live_run_layout(&proof.plan).is_none() {
        return Err(io::Error::other(
            "This build has no verified Guard transaction layout.",
        ));
    }
    let integrity::GuardSupport::Lifecycle(plan) = &proof.plan.guard else {
        return Err(io::Error::other("This build has no Guard transaction."));
    };
    let plan = plan.clone();
    cancelled(cancel)?;
    let reader = Reader::open(&proof.session)?;
    reader.ensure_running(&proof.session)?;
    let base = reader.module_base(&proof.session)?;
    let profile = stat_profile(&proof.plan, base)
        .ok_or_else(|| io::Error::other("This build has no verified stat mapping."))?;
    let groups = stat_fields::groups(&reader, base, profile);
    proof.verify_owner(&reader, base)?;
    let mut outcome = ApplyOutcome {
        values: Values::new(),
        applied: BTreeSet::new(),
        skipped: BTreeMap::new(),
        integrity: None,
    };
    if !groups
        .fields(profile)
        .any(|field| targets.contains_key(field.key))
    {
        return Err(io::Error::other(
            "The requested stats have no verified instruction mapping on this build.",
        ));
    }
    for field in &FIELDS {
        if targets.contains_key(field.key) && groups.map_field(profile, *field).is_none() {
            outcome
                .skipped
                .insert(field.key, "Field proof failed.".into());
        }
    }
    let mut changes = Vec::new();
    for field in groups.fields(profile) {
        let target = targets.get(field.key).copied();
        let before = match field
            .locate(&reader, proof.hero)
            .and_then(|position| field.read(&reader, &position))
        {
            Ok(before) => before,
            Err(error) => {
                if target.is_some() {
                    outcome.skipped.insert(field.key, error.to_string());
                }
                continue;
            }
        };
        let value = field.display(before);
        outcome.values.insert(field.key, value);
        let Some(target) = target else { continue };
        let after = match field.encode(target, before, 0) {
            Ok(after) => after,
            Err(error) => {
                outcome.skipped.insert(field.key, error.to_string());
                continue;
            }
        };
        if before.bytes() != after.bytes() {
            changes.push((field, value, target));
        }
        outcome.applied.insert(field.key);
    }
    if changes.is_empty() {
        let state = integrity::read_latch(&reader, base, &proof.plan.build, plan.tamper_latch_rva)?;
        if !integrity::allows_write(&state) {
            return Err(io::Error::other("The game integrity latch is not clean."));
        }
        return Ok(outcome);
    }
    let _writer = StatWriter::open(&proof.session)?;
    let lifecycle = proof
        .plan
        .guard
        .lifecycle()
        .or_else(|| integrity::guard_lifecycle(&proof.plan.build))
        .ok_or_else(|| io::Error::other("Guard lifecycle is unavailable."))?;
    proof.verify_owner(&reader, base)?;
    let return_pc = base
        .checked_add(plan.seal_return_rva)
        .ok_or_else(|| io::Error::other("Invalid Guard return address."))?;
    let idle_pc = base
        .checked_add(lifecycle.idle_rva)
        .ok_or_else(|| io::Error::other("Invalid Guard helper address."))?;
    let mut instruction = [0; 4];
    reader.read(return_pc, &mut instruction)?;
    if u32::from_le_bytes(instruction) != integrity::SEAL_RETURN_INSTRUCTION {
        return Err(io::Error::other("Guard return point changed."));
    }
    reader.read(idle_pc, &mut instruction)?;
    if u32::from_le_bytes(instruction) != 0x1400_0000 {
        return Err(io::Error::other("Guard helper entry point changed."));
    }
    let calls = reader.remote_pthread(&proof.session, return_pc, idle_pc)?;
    let setup = (|| {
        let frozen = freeze_for_reseal(&proof.session, &reader, base, &plan, Some(&calls), cancel)?;
        let header = proof.verify_owner(&reader, base)?;
        let before =
            integrity::read_latch(&reader, base, &proof.plan.build, plan.tamper_latch_rva)?;
        if !integrity::allows_write(&before) {
            return Err(io::Error::other("The game integrity latch is not clean."));
        }
        Ok((frozen, header, before))
    })();
    let (frozen, header, before) = match setup {
        Ok(setup) => setup,
        Err(error) => {
            if let Err(cleanup) = calls.finish_guarded(&proof.session) {
                return Err(io::Error::other(format!("{error}; {cleanup}")));
            }
            return Err(error);
        }
    };
    let tamper_latch_rva = plan.tamper_latch_rva;
    let mut transaction = RebornGuardTransaction {
        proof,
        reader: &reader,
        base,
        plan,
        lifecycle,
        header,
        cancel,
        calls: Some(calls),
        frozen: Some(frozen),
        changes,
    };
    guard_transaction::run(&mut transaction)?;
    drop(transaction.frozen.take());
    if let Some(calls) = transaction.calls.take() {
        calls.finish_guarded(&proof.session)?;
    }
    drop(transaction);
    outcome.integrity = Some(integrity::observe_latch(
        &proof.session,
        base,
        &proof.plan.build,
        tamper_latch_rva,
        before,
        cancel,
    )?);
    for &key in &outcome.applied {
        if let Some(&value) = targets.get(key) {
            outcome.values.insert(key, u64::from(value));
        }
    }
    Ok(outcome)
}

pub fn apply_stats(
    proof: &VerifiedStats,
    targets: &Targets,
    cancel: &AtomicBool,
) -> io::Result<ApplyOutcome> {
    apply_stats_with_progress(proof, targets, cancel, &mut || {})
}

pub(crate) fn apply_stats_with_progress(
    proof: &VerifiedStats,
    targets: &Targets,
    cancel: &AtomicBool,
    notify_waiting: &mut dyn FnMut(),
) -> io::Result<ApplyOutcome> {
    if let Some(rogue_proof) = &proof.rogue {
        return rogue::apply_stats(rogue_proof, targets, cancel, notify_waiting);
    }
    if matches!(proof.plan.guard, integrity::GuardSupport::Lifecycle(_)) {
        return apply_reborn_guard_transaction(proof, targets, cancel);
    }
    cancelled(cancel)?;
    let reader = Reader::open(&proof.session)?;
    let base = reader.module_base(&proof.session)?;
    let profile = stat_profile(&proof.plan, base)
        .ok_or_else(|| io::Error::other("This build has no verified stat mapping."))?;
    if let integrity::GuardSupport::UnsupportedLatch { .. } = &proof.plan.guard {
        return Err(io::Error::other(format!(
            "Build {} has an unverified integrity guard; refusing unsealed stat write to protect run rewards.",
            proof.plan.build
        )));
    }
    let groups = stat_fields::groups(&reader, base, profile);
    if !groups
        .fields(profile)
        .any(|field| targets.contains_key(field.key))
    {
        return Err(io::Error::other(
            "The requested stats have no verified instruction mapping on this build.",
        ));
    }
    let header = proof.verify_owner(&reader, base)?;
    let groups = stat_fields::groups(&reader, base, profile);
    let mut outcome = ApplyOutcome {
        values: Values::new(),
        applied: BTreeSet::new(),
        skipped: BTreeMap::new(),
        integrity: None,
    };
    for field in &FIELDS {
        if targets.contains_key(field.key) && groups.map_field(profile, *field).is_none() {
            outcome
                .skipped
                .insert(field.key, "Field proof failed.".into());
        }
    }
    let mut writer = None;
    let guard_plan = proof.plan.guard.reseal_plan();
    let reseal = guard_plan.is_some();
    let frozen = guard_plan
        .map(|gp| freeze_for_reseal(&proof.session, &reader, base, gp, None, cancel))
        .transpose()?;
    let integrity_before = guard_plan
        .map(|gp| integrity::read_latch(&reader, base, &proof.plan.build, gp.tamper_latch_rva))
        .transpose()?;
    if integrity_before
        .as_ref()
        .is_some_and(|state| !integrity::allows_write(state))
    {
        return Err(io::Error::other(
            "This game process is already marked and cannot award rewards. Restart the game before applying stats.",
        ));
    }
    let mut restores = Vec::new();
    for field in groups.fields(profile) {
        let target = targets.get(field.key).copied();
        let position = field
            .locate(&reader, proof.hero)
            .and_then(|position| Ok((field.read(&reader, &position)?, position)));
        let (before, position) = match position {
            Ok(pair) => pair,
            Err(error) => {
                if target.is_some() {
                    outcome.skipped.insert(field.key, error.to_string());
                }
                continue;
            }
        };
        outcome.values.insert(field.key, field.display(before));
        let Some(target) = target else { continue };
        let current_max = outcome
            .values
            .get("max_health")
            .copied()
            .unwrap_or_default();
        let after = match field.encode(target, before, current_max) {
            Ok(value) => value,
            Err(error) => {
                outcome.skipped.insert(field.key, error.to_string());
                continue;
            }
        };
        if before.bytes() != after.bytes() {
            if writer.is_none() {
                proof.verify_before_write(&reader, header, cancel)?;
                writer = Some(StatWriter::open(&proof.session)?);
            }
            proof.verify_before_write(&reader, header, cancel)?;
            if field.locate(&reader, proof.hero).ok().as_ref() != Some(&position)
                || field.read(&reader, &position)?.bytes() != before.bytes()
            {
                outcome
                    .skipped
                    .insert(field.key, "Stat changed during Apply.".into());
                continue;
            }
            if field.key == "health" {
                let mut live_max = [0; 8];
                reader.read(proof.hero + 0x100, &mut live_max)?;
                if u64::from_le_bytes(live_max) != current_max {
                    outcome
                        .skipped
                        .insert(field.key, "Maximum health changed during Apply.".into());
                    continue;
                }
            }
            cancelled(cancel)?;
            let write_result = if reseal {
                reader.write_value(position.address, after.bytes())
            } else {
                writer
                    .as_ref()
                    .unwrap()
                    .write_value(position.address, after.bytes())
            };
            if let Err(error) = write_result {
                outcome.skipped.insert(field.key, error.to_string());
                continue;
            }
            if reseal {
                restores.push((position.address, before.bytes().to_vec()));
            }
            if field.read(&reader, &position)?.bytes() != after.bytes() {
                outcome
                    .skipped
                    .insert(field.key, "Game changed the value after Apply.".into());
                continue;
            }
            event(
                "apply.verified",
                format_args!(
                    "game_pid={} stat={} current={}",
                    proof.session.pid,
                    field.key,
                    field.display(after)
                ),
            );
        }
        outcome.values.insert(field.key, field.display(after));
        outcome.applied.insert(field.key);
    }
    if let Some(gp) = guard_plan
        && !restores.is_empty()
        && let Err(error) = reseal_guard(&reader, base, gp, proof)
    {
        for (address, bytes) in restores.iter().rev() {
            let _ = reader.write_value(*address, bytes);
        }
        return Err(error);
    }
    drop(frozen);
    if let (Some(gp), Some(before)) = (
        guard_plan,
        integrity_before.filter(|_| !outcome.applied.is_empty()),
    ) {
        outcome.integrity = Some(integrity::observe_latch(
            &proof.session,
            base,
            &proof.plan.build,
            gp.tamper_latch_rva,
            before,
            cancel,
        )?);
    }
    Ok(outcome)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_and_truncated_images_are_rejected() {
        assert!(analyze(b"MZ", &AtomicBool::new(false)).is_err());
        assert!(analyze(b"\xcf\xfa\xed\xfe", &AtomicBool::new(false)).is_err());
        assert!(analyze(b"ELF", &AtomicBool::new(false)).is_err());
    }

    #[test]
    fn candidate_search_stops_when_cancelled() {
        assert_eq!(
            cancelled(&AtomicBool::new(true)).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn compatible_record_shape_is_independent_of_the_build_id() {
        let mut plan = Plan {
            build: "different".into(),
            array: [4768, 3520, 3512, 6800],
            name: 4880,
            stats: 6520,
            guards: vec![],
            guard: integrity::GuardSupport::Absent,
        };
        assert_eq!(stat_profile(&plan, 0), Some(stat_fields::Profile::Original));
        plan.stats += 4;
        assert_eq!(
            stat_profile(&plan, 0),
            Some(stat_fields::Profile::Block { stats: 6524 })
        );
        plan.stats = 3;
        assert_eq!(stat_profile(&plan, 0), None);
        plan.array = [4928, 3576, 3568, 7648];
        plan.stats = 7368;
        assert_eq!(stat_profile(&plan, 0), Some(stat_fields::Profile::Current));
        plan.array = [5672, 4144, 4136, 9376];
        plan.name = 6528;
        plan.stats = 7408;
        assert_eq!(
            stat_profile(&plan, 0),
            Some(stat_fields::Profile::Block { stats: 7408 })
        );
    }

    #[test]
    fn new_reborn_build_discovers_and_reads_masked_combat_stats() {
        masked_player_fixture(
            integrity::BUILD_5D717F80DF5F,
            [0x2150, 0x1468, 0x1460, 0x2e98],
            0x25a8,
            0x2d40,
            0x0b4a_7480,
            integrity::plan_5d717f80df5f(),
        );
    }

    #[test]
    fn fc_build_discovers_masked_player_and_rejects_guard_shadows() {
        masked_player_fixture(
            integrity::BUILD_FC52CE1EC9F8,
            [0x2190, 0x1928, 0x1920, 0x2f78],
            0x2658,
            0x2e20,
            0x0b55_8450,
            integrity::plan_fc52ce1ec9f8(),
        );
    }

    #[test]
    fn latest_reborn_build_discovers_masked_player_and_rejects_guard_shadows() {
        masked_player_fixture(
            integrity::BUILD_82B2B36BB44D,
            [0x21b0, 0x1948, 0x1940, 0x3000],
            0x26d0,
            0x2ea0,
            0x0918_7840,
            integrity::plan_82b2b36bb44d(),
        );
    }

    #[test]
    fn ef_build_discovers_masked_player_and_rejects_guard_shadows() {
        masked_player_fixture(
            integrity::BUILD_EF6845C3703D,
            [0x21b0, 0x1948, 0x1940, 0x3140],
            0x2808,
            0x2fd8,
            0x0922_7d60,
            integrity::plan_ef6845c3703d(),
        );
    }

    fn masked_player_fixture(
        build: &str,
        array: Array,
        name_offset: usize,
        stats: usize,
        key_rva: usize,
        guard_plan: integrity::IntegrityPlan,
    ) {
        use std::{collections::hash_map::DefaultHasher, hash::Hasher};

        fn put(raw: &mut [u8], offset: usize, value: u64) {
            raw[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }

        let session = crate::process::current_session_for_test();
        let reader = Reader::open(&session).unwrap();
        let keys = [0u64; 2];
        let seed = 42u64;
        let encoded = (0..14u64)
            .map(|slot| {
                let mut hasher = DefaultHasher::new();
                hasher.write_u64(seed);
                hasher.write_u64(slot);
                hasher.finish() ^ (25 + slot)
            })
            .collect::<Vec<_>>();
        let name = b"TestHero";
        let identity = guard_plan.player_identity_offset.unwrap();
        let descriptor = stats + 64;
        let mut player = vec![0u8; array[3]];
        put(&mut player, identity, 0x371a_37e5);
        put(&mut player, identity + 16, 350);
        put(&mut player, identity + 32, 350);
        put(&mut player, name_offset, name.len() as u64);
        put(&mut player, name_offset + 8, name.as_ptr() as u64);
        put(&mut player, name_offset + 16, name.len() as u64);
        put(&mut player, descriptor, encoded.as_ptr() as u64);
        put(&mut player, descriptor + 8, encoded.len() as u64);
        put(&mut player, descriptor + 24, seed);
        let hero = player.as_ptr() as usize;
        let mut shadow = player.clone();
        shadow[descriptor..descriptor + 32].fill(0);
        for slot in 0..14 {
            let offset = stats + 8 + slot * 4;
            shadow[offset..offset + 4].copy_from_slice(&(25u32 + slot as u32).to_le_bytes());
        }
        let mut arena = vec![0u8; 0x20000];
        let container = 0x1000;
        let run = container + guard_plan.session_run_offset;
        let guard = container + guard_plan.session_guard_offset;
        let vector = array[2] - 8;
        let mirror = guard_plan.twin_mirror_offset;
        put(&mut arena, container, 1);
        put(&mut arena, run + vector, 1);
        put(&mut arena, run + array[2], hero as u64);
        put(&mut arena, run + array[1], 1);
        put(&mut arena, guard, 1);
        put(&mut arena, guard + guard_plan.twin_armed_offset, 1);
        for offset in [guard + guard_plan.twin_vec_offset, guard + mirror] {
            put(&mut arena, offset, 1);
            put(&mut arena, offset + 8, shadow.as_ptr() as u64);
            put(&mut arena, offset + 16, 1);
        }
        let plan = Plan {
            build: build.into(),
            array,
            name: name_offset,
            stats,
            guards: vec![],
            guard: integrity::GuardSupport::Lifecycle(guard_plan.clone()),
        };
        let base = keys.as_ptr() as usize - key_rva;
        let header: [u8; 24] = arena[run + vector..run + vector + 24].try_into().unwrap();
        let (found, character) =
            snapshot(&reader, &plan, base, arena.as_ptr() as usize + run, &header)
                .expect("encrypted stats must not reject the real character");
        assert_eq!(found, hero);
        assert_eq!(character.name, "TestHero");
        let profile = stat_profile(&plan, base).unwrap();
        let damage = stat_fields::groups(&reader, base, profile)
            .fields(profile)
            .find(|field| field.key == "damage")
            .unwrap();
        let location = damage.locate(&reader, hero).unwrap();
        assert_eq!(damage.display(damage.read(&reader, &location).unwrap()), 25);
        let xp_bonus = stat_fields::groups(&reader, base, profile)
            .fields(profile)
            .find(|field| field.key == "xp_bonus")
            .unwrap();
        let location = xp_bonus.locate(&reader, hero).unwrap();
        assert_eq!(
            xp_bonus.display(xp_bonus.read(&reader, &location).unwrap()),
            33
        );
        let mut seen = BTreeSet::new();
        let mut matches = BTreeMap::new();
        let mut rejects = RejectCounts::default();
        for candidate in [
            guard + guard_plan.twin_vec_offset - vector,
            guard + mirror - vector,
            run,
        ] {
            let header = &arena[candidate + vector..candidate + vector + 24];
            try_candidate(
                &reader,
                &plan,
                &session,
                base,
                arena.as_ptr() as usize + candidate,
                header,
                &mut seen,
                &mut matches,
                &mut rejects,
            )
            .unwrap();
        }
        assert_eq!(matches.len(), 1);
        assert!(matches.contains_key(&hero));
        let integrity::GuardSupport::Lifecycle(mut drifted_guard) = plan.guard.clone() else {
            unreachable!()
        };
        drifted_guard.player_identity_offset = Some(0xf8);
        let mut changed_layout = plan.clone();
        changed_layout.guard = integrity::GuardSupport::Lifecycle(drifted_guard);
        assert!(live_run_layout(&changed_layout).is_none());
        let mut changed_layout = plan;
        changed_layout.stats += 4;
        assert_eq!(stat_profile(&changed_layout, base), None);
        assert!(live_run_layout(&changed_layout).is_none());
    }

    #[test]
    fn installed_fc_build_requires_guard_transaction_and_masked_stats() {
        let Some(path) = crate::process::default_game_path(GameTarget::Reborn) else {
            return;
        };
        let blob = fs::read(path).unwrap();
        if !format!("{:x}", Sha256::digest(&blob)).starts_with("fc52ce1ec9f8") {
            return;
        }
        let plan = analyze(&blob, &AtomicBool::new(false)).unwrap();
        assert!(matches!(plan.guard, integrity::GuardSupport::Lifecycle(_)));
        assert!(live_run_layout(&plan).is_some());
        assert!(matches!(
            stat_profile(&plan, 0x1_0000_0000),
            Some(stat_fields::Profile::MaskedBlock { stats: 0x2e20, .. })
        ));
        let integrity::GuardSupport::Lifecycle(guard) = &plan.guard else {
            unreachable!()
        };
        let (text_rva, text) = arm64::text_section(&blob).unwrap();
        for range in &guard.critical_ranges {
            assert!(plan.guards.iter().any(|(rva, bytes)| {
                *rva == range.start && bytes == &text[range.start - text_rva..range.end - text_rva]
            }));
        }
        assert_eq!(
            &text[guard.seal_return_rva - text_rva..guard.seal_return_rva - text_rva + 4],
            &integrity::SEAL_RETURN_INSTRUCTION.to_le_bytes()
        );
    }

    #[test]
    fn installed_5d_build_fingerprints_guard_lifecycle_code() {
        let path = std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
            .join("Library/Application Support/Azeroth Survivors/AzerothSurvivorsGame");
        let Ok(blob) = fs::read(path) else {
            return;
        };
        let digest = format!("{:x}", Sha256::digest(&blob));
        if !digest.starts_with(integrity::BUILD_5D717F80DF5F) {
            return;
        }
        let (text_rva, text) = arm64::text_section(&blob).unwrap();
        let lifecycle = integrity::guard_lifecycle(&digest[..12]).unwrap();
        let mut guards = Vec::new();
        append_lifecycle_guards(&mut guards, text_rva, text, &lifecycle).unwrap();
        assert_eq!(guards.len(), lifecycle.code_ranges.len() + 3);
        for range in lifecycle.code_ranges {
            assert!(
                guards
                    .iter()
                    .any(|(rva, bytes)| *rva == range.start
                        && bytes.len() == range.end - range.start)
            );
        }
    }

    #[test]
    fn new_reborn_build_still_refuses_unsealed_writes() {
        let session = crate::process::current_session_for_test();
        let file = fs::metadata(&session.path).unwrap();
        let proof = VerifiedStats {
            session,
            plan: Plan {
                build: integrity::BUILD_5D717F80DF5F.into(),
                array: [0x2150, 0x1468, 0x1460, 0x2e98],
                name: 0x25a8,
                stats: 0x2d40,
                guards: vec![],
                guard: integrity::GuardSupport::UnsupportedLatch {
                    tamper_latch_rva: integrity::TAMPER_LATCH_RVA_5D717F80DF5F,
                },
            },
            hero: 0,
            game: 0,
            identity: 0,
            identity_offset: 0,
            count: 1,
            index: 0,
            name: "TestHero".into(),
            stamp: (file.len(), file.modified().ok()),
            rogue: None,
        };
        let targets = Targets::from([("damage", 30)]);
        assert!(!proof.write_supported());
        let error = apply_stats(&proof, &targets, &AtomicBool::new(false))
            .err()
            .expect("an unverified guard must refuse writes");
        assert_eq!(
            error.to_string(),
            "Build 5d717f80df5f has an unverified integrity guard; refusing unsealed stat write to protect run rewards."
        );
        let mut verified = proof;
        verified.plan.guard = integrity::GuardSupport::Lifecycle(integrity::plan_5d717f80df5f());
        assert!(verified.write_supported());
        verified.plan.stats += 4;
        assert!(!verified.write_supported());
    }

    #[test]
    fn discovers_0_8_5_identity_and_health_slots() {
        let mut raw = vec![0u8; 0x200];
        raw[IDENTITY_OFFSET_V085..IDENTITY_OFFSET_V085 + 8]
            .copy_from_slice(&0x1234_5678_9abc_def0u64.to_le_bytes());
        raw[HEALTH_OFFSET_V085..HEALTH_OFFSET_V085 + 8].copy_from_slice(&750u64.to_le_bytes());
        raw[MAX_HEALTH_OFFSET_V085..MAX_HEALTH_OFFSET_V085 + 8]
            .copy_from_slice(&1000u64.to_le_bytes());
        assert_eq!(
            discover_identity(&raw, Some(IDENTITY_OFFSET_V085)),
            Some((IDENTITY_OFFSET_V085, 0x1234_5678_9abc_def0))
        );
        assert_eq!(
            discover_health(&raw, Some(IDENTITY_OFFSET_V085)),
            Some([750, 1000])
        );
    }

    #[test]
    fn prefers_0810_identity_slot_over_decimal_max_health_flags() {
        let mut raw = vec![0u8; 0x200];
        raw[IDENTITY_OFFSET..IDENTITY_OFFSET + 8].copy_from_slice(&0x371a_37e5u64.to_le_bytes());
        // Nonzero Decimal scale flags in `max_health` at `0x108` must not shadow `0xf0`.
        raw[IDENTITY_OFFSET_V085..IDENTITY_OFFSET_V085 + 8]
            .copy_from_slice(&0x0002_0000u64.to_le_bytes());
        raw[0x100..0x108].copy_from_slice(&350u64.to_le_bytes());
        raw[0x110..0x118].copy_from_slice(&350u64.to_le_bytes());
        assert_eq!(
            discover_identity(&raw, Some(IDENTITY_OFFSET)),
            Some((IDENTITY_OFFSET, 0x371a_37e5))
        );
        assert_eq!(
            discover_health(&raw, Some(IDENTITY_OFFSET)),
            Some([350, 350])
        );
    }

    #[test]
    fn rejects_all_zero_combat_blocks() {
        let mut raw = vec![0u8; 7500];
        assert!(!combat_stats_plausible(&raw, 7408));
        raw[7408 + 8..7408 + 12].copy_from_slice(&25u32.to_le_bytes());
        assert!(combat_stats_plausible(&raw, 7408));
    }

    #[test]
    fn finds_sealed_reborn_player_but_rejects_stale_runs_and_guard_shadow() {
        use std::{collections::hash_map::DefaultHasher, hash::Hasher};

        fn put(raw: &mut [u8], offset: usize, value: u64) {
            raw[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        fn vector(raw: &mut [u8], offset: usize, pointer: usize) {
            put(raw, offset, 1);
            put(raw, offset + 8, pointer as u64);
            put(raw, offset + 16, 1);
        }

        let session = crate::process::current_session_for_test();
        let reader = Reader::open(&session).unwrap();
        let keys = [0u64; 2];
        let seed = 42u64;
        let encoded = (0..14u64)
            .map(|slot| {
                let mut hasher = DefaultHasher::new();
                hasher.write_u64(seed);
                hasher.write_u64(slot);
                hasher.finish() ^ (25 + slot)
            })
            .collect::<Vec<_>>();
        let name = b"TestHero";
        let mut player = vec![0u8; 0x2bc0];
        put(&mut player, 0xf0, 0x371a_37e5);
        put(&mut player, 0x100, 350);
        put(&mut player, 0x110, 350);
        vector(&mut player, 0x22d8, name.as_ptr() as usize);
        put(&mut player, 0x22d8, name.len() as u64);
        put(&mut player, 0x22e8, name.len() as u64);
        put(&mut player, 0x2ab0, encoded.as_ptr() as u64);
        put(&mut player, 0x2ab8, encoded.len() as u64);
        put(&mut player, 0x2ac8, seed);
        assert!(!combat_stats_plausible(&player, 0x2a70));
        let shadow = player.clone();
        let hero = player.as_ptr() as usize;
        let mut arena = vec![0u8; 0x20000];
        let run = 0x4000 + 0xa0;
        put(&mut arena, 0x4000, 1);
        for offset in [0x1000, run] {
            put(&mut arena, offset, 1);
            vector(&mut arena, offset + 0x1468, hero);
        }
        let guard = 0x4000 + 0x68d0;
        put(&mut arena, guard, 1);
        put(&mut arena, guard + 0xa0, 1);
        vector(&mut arena, guard + 0xb0, shadow.as_ptr() as usize);
        vector(&mut arena, guard + 0x1530, shadow.as_ptr() as usize);
        let plan = Plan {
            build: integrity::BUILD_6E694918ECD1.into(),
            array: [0x2160, 0x1478, 0x1470, 0x2bc0],
            name: 0x22d8,
            stats: 0x2a70,
            guards: vec![],
            guard: integrity::for_build(integrity::BUILD_6E694918ECD1),
        };
        let mut seen = BTreeSet::new();
        let mut found = BTreeMap::new();
        let mut rejects = RejectCounts::default();
        for candidate in [0x1000, guard + 0xb0 - 0x1468, run] {
            try_candidate(
                &reader,
                &plan,
                &session,
                keys.as_ptr() as usize - 0x0b40_cfa0,
                arena.as_ptr() as usize + candidate,
                &arena[candidate + 0x1468..candidate + 0x1480],
                &mut seen,
                &mut found,
                &mut rejects,
            )
            .unwrap();
            if candidate != run {
                assert!(found.is_empty());
            }
        }
        assert_eq!(found.len(), 1);
        assert_eq!(found[&hero].name, "TestHero");
        assert_eq!(rejects.bad_stats_range, 0);
    }

    #[test]
    fn reproduces_0810_five_stack_candidates_selecting_only_live_run() {
        let session = crate::process::current_session_for_test();
        let reader = Reader::open(&session).unwrap();
        let name_bytes = b"Squeancy";
        let name_ptr = name_bytes.as_ptr() as usize;

        let make_player = |identity: u64| {
            let mut raw = vec![0u8; 9688];
            raw[0xf0..0xf8].copy_from_slice(&identity.to_le_bytes());
            raw[0x100..0x108].copy_from_slice(&350u64.to_le_bytes());
            raw[0x110..0x118].copy_from_slice(&350u64.to_le_bytes());
            raw[7712..7720].copy_from_slice(&8usize.to_le_bytes());
            raw[7720..7728].copy_from_slice(&name_ptr.to_le_bytes());
            raw[7728..7736].copy_from_slice(&name_bytes.len().to_le_bytes());
            raw[9400 + 8..9400 + 12].copy_from_slice(&25u32.to_le_bytes());
            raw
        };
        let live_player = make_player(0x371a_37e5);
        let twin_player = make_player(0x371a_37e5);
        let hero_addr = live_player.as_ptr() as usize;
        let twin_addr = twin_player.as_ptr() as usize;

        // Arena modeling lower stale stack frames + Session (Run at +0x90, Guard at +0x5600).
        let mut arena = vec![0u8; 0x20000];
        let base_addr = arena.as_ptr() as usize;
        let write_u64 = |buf: &mut [u8], off: usize, val: u64| {
            buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        };
        let write_vec = |buf: &mut [u8], off: usize, cap: usize, ptr: usize, len: usize| {
            write_u64(buf, off, cap as u64);
            write_u64(buf, off + 8, ptr as u64);
            write_u64(buf, off + 16, len as u64);
        };

        // Two stale stack copies of Run before Session, matching 0x174741e90 and 0x174743790.
        let stale1_off = 0x1000usize;
        let stale2_off = 0x2900usize;
        for off in [stale1_off, stale2_off] {
            write_u64(&mut arena, off, 1); // mode_b = 1
            write_vec(&mut arena, off + 4472, 4, hero_addr, 1);
            write_u64(&mut arena, off + 6208, 0);
        }

        // Live Session at 0x10000: mode_a = (1, 0), Run at +0x90, Guard at +0x5600.
        let session_off = 0x10000usize;
        write_u64(&mut arena, session_off, 1);
        write_u64(&mut arena, session_off + 8, 0);
        let live_run_off = session_off + 0x90;
        write_u64(&mut arena, live_run_off, 1); // mode_b = 1
        write_vec(&mut arena, live_run_off + 4472, 4, hero_addr, 1);
        write_u64(&mut arena, live_run_off + 6208, 0);

        let guard_off = session_off + 0x5600;
        write_u64(&mut arena, guard_off, 1); // armed = 1
        write_u64(&mut arena, guard_off + 0x90, 1); // twin_armed = 1
        write_vec(&mut arena, guard_off + 0xa0, 4, twin_addr, 1); // twin_vec
        write_vec(&mut arena, guard_off + 0x1230, 4, twin_addr, 1); // twin_mirror
        write_u64(&mut arena, guard_off + 0x18f8, 0); // twin_selected

        let fake_twin_vec_off = (guard_off + 0xa0) - 4472;
        let fake_twin_mirror_off = (guard_off + 0x1230) - 4472;

        let plan = Plan {
            build: integrity::BUILD_0810.into(),
            array: [6208, 4488, 4480, 9688],
            name: 7712,
            stats: 9400,
            guards: vec![],
            guard: integrity::for_build(integrity::BUILD_0810),
        };

        let mut seen = BTreeSet::new();
        let mut found = BTreeMap::new();
        let mut rejects = RejectCounts::default();
        for cand_off in [
            stale1_off,
            stale2_off,
            live_run_off,
            fake_twin_vec_off,
            fake_twin_mirror_off,
        ] {
            let header = &arena[cand_off + 4472..cand_off + 4472 + 24];
            try_candidate(
                &reader,
                &plan,
                &session,
                0,
                base_addr + cand_off,
                header,
                &mut seen,
                &mut found,
                &mut rejects,
            )
            .unwrap();
        }

        assert_eq!(found.len(), 1);
        let (&selected_hero, selected_char) = found.iter().next().unwrap();
        assert_eq!(selected_hero, hero_addr);
        assert_eq!(
            selected_char.game,
            base_addr + live_run_off,
            "must select live Run at Session + 0x90 rather than a stale stack Run copy"
        );
        assert_eq!(selected_char.health_candidate, [350, 350]);
    }

    #[test]
    fn reproduces_0813_five_stack_candidates_selecting_only_live_run() {
        let session = crate::process::current_session_for_test();
        let reader = Reader::open(&session).unwrap();
        let name_bytes = b"Squeancy";
        let name_ptr = name_bytes.as_ptr() as usize;

        let make_player = |identity: u64| {
            let mut raw = vec![0u8; 9968];
            raw[0xf0..0xf8].copy_from_slice(&identity.to_le_bytes());
            raw[0x100..0x108].copy_from_slice(&469u64.to_le_bytes());
            raw[0x110..0x118].copy_from_slice(&469u64.to_le_bytes());
            raw[7992..8000].copy_from_slice(&8usize.to_le_bytes());
            raw[8000..8008].copy_from_slice(&name_ptr.to_le_bytes());
            raw[8008..8016].copy_from_slice(&name_bytes.len().to_le_bytes());
            raw[9680 + 8..9680 + 12].copy_from_slice(&25u32.to_le_bytes());
            raw
        };
        let live_player = make_player(0x371a_37e5);
        let twin_player = make_player(0x371a_37e5);
        let hero_addr = live_player.as_ptr() as usize;
        let twin_addr = twin_player.as_ptr() as usize;

        // Arena modeling stale stack frames + Session (Run at +0x228, Guard at +0x59c0).
        let mut arena = vec![0u8; 0x20000];
        let base_addr = arena.as_ptr() as usize;
        let write_u64 = |buf: &mut [u8], off: usize, val: u64| {
            buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        };
        let write_vec = |buf: &mut [u8], off: usize, cap: usize, ptr: usize, len: usize| {
            write_u64(buf, off, cap as u64);
            write_u64(buf, off + 8, ptr as u64);
            write_u64(buf, off + 16, len as u64);
        };

        let stale1_off = 0x1000usize;
        let stale2_off = 0x2900usize;
        for off in [stale1_off, stale2_off] {
            write_u64(&mut arena, off, 1);
            write_vec(&mut arena, off + 4944, 4, hero_addr, 1);
            write_u64(&mut arena, off + 6680, 0);
        }

        let session_off = 0x10000usize;
        write_u64(&mut arena, session_off, 1);
        write_u64(&mut arena, session_off + 8, 0);
        let live_run_off = session_off + 0x228;
        write_u64(&mut arena, live_run_off, 1);
        write_vec(&mut arena, live_run_off + 4944, 4, hero_addr, 1);
        write_u64(&mut arena, live_run_off + 6680, 0);

        let guard_off = session_off + 0x59c0;
        write_u64(&mut arena, guard_off, 1);
        write_u64(&mut arena, guard_off + 0x90, 1);
        write_vec(&mut arena, guard_off + 0xa0, 4, twin_addr, 1);
        write_vec(&mut arena, guard_off + 0x1408, 4, twin_addr, 1);
        write_u64(&mut arena, guard_off + 0x1ad0, 0);

        let fake_twin_vec_off = (guard_off + 0xa0) - 4944;
        let fake_twin_mirror_off = (guard_off + 0x1408) - 4944;

        let plan = Plan {
            build: integrity::BUILD_0813.into(),
            array: [6680, 4960, 4952, 9968],
            name: 7992,
            stats: 9680,
            guards: vec![],
            guard: integrity::for_build(integrity::BUILD_0813),
        };

        let mut seen = BTreeSet::new();
        let mut found = BTreeMap::new();
        let mut rejects = RejectCounts::default();
        for cand_off in [
            stale1_off,
            stale2_off,
            live_run_off,
            fake_twin_vec_off,
            fake_twin_mirror_off,
        ] {
            let header = &arena[cand_off + 4944..cand_off + 4944 + 24];
            try_candidate(
                &reader,
                &plan,
                &session,
                0,
                base_addr + cand_off,
                header,
                &mut seen,
                &mut found,
                &mut rejects,
            )
            .unwrap();
        }

        assert_eq!(found.len(), 1);
        let (&selected_hero, selected_char) = found.iter().next().unwrap();
        assert_eq!(selected_hero, hero_addr);
        assert_eq!(
            selected_char.game,
            base_addr + live_run_off,
            "must select live Run at Session + 0x228 rather than a stale stack Run copy"
        );
        assert_eq!(selected_char.health_candidate, [469, 469]);
    }

    #[test]
    fn rejects_distinct_hero_allocations_when_unguarded() {
        let session = crate::process::current_session_for_test();
        let reader = Reader::open(&session).unwrap();
        let name_bytes = b"Squeancy";
        let name_ptr = name_bytes.as_ptr() as usize;

        let make_player = || {
            let mut raw = vec![0u8; 9688];
            raw[0xf0..0xf8].copy_from_slice(&0x371a_37e5u64.to_le_bytes());
            raw[0x100..0x108].copy_from_slice(&350u64.to_le_bytes());
            raw[0x110..0x118].copy_from_slice(&350u64.to_le_bytes());
            raw[7712..7720].copy_from_slice(&8usize.to_le_bytes());
            raw[7720..7728].copy_from_slice(&name_ptr.to_le_bytes());
            raw[7728..7736].copy_from_slice(&name_bytes.len().to_le_bytes());
            raw[9400 + 8..9400 + 12].copy_from_slice(&25u32.to_le_bytes());
            raw
        };
        let player_a = make_player();
        let player_b = make_player();

        let mut arena = vec![0u8; 0x8000];
        let base_addr = arena.as_ptr() as usize;
        for (off, ptr) in [
            (0x1000usize, player_a.as_ptr() as usize),
            (0x4000usize, player_b.as_ptr() as usize),
        ] {
            arena[off + 4472..off + 4480].copy_from_slice(&4u64.to_le_bytes());
            arena[off + 4480..off + 4488].copy_from_slice(&(ptr as u64).to_le_bytes());
            arena[off + 4488..off + 4496].copy_from_slice(&1u64.to_le_bytes());
        }

        let plan = Plan {
            build: "legacy_unguarded".into(),
            array: [6208, 4488, 4480, 9688],
            name: 7712,
            stats: 9400,
            guards: vec![],
            guard: integrity::GuardSupport::Absent,
        };
        let mut seen = BTreeSet::new();
        let mut found = BTreeMap::new();
        let mut rejects = RejectCounts::default();
        try_candidate(
            &reader,
            &plan,
            &session,
            0,
            base_addr + 0x1000,
            &arena[0x1000 + 4472..0x1000 + 4472 + 24],
            &mut seen,
            &mut found,
            &mut rejects,
        )
        .unwrap();
        let err = try_candidate(
            &reader,
            &plan,
            &session,
            0,
            base_addr + 0x4000,
            &arena[0x4000 + 4472..0x4000 + 4472 + 24],
            &mut seen,
            &mut found,
            &mut rejects,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Multiple live character allocations matched")
        );
    }
}
