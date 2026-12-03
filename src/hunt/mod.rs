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
    process::{FrozenThreads, Reader, Session, StatWriter},
    stat_fields::{self, FIELDS},
};

mod arm64;

type Array = [usize; 4]; // selected index, count, vector pointer, stride
type Guard = (usize, Vec<u8>);

#[derive(Clone, Debug)]
struct Plan {
    build: String,
    array: Array,
    name: usize,
    stats: usize,
    guards: Vec<Guard>,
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
    })
}

fn analyze(blob: &[u8], stop: &AtomicBool) -> io::Result<Plan> {
    let candidates = if blob.starts_with(&arm64::MH_MAGIC_64.to_le_bytes()) {
        arm64::scan(blob, stop)?
    } else {
        return Err(io::Error::other(
            "Expected a macOS arm64 Mach-O game image.",
        ));
    };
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
    let guards = primary
        .into_iter()
        .chain(check.iter().cloned())
        .chain(drop.iter().cloned())
        .collect();
    let digest = format!("{:x}", Sha256::digest(blob));
    Ok(Plan {
        build: digest[..12].into(),
        array,
        name: *name,
        stats,
        guards,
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

fn discover_health(raw: &[u8]) -> Option<[usize; 2]> {
    let mut best: Option<[usize; 2]> = None;
    let mut consider = |health: [usize; 2]| {
        let replace = match best {
            None => true,
            // Prefer real hit-point ranges over tiny sentinel-looking pairs.
            Some(current) => health[1] > current[1],
        };
        if replace {
            best = Some(health);
        }
    };
    for (current, maximum) in [
        (HEALTH_OFFSET_V085, MAX_HEALTH_OFFSET_V085),
        (HEALTH_OFFSET, MAX_HEALTH_OFFSET),
    ] {
        if let Some(health) = health_at(raw, current, maximum) {
            consider(health);
        }
    }
    for offset in (0x80..0x180).step_by(8) {
        if matches!(offset, HEALTH_OFFSET | HEALTH_OFFSET_V085) {
            continue;
        }
        if let Some(health) = health_at(raw, offset, offset + 8) {
            consider(health);
        }
    }
    best.filter(|health| health[1] >= 10 || health[0] > 0)
        .or(best)
}

fn discover_identity(raw: &[u8]) -> Option<(usize, usize)> {
    for offset in [
        IDENTITY_OFFSET_V085,
        IDENTITY_OFFSET,
        0xE0,
        0xE8,
        0x100,
        0x110,
        0x118,
    ] {
        if let Some(identity) = machine_word(raw, offset).filter(|value| *value != 0) {
            return Some((offset, identity));
        }
    }
    None
}

fn snapshot(
    reader: &Reader,
    plan: &Plan,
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
    let Some((identity_offset, identity)) = discover_identity(&raw) else {
        return Err(RejectReason::BadIdentity);
    };
    let Some(health_candidate) = discover_health(&raw) else {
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
    game: usize,
    header: &[u8],
    seen: &mut BTreeSet<usize>,
    found: &mut BTreeMap<usize, Character>,
    rejects: &mut RejectCounts,
) -> io::Result<()> {
    if !seen.insert(game) {
        return Ok(());
    }
    match snapshot(reader, plan, game, header) {
        Ok((address, character)) => {
            if plan.build == integrity::BUILD_085
                && !integrity::verify_live_run_085(
                    reader,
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
                let same = existing.name == character.name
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
            "game_pid={} build={} guards={} elapsed_ms={}",
            session.pid,
            plan.build,
            plan.guards.len(),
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
    let profile = stat_profile(&plan);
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
}

impl VerifiedStats {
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

fn stat_profile(plan: &Plan) -> Option<stat_fields::Profile> {
    match (plan.array, plan.stats) {
        ([4768, 3520, 3512, 6800], 6520) if plan.name == 4880 => {
            Some(stat_fields::Profile::Original)
        }
        ([4928, 3576, 3568, 7648], 7368) => Some(stat_fields::Profile::Current),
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
        let current = snapshot(reader, &self.plan, self.game, &header);
        if !current.is_ok_and(|(address, character)| {
            address == self.hero
                && character.identity == self.identity
                && character.name == self.name
                && character.count == self.count
                && character.index == self.index
        }) || (self.plan.build == integrity::BUILD_085
            && !integrity::verify_live_run_085(
                reader, self.game, self.hero, self.count, self.index,
            ))
        {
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
    cancel: &AtomicBool,
) -> io::Result<FrozenThreads<'a>> {
    for _ in 0..32 {
        cancelled(cancel)?;
        let frozen = FrozenThreads::acquire(session, reader)?;
        if !frozen.any_pc(|pc| integrity::pc_in_guard_critical_section_085(base, pc)) {
            return Ok(frozen);
        }
        drop(frozen);
        thread::sleep(Duration::from_millis(1));
    }
    Err(io::Error::other(
        "Game guard remained busy during Apply. Try again.",
    ))
}

fn reseal_guard(reader: &Reader, base: usize, proof: &VerifiedStats) -> io::Result<()> {
    let run = proof.game;
    if !integrity::verify_live_run_085(reader, run, proof.hero, proof.count, proof.index) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Selected character changed. Click Find again.",
        ));
    }
    let container = run
        .checked_sub(integrity::RUN_OFFSET_085)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid Run address."))?;
    let mut mode_a = [0u8; 8];
    let mut mode_b = [0u8; 8];
    reader.read(container + integrity::SEAL_MODE_A_OFFSET_085, &mut mode_a)?;
    reader.read(run, &mut mode_b)?;
    let request = integrity::seal_request(
        base,
        run,
        u64::from_le_bytes(mode_a),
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

pub fn apply_stats(
    proof: &VerifiedStats,
    targets: &Targets,
    cancel: &AtomicBool,
) -> io::Result<ApplyOutcome> {
    let profile = stat_profile(&proof.plan)
        .ok_or_else(|| io::Error::other("This build has no verified stat mapping."))?;
    cancelled(cancel)?;
    let reader = Reader::open(&proof.session)?;
    let base = reader.module_base(&proof.session)?;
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
    let reseal = proof.plan.build == integrity::BUILD_085;
    let frozen = reseal
        .then(|| freeze_for_reseal(&proof.session, &reader, base, cancel))
        .transpose()?;
    let integrity_before = reseal
        .then(|| integrity::read_for_build(&reader, base, &proof.plan.build))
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
    if reseal
        && !restores.is_empty()
        && let Err(error) = reseal_guard(&reader, base, proof)
    {
        for (address, bytes) in restores.iter().rev() {
            let _ = reader.write_value(*address, bytes);
        }
        return Err(error);
    }
    drop(frozen);
    if let Some(before) = integrity_before.filter(|_| !outcome.applied.is_empty()) {
        outcome.integrity = Some(integrity::observe(
            &proof.session,
            base,
            &proof.plan.build,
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
        };
        assert_eq!(stat_profile(&plan), Some(stat_fields::Profile::Original));
        plan.stats += 4;
        assert_eq!(
            stat_profile(&plan),
            Some(stat_fields::Profile::Block { stats: 6524 })
        );
        plan.stats = 3;
        assert_eq!(stat_profile(&plan), None);
        plan.array = [4928, 3576, 3568, 7648];
        plan.stats = 7368;
        assert_eq!(stat_profile(&plan), Some(stat_fields::Profile::Current));
        plan.array = [5672, 4144, 4136, 9376];
        plan.name = 6528;
        plan.stats = 7408;
        assert_eq!(
            stat_profile(&plan),
            Some(stat_fields::Profile::Block { stats: 7408 })
        );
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
            discover_identity(&raw),
            Some((IDENTITY_OFFSET_V085, 0x1234_5678_9abc_def0))
        );
        assert_eq!(discover_health(&raw), Some([750, 1000]));
    }

    #[test]
    fn rejects_all_zero_combat_blocks() {
        let mut raw = vec![0u8; 7500];
        assert!(!combat_stats_plausible(&raw, 7408));
        raw[7408 + 8..7408 + 12].copy_from_slice(&25u32.to_le_bytes());
        assert!(combat_stats_plausible(&raw, 7408));
    }
}
