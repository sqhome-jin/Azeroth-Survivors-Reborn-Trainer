//! Lightweight smoke checks for CI without launching the SwiftUI host.
fn main() {
    let mut args = std::env::args().skip(1);
    let Some(flag) = args.next() else {
        eprintln!("usage: backend-smoke --smoke-test | --dump-plan <game> | --find-once");
        std::process::exit(2);
    };
    match flag.as_str() {
        "--smoke-test" => {
            let core = env!("CARGO_PKG_VERSION")
                .split('-')
                .next()
                .expect("package version");
            reborn_trainer::parse_version(core).expect("trainer package version should be valid");
            let backend = reborn_trainer::Backend::create();
            let _ = backend.stats_metadata(false);
            let _ = backend.discover_sync();
            println!("ok {}", env!("CARGO_PKG_VERSION"));
        }
        "--smoke-test-release" => {
            let expected = args.next().expect("expected release tag");
            let status = reborn_trainer::check_update("0.0.0").expect("release check");
            if status.tag != expected || !status.newer {
                std::process::exit(1);
            }
            if status.asset_url.is_none() {
                std::process::exit(1);
            }
            println!("ok {}", status.tag);
        }
        "--dump-plan" => {
            let path = args.next().expect("expected game image path");
            let blob = std::fs::read(&path).expect("read game image");
            let plan = reborn_trainer::analyze_image(&blob).expect("analyze game image");
            println!(
                "build={} array={:?} name={} stats={} guards={} reseal={} latch={:?}",
                plan.build,
                plan.array,
                plan.name,
                plan.stats,
                plan.guards,
                plan.reseal,
                plan.tamper_latch_rva.map(|rva| format!("{rva:#x}"))
            );
        }
        "--reseal-once" => {
            use std::sync::atomic::AtomicBool;

            let _backend = reborn_trainer::Backend::create();
            let target = args
                .next()
                .map(|value| reborn_trainer::process::GameTarget::parse(&value))
                .unwrap_or_default();
            let stat = match args.next().as_deref() {
                Some("rerolls") => "rerolls",
                Some("xp_bonus") => "xp_bonus",
                _ => "damage",
            };
            let games = reborn_trainer::process::discover(target).expect("discover");
            let session = games
                .select(None, None)
                .cloned()
                .expect("no selectable game session; start a run first");
            let stop = AtomicBool::new(false);
            let snapshot = reborn_trainer::hunt::find(&session, &stop).expect("find");
            let Some(proof) = snapshot.stats.as_ref() else {
                eprintln!(
                    "build={} character=None layout={:?} mapped={} values={}; start a run before --reseal-once",
                    snapshot.build,
                    snapshot.stat_layout,
                    snapshot.mapped_stats.len(),
                    snapshot.values.len()
                );
                std::process::exit(1);
            };
            let current = snapshot
                .values
                .get(stat)
                .copied()
                .expect("selected stat was not mapped");
            let target = if current < 9999 {
                current + 1
            } else {
                current - 1
            };
            let mut targets = reborn_trainer::hunt::Targets::new();
            targets.insert(stat, u32::try_from(target).expect("stat fits"));
            match reborn_trainer::hunt::apply_stats(proof, &targets, &stop) {
                Ok(outcome) => {
                    let integrity = outcome
                        .integrity
                        .as_ref()
                        .map(|observation| {
                            format!(
                                "new={:?} reward={:?}",
                                observation.new_fields, observation.new_reward_blocking_fields
                            )
                        })
                        .unwrap_or_else(|| "none".into());
                    println!("probe {stat}={current}->{target} {integrity}");
                    let refreshed = reborn_trainer::hunt::find(&session, &stop);
                    targets.insert(stat, u32::try_from(current).expect("stat fits"));
                    let restored = reborn_trainer::hunt::apply_stats(proof, &targets, &stop)
                        .expect("restore damage");
                    assert!(
                        outcome
                            .integrity
                            .as_ref()
                            .is_none_or(|observation| observation.new_fields.is_empty()),
                        "integrity changed during the probe"
                    );
                    assert!(
                        restored
                            .integrity
                            .as_ref()
                            .is_none_or(|observation| observation.new_fields.is_empty()),
                        "integrity changed during restoration"
                    );
                    assert_eq!(
                        refreshed.expect("refind").values.get(stat).copied(),
                        Some(target),
                        "stat did not persist after the integrity observation window"
                    );
                    let restored_snapshot =
                        reborn_trainer::hunt::find(&session, &stop).expect("refind restored");
                    assert_eq!(restored_snapshot.values.get(stat).copied(), Some(current));
                    println!("restored {stat}={current}");
                }
                Err(error) => {
                    eprintln!("reseal probe failed: {error}");
                    std::process::exit(1);
                }
            }
        }
        "--rogue-probe" => {
            use std::sync::atomic::AtomicBool;

            let _backend = reborn_trainer::Backend::create();
            let target = reborn_trainer::process::GameTarget::AzerothSurvivors;
            let games = reborn_trainer::process::discover(target).expect("discover");
            let session = games
                .select(None, None)
                .cloned()
                .expect("no selectable game session; start a run first");
            let stop = AtomicBool::new(false);
            let snapshot = reborn_trainer::hunt::find(&session, &stop).expect("find");
            let proof = snapshot.stats.as_ref().expect("no active run");
            let keys = [
                "damage",
                "crit_damage",
                "gold_bonus",
                "luck",
                "pickup",
                "speed",
            ];
            let original = snapshot.values.clone();
            let mut targets = reborn_trainer::hunt::Targets::new();
            for key in keys {
                let value = original.get(key).copied().expect("mapped stat");
                targets.insert(key, u32::try_from(value + 25).expect("fits"));
            }
            let mut failed = false;
            let outcome =
                reborn_trainer::hunt::apply_stats(proof, &targets, &stop).expect("apply probe");
            for key in keys {
                let got = outcome.values.get(key).copied();
                let want = u64::from(targets[key]);
                let ok =
                    outcome.applied.contains(key) && got.is_some_and(|v| v.abs_diff(want) <= 2);
                println!(
                    "apply {key}: {} -> {want}, read {got:?}, skipped={:?} {}",
                    original[key],
                    outcome.skipped.get(key),
                    if ok { "ok" } else { "FAIL" }
                );
                failed |= !ok;
            }
            std::thread::sleep(std::time::Duration::from_secs(3));
            let again = reborn_trainer::hunt::find(&session, &stop).expect("refind");
            for key in keys {
                let want = u64::from(targets[key]);
                let got = again.values.get(key).copied();
                let ok = got.is_some_and(|v| v.abs_diff(want) <= 2);
                println!(
                    "after 3s {key}: want {want}, read {got:?} {}",
                    if ok { "ok" } else { "FAIL" }
                );
                failed |= !ok;
            }
            let mut restore = reborn_trainer::hunt::Targets::new();
            for key in keys {
                restore.insert(key, u32::try_from(original[key]).expect("fits"));
            }
            let restored =
                reborn_trainer::hunt::apply_stats(proof, &restore, &stop).expect("restore probe");
            for key in keys {
                let got = restored.values.get(key).copied();
                let ok = got.is_some_and(|v| v.abs_diff(original[key]) <= 2);
                println!(
                    "restore {key}: want {}, read {got:?}, skipped={:?} {}",
                    original[key],
                    restored.skipped.get(key),
                    if ok { "ok" } else { "FAIL" }
                );
                failed |= !ok;
            }
            println!(
                "{}",
                if failed {
                    "PROBE FAILED"
                } else {
                    "PROBE PASSED"
                }
            );
            std::process::exit(i32::from(failed));
        }
        "--rogue-set" => {
            use std::sync::atomic::AtomicBool;

            let _backend = reborn_trainer::Backend::create();
            let target = reborn_trainer::process::GameTarget::AzerothSurvivors;
            let games = reborn_trainer::process::discover(target).expect("discover");
            let session = games.select(None, None).cloned().expect("no game session");
            let stop = AtomicBool::new(false);
            let snapshot = reborn_trainer::hunt::find(&session, &stop).expect("find");
            let proof = snapshot.stats.as_ref().expect("no active run");
            let mut targets = reborn_trainer::hunt::Targets::new();
            for pair in args {
                let (key, value) = pair.split_once('=').expect("key=value");
                let key = [
                    "damage",
                    "crit",
                    "crit_damage",
                    "cooldown",
                    "area",
                    "targets",
                    "echo",
                    "max_health",
                    "armor",
                    "regen",
                    "speed",
                    "pickup",
                    "gold_bonus",
                    "luck",
                ]
                .into_iter()
                .find(|known| *known == key)
                .expect("known stat");
                targets.insert(key, value.parse().expect("number"));
            }
            let outcome = reborn_trainer::hunt::apply_stats(proof, &targets, &stop).expect("apply");
            println!(
                "applied={:?} skipped={:?}",
                outcome.applied, outcome.skipped
            );
            println!("values={:?}", outcome.values);
        }
        "--find-once" => {
            use std::sync::atomic::AtomicBool;

            let _backend = reborn_trainer::Backend::create();
            let target = args
                .next()
                .map(|value| reborn_trainer::process::GameTarget::parse(&value))
                .unwrap_or_default();
            let games = reborn_trainer::process::discover(target).expect("discover");
            let session = games
                .select(None, None)
                .cloned()
                .expect("no selectable game session; start a run first");
            println!(
                "session pid={} path={}",
                session.pid,
                session.path.display()
            );
            let stop = AtomicBool::new(false);
            match reborn_trainer::hunt::find(&session, &stop) {
                Ok(snapshot) => {
                    println!(
                        "build={} character={:?} layout={:?} mapped={} values={}",
                        snapshot.build,
                        snapshot
                            .character
                            .as_ref()
                            .map(|character| character.name.as_str()),
                        snapshot.stat_layout,
                        snapshot.mapped_stats.len(),
                        snapshot.values.len()
                    );
                    if snapshot.character.is_none() || snapshot.stats.is_none() {
                        std::process::exit(1);
                    }
                }
                Err(error) => {
                    eprintln!("find failed: {error}");
                    std::process::exit(1);
                }
            }
        }
        other => {
            eprintln!("unknown flag: {other}");
            std::process::exit(2);
        }
    }
}
