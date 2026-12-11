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
                .get("damage")
                .copied()
                .expect("damage was not mapped");
            let target = if current < 9999 {
                current + 1
            } else {
                current - 1
            };
            let mut targets = reborn_trainer::hunt::Targets::new();
            targets.insert("damage", u32::try_from(target).expect("damage fits"));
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
                    println!("probe damage={current}->{target} {integrity}");
                    if outcome.integrity.as_ref().is_some_and(|observation| {
                        !observation.new_reward_blocking_fields.is_empty()
                    }) {
                        std::process::exit(1);
                    }
                    targets.insert("damage", u32::try_from(current).expect("damage fits"));
                    reborn_trainer::hunt::apply_stats(proof, &targets, &stop)
                        .expect("restore damage");
                    println!("restored damage={current}");
                }
                Err(error) => {
                    eprintln!("reseal probe failed: {error}");
                    std::process::exit(1);
                }
            }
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
