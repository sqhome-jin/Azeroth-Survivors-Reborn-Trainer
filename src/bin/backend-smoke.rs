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
                "build={} array={:?} name={} stats={} guards={}",
                plan.build, plan.array, plan.name, plan.stats, plan.guards
            );
        }
        "--find-once" => {
            use std::sync::atomic::AtomicBool;

            let _backend = reborn_trainer::Backend::create();
            let games = reborn_trainer::process::discover().expect("discover");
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
