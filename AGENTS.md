# Trainer releases

The stable trainer is a macOS Apple Silicon app. The version lives in
`Cargo.toml` and must match `Cargo.lock`. For routine releases, increment the
patch from 0 through 9. After patch 9, increment the minor and reset the patch
to 0, for example `1.0.9` → `1.1.0`.

Keep the Rust backend, SwiftUI host, tests, assets, and build workflow in the
repository. Ship a single signed Apple Silicon zip with the updater-compatible name
`Azeroth.Survivor.Reborn.Trainer.macos-arm64.zip`. The app checks GitHub for
newer releases and opens the download page; it does not replace itself in
place.

## Local test gate

1. Build and validate locally: run `cargo fmt --all -- --check`,
   `cargo test --locked`, `cargo clippy --locked --all-targets -- -D warnings`,
   and `./macos/build-app.sh dist`.
2. Give the user the version and local zip path for manual testing. Wait for
   explicit confirmation that testing passed. Keep changes local until then:
   do not commit, push, trigger remote builds, or publish a release.
3. If the code changes after approval, rebuild and obtain approval for the new
   package before proceeding.
4. After approval, commit only the related changes and push to `origin/main`.
   GitHub Actions then rebuilds, tests, signs, and publishes the release.
   Verify that the matching GitHub release has exactly the single zip asset.

Preserve unrelated local changes. Keep saves, settings, diagnostics, caches,
and built executables out of commits.
