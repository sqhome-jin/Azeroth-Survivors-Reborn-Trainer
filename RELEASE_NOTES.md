Azeroth Survivor Reborn Trainer for MacOS v1.2.8

- Dynamically decode newer Reborn Guard check/seal/hide lifecycles, Session offsets, and masked-stat keys instead of relying only on build-specific profiles.
- Support Reborn 0.8.30 build `9c61e457d49e`, including experience gain and rerolls.

Azeroth Survivor Reborn Trainer for MacOS v1.2.7

- Restore Reborn build `ef6845c3703d` discovery when the critical-strike base addition uses a separate result register.
- Add the build-specific encrypted player and Guard transaction layout, including experience gain and rerolls.

Azeroth Survivor Reborn Trainer for MacOS v1.2.6

- Support Reborn build `82b2b36bb44d` with build-specific player, masked-stat, experience bonus, and Guard lifecycle layouts.
- Enable text selection and copying for status, discovery, and diagnostics content.

Azeroth Survivor Reborn Trainer for MacOS v1.2.5

- Restore combat-stat writes for Reborn build `fc52ce1ec9f8` with its updated player, encrypted-stat, and Guard layouts.
- Reuse the check/write/seal/hide transaction and failure isolation; keep unknown guards read-only.

Azeroth Survivor Reborn Trainer for MacOS v1.2.4

- Add combat-stat writes for Reborn build `5d717f80df5f` using its Guard check, seal, and hide lifecycle.
- Pause the game and require a restart if the new Guard transaction fails; verify rewards through an actual completed run.

Azeroth Survivor Reborn Trainer for MacOS v1.2.3

- Read and write the per-frame encrypted combat stats in Reborn build `6e694918ecd1`, selecting the real player instead of rejecting its zeroed plaintext block.
- Stop reporting Find/Read success or automatically applying targets when no live character or verified stats were found.
- Preserve native Guard resealing and rejection of stale runs, shadow copies, and marked processes. Azeroth Survivors support is unchanged.

Azeroth Survivor Reborn Trainer for MacOS v1.2.2

- Recognize the player-array layout in Azeroth Survivors: Reborn build `6e694918ecd1`: its critical-strike calculation now calls a bonus function before adding the base of 8.
- Add a build-specific, verified reseal plan for the expanded integrity guard, including its history capture and wrapper routines.
- Keep rejecting marked processes and unverified guards. Azeroth Survivors support is unchanged.

Azeroth Survivor Reborn Trainer for MacOS v1.2.1

- Restore Find on game 0.8.13 when the guard stores its shadow character through a register offset.
- Keep resealing stat writes through the game's own guard, and still refuse a write when that guard cannot be verified.

Azeroth Survivor Reborn Trainer for MacOS v1.2.0

- Add verified integrity-guard support for game 0.8.10.
- Select the live run instead of stale stack frames or Guard shadow copies.
- Reseal stat writes through the game's own guard while game threads are paused.
- Refuse writes when the process is already marked, protecting reward settlement.
- Detect the 0.8.10 `event_currency` reward-blocking field and fail closed when an integrity guard cannot be verified.

Azeroth Survivor Reborn Trainer for MacOS v1.1.9

- On game 0.8.5, Apply pauses the game threads, writes the verified stats, and reseals them with the game's own guard before those threads resume.
- Refuse another write when that process is already marked; restart the game before rewards can be recorded again.
- Keep the existing latch observation, and do not clear the latch or patch the game binary.

Azeroth Survivor Reborn Trainer for MacOS v1.1.8

- Add read-only game 0.8.5 integrity-latch diagnostics around each Apply.
- Report newly observed tamper fields and whether the game's reward-blocking mask was set.
- Do not clear the game's sticky latch or patch the game binary.

Azeroth Survivor Reborn Trainer for MacOS v1.1.7

- Restore Find on game 0.8.5 by chasing Game pointers from thread stacks, updating player identity/health probes, and keeping the analysed name/stats layout.
- Log snapshot reject reasons during discovery, and add offline regression coverage for the 0.8.5 plan offsets.

Azeroth Survivor Reborn Trainer for MacOS v1.1.6

- Rename the product to Azeroth Survivor Reborn Trainer for MacOS.
- Make the default README Chinese-first, with English docs in README.en.md.
- Point users to the upstream Windows releases page, and keep update checks from interrupting the Find status when GitHub has no release yet.

Azeroth Survivor Reborn Trainer v1.1.5

- Ship as a macOS Apple Silicon app only. The UI is rewritten in SwiftUI with a System Settings-style sidebar.
- Keep character discovery and stat apply in a Rust static library bridged to Swift.
- Publish a single stable zip: `Azeroth.Survivor.Reborn.Trainer.macos-arm64.zip`. Updates open the GitHub release page.

Azeroth Survivor Reborn Trainer v1.1.4

- Add an Apple Silicon build with combat stat discovery, read-only refresh, and individual Apply.
- Refresh the macOS interface and app icon. English and Simplified Chinese, light and dark appearance.
- Publish the macOS ZIP as a separate prerelease. The Windows stable release included the standalone EXE with self-update support.

Azeroth Survivor Reborn Trainer v1.1.3

- Memory Read mode and the `--mode` and `--find` command-line arguments are removed. Find always locates the Stats panel with OCR, then reads and sets values in memory.
- Once the Stats panel is found, memory discovery makes up to six attempts.
- Open the Character panel (press C) while Find is running. The trainer asks for it in its window.
