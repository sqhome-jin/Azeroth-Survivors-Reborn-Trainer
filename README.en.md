# Azeroth Survivor Reborn Trainer for MacOS

macOS Apple Silicon trainer for solo runs in [Azeroth Survivors: Reborn](https://azreborn.com/) and Azeroth Survivors.
Find your character, read current combat stats, and apply individual targets.

[中文说明](README.md)

| Platform | Download |
| --- | --- |
| macOS Apple Silicon | [Latest release](https://github.com/sqhome-jin/Azeroth-Survivors-Reborn-Trainer/releases/latest) |

## Interface

The current source version is **1.2.8**. The Stats page chooses values and targets. The Game page selects the game and confirms its executable and process. Status, discovery results, and logs are selectable for copying. The latest release may not include unreleased source changes.

![Stats page: enable stats and set targets](docs/screenshots/stats-en.png)

![Game page: locate the executable and see the process](docs/screenshots/game-en.png)

## Supported game versions

- **Azeroth Survivors: Reborn**: supports **0.8.13** and the builds whose SHA-256 starts with `6e694918ecd1`, `5d717f80df5f`, `fc52ce1ec9f8`, `82b2b36bb44d`, `ef6845c3703d`, and `9c61e457d49e` (0.8.30). Known historical writes verify the full SHA-256; newer matching layouts require complete code, Guard topology, and live-key validation.
- **Azeroth Survivors** (`wenilla_rogue`): combat stat changes using native recomputation support the game build whose SHA-256 starts with `0da44cc5b45c`. Other builds will not call unverified native game functions.

**Find** analyses the selected game executable and locates the current character and stats in memory. Each game has its own discovery and write pipeline.

Version 1.2.3 supports newer Reborn's critical-strike bonus call and per-frame encrypted stats, decoding reads and preserving the encrypted format on writes. This fixes `Player array unavailable` and rejection of the real player. Success is reported only when a character and verified stats are found. Build `6e694918ecd1` uses a separately verified Guard layout: Find filters stale stack frames and Guard shadow copies, while Apply pauses game threads and reseals changes through the game's own guard. If the process is already marked, the trainer refuses to write and asks you to restart the game first. Unverified guards still refuse writes.

On `5d717f80df5f`, `fc52ce1ec9f8`, `82b2b36bb44d`, `ef6845c3703d`, and `9c61e457d49e`, writes run Guard check, stat writes, seal, and hide in sequence. Dynamic decoding enables writes only after the lifecycle topology, Session offsets, and masked-stat key all match. Each build has independently verified player, encrypted-stat, and Guard layouts. If the transaction fails, the trainer attempts to pause the game and asks you to quit and restart it. Upgrades and buffs can also change the chosen stat values. Rewards require verification through a complete game.

## Stats you can change

On Reborn 0.8.13 and builds `6e694918ecd1`, `5d717f80df5f`, `fc52ce1ec9f8`, `82b2b36bb44d`, `ef6845c3703d`, and `9c61e457d49e` the trainer can read and write:

| Stat | Range |
| --- | --- |
| Damage bonus | 0–9999% |
| Critical strike | 8–100% |
| Critical damage | 50–10049% |
| Movement speed bonus | 0–200% |
| Damage reduction | 0–60% |
| Regeneration bonus | 0–9999 |
| Experience gain bonus | 0–9999% |
| Pickup range bonus | 0–9999% |
| Gold find bonus | 0–9999% |
| Area of effect | 0–1000% |
| Extra targets | 0–32 |
| Luck bonus | 0–9999% |

Cooldown reduction, Echo chance, current health, maximum health, run gold, and rerolls are also listed. Each needs a build-specific verified mapping; rerolls are verified for `ef6845c3703d` and `9c61e457d49e`, while other unverified fields are shown as unavailable. On a verified Reborn build, current health follows maximum health. Echo chance also needs an Echo effect that is already active in the run.

The verified Azeroth Survivors build has separate stat mappings, including cooldown reduction, Echo chance, health, run gold, and rerolls; the interface shows which fields are available. Combat stats are applied through the game's modifiers and recomputation. Game caps still apply, and a fixed modifier may result in a different final value after upgrades or buffs.

## Use the trainer

1. Download `Azeroth.Survivor.Reborn.Trainer.macos-arm64.zip`, extract it, and move **Azeroth Survivor Reborn Trainer.app** to Applications.
2. Start the selected game, then open the trainer. Start Reborn through its official launcher.
3. Select the target on the **Game** page and confirm its executable. On the Stats page, choose the stats to enable and set their targets.
4. Start a run and click **Find**. The trainer discovers the character in memory and applies each enabled target once after verifying the selected character and stat mapping.
5. Use **Apply** to set the selected stat again, or **Read** to refresh values without writing.

If Reborn reports that another program modified its memory, fully quit and restart the game before opening the trainer and starting a new run. Do not keep applying stats to an already-marked process.

## Troubleshooting

Open **Diagnostics** to copy the game build, process, session state, per-stat
readings and targets, and recent log lines. The background log is at:

`~/Library/Application Support/Azeroth Survivor Reborn Trainer/reborn-rust.log`

The active log is capped at 10 KB and rotates to `reborn-rust.previous.log`. If
settings are malformed, the trainer preserves the original and loads defaults.

```bash
tail -n 40 -f ~/Library/Application\ Support/Azeroth\ Survivor\ Reborn\ Trainer/reborn-rust.log
```

The app is ad-hoc signed with the debugger entitlement so it can attach to the
game. macOS may require approval under **System Settings → Privacy & Security**
after the first launch, or authorization when it attaches to the game. If
Gatekeeper blocks the unzipped app:

```bash
xattr -d com.apple.quarantine "/Applications/Azeroth Survivor Reborn Trainer.app"
```

Default game paths:

- Reborn: `~/Library/Application Support/Azeroth Survivors/AzerothSurvivorsGame`
- Azeroth Survivors: `/Applications/AzerothSurvivors-macos/AzerothSurvivors`

Use **Locate…** if your install path differs. Custom paths are saved separately for each game.

Use the sidebar preferences for English or Simplified Chinese and System, Light,
or Dark appearance. Selections are remembered.

## Updates

The trainer checks GitHub when it starts. When an update is available, open the
GitHub release page from the banner and download the new zip.

## Repository

### Development and releases

Follow the [local test gate](AGENTS.md#local-test-gate): validate and package locally, then give the user the zip from `dist/` for manual testing. Commit and push to `origin/main` only after explicit confirmation that testing passed. GitHub Actions then rebuilds, tests, and publishes the release.

- `src/` contains the Rust backend: process access, hunt/apply, settings, logging, and the C ABI.
- `macos/Trainer/` contains the SwiftUI host. Build with `./macos/build-app.sh`.
- `assets/` contains the app icon and logo.
- `.github/workflows/release.yml` builds, tests, signs, and publishes the macOS zip on `main`.

## Related links

- Original Windows trainer: [nelbin4 / Azeroth-Survivors-Reborn-Trainer Releases](https://github.com/nelbin4/Azeroth-Survivors-Reborn-Trainer/releases)
- License: [LICENSE](LICENSE)
