# Azeroth Survivor Reborn Trainer for MacOS

macOS Apple Silicon trainer for solo runs in [Azeroth Survivors: Reborn](https://azreborn.com/).
Find your character, read current combat stats, and apply individual targets.

[中文说明](README.md)

| Platform | Download |
| --- | --- |
| macOS Apple Silicon | [Latest release](https://github.com/sqhome-jin/Azeroth-Survivors-Reborn-Trainer/releases/latest) |

## Interface

The current release is **1.2.0**. The Stats page chooses values and targets. The Game page confirms the executable and process.

![Stats page: enable stats and set targets](docs/screenshots/stats-en.png)

![Game page: locate the executable and see the process](docs/screenshots/game-en.png)

## Supported game version

The trainer supports [Azeroth Survivors: Reborn](https://azreborn.com/) **0.8.10**.

**Find** analyses the game executable and locates the character and combat-stat block in memory. The combat stats below sit inside that block, so a small game update usually does not need hand-entered offsets.

Version 1.2.0 adds full integrity-guard support for 0.8.10: Find filters stale stack frames and Guard shadow copies, while Apply pauses game threads and reseals changes through the game's own guard. If the process is already marked, the trainer refuses to write and asks you to restart the game first.

## Stats you can change

On 0.8.10 the trainer can read and write:

| Stat | Range |
| --- | --- |
| Damage bonus | 0–9999% |
| Critical strike | 8–100% |
| Critical damage | 50–10049% |
| Movement speed bonus | 0–200% |
| Damage reduction | 0–60% |
| Regeneration bonus | 0–9999 |
| Pickup range bonus | 0–9999% |
| Gold find bonus | 0–9999% |
| Area of effect | 0–1000% |
| Extra targets | 0–32 |
| Luck bonus | 0–9999% |

Cooldown reduction, Echo chance, current health, maximum health, run gold, and rerolls are also listed. Each of those needs a verified mapping for the build, and on 0.8.10 they show as unavailable. On a verified build, current health follows maximum health. Echo chance also needs an Echo effect that is already active in the run.

## Use the trainer

1. Download `Azeroth.Survivor.Reborn.Trainer.macos-arm64.zip`, extract it, and move **Azeroth Survivor Reborn Trainer.app** to Applications.
2. Start Reborn through its official launcher, then open the trainer.
3. Choose the stats to enable and set their targets.
4. Start a run and click **Find**. The trainer discovers the character in memory and applies each enabled target once after verifying the selected character and stat mapping.
5. Use **Apply** to set the selected stat again, or **Read** to refresh values without writing.

If the game reports that another program modified its memory, fully quit and restart the game before opening the trainer and starting a new run. Do not keep applying stats to an already-marked process.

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

The trainer looks for the game at
`~/Library/Application Support/Azeroth Survivors/AzerothSurvivorsGame` by default.
Use **Locate…** if your install path differs.

Use the sidebar preferences for English or Simplified Chinese and System, Light,
or Dark appearance. Selections are remembered.

## Updates

The trainer checks GitHub when it starts. When an update is available, open the
GitHub release page from the banner and download the new zip.

## Repository

- `src/` contains the Rust backend: process access, hunt/apply, settings, logging, and the C ABI.
- `macos/Trainer/` contains the SwiftUI host. Build with `./macos/build-app.sh`.
- `assets/` contains the app icon and logo.
- `.github/workflows/release.yml` builds, tests, signs, and publishes the macOS zip on `main`.

## Related links

- Original Windows trainer: [nelbin4 / Azeroth-Survivors-Reborn-Trainer Releases](https://github.com/nelbin4/Azeroth-Survivors-Reborn-Trainer/releases)
- License: [LICENSE](LICENSE)
