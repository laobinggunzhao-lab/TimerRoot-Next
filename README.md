# TimerRoot-Next

**English** · [简体中文](README.zh-CN.md)

> The upstream repository `kpgc10kai/TimerRoot` has not published any releases. APK builds are available only in this fork.
> If you followed the "forked from ..." link to the upstream repository and found an empty Releases page, this is expected.

> This README describes the English version of the project. **Its main purpose is to document the changes introduced by this fork compared to upstream.**
> Code comments and commit messages are written in Chinese; filenames, APIs, and logs remain in English.

An Android application and exploit implementation targeting **CVE-2026-98260** (POSIX CPU timer use-after-free).

Obtain a root shell with a single tap, then late-load **KernelSU** (`u:r:ksu:s0`).

This repository includes the complete source code: the exploit implementation (`native/timer.c`, `native/build.sh`), per-kernel configuration profiles, the prebuilt `app/src/main/assets/timer` binary, the Java/Kotlin application, and the `tools/derive` profile-generation tools.

On tested devices, the entire privilege-escalation process completes in **under 10 seconds**.

---

## Relationship with Upstream

| | |
|---|---|
| Upstream | [kpgc10kai/TimerRoot](https://github.com/kpgc10kai/TimerRoot) |
| Fork point | `main` (upstream mirror `b97535b`) |
| This repository | `173808933/TimerRoot`, branch **`conf-driven`** |
| Exploit source | Conf-driven implementation based on [rikumi/TimerRoot](https://github.com/rikumi/TimerRoot), included in `native/timer.c` |

**All changes are incremental.** Devices that do not use these new features (Linux 6.6 / 6.12 kernels) continue to follow the original upstream code path with unchanged behavior.

Each change listed below corresponds to a verifiable commit.

---

## 8 Key Changes Compared to Upstream

| # | Change | Commits |
|---|---|---|
| 1 | Build the exploit from source and drive it through configuration profiles instead of hardcoded offsets | `4562388` `bce859b` |
| 2 | Load configuration profiles at runtime, eliminating the need to rebuild the APK when switching devices | `bed3d95` `cda31a3` |
| 3 | Derive kernel profiles on-device from `boot.img` | `7573859` |
| 4 | Allow manual selection of the KernelSU manager | `439036b` |
| 5 | Verify KernelSU availability by actually executing `su` | `7eaad4e` |
| 6 | Add automatic device detection and an opt-in cleanup mechanism for vivo devices | `eb6d074` |
| 7 | Integrate an ADB client, allowing operation without Shizuku | `eb65168` `7a1abf1` |
| 8 | Add PC-side profile derivation tools under `tools/derive/` | Current development |

### 1. Configuration-Driven Exploit

`native/timer.c` (~2.6K lines) and `native/build.sh`:

Replace the hardcoded Linux 6.12 offsets from upstream with a text-based configuration profile.

All kernel constants, including `timer_site`, `task_cred_off`, `copy_process_low21`, and `cred_uid_off`, are loaded through `--conf`.

There is no device-model-specific branching logic in the exploit code.

**Adding support for a new device = adding a configuration file.**

No source-code modifications or binary rebuilds are required.

### 2. Runtime Configuration Import

Previously, switching devices required rebuilding the APK.

Now, configuration profiles can be pushed to `/data/local/tmp/conf.d` or imported directly through the UI.

Before execution, the profile is checked against `uname -r`. If the kernel release does not match, execution is rejected immediately.

The application would rather refuse to run than use another device's offsets to write to kernel memory.

This also required adding several methods to `IUserService.aidl`, increasing `UserServiceArgs.version` from 7 to 11.

Shizuku uses this version number to cache user-service processes. An old process may fail to deserialize the updated AIDL interface, so the version must be incremented whenever a new method is added.

### 3. On-Device Kernel Profile Derivation

Three classes, approximately 1.4K lines in total:

- `ota/BootImageParser.kt` — Parses boot image versions v2–v4, decompresses gzip / lz4 / lz4-legacy kernels, and locates the arm64 `Image`.
- `ota/KallsymsExtractor.kt` — Reconstructs compressed kallsyms data from the kernel image, including token tables, markers, names, offsets, and relative bases.
- `ota/Deriver.kt` — Generates a complete configuration profile using symbols and BTF data.

**Verification:** Two real `boot.img` files were used to generate profiles. The results were compared field by field against manually created configuration profiles across 20 fields, with an exact match.

Starting with version `0.84`, task_struct allocation-site discovery follows this lookup chain:

`copy_process` → `dup_task_struct` → `kernel_clone` → `_do_fork`

Whether the compiler inlines `dup_task_struct` into `copy_process` depends on the kernel build.

For example:

- Inlined: 6.1.157 / 6.6.118
- Not inlined: 6.1.141-…-g43b5e9582321 and 6.1.145

Searching only `copy_process` would cause the latter kernels to fail with a `kmem_cache_alloc_node` not found error, preventing the entire configuration profile from being generated.

### 4. Manual KernelSU Manager Selection

Automatic detection remains the default.

However, when automatic detection fails, users can manually specify the manager.

The override file is:

`/data/local/tmp/ksud.pkg.override`

Five package identifiers are supported:

- `kernelsu`
- `ksunext`
- `sukisu`
- `baka`
- `fina`

### 5. KernelSU Verification Based on Actual Execution

Upstream (and this fork before version 0.62) checked whether `/system/bin/su` existed to determine KernelSU availability.

This inevitably produces false negatives with KernelSU-Next.

Its `su` implementation is **built into the kernel**. `sucompat` intercepts the path through `do_execveat_common`, replaces it with an in-kernel blob, and launches the process using memfd. Therefore, the file does not actually exist on disk.

The new implementation uses a staged execution-based verification process:

1. `su`
2. `/system/bin/su`
3. `/data/adb/ksu/bin/su`
4. `ksud su`

Success is confirmed only when the command actually returns `uid=0`.

If all attempts fail, the first actual error message is reported.

When root is already active, pressing the main button again only re-verifies `su` availability without rerunning the exploit.

### 6. vivo Cleanup Mechanism (Opt-in)

OriginOS installs a callback on `sys_exit` that checks whether the exiting process has modified credentials.

Once root is obtained, the callback can terminate `ksud` / `su` as they exit.

The `riskdetect` service also monitors this behavior.

Two cleanup operations are required, and **both must happen before ksud starts**:

1. Clear `__tracepoint_sys_exit.funcs` (`+0x48`). The iterator skips the callback list when it encounters `NULL`, preventing the vendor callbacks attached to this tracepoint from executing.
2. Run `stop riskdetect`.

Order matters: clear the callbacks first, then load KernelSU.

Clearing them after KernelSU has loaded would also remove KernelSU's own `tp_marker`.

Three safeguards prevent this mechanism from affecting other devices:

- `TIMER_VIVO`, passed by the application.
- `vivo_disarm=1` in the configuration profile.
- `sys_exit_tp` must fall within the kernel mapping range.

Non-vivo devices return at the first check. The number of planted timers remains unchanged compared to the previous version.

### 7. ADB Mode: No Shizuku Required

Shizuku has never been the source of elevated privileges. It simply provides a way to obtain a shell.

This fork allows the application to act as its own ADB client and connect to the local adbd instance.

Key implementation details:

- Pairing uses SPAKE2 + TLS, following the same approach as Android 11+ Wireless Debugging.
- **The pairing code is entered through the notification shade** using `RemoteInput`, providing an interaction similar to Shizuku without bringing the system pairing dialog to the foreground.
- The connection port is discovered automatically through mDNS using `_adb-tls-connect._tcp` after pairing. The port changes across reboots, while the pairing keys remain valid.
- The one-tap workflow:
  - Deploy `assets/timer` and the matching configuration profile.
  - Run `am kill-all`.
  - Launch the fake process using `nohup`.
  - Poll the logs.
  - Verify root using `su -c id`.

The exploit binary and configuration profiles remain completely unchanged. Only the shell provider has been replaced.

The original Shizuku mode is fully preserved.

### 8. PC-Side Profile Derivation Tools

`tools/derive/`

The device can derive its own profile, but this PC-side tool performs the same operation when only a `boot.img` or OTA package is available and no compatible device is accessible.

```bash
pip install capstone numpy
python tools/derive/cve98260_auto.py boot.img --out profiles/
```

The tool reports one of the following statuses:

- `USABLE`
- `INCOMPLETE`
- `PATCHED`
- `FAIL`

It also generates a `<release>.timer.conf` file that can be placed directly into `app/src/main/assets/conf/`.

For more details:

- Field definitions and sources: `tools/derive/README.md`
- Complete device porting guide: `tools/derive/PORTING.md`

---

## Behavior Comparison

| Scenario | Upstream | This Fork |
|---|---|---|
| Linux 6.6 / 6.12 kernels | Works normally | Identical behavior (new fields are not accessed) |
| Linux 6.1 without a matching profile | Not supported | Execution is rejected before startup; no memory writes |
| Linux 6.1 with a matching profile | Not supported | Works normally |
| Shizuku not installed | Not available | Supported through direct ADB mode |
| vivo / iQOO | Root may be terminated after escalation | Automatic cleanup mechanism |
| Devices with `panic_on_warn=1` | Crash during credential escalation | Clears the relevant callback before continuing (same fix as GhostKey) |

---

## Quick Start

**ADB Mode (No Shizuku Required)**

```text
Install APK → Enable Wireless Debugging in Developer Options
→ Tap "Pair and Connect" in the app
→ Enter the 6-digit pairing code from the notification shade
→ Tap "One-Tap Root + KernelSU"
→ Open the manager and grant authorization
→ Reboot when finished
```

**Shizuku Mode**

```text
Install and start Shizuku → Open the app (automatic connection and preparation)
→ Tap "One-Tap Root + KernelSU"
→ Open the manager and grant authorization
→ Reboot when finished
```

Rebooting is the only clean way to reset the temporary environment. Parked processes and KernelSU are removed after a reboot.

---

## Version History

Changes since version 0.63:

| Version | Highlights |
|---|---|
| 0.63-suverify | KernelSU detection switched to actual `su` execution |
| 0.64-onetap | Combined two exploit stages into a single execution |
| 0.65 | Replaced device-specific naming with role-based naming |
| 0.66-vivo | Added automatic vivo detection and cleanup |
| 0.67 | Fixed OTA input field retaining the previous URL |
| 0.68 | Added built-in GT5 Pro configuration profile |
| 0.69-adb | Integrated an ADB client |
| 0.70-paircode | Moved pairing code input to the notification shade |
| 0.71-ace6 | Added Ace6 (6.6.118) profile; fixed incorrect derivation results on 6.6 |
| 0.72-tls | Replaced self-signed certificate generation with pure JDK implementation; removed bcpkix; added three pre-pairing checks |
| 0.73-pair | Removed hardcoded `127.0.0.1` during pairing; now uses the address reported by mDNS and starts the watcher earlier |
| 0.78-pairing | Fixed pairing by adding `libspake2.so` and using `targetSdk 29` to bypass hidden API restrictions |

---

## Known Limitations

- **Pairing and connection depend on mDNS.** Some ROMs restrict NSD, preventing Wireless Debugging services from being discovered. LibADB does not expose an interface for specifying a `host:port` and connecting directly over TLS, so there is currently no workaround through this implementation.
- Wireless Debugging must be enabled again after each reboot. Pairing keys are retained, so reconnection usually works without pairing again.
- On the Linux 6.1.141 line, **different devices require separate configuration profiles even when their kernel release strings are identical**. GT6 and GT5 Pro share 19 of 20 fields, but `timer_site` differs. Reusing the wrong profile may result in incorrect kernel memory writes.
- Only four configuration profiles have undergone static verification. Neo7 and K12s have also been tested on real devices. GT6 and GT5 Pro have not yet been tested on physical hardware. Before the first run, make sure you have a reliable way to reboot the device if necessary.

---

## License

The upstream project is licensed under MIT. See [LICENSE](LICENSE).

`native/timer.c` is derived from rikumi/TimerRoot and is also licensed under MIT. Its original attribution is retained in the file header.
