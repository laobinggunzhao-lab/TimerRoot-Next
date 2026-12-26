# TimerRoot-Next

**English** · [简体中文](README.zh-CN.md)

TimerRoot-Next is an Android client project for device preparation, ADB/Shizuku connectivity, device diagnostics, kernel configuration import, and log viewing. The repository also contains native kernel-timer research code and supporting build scripts. Feature availability depends on the device, kernel, permissions, and supplied configuration; a UI state alone is not proof of a verified system state.

## Repository map

| Path | Responsibility |
|---|---|
| `app/src/main/java/com/kpgc/timerroot/MainActivity.java` | Dynamic single-Activity UI, first-run flow, connection state, configuration/image import entry points, and log presentation. |
| `app/src/main/java/com/kpgc/timerroot/UserService.java` | Shizuku user service and the device-side command, file-operation, and log-export bridge. |
| `app/src/main/java/com/kpgc/timerroot/adb/` | Built-in ADB pairing, connection, transfer, and wireless-debug flow. |
| `app/src/main/aidl/` | AIDL contract between the app and Shizuku service. When changing transactions, update the service version so Shizuku does not reuse a stale process. |
| `app/src/main/kotlin/com/kpgc/timerroot/ota/` | boot/OTA parsing, decompression, kallsyms extraction, and device-profile derivation. |
| `app/src/main/assets/` | Static resources packaged in the APK. |
| `app/src/main/jniLibs/` | Prebuilt native libraries grouped by Android ABI. |
| `native/` | C implementation, build entry points, and configuration notes; separate from the Android UI/service layer. |
| `tools/derive/` | Desktop-side configuration derivation helpers. |
| `scripts/` | Repository maintenance and build helpers. |
| `latest.json`, `version.properties` | Update-check metadata and fixed product-version data. |

## Main data flow

1. The Activity builds the UI and loads first-run, connection-mode, and theme preferences.
2. The selected connection mode establishes a shell-side service channel through wireless ADB or Shizuku. ADB pairing is handled by `adb/`; the service contract is in AIDL.
3. Preparation and diagnostic requests are dispatched to the selected backend. Device information, command results, and backend logs return to the UI for status cards, progress hints, and the log page.
4. boot.img/OTA imports are parsed and converted into configuration data by `ota/`, then passed to the device side through the selected provider/service path.
5. The log page supports copying, exporting, clearing the current screen, and viewing the previous app session. App-operation logs live in private app storage; native-log export is performed by the active connection backend.

## Log retention

- App log entries include local time, elapsed process uptime, sequence number, and thread name. The UI retains a bounded recent window; persistent logging is written independently.
- On a new app process start, `timerroot-app.log.1` and `timerroot-app.log` are combined into `timerroot-last-session.log`; the new session then starts with an empty current log. A temporary file and atomic replacement protect the previous archive.
- The **Previous log** button switches to the read-only archive; selecting it again returns to the live session. New entries continue to be recorded while the archive is displayed.
- The current app log is capped at 16 MiB with `timerroot-app.log.1` as the rotated file. Reading/exporting reads at most 16 MiB from each file. Clearing the page clears its current display only and does not erase on-disk archives.
- These files are under `getFilesDir()` in Android app-private storage and are removed with app data on uninstall. Use Export to create a user-accessible copy.

## Environment and build

- Android Gradle Plugin project; `compileSdk 36`, `minSdk 29`, Java 11.
- The Gradle wrapper is in the repository root. On Windows PowerShell:

```powershell
cd C:\Users\Administrator\Downloads\TimerRoot-release
.\gradlew.bat :app:assembleDebug --no-daemon
```

The default output is `app\build\outputs\apk\debug\app-debug.apk`. If a build depends on repository-specific scripts or local native tooling, inspect the current notes in `scripts/` and `native/README.md`. Product version fields are in `version.properties`; `app/build.gradle` enforces the product-version constraint.

## Development and verification

```powershell
.\gradlew.bat :app:compileDebugJavaWithJavac --no-daemon
.\gradlew.bat :app:assembleDebug --no-daemon
git diff --check
```

For AIDL changes, check `IUserService.aidl`, `UserService.java`, the callers, and the Shizuku service version in `MainActivity.serviceArgs()`. For configuration import or OTA parsing changes, compare the field definitions used by device-side and desktop derivation code. Runtime reports should include Android/kernel versions, connection mode, and the complete exported log; a UI message alone does not establish success.

## Constraints

- Shizuku and wireless ADB are distinct shell channels with separate permission grants, connection state, and lifecycle.
- Device-side behavior depends on the kernel, vendor modifications, ABI, configuration accuracy, and system security policy. A successful APK build does not establish device compatibility.
- OTA/boot access is subject to Android document-provider and storage permissions; network downloads also depend on the source and connection.
- Logs can contain device model, kernel version, and command results. Review exported content before sharing it.

## License and provenance

See the root `LICENSE`, `native/README.md`, and the licenses of bundled dependencies. Verify upstream and third-party provenance from the corresponding source files and repository history; do not infer compatibility or provenance from an APK filename.
