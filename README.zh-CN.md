# TimerRoot-Next

[English](README.md) · **简体中文**

TimerRoot-Next 是一个 Android 客户端项目，提供设备准备、ADB/Shizuku 连接、设备诊断、内核配置导入与日志界面。代码库还包含 native 内核定时器研究实现及相关构建脚本。各功能能否工作取决于设备、系统内核、权限状态和配置；界面状态不等同于系统已验证状态。

## 项目结构

| 路径 | 职责 |
|---|---|
| `app/src/main/java/com/kpgc/timerroot/MainActivity.java` | 单 Activity 的动态 UI、首次启动向导、连接状态、配置/镜像导入入口和日志展示。 |
| `app/src/main/java/com/kpgc/timerroot/UserService.java` | Shizuku 用户服务及设备侧命令、文件操作和日志导出桥接。 |
| `app/src/main/java/com/kpgc/timerroot/adb/` | 内置 ADB 配对、连接、传输及无线调试流程。 |
| `app/src/main/aidl/` | App 与 Shizuku 服务间的 AIDL 接口。修改事务接口时，同步更新服务版本号，避免复用旧服务进程。 |
| `app/src/main/kotlin/com/kpgc/timerroot/ota/` | boot/OTA 输入解析、压缩数据处理、kallsyms 提取及设备配置推导。 |
| `app/src/main/assets/` | 随 APK 打包的静态资源。 |
| `app/src/main/jniLibs/` | 按 Android ABI 放置的预编译 native 库。 |
| `native/` | C 实现、构建入口和配置说明；与 Android UI/service 分层。 |
| `tools/derive/` | 桌面端配置推导辅助工具。 |
| `scripts/` | 仓库维护和构建辅助脚本。 |
| `latest.json`、`version.properties` | 更新检查元数据与固定产品版本信息。 |

## 主要数据流

1. Activity 建立界面并读取首次设置、连接模式和主题偏好。
2. 用户按当前连接模式通过无线 ADB 或 Shizuku 建立 shell 侧服务通道；ADB 配对由 `adb/` 组件负责，服务接口定义在 AIDL。
3. 准备及诊断请求由 Activity 派发到对应后端；设备信息、命令结果和后端日志返回 UI，用于状态卡、步骤提示和日志页。
4. boot.img/OTA 导入在 `ota/` 中完成解析和配置生成；配置会经文件提供器或服务通道传入设备侧。
5. 日志页支持复制、导出、清空当前显示和查看上一次应用会话日志。App 操作日志保存在应用私有目录，原生日志导出由当前连接后端执行。

## 日志保存与查看

- 每条 App 日志带本地时间、进程运行时偏移、序号和线程名；UI 只保留最近一段以限制内存占用，持久日志独立写入应用私有目录。
- 应用重新启动时，`timerroot-app.log.1` 与 `timerroot-app.log` 合并归档为 `timerroot-last-session.log`，随后新会话从空日志开始记录。归档采用临时文件后原子替换。
- 日志页的「上次日志」按钮切换到只读归档；再次点击切回当前会话。查看历史时新日志仍继续写入当前会话文件。
- 当前 App 日志文件上限为 16 MiB，滚动文件为 `timerroot-app.log.1`；查看/导出时最多读取每个文件 16 MiB。清空按钮清理当前屏幕显示，不会删除磁盘上的历史归档。
- 文件名位于 `getFilesDir()`，属于 Android 应用沙箱；卸载应用会随应用数据清除。导出功能用于将日志写入用户可访问的位置。

## 环境与构建

- Android Gradle Plugin 项目；`compileSdk 36`、`minSdk 29`、Java 11。
- Gradle wrapper 位于仓库根目录。Windows PowerShell：

```powershell
cd C:\Users\Administrator\Downloads\TimerRoot-release
\.\gradlew.bat :app:assembleDebug --no-daemon
```

构建产物默认位于 `app\build\outputs\apk\debug\app-debug.apk`。若项目使用仓库自定义脚本或本地 native 工具链，先检查 `scripts/` 与 `native/README.md` 的当前说明。版本名/版本号由 `version.properties` 管理；`app/build.gradle` 会校验产品版本约束。

## 开发与验证

```powershell
\.\gradlew.bat :app:compileDebugJavaWithJavac --no-daemon
\.\gradlew.bat :app:assembleDebug --no-daemon
git diff --check
```

修改后端 AIDL 时，检查 `IUserService.aidl`、`UserService.java`、调用方以及 `MainActivity.serviceArgs()` 的 Shizuku service version 是否同步。修改配置导入/OTA 解析时，同时核对设备端和桌面推导代码使用的字段定义。运行时验证应记录 Android 版本、内核版本、连接模式和完整导出日志，避免仅凭 UI 提示判断成功。

## 已知边界

- Shizuku 与无线 ADB 是两种不同的 shell 通道，权限授予、连接状态和生命周期各自独立。
- 设备侧能力依赖当前内核、厂商定制、ABI、配置准确性和系统安全策略；不能由 APK 成功构建推导出设备兼容性。
- OTA/boot 文件访问受 Android 文档提供器和存储授权约束；网络下载还会受到源站和连接状况影响。
- 日志可能含设备型号、内核版本、命令结果等诊断信息；分享前请检查导出内容。

## 许可与来源

请以仓库根目录 `LICENSE`、`native/README.md` 及各依赖项目许可为准。上游与第三方来源信息以对应源码文件和历史记录为准；不要仅依据 APK 名称推断兼容范围或来源。
