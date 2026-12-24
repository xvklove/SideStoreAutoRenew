# SideStore 自动续签（开发中）

## 免越狱 IPA（iOS 16–27，2026-12-24，未实机验证）

GitHub Actions 新增 `ipa` 作业（`ipa/build-ipa.sh` + `ipa/ipa_tool.py`）：把 `Sources/SRAInject.m` 编译成 arm64 的 `SRAAutoRenew.dylib`，在 Mach-O 头部空隙写入 LC_LOAD_DYLIB（`@executable_path/Frameworks/SRAAutoRenew.dylib`）并 ad-hoc 签名，输出三个注入版 IPA：

- `SideStoreAutoRenew-SideStore.ipa`：注入 `SideStore.app/SideStore`（SideStore nightly）。
- `SideStoreAutoRenew-LiveContainer.ipa`：注入 `LiveProcess.appex/LiveProcess`（LiveContainer nightly 的 guest 加载器，所有 guest 共用该进程）。
- `SideStoreAutoRenew-LiveContainer+SideStore.ipa`：同样注入 LiveProcess，覆盖内置 SideStore guest。

注入版不依赖越狱或 CydiaSubstrate：hook `NSUserDefaults` 把 `useLocalVPN` 读成 NO、`RemoteServerIp` 读成本机 Wi-Fi/热点/蜂窝 IPv4；hook `connect`，目标为本机地址 62078 时改用 ldprobe 的 IPv4 映射 IPv6 + `IPV6_BOUND_IF=lo0`（目的地址优先本机接口地址或 0.0.0.0，不用 127.0.0.1），每个候选先用 QueryType 校验 lockdownd 应答后再缓存并 dup2 回原 fd。仅在 mainBundle 为 SideStore 时生效。

iOS 26.4+ 有 ldprobe 的公开实测依据；iOS 16–26.3 未验证。尚未在任何设备上安装或运行注入版 IPA，不能声称免 LocalDevVPN 续签成功。

## 已写入的功能源码

- 系统设置入口、自动续签开关。
- 每周星期一至星期日独立开关，可任意多选。
- 一个每日执行时间，使用本地时区，默认 09:00；默认关闭执行且不选星期。
- 下次计划时间、立即续签、最近执行状态。
- SpringBoard 每 20 秒检查一次计划；锁屏等待解锁，最多补最近 24 小时内的一次任务；更改设置前的时段不回放。
- SideStore 内调用已有 RefreshAllIntent 处理器；调用前检查类和 selector，缺失时记录接口未就绪。
- 同时只允许一个请求；计划时段在派发前记为已消费，失败不自动重试。

### 临时 lockdownd 观察包

普通构建仍是 0.3.4，不带系统进程诊断模块。`Sources/SRALockdownDiagnostic.m` 是独立观察模块，`lockdiag.yml` 为 roothide/rootless 分别编译双架构、签名并生成独立包 `com.xx.autosidestore.lockdiag` 0.1.0，随后发布到 GitHub 预发布附件。包只含观察 dylib 及精确选择 lockdownd 的过滤器，不自动重启系统服务。设备安装、激活与日志采集尚待验证。该模块仅观察 `getsockopt(IPPROTO_TCP, 0x204)` 的返回码、PID、peer 地址族与是否为精确 loopback；原调用只执行一次，返回值与 errno 保持不变。记录限启动后 120 秒内最多 64 条，不读写 socket 流数据、配对信息或服务状态。后续安装、激活和移除需另行验证；120 秒是停止记录，不是卸载 hook。

## 当前状态

0.3.10~inapp1 本地候选修正0.3.9遗漏：connect hook现在由SideStore构造阶段独立安装，不再依赖en0/Wi-Fi地址或relay client初始化；只有SideStore进程、`useLocalVPN` 为真、目标严格为 `10.7.0.1:62078`、唯一utun IPv4为 `10.7.1.1`、且socket此前未绑定接口时才调用 `setsockopt(IP_BOUND_IF)`。其他目的地址、端口、显式接口绑定与Remote Server中继保持原行为。尚待构建、安装和设备验证。

0.3.9~inapp1 本地候选尝试将SideStore原生Local VPN peer `10.7.0.1:62078`绑定到唯一地址为`10.7.1.1`的utun；实测安装后SideStore启动仍无对应探测日志。复核发现connect hook随Wi-Fi relay安装函数一同安装，而无Wi-Fi时该函数提前退出，故0.3.9并未覆盖纯VPN初始化路径。此版不是已验证修复。

0.3.8~inapp1 本地候选修复连接模式选择：移除把 `useLocalVPN` 强制读为 `false` 的 bool/object getter hook，保留 `RemoteServerIp` 的 Wi-Fi 端点覆盖和 relay client。SideStore 应按自身保存值选择 Local VPN 或 Remote Server；该行为冷启动下已实测保留Local VPN，但native endpoint发现仍失败。不得把独立QueryType成功或健康页单次Ready当作实际续签成功。

0.3.4 诊断版：仅增加 Wi-Fi 分类 hook 的观测，不增加新的网络伪装接口。SideStore 控制台输出 `[SRA wifi]`：`state=1` 表示符号缺失，`state=2` 表示没有取得原函数 trampoline，`state=3` 表示取得 trampoline（不单独证明实际命中）。`queries` 统计实际进入 hook 的查询，`overrides` 统计返回值被改变的查询；详细日志同时列出 type、rawWiFi、rawCellular、original、returned。启动后第 8、20、45 秒各输出一次摘要，即使查询数为零；日志同时写入 unified log 和 stderr，详细输出限量，不含地址、请求正文或配对数据。保持 SideStore 前台至少 45 秒后导出控制台日志，查找 `[SRA wifi]`。分类、Wi-Fi 回归、Minimuxer 和真实签名续期仍需设备测试。

0.3.3 测试版：将仅 SideStore 生效的虚拟 Wi-Fi 分类 hook 提前到插件构造阶段，先于本插件的连接配置初始化；增加进程校验、单次安装保护以及 Network.framework 尚未加载时的加载回退。分类规则仍为纯蜂窝路径向该进程报告 Wi-Fi=true、cellular=false；真实 Wi-Fi 保留原值。现有本机连接配置和中继沿用 0.3.2，本次不修复其蜂窝 lockdown 握手问题。构建和设备测试结果以对应 Actions 和实测为准。

测试方法：安装对应 bootstrap 的 0.3.3 包，重新启动 SpringBoard，完全退出 SideStore；关闭 Wi-Fi、保留蜂窝后冷启动 SideStore，查看 Health Check 的 Wi-Fi 项及启动错误；再开启 Wi-Fi、重开 App 做对照。网络分类、设备连接和实际签名有效期需分别核对。以下旧版本段落保留为历史记录。

0.2.3 工作区已改为仅在 SideStore 内 hook Network.framework 的 nw_path_uses_interface_type C 接口；蜂窝路径仅对刷新策略报告为 Wi-Fi，不开关蜂窝数据或调用快捷指令。保留真实路由、在线准备、Minimuxer 端点检查、配对校验和签名有效期核对。

当前网络策略只在 SideStore 内将纯蜂窝路径用于刷新策略的 Wi-Fi 查询返回为真；不修改蜂窝数据开关，也不调用快捷指令。

本机编译停在 SDKROOT 缺失处；0.2.3 尚未云构建或安装验证。0.2.2 曾因 Swift NWPath 方法 ABI 假设错误导致 SideStore SIGSEGV，已在 0.2.3 改用 Network.framework C 接口；新 hook 的运行时行为和签名有效期仍待确认。

2026-11-26，0.1.1 的双架构云构建已成功，更新后设置页可正常打开，手动请求可唤起 SideStore，但应用内回环 TCP 探测失败，未进入续签。SideStore 健康检查显示 Minimuxer 未启动、配对文件已加载但连接断开，配置为 Remote Server / 127.0.0.1 / Lockdown。设备外部对回环与设备自身 Wi-Fi 地址的 62078 端口探测均成功，这不证明应用沙盒内连接成功。

0.1.2 尝试在连接配置初始化前选择本机 en0 IPv4 地址，无 Wi-Fi 时保留回环；配置与探测使用同一地址，网络地址变更时要求重启 SideStore，并记录 TCP errno（不记录 IP 或配对数据）。新版仍需安装后验证应用内可达性、Minimuxer 启动、配对及实际签名有效期，尚未证明免 LocalDevVPN 续签成功。
0.1.2 安装实测：SideStore 已采用本机 Wi-Fi 地址，但插件与应用后端均报告连接不可达，Minimuxer 未启动，未证明续签成功。Wi-Fi 数据策略为允许；系统本地网络列表未出现 SideStore，此结果本身不能确定拒绝原因。

2026-11-27 实测：系统“隐私与安全性 → 本地网络”中的 SideStore 已开启；重启应用并重试后，安装版 c85d262 的应用内日志仍为 wifi=1、reachable=0、errno=1，未进入续签。监听期间未取得明确的系统沙盒拒绝规则，因此不能仅凭 EPERM 认定具体原因。

当前工作区新增尚未编译安装的分阶段诊断：区分地址检查、socket、fcntl、connect、poll、SO_ERROR；通过 Darwin 数值状态的高 32 位传阶段、低 32 位传 errno，旧版仅 errno 数据显示为未知阶段。新请求清除旧阶段与错误。设置页不再将 EPERM 单独归因为本地网络未授权。本机构建仍在 SDKROOT 检查处停止，未取得本补丁的编译结果；尚未修复实际连接问题。

本机本轮构建仍停在 SDKROOT 未设置；本机无工具链和 SDK，目录内所有可选工具链均要求设备缺少的 FEAT_LRCPC，因此需用云端构建。
不要绕过 CPU 检查，也不要把主机二进制能构建等同于行为已验证。

## 兼容性依据与待验证项

本机 SideStore 显示版本 0.7.0-20261024.43+81eb7e50，模块名 SideStore，声明支持 RefreshAllIntent。
对应短提交号在官方仓库查询返回 404，因此参考的是官方 develop 分支，不能视为与本机版本完全一致。

参考文件：
- https://github.com/SideStore/SideStore/blob/develop/AltStore/Intents/Legacy/IntentHandler.swift
- https://github.com/SideStore/SideStore/blob/develop/SideStore/DeepLinks/URLHandler.swift

待确认运行时类 RefreshAllIntent、confirmRefreshAll:completion:、handleRefreshAll:completion: 和响应 code 的生成值。
SideStore 可能提前返回成功；当前显示“SideStore 返回成功，请核对有效期”，没有读取数据库证明续签完成。
打开 URL 不等于续签完成，未收到响应会标记未确认。未知的 sra-refresh host 仅用于拉起应用，实际刷新依赖插件收到通知。
必须验证 SpringBoard 的 openURL 行为、锁屏判断、跨沙盒 Darwin 通知状态，以及 roothide 对 SideStore 的插件注入是否生效。
在不支持注入的设备上，本插件不运行。关机、退出越狱、系统深度休眠时不保证准点，解锁补执行需要实机验证。
账号、配对文件与网络仍依赖 SideStore 自己的配置。实验性本机直连：Sources/SRADirect.m 在 SideStore 内 Hook 标准 UserDefaults 的 useLocalVPN 和 RemoteServerIp 读取，选择非 VPN 模式及启动时发现的本机 Wi-Fi IPv4 地址（无 Wi-Fi 时使用回环），不持久化覆盖原设置。续签前从 SideStore 自身异步检测相同地址的 62078 端口；保留后端真实配对和可达性检查。shell 中端口可连不代表 SideStore 沙盒内可达；新版应用内 TCP、Minimuxer 启动和实际配对仍需安装验证。

## 实验性本机转发（尚未编译验证）

2026-11-27，33ee6b1 安装实测定位到发起 TCP connect 阶段 errno=1；Wi-Fi 与蜂窝策略均允许。未捕获到明确的系统拒绝规则，因此具体原因仍未确认。

Sources/SRARelay.m 新增实验性通道：SpringBoard 在运行时定位 SideStore 容器，在其 tmp 内建立 Unix socket；核对客户端进程路径后，仅向本机回环 62078 或 49152 以上端口连接，通过 SCM_RIGHTS 交付已连接描述符。SideStore 中 Hook connect，仅处理配置的本机地址和回环地址，其他连接保持原实现。不改 SideStore 的账号、配对文件或签名校验。转发准备和服务均在后台队列执行。

已通过 sh -n apelin/build.sh；本机构建停在 SDKROOT 缺失，尚未进入 Objective-C 编译。当前设备无已注册工具链或 SDK，可选工具链均要求设备缺少的 FEAT_LRCPC。本改动将通过 GitHub Actions 获取编译诊断；设备安装和实际续签验证仍待进行。

待验证：双目标编译及链接；SpringBoard 创建容器内监听的权限；SideStore 的 Unix socket 连接及描述符接收权限；后端是否经过被 Hook 的 connect、动态服务端口是否落在允许范围；Minimuxer 启动、配对和真实签名有效期。当前端口范围是实验假设，尚未证实覆盖所有设备服务。收到描述符仍不证明应用读写或续签成功。应用容器变化后要求重启 SpringBoard。

## 原 socket 连接修补（2026-11-27）

第 12 次构建 ee2d5da 已安装：SideStore 控制台确认 hook-ready，62078 的 IPC 与描述符置换均返回成功，但随后心跳 Broken pipe、首次心跳 10 秒超时；尚未证明续签成功。

本轮移除客户端 dup2 置换，改由 SideStore 通过 SCM_RIGHTS 传出原始未连接 socket，SpringBoard 校验后在同一个 socket 上连接回环目标，仅返回连接结果。这样保留原 socket 的身份、选项及已有事件注册；旧版置换可能影响异步后端事件绑定，这是待实测的原因假设。客户端还会核对连接端点和描述符标志，成功阶段为 connected-original。协议标记升级为 SRA2，避免新旧方式静默混用。

安装新包后必须重启 SpringBoard 并重新启动 SideStore，使两端协议一起更新；再核对 connected-original、心跳、Minimuxer 和签名有效期。若原 socket 的跨进程连接被系统限制，记录真实错误，不能把编译成功当作通信成功。

第 13 次构建 706a50e 已安装实测：62078 返回 connected-original / errno=0，心跳仍报告 early eof。保留原 socket 并未解决断开，尚无证据将失败归因于配对文件或 TLS。

当前新增限量读写诊断：仅观察成功转发的 socket，每连接最多记录前八次 read/write/recv/send 及向量调用，另记录 close；包含连接编号、操作、返回字节数和 errno，不读取或输出请求正文、配对信息或 TLS 内容。调用保持原结果和 errno，并有线程递归保护。诊断本身不是续签修复，需新版安装后确定首次失败操作。

## 保留本机接口地址（2026-11-27，待安装实测）

第 15 次构建 12c86c7 已安装：心跳连接先发送 4 与 329 字节，接收返回 0，随后发送 4 与 419 字节，接收仍为 0，最终 early eof。旧诊断未记录请求接收长度，单凭该日志不足以确定对端关闭原因。

独立进程以相同的四字节大端长度头和只读 GetValue / ProductVersion 请求对照：回环 62078 的读取报 Connection reset by peer；应用现有设备地址 62078 返回四字节响应头 00 00 01 48。该对照提示强制回环改写是当前失败的候选原因，尚未验证 SpringBoard 及 SideStore 的完整会话。

协议升级为 SRA3，传递运行时配置的设备地址；SpringBoard 仅允许当前已启用本机 IPv4 接口地址，保留端口和对端进程校验，在原 socket 上连接该地址。客户端校验实际端点与请求一致。不将测试地址硬编码进源码。安装后需重启 SpringBoard 并重启 SideStore，核对两端协议、新构建标记、心跳、Minimuxer 及签名有效期。

0.1.3 工作区修补：连接地址选择从仅 en0 扩展为 en0 优先、pdp_ip* 蜂窝接口回退；仍不持久化改写 SideStore 配置，保留配对和服务校验。每次探测重新枚举当前地址并要求与启动时一致，网络切换后需重启 SideStore。尚未云构建、安装或验证蜂窝续签。

## 自动切换网络（0.1.4，待安装验证）

每次新建本机服务连接时重新枚举 en0 / pdp_ip*，Wi-Fi 优先、蜂窝回退。SideStore 启动时缓存的地址仅作中继识别入口；实际目标使用当次选中的本机地址，并由 SpringBoard 再校验其属于当前接口。续签前探测不再因启动地址变化而要求重启。未重复安装 hook，未调用未经确认的 Swift 私有重置接口。

此逻辑在下一次新建连接时生效，不迁移正在使用的 TCP/TLS 会话，也不自动重放刷新请求。网络切换期间的已有会话可能失败；后端是否自行重连、IPv4 缺失的蜂窝网络、双向切换和真实签名有效期均需设备验证。

## Wi-Fi 无 VPN 修复（0.2.9，待云构建和设备验证）

0.2.8 的实际日志确认配置 hook 已将 SideStore 指向 `en0` 的本机 Wi-Fi 地址，但 SideStore 沙盒内的 `62078` 探测仍 unreachable；独立进程连接成功。复查旧版运行记录发现，当时真正建立 lockdown 和动态服务端口连接的是 SpringBoard/SideStore 本机中继，不是直接连接配置本身。因此 0.2.9 重新将 `Sources/SRARelay.m` 编入构建：SpringBoard 启动并在拉起续签前准备 Unix socket 中继，SideStore 在 Wi-Fi 模式下用原 socket 转发到本机 Wi-Fi 地址；配对数据仍由 SideStore 原流程处理。Wi-Fi 模式下仍不安装蜂窝路径分类 hook。

蜂窝策略续接（0.3.0，待云构建和设备验证）：SideStore 始终安装 Network.framework C 路径分类 hook。它只在系统判定“有蜂窝且无 Wi‑Fi”的纯蜂窝路径上，将刷新策略查询到的 Wi‑Fi 类型报告为 true、蜂窝类型报告为 false；真实 Wi‑Fi（包括 Wi‑Fi 与蜂窝同时可用）逐项返回系统原值。路由、socket、RemoteServerIp、配对和签名校验不变。0.2.9 的 Wi‑Fi 偏好配置和本机中继代码保持不变。必须实测 Wi‑Fi/蜂窝切换，确认实际 Wi‑Fi Health Check 与刷新行为不回归，并确认蜂窝开启时 SideStore 没有真实 Wi‑Fi 时才走策略 hook；绿灯仍不单独证明签名续期成功。

0.3.1 已公开发布（tag v0.3.1）：Wi-Fi 全绿由用户确认。纯蜂窝冷启动仍失败：SideStore 选到 pdp_ip0 地址 10.42.4.54 并进入 Remote Server，但 62078 TCP probe unreachable；SpringBoard 中继收到原 socket 后连该地址返回 errno 60。独立 mobile 进程连接同地址也超时，pdp_ip0 抓包未见对应 TCP 包；对照 loopback:62078 TCP 握手成功。lockdownd launchd job 为 running 并声明 IPv4/IPv6 62078 sockets。证据更符合蜂窝地址的本机流量未回到本机 listener 的接口/路由行为，尚未做内核级归因。

0.3.2 本地候选（未编译或验证）：SpringBoard 中继对属于活动 pdp_ip* 的设备本机 IPv4，把接收原 socket 的 connect 目标改为 127.0.0.1；传入 socket、目标端口、读写路径和配对数据不变。Wi-Fi 仍按原地址连接。客户端 peer 校验按蜂窝/非蜂窝分别检查回环或原地址，并增加蜂窝回环结果日志。独立 mobile 进程已确认 loopback:62078 可完成 TCP 握手；有效 lockdown plist、动态服务端口、Health Check 和签名续期尚未验证。本机 SDKROOT 缺失，候选无法本地编译，尚未推送或发布。

工作区保留 external 类型，入口 apelin/build.sh。本机通过 apelin_project_build 构建；用户指定的 GitHub Actions 云构建通过 .github/workflows/build.yml 调用同一脚本，使用 macOS Xcode SDK，分别输出 roothide 与 rootless 的 deb 和 SHA-256 校验文件。推送 main 或手动运行工作流即可构建，在 Actions 对应运行的 Artifacts 下载。云端包不属于 Apelin 本机构建产物，需用户通过包管理器安装。
编译需注册的兼容工具链与 SDK，脚本使用构建提供的 SDKROOT、APELIN_* 变量，不持久化 bootstrap 实际路径。
roothide 与 rootless 均编译 arm64 与 arm64e 后合并，并在签名前校验两种切片；设置 bundle 通过 Vendor 的最小 Preferences 声明链接。
包内安装 tweak、过滤器和 PreferenceLoader 设置入口，依赖 mobilesubstrate、preferenceloader。
包标识已确定为 com.xx.autosidestore，作者和维护者为 xx；包内偏好域为同名标识，设置 bundle 使用 com.xx.autosidestore.preferences。

## 已做检查

- sh -n apelin/build.sh 通过。
- Root.plist 经 icli fs plist 原生解析成功，七个独立星期选项存在。
- apelin_project_build 失败：SDKROOT 未设置，未到 Objective-C 编译阶段。

当前已公开发布版本为 0.2.6；工作区修复版为 0.2.7，包标识为 com.xx.autosidestore，作者和维护者为 xx。

0.2.7 在调用 intent 前要求 SideStore 连续处于前台至少 12 秒；等待期间不消费请求，重复通知合并为一个每秒检查，失去前台后重新计时，60 秒内未获得稳定前台则结束且不调用刷新。此策略只是启动时序保护，不是 Minimuxer 就绪检测，也不修复端点发现失败。启动早期手动进入签名界面的闪退仍待取得对应崩溃报告。

2026-11-28 0.2.6 设备记录：手动请求约 2.2 秒后以未识别 code=5 结束，未再等待至超时。同期 SideStore 日志显示启动约 1.6 秒即尝试刷新并报 minimuxerNotStarted；8 秒端点解析超时，数分钟后手动刷新仍失败。已读取配对文件不代表握手成功。当前端点未初始化，真实签名有效期尚未延长。

0.2.5 设备测试在 handle 回调中得到 code=5，原实现等待至超时。安装版自定义 RefreshAllIntentResponse 的 code=5 含义尚未验证；其他 SiriKit 接口的枚举不能作为该类的证据。0.2.6 将本次未识别结果单独显示并结束插件等待，不宣称要求前台或续签成功。仍需核对安装版响应定义、应用错误及真实签名有效期。


0.2.4 在设置页增加“SideStore 阶段诊断”，显示最近接收请求、调用确认、确认回调、调用刷新和刷新回调的阶段及返回码。每轮请求先清空上一轮阶段；超时保留最后阶段，配合“最近执行状态”判断停在哪一步。Darwin 通知状态可能合并快速连续事件，因此该显示不是完整事件历史。手动执行弹窗已移除过时的直连预检说明。

本次设备读取到 2026-11-28 11:29:24 的手动请求与稍后状态 5；这只证明已有请求记录及未确认结果，不证明 SideStore 已执行刷新或签名有效期已延长。0.2.4 本机构建仍停在 SDKROOT 缺失，尚未编译、安装或验证新增阶段显示。

安装版 SideStore 日志包含 `CellularRefreshManager` 的 `Wi-Fi is active, skipping turnOff shortcut` 分支。0.2.3 的 `Sources/SRACellular.m` 改 hook Network.framework 的 C 接口 `nw_path_uses_interface_type`；0.2.2 曾因 Swift `NWPath` 值类型方法 ABI 不匹配而令 SideStore 崩溃，故不再用 Swift wrapper hook。蜂窝路径仅在刷新策略中按 Wi‑Fi 分类；实际路由、socket、配对和签名校验不改动。新实现仍待云构建和设备运行时验证。

当前 0.2.3 已改用 Network.framework C 接口 hook；仍需云构建、加载和 iOS 16 运行时验证，并核对实际签名有效期。

1. 获得兼容编译环境，处理编译错误和警告并生成构建产物。
2. 安装并确认 SpringBoard、SideStore 中的构建加载标记。
3. 检查设置页、时间保存和星期多选，重开设置后值保持。
4. 用一分钟后的计划验证触发、无重复、关闭开关后停止。
5. 验证锁屏延后、解锁补执行、跨午夜和时区变化。
6. 手动执行并比较 SideStore 我的应用中的签名有效期；验证失败状态不误报完成。
