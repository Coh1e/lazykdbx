# 验证与实验记录

[返回首页](../README.md) · [Windows 命令行参考](windows-cli.md)

以下命令均从仓库根目录运行。请只使用合成数据。

## Windows 原生验证

按下方步骤生成互操作库，再运行 `./test/index.ps1`、`./test/edit.ps1`、`./test/store.ps1`、`./test/layout.ps1`。先运行 `./test/reader.ps1` 准备加密组合样本。可选运行 `./test/tools.ps1` 准备便携工具。加 `-External` 使用 build/tools 下已校验的 KeePassXC 2.8.0 和 broot 1.63.0。测试覆盖独立回读、模拟进程中断与损坏检测，不等同于物理断电验证。

生成下述合成库后，可用 ./test/share.ps1 -AutoConsole 验证 Shell 快捷方式在隔离控制台的首次输入、关闭查看窗口后共享和手动锁定。运行 [`./test/share.ps1`](../test/share.ps1) 验证独立进程、并发读取、手动锁定、换库和在途输出失效。加 `-Realtime` 或 `-WatchRealtime` 分别实测 share 或 watch 的默认 15 分钟，加 `-Fzf` 验证 list、fzf、get 跨进程读取。共享测试需要本地命名管道权限，使用非提升的普通用户令牌。

先用 PowerShell 7 运行 [`./test/reader.ps1`](../test/reader.ps1)，由本机 KeePass 2 和 Windows PowerShell 生成合成库。再运行 [`./test/session.ps1`](../test/session.ps1) 测试短窗口和精确截止点。加 `-Realtime` 实测 session 的默认 15 分钟，`-Console` 验证 ConPTY 隐藏输入和 Ctrl+C 后恢复回显，`-Fzf` 用本机 fzf 筛选同名条目。附加工具仅供测试。

在生成合成样本、准备好 `./test/tools.ps1` 的便携工具并确保 fzf.exe 在 PATH 中后，运行 `./test/selectors.ps1`。该测试在 ConPTY 中给两个选择器发送取消、筛选与确认按键，在同一窗口依次读两条同名记录。用 `-Tools fzf` 或 `-Tools broot` 单测一种工具。

普通用户可用 PowerShell 7 和 MinGW-w64 GCC 运行 `./test/native.ps1`，只使用合成数据。加 `-SkipPipes` 跳过命名管道，加 `-Readers` 比较外部工具，加 `-Realtime` 将管道实验从 1.2 秒延长到实际 15 分钟。输出中的 COUNTEREXAMPLE 表示复现了该方案的限制。

[Windows 读取实验](plan/windows-access.md)包含一个 C 实现的进程内只读流。它能拒绝过期读取，无法让外部程序通过普通文件路径访问条目。请勿用真实密码测试。

用普通用户的 PowerShell 和 MinGW-w64 GCC 运行 `./test/windows.ps1`。首次构建下载并校验 Microsoft 头文件。探针只调用系统自带组件，在 build 下新建一次性同步根，用 4096 字节合成数据比较两种策略，再断开连接、注销并清理目录。无需 WSL。遇到管理员令牌会退出。

默认测试把应用时钟推进到固定 15 分钟的边界。加 `-Realtime` 只测开启流式选项的情况，实际等待 15 分钟。加 `-Concurrent` 或 `-PeerProcess` 分别测试同进程双线程和两个独立进程，提供端只批准首次待读取的取数回调。返回码 1 表示观察到落盘、过期后仍可读或第二个等待读取也收到了内容，2 及以上表示实验未完成。0 仅说明没有在本次观察中触发这些反例。

在本机，打开和关闭 [STREAMING_ALLOWED](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfregistersyncroot) 都出现落盘。持有句柄时释放失败，应用锁定后新旧句柄仍能读出样本。禁止将该探针用于真实密码。

## 合成库互操作

在安装 KeePass 2、Node 与 pnpm 的 Windows 环境中，使用 Windows PowerShell 运行以下命令。

```powershell
pnpm install --frozen-lockfile --ignore-scripts
./test/roundtrip.ps1
node test/placeholder.cjs
```

每次往返测试在 build 下创建独立的合成样本，测试口令公开。请勿放入真实数据。占位文件测试只比较普通文件读取和显式调用，未安装驱动。

## Linux 文件读取实验

在具备 GCC、Python 3、FUSE 3 开发文件、fusermount3 和可用 /dev/fuse 的 Linux 下，从仓库根目录运行 `bash test/fuse.sh`。测试先验证默认 15 分钟和自定义时长，再在临时目录挂载两个只读合成条目。脚本通过管道模拟批准与取消，使用两秒窗口，结束后卸载。测试不接受密码或外部文件。

目录枚举、查询属性和打开句柄都不触发提示。第一次内容读取等待决定，同库其他并发请求立即失败。解锁后重新读取可用，读取不续期。调用方可能重试，取消一次请求不保证整个命令退出。

WSL 的一次旧句柄测试中，cat 经 splice 读出了缓存数据。探针在到期时主动通知内核使缓存失效。这仅验证了测试覆盖的时序。不能保证定时任务被延迟时没有读取窗口，也无法收回应用已经取得的字节。

[阶段计划与验证范围](plan/README.md)

## 浏览器客户端实验

先运行 `./build.ps1` 和 `./test/reader.ps1` 准备依赖与合成样本。另需 Emscripten 和 Node，当前测试使用 emcc 7.0.5 和 Node 24。首次 WASM 构建核对 BearSSL 0.6 源码包 SHA-256，在 build 内生成工具链缓存。Windows EXE 仍使用系统加密接口。分发前还需核对并附带第三方许可。

```powershell
./build-wasm.ps1
node test/wasm.mjs
node test/web-worker.mjs
node test/save.mjs
node test/web-session.mjs
./test/create.ps1 -External
node test/serve.mjs
```

最后一条命令打印随机本机地址，只提供前端资源。用 Ctrl+C 关闭。测试中的 -External 需要先用 `./test/tools.ps1` 准备 KeePassXC。新建库最初只存在内存中，锁定前请下载。分组和条目支持新建、改名、移动和移入回收站。条目支持增删自定义字段。进入“历史记录”后可在版本行指定字段名，选择“复制旧值”将其写入系统剪贴板，锁定不会清空剪贴板。每次修改单独认证，生成新库后可选择“继续编辑”在内存里接着修改，固定期限不变。锁定前请用“保存当前版本”下载或写回。下载请求本身不能证明文件已经保存。

普通文件选择只提供下载副本。支持文件句柄时也可以选择可写回的文件，写回时再申请权限。写入暂存流前和关闭前分别比对原始密文，关闭后重新读取实际文件并逐字节校验候选密文。发生冲突、权限被拒、写入失败或回读无法验证时，本次会话只能下载副本，继续编辑后仍保持这一限制。请先下载候选库，核对后再重新打开目标文件。不会自动合并。已进入关闭阶段的写入可能在锁定后完成。最后一次比对到关闭之间仍有外部程序竞争窗口。[可写文件流](https://developer.mozilla.org/en-US/docs/Web/API/FileSystemFileHandle/createWritable)的独占模式不能代替跨进程原子比较和替换。

设计交互为 `/` 搜索标题、用户名或 URL，空查询显示当前分组，搜索跳过回收站和禁搜组。搜索结果显示所在分组路径，列表中显示名称和用户名都相同的行另显示完整 UUID。读取历史或等待复制结果时可按 Esc 或点返回，保留原搜索词，迟到的读取结果会被丢弃。已交给系统剪贴板的内容无法撤回。详情中按 `u` 或 `p` 复制用户名或密码，Esc 返回，L 锁定。输入框内不触发复制和锁定快捷键。浏览器剪贴板权限、实际下载和键盘焦点仍需实测。

Worker 只为一次解锁保留派生密钥，读取时核对库内容摘要。打开或新建时可设置固定解锁时长，默认 900 秒。为适应计时器范围，允许 1 至 2147483 整秒。读取和编辑均不续期，系统时间或单调时钟任一到期即拒绝读取。锁定时会清零仍在等待文件读取的主密码编码数组。已提交给浏览器的文件关闭操作可能完成，锁定后请核对原文件。浏览器无法保证锁页或准点调度，界面、剪贴板、浏览器缓存与已交出的字节也不能保证擦除。只用合成库测试。
