# 终端客户端使用指南

[返回首页](../README.md) · [操作菜单实拍](images/actions.png)

终端至少需要 66 列、18 行。窗口过小时会暂停普通按键操作，放大即可继续。

两栏 TUI 直接打开标准 KDBX 4.0/4.1，无需管理员权限或挂载。Windows 和 WSL Linux 已用合成库验证部分流程，macOS 尚未编译验收。请先用测试库或独立副本。

## 从源码构建

需要 CMake 3.20+ 和 C11 编译器。Windows 使用 MinGW-w64 GCC 和 Ninja，Linux 使用 GCC 或 Clang，macOS 可用 Apple Clang。已在 Windows 和 WSL Linux 上用合成库测试，macOS 尚未验收。

在仓库根目录配置构建目录，按平台选择一条命令。

Windows

```console
cmake -S . -B build -G Ninja -DCMAKE_C_COMPILER=gcc -DCMAKE_BUILD_TYPE=Release
```

Linux / macOS

```console
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
```

然后编译并运行 CTest。

```console
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

生成的程序是 Windows 下的 `build/lazykdbx.exe` 或 Linux、macOS 下的 `build/lazykdbx`。用 `lazykdbx init demo.kdbx` 新建库，`lazykdbx demo.kdbx` 打开库。只构建客户端可在配置时加 `-DBUILD_TESTING=OFF`。安装到指定目录可运行 `cmake --install build --prefix <目录>`。

### 依赖和测试

- CMake 首次配置时下载并核对 [固定版本及 SHA-256](../cmake/Dependencies.cmake)。默认缓存是构建目录下的 `downloads`。离线构建时将对应平台的缓存复制到本地，配置时加 `-DLAZYKDBX_CACHE=<缓存目录>`。Windows 上遇到 CMake 证书库兼容问题时会尝试系统 curl。
- Windows 用 ConPTY 驱动真实终端程序。Linux 和 macOS 的 C 测试覆盖空闲锁定、草稿恢复、历史、撤销和中断保存。找到 Python 3 时，CTest 还会运行伪终端交互测试。
- Linux 需要 X11 开发库才能编入剪贴板支持，运行时需要 X11 或 XWayland。找到 Python 3、X11、xvfb-run 和 xauth 时，会在独立的虚拟显示器中测试剪贴板清理。

## 快捷键

| 按键 | 行为 |
| --- | --- |
| 1、2 | 左侧目录树、右侧条目字段 |
| h/l、j/k、方向键 | 切换左右栏、上下选择。Enter 展开或折叠分组，选中条目后 Enter 进入右栏 |
| /、Enter、Esc | 实时搜索，确认，返回或清除搜索。↑↓ 或 Ctrl+P/N 选择结果，Ctrl+U 清空。空查询按 Enter 定位到树中 |
| =、-、c | 目录展开全部、折叠全部、清除所有标记 |
| u、p、y、v | 复制用户名、密码、当前字段，显示当前字段约 5 秒。终端可能保留显示内容 |
| a、A、r | 在当前组添加条目、添加分组、改名 |
| Space、m、d | 标记多个条目，移动到选定组，移到回收站。移回可还原。选中分组时直接操作该组 |
| E | 一次编辑标题、用户名、密码、URL、备注。Tab 或上下键切换，Ctrl+E 载入公开值，Ctrl+R 重置当前项。Enter 整体应用，Esc 放弃草稿，Ctrl+S 另行保存 |
| e、g、f、D | 整体替换字段、生成 24 位密码、添加自定义字段、删除选中的自定义字段或附件。标题、用户名、URL 可按 Ctrl+E 载入原值，左右键移动，Ctrl+U 清空。其他字段从空值开始并遮盖 |
| b、x | 从指定路径添加非空附件，选中附件后导出为新的明文文件 |
| H、K、L | 打开历史浮窗、更换主密码、立即锁定。浮窗中 j/k 选版本，d 对比当前版本，J/K 滚动差异，R 后按 Enter 确认恢复，Esc 关闭 |
| Ctrl+Z、Ctrl+Y | 撤销和重做，最多回退 8 次。改密会清空此前的撤销记录 |
| Ctrl+S、S、q | 保存、另存并切换到新库、退出。有修改时选 s 保存退出，y 放弃，n 取消 |

按 ? 打开操作菜单，h/l 或 1–3 切页，方向键选择，Enter 执行。灰色操作在当前上下文不可用。

整条编辑仅替换有修改的已有字段。密码和备注不预填，保持未输入即可沿用原值。一次应用可整体撤销，历史保留遵循库设置。

搜索默认匹配标题、用户名或 URL，空格分隔的词需全部命中。双引号保留连续短语，可用 `title:`、`user:`、`url:`、`group:` 限定字段，分组包括祖先组。例如 `group:开发 title:"Docker Hub"`。回收站与禁搜条目不列入结果。

## 查看变更与恢复

按 `H` 查看选中条目的版本。左侧从当前状态 HEAD 往前排列，右侧展示选中版本相对前一版的字段变化。时间为 UTC。最早保留的快照没有更早的对照。标题、用户名和 URL 仅在未标记保护时显示旧值和新值，其他字段只显示变更状态。附件按名称和库内引用比较，不检查文件内容是否相同。

- `j/k` 选择版本，`J/K` 滚动差异，`d` 在相邻版本差异和从当前状态恢复到所选版本的差异间切换。
- `R` 预览恢复。选中 HEAD 时默认预览上一版。`Enter` 确认，`Esc` 取消。确认后可用 Ctrl+Z 撤销，Ctrl+S 才写入文件。
- TUI 在回滚前快照的 KDBX CustomData 内保存 `lazykdbx.RestoredVersion.v1`，标注当时的目标序号。历史裁剪后序号可能变化。历史关闭或无法保留回滚记录时拒绝恢复。旧版和外部工具未标记的操作只展示差异。历史遵循库的保留策略，不是永久审计日志。

## 锁定、保存与限制

连续空闲 15 分钟锁定。未保存的版本以 KDBX 密文保留在内存，正在输入的文字加密保留。重新解锁后恢复，进程终止会丢失。改密确认后当前会话立即使用新口令，保存前原库仍用旧口令。剪贴板 15 秒后或锁定、退出时尝试清理，无法清除其他程序保留的副本或系统历史。

保存时核对原文件摘要、刷新候选密文、替换并回读。每次覆盖在同级保留一份带随机后缀的 `.lk-*.bak` 加密备份，旧口令仍可能打开旧备份。原库有变化时请另存。最后检查与替换之间仍有竞争窗口，避免并发写入。批量操作按条执行，出错可能只完成一部分，保存前复核。删除附件仅移除当前引用，历史或库内数据块仍可能保留内容。

目录上限 8192 个对象和 32768 个字段（含附件），单行输入上限 16384 字节。POSIX 版对大块内存只尽力锁页，不能保证不被换出。长内容可能截断显示。测试及未验项见 [阶段计划](plan/README.md)。
