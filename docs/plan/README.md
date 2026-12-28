# lazykdbx 阶段计划

## 当前目标 · 纯 C 跨平台终端客户端

Windows、Linux、macOS 普通用户运行，单库两栏，左侧目录树，右侧条目。以 CMake 作为构建入口，CTest 运行终端测试。

- [ ] 打开与浏览。分离平台接口，验证中文同名、搜索、复制、15 秒清理、15 分钟空闲锁定和终端恢复。
  - Windows Terminal 实拍核对实时搜索结果、中文分组、公开字段载入编辑和附件名。Linux PTY 覆盖中文同名结果选择、Ctrl+E 载入与行内修改，Windows ConPTY 回归通过。
  - 在隔离的 WSL xterm 实看 66×18、104×28 和 112×30 下的两栏和浮窗，修正底栏间距、同名账号识别与确认键对比度。Linux PTY 新增缩小后忽略普通按键、恢复尺寸后继续操作的回归。Windows Terminal 实拍核对中文目录和历史浮窗，合成库含十个旧版，已验证第 10 版的九项差异及回滚到第 9 版后的来源标记。
  - Windows 和 WSL Linux 均已构建。两栏版在 ConPTY 验证历史浮窗开关，Linux PTY 验证选版恢复、搜索和批量移动。test/windows_console.c --tui 在 ConPTY 新建库、添加条目、锁定、拒绝错误密码、解锁及保存通过。Linux test/tui.py 通过，Windows KeePassXC 读出 Linux 改密后的两个中文同名条目。隔离 Xvfb 实测剪贴板所有权约 15.08 秒后释放，后来设置的所有者在锁定退出后保持。macOS、Windows 剪贴板及人工验收待核对。
- [ ] 编辑与保存。连续编辑、生成、撤销重做、锁定恢复、手动保存和另存。验证冲突拒绝、中断及独立回读。
  - Windows Terminal 实拍检查可执行菜单、五字段表单和紧凑历史。Windows ConPTY 从菜单编辑用户名和密码，KeePassXC 独立读回用户名。Linux tui_clock 验证表单跨锁定恢复、三字段仅产生一条历史、整体撤销、后续字段校验失败时不应用前面的修改。
  - Linux 伪终端已验未保存原库不变、撤销重做、改密、冲突拒绝与另存。Linux 的 test/tui_clock.c 在 899999/900000 毫秒验证空闲锁定、失败认证后恢复输入和撤销。替换前后模拟终止分别读到原库和新库。保存保留原密文备份，最终检查和替换之间仍有竞争窗口，Windows 中断未验。
- [ ] 完整管理。新建、分组、批量操作、历史、回收站、附件、自定义字段和改密。三平台验收。
  - Linux PTY 实测批量移动、改密、附件添加导出及删除撤销、历史恢复、回收站。Windows 上按 UUID 区分合成同名记录后，KeePassXC 验证自定义字段和 61440 字节附件。
  - 历史浮窗以单次解密读取历史快照。ConPTY 实测帮助、预览、回滚和保存。
  - [构建与测试](../terminal.md#从源码构建)使用 CMake 和 CTest。Windows 验证联网配置与 ConPTY，WSL Linux 验证离线配置、会话、PTY 和独立 X11 剪贴板。macOS 尚未验收。
