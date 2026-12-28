<h1 align="center">lazykdbx</h1>

<p align="center">
  用键盘管理 KeePass 密码库的双栏终端客户端。
</p>

<p align="center">
  <a href="https://github.com/Coh1e/lazykdbx/releases/tag/v0.1.0">下载 v0.1.0 预览版</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="docs/terminal.md#快捷键">快捷键</a> ·
  <a href="docs/terminal.md#从源码构建">从源码构建</a>
</p>

![Windows Terminal 中的 lazykdbx。左侧是分组和账号，右侧是选中条目的字段和附件](docs/images/directory.png)

在左栏选账号，在右栏看字段。按 <kbd>/</kbd> 搜索，按 <kbd>p</kbd> 复制密码，按 <kbd>H</kbd> 看这个账号改过什么。在主界面按 <kbd>?</kbd> 打开[操作菜单](docs/images/actions.png)，选中命令直接回车执行。

lazykdbx 用 C 编写，直接读写 KDBX 4.0 / 4.1 文件，无需挂载或管理员权限。布局和键盘操作受 [lazygit](https://github.com/jesseduffield/lazygit) 启发。本文截图均来自 Windows Terminal，使用合成数据。

## 快速开始

**预览版请先用测试库或独立副本。** 下载对应平台的压缩包，解压后在该目录打开终端。窗口至少需要 66 列、18 行。

| 平台 | 下载 | 打开已有库 |
| --- | --- | --- |
| Windows x64 | [ZIP](https://github.com/Coh1e/lazykdbx/releases/download/v0.1.0/lazykdbx-0.1.0-windows-x86_64.zip) | `.\lazykdbx.exe .\demo.kdbx` |
| Linux x86-64 | [tar.gz](https://github.com/Coh1e/lazykdbx/releases/download/v0.1.0/lazykdbx-0.1.0-linux-x86_64.tar.gz) | `./lazykdbx ./demo.kdbx` |

[SHA-256 校验值](https://github.com/Coh1e/lazykdbx/releases/download/v0.1.0/SHA256SUMS) · Linux 预编译版依赖 glibc 和 libX11，剪贴板需要 X11 或 XWayland。

第一次试用可以新建一个库。Windows 下运行 `.\lazykdbx.exe init demo.kdbx`，Linux 下运行 `./lazykdbx init demo.kdbx`。设置主密码后，按 <kbd>a</kbd> 创建条目，输入标题并回车，再按 <kbd>E</kbd> 填写账号信息。

**回车应用，Ctrl+S 写入文件。** 可用 <kbd>Ctrl</kbd>+<kbd>Z</kbd> 撤销，按 <kbd>q</kbd> 退出。

## 找到正确的账号

按 <kbd>/</kbd> 输入 `git`，搜索结果会同时显示用户名、分组和选中项的网址。用 ↑ ↓ 选择，回车确认。在左栏按 <kbd>Esc</kbd> 清除过滤，回到该条目在目录树中的位置。

同一服务有多个账号时，可以输入 `group:开发 git` 限定分组，或用 `user:work title:GitHub` 同时匹配用户名和标题。

<details>
<summary>查看实时搜索</summary>

![搜索 git，结果按标题、用户名和分组排列，下方预览选中账号的网址](docs/images/search.png)

</details>

## 一次改完多个字段

按 <kbd>E</kbd> 打开整条编辑，<kbd>Tab</kbd> 切换字段。星号标记已修改的项，未输入的密码和备注沿用原值。回车后，这组修改可以一次撤销。只改一个字段时，在右栏选中它，按 <kbd>e</kbd>。

<details>
<summary>查看整条编辑</summary>

![标题和用户名旁有修改标记，密码和备注保持遮罩](docs/images/edit.png)

</details>

## 看清变更，再决定是否恢复

按 <kbd>H</kbd> 打开历史。左侧选版本，右侧看字段和附件的增删。下图中，第 10 版修改了登录账号和网址，随后又恢复到第 9 版。最上方的 `HEAD  Restore #9` 记录了这次回滚。

![Windows Terminal 中的条目历史。第 10 版新增两项、修改五项、删除两项，密码只显示变更状态](docs/images/history.png)

用 <kbd>j</kbd> / <kbd>k</kbd> 选择版本，<kbd>d</kbd> 对比当前状态，<kbd>R</kbd> 预览恢复。确认后仍需手动保存。历史保留遵循密码库设置，无法保留回滚记录时会拒绝恢复。

## 锁定与保存

- 按 <kbd>L</kbd> 立即锁定，空闲 15 分钟也会自动锁定。未保存的修改和草稿加密留在会话内存中，进程结束后会丢失。
- 复制后约 15 秒尝试清理剪贴板。系统剪贴板历史或其他应用可能保留副本。
- 覆盖保存时会在原文件旁保留加密备份。避免多个程序同时写入同一库，遇到外部修改可按 <kbd>S</kbd> 另存。

[终端使用指南](docs/terminal.md) · [Windows 命令行参考](docs/windows-cli.md) · [验证记录](docs/experiments.md)
