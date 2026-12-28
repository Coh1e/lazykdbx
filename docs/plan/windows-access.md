# Windows 普通用户读取实验

目标是让外部程序直接读路径，同时避免提供端持久化明文，并在固定窗口结束后拒绝新的数据交付。外部程序已取得的字节无法撤回。测试仅用合成标记，未向任何工具传递真实条目。

## 本机证据

| 方式 | 观察 | 对验收的影响 |
| --- | --- | --- |
| [CfAPI](../../test/cloud_files.c) | 两种策略都在持有句柄时报告 4096 字节磁盘数据。模拟过期后，新旧句柄都绕过回调读取成功 | 无法依赖提供端的时钟拦截缓存命中 |
| [CfAPI 无缓冲对照](../../test/windows.ps1) | 使用 `-Direct`，新旧读取句柄均带 FILE_FLAG_NO_BUFFERING，VirtualAlloc 分配对齐缓冲区。两种策略首次读取均触发一次回调，随后 OnDiskDataSize 为 4096，持有句柄时清除返回 0x80070187。模拟到期后两次读取均成功且各有 0 次回调。关闭后清除成功，再读错误 395 | 无缓冲无法阻止占位文件保留数据。此处记录系统报告的磁盘数据量，不推断物理介质状态 |
| [CfAPI 映射对照](../../test/windows.ps1) | 分别加 `-Mapped`、`-LiveView`，在关闭文件时仅保留映射对象或已建立但未读的视图。两种策略下均可清除缓存，到期后首次访问视图失败，错误 299，新开读取返回 395 | 模拟推进时钟。开启流式策略时一次即时查询为 0，复测时即时和 500 毫秒后均为 4096。不能用单次 0 判定不落盘。[微软对流式策略的说明](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/ne-cfapi-cf_hydration_policy_modifier)仅允许系统省略存盘 |
| [到期收紧文件 ACL](../../test/windows_acl.c) | 普通用户在 NTFS 上设置拒绝读取后，新开返回 5，尚未读过的旧句柄仍首次读出 A。沙箱内新开也成功，原因未确定 | 仅拒绝新开无法撤销旧句柄。测试只在新建的自动清理文件上操作 |
| [临时文件](../../test/windows_temporary.c) | TEMPORARY 和 DELETE_ON_CLOSE 同用。分配量 4096 字节，活动映射使截断失败，错误 1224。关闭所有者后旧句柄和视图仍可读 | 分配量不能证明物理写入，撤销测试已失败 |
| [移除后重建占位文件](../../test/windows_unlink.c) | POSIX 删除后立刻在原路径创建新文件。新打开的路径读到 B，旧句柄仍读到 A。ReOpenFile 对旧对象返回拒绝访问 | [移除目录项](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_file_disposition_information_ex)不能撤销旧句柄。此实验只验证访问行为 |
| [共享映射](../../test/windows_channels.c) | 关闭映射对象句柄后，已有视图可读旧值和复用时写入的新值 | 不向外部读者共享解密页，重新解锁也不复用旧映射 |
| [独占字节范围锁](../../test/windows_temporary.c) | 锁定 4096 字节后，已有和新开句柄的 ReadFile 均返回 ERROR_LOCK_VIOLATION。旧视图仍可读，锁定后还能创建新映射并读满样本 | [LockFileEx](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-lockfileex) 无法覆盖映射读取，也没有解决存储问题 |
| [命名管道](../../test/windows_channels.c) | 关闭服务端句柄后，客户端仍能读出排队字节。到期擦除源页后，延迟断开的管道仍可读 | [主动断开](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-disconnectnamedpipe)能丢弃未读数据，执行延迟仍留下窗口 |
| [进程内 IStream](../../src/win32/locked_stream.c) | 每次复制前后检查固定期限，跨界时清空本次输出。原流、克隆流和新开流都拒绝过期访问 | 适用于应用控制的读者。没有普通文件路径 |
| [机会锁](../../test/windows_oplock.c) | 一级锁在另一个线程只打开、尚未读取时就触发中断。降为二级锁后，已有句柄两次 ReadFile 均未触发通知 | [机会锁](https://learn.microsoft.com/en-us/windows/win32/fileio/opportunistic-locks)无法区分打开探测和读取，也无法在每次读取前检查剩余时间 |
| [目录内链接到命名管道](../../test/windows_channels.c) | 在普通用户令牌下，指定 ALLOW_UNPRIVILEGED_CREATE 仍返回 1314。没有修改系统设置 | [微软文档](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createsymboliclinkw)说明该选项依赖开发者模式。本机未进入链接读取阶段，即使创建成功也仍有管道排队问题 |

[ProjFS 官方说明](https://learn.microsoft.com/en-us/windows/win32/projfs/provider-overview)描述了本地缓存文件内容的机制。基于此先排除，未在本机启用。

[Bind Link](https://learn.microsoft.com/en-us/windows/win32/api/bindlink/nf-bindlink-createbindlink) 要求管理员权限，未创建。本机 WebClient 初始停止，显式网络连接后自动运行。[微软已弃用该服务](https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features)。普通路径、缓存和撤销实测见下。

## 本地映射清零与同名文件轮换

运行 ./test/native.ps1 -SkipPipes 中的 [windows_zero.c](../../test/windows_zero.c)。本机普通用户在项目 build 目录创建独立 4096 字节文件，仅使用公开标记。每种方法分别组合读端是否持有共享区间锁，以及原只读视图是否在清零前访问。清零尝试结束后释放区间锁，再从旧句柄、新句柄、原视图及旧 section 新建的视图取样。

- 普通覆盖与 [FSCTL_SET_ZERO_DATA](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_set_zero_data) 在无锁时都成功，持共享读锁时都返回 33，四个读取点仍保留原标记。
- 提供端先写零，再在 VirtualLock 的文件映射上填入标记。通过同一映射清零后四个读取点均返回零。复用该文件写入新标记，旧句柄和原视图四组均能获取新标记。
- 另四组在清零后解除提供端映射，使用 FileDispositionInfoEx 的 POSIX 删除语义移除文件名，关闭提供端文件句柄并原名新建。新句柄能看到第二代标记，轮换前持有的两个句柄、原只读视图、从旧 section 再新建的视图都仍为零。此处客户端允许共享读、写、删除，未覆盖其他共享模式。
- 轮换组清零前，另一个 FILE_FLAG_NO_BUFFERING 句柄四次均能读满锁页映射内的公开标记。未测量介质物理写入。文件映射仍有文件作为后备，且依赖提供端准时执行清零，不能当作不落盘或崩溃后可靠撤销的保证。未接入真实库。探针退出 0 表示观测与清理完成。

### 提供端退出与关闭顺序

[windows_owner_exit.c](../../test/windows_owner_exit.c) 由同一脚本运行。子进程锁定 4096 字节临时文件映射、填公开标记，等父进程打开后直接 ExitProcess(86)，跳过应用清零。使用 DELETE_ON_CLOSE。提供端存活时共享读、共享读写、共享读删除均失败 32，允许共享读写删除才成功。退出后重开失败 5，旧句柄、已触碰及未触碰的视图、从原映射对象新建的视图仍返回完整标记。

两种读端关闭顺序各重复五次，均保留映射对象。先解除全部视图再关文件句柄，重新映射得到全零。先关闭文件句柄，现有视图仍有标记，解除全部视图再重新映射也仍有完整标记。最后关闭映射对象后路径消失。提供端无法规定外部读端的关闭顺序。此测试只测跳过清理的退出，不模拟掉电。

## WebDAV 回环对照

[普通用户 C 探针](../../test/webdav.c) 用 `gcc -std=c11 -O2 -Wall -Wextra -Werror -static test/webdav.c -o build/webdav.exe -lws2_32 -ladvapi32 -lmpr` 编译。仅监听 IPv4 回环随机端口，固定公开标记，不请求认证。直接 HTTP GET 对照成功，[DavGetHTTPFromUNCPath](https://learn.microsoft.com/en-us/windows/win32/api/davclnt/nf-davclnt-davgethttpfromuncpath) 成功转换为对应 HTTP 地址。沙箱内 CreateFileW 返回 65，沙箱外普通用户返回 53，均无重定向器请求。仅直接打开时 WebClient 前后均为 Stopped。未更改服务配置或手动启动。此证据仅排除本机当前状态下直接打开 UNC 文件触发按需服务，不涉及 Explorer 导航、显式网络位置、已运行服务或缓存行为。退出码 2 表示未完成读取，1 表示缓存命中，0 仅表示到期后没有匹配的公开标记。

显式连接改变了结果。加 `--connect` 通过 [WNetAddConnection2W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection2w) 指定 Web Client Network、临时连接和空密码，不分配盘符。普通用户连接成功，WebClient 从 Stopped 自动变为 Running。系统在 ReadFile 前已 GET 全部 12 字节，尽管响应带 no-store、no-cache 和 must-revalidate。模拟过期后新旧句柄均读满且无新增 GET。

加 `--invalidate` 复测，在应用尚未调用 ReadFile 时先模拟过期。[DavInvalidateCache](https://learn.microsoft.com/en-us/windows/win32/api/davclnt/nf-davclnt-davinvalidatecache) 返回 2401，原句柄首次读取与新句柄均得到完整标记，服务端无回调。关闭全部句柄后清缓存返回 0，再打开触发被拒绝的 GET 并返回 1920。两次断开连接均返回 0，未改服务配置或强停系统按需启动的服务。实验证明该 WebClient 路径不满足可靠到期拒读，没有测量物理介质写入。

用 `--direct` 在普通用户下重复两次。FindFirstFileW / FindNextFileW 能枚举 public.txt，GET 为零。带 FILE_FLAG_NO_BUFFERING 打开后、首次 ReadFile 前已发生一次 GET。VirtualAlloc 对齐缓冲区请求 4096 字节，初读、过期后原句柄重读、新句柄读取均返回全部 12 字节，未新增 GET。两次断开均返回 0。普通 `--connect` 对照也命中缓存。此结果支持名称浏览，但不能用无缓冲标志保证内容经服务端逐次授权。没有测量物理写入或 Explorer 预览行为。

### 网络文件夹只提供公开引用

按本节命令编译 webdav.exe，准备 test/roundtrip.ps1 的合成库和 test/tools.ps1 的 broot，确保 PATH 有 fzf。在普通用户 PowerShell 7 运行 `./test/index.ps1 -WebDav`。探针 `--ref` 只接收 32 位小写十六进制 ID，回环地址仅提供 control.lkref，内容为 37 字节 LK1 引用。每个同名条目使用独立的随机端口及目录。两轮各验证两个条目，fzf 和 broot 选出的 UNC 路径都通过原有文件名与引用检查，open 从本地合成 KDBX 取出的 UserName 与本地索引一致。每个目录观察到一次 GET，临时连接均断开成功。

实测本机沙箱外 fzf 返回末尾 NUL，直接传给原生程序会截断后续参数。测试仅移除一个末尾 NUL，再以 Ordinal 比较完整预期路径。README 中 fzf 示例仅传捕获的 UUID，不传整行。

短窗口对照中，share 约 4103 ms 后退出。现有 -WebDav 测试改用 watch，持有公开引用句柄不触发提示。首次 open 等待认证，期间第二个 open 返回 6 且无输出。认证后首请求成功，两个独立进程也可读取。约 2.2 秒时的读取未续期，4003 ms 时报告 Locked 并恢复 Waiting。再次 open 需要重新认证，此时 lock 中止等待且无字段输出。另一条目用 30 秒窗口，2295 ms 时完成主动锁定。两种情况下，锁前打开的句柄和锁后新读都仅得到原 37 字节公开引用。停止 watch 后无输入 open 返回 6 且无输出。

同一路径更换引用时，探针同步改变 ETag 和修改时间，用独立 HTTP GET 确认返回另一个同名条目的 UUID。无论是否持有旧句柄，普通 open 都返回原条目的用户名，关闭句柄后仍旧。传入独立取得的新 ID 执行 open --expect，两组均退出 1 且无字段输出。释放读端并对该测试路径执行 DavInvalidateCache 后均返回 0，下一次 GET 取得新引用，指定新 ID 读取正确。此清理只用于实验。未来发布索引时避免将同一路径重新分配给不同 UUID，保留带 UUID 的文件名。尚未验证资源管理器双击。不能将字段内容放进 WebDAV 响应。

### 引用复核期间 WebClient 挂起

先执行 `cmake --build build/cli --target lazykdbx share_pause` 并重新编译本节 webdav.exe。index.ps1 -WebDav 通过 share_pause 在客户端已解密合成用户名、尚未写出时暂停。探针只失效本次测试引用的缓存，下一次 GET 延迟 4500 ms。测试确认 GET 在两秒窗口内开始，宿主按时锁定，客户端返回 7 且标准输出为空。

仅将复核移至写线程并调用 CancelSynchronousIo，客户端仍在 4553 ms 才退出。现在取消线程以原子操作取得空闲缓冲区并清零，阻止写线程再次取得它。控制台转换完成后立即清零 UTF-8 原件。测试构建在清零后报告信号。两轮从 Sharing 起计，锁定、观察到清零、客户端退出分别为 2015/2016/4615 ms 和 1996/2009/4565 ms。测试只覆盖这次空闲缓冲区，不保证挂起的系统写入可及时取消，不能撤回已交付的字节。

### 强制断开 WebDAV 临时连接

跨进程对照用 `build/webdav.exe --child-file` 和 `build/webdav.exe --child-section`。每种模式各两轮，普通用户，四个独立回环端口。每次启动三个不同的子进程，CreateProcessW 禁止继承句柄，每个子进程按 UNC 路径重新打开。以父进程的 server GETs 统计为准。

1. 过期前对照进程成功读取公开标记并退出。父进程只留普通文件句柄，或只留从未建立视图的 section 并关闭原句柄。
2. 服务端拒绝文件元数据和内容，强制断开返回 0，缓存失效返回 2401。此后新启动的进程四次均读到 12 字节完整标记，无新 GET。
3. 父进程释放最后的句柄后失效返回 0。第三个进程每次触发四次被拒 GET，打开失败 1920。

所以仅限制原读取进程或停止服务端放行不足以阻断其他应用的新打开。实验未检查物理落盘，不能外推到 SMB。

同一探针在随机回环端口创建独立临时连接，只对这次成功连接的路径调用 [WNetCancelConnection2W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetcancelconnection2w) 并设置 fForce=TRUE。六例均返回 0。过期后禁止 GET，并尝试 DavInvalidateCache。以下为本机普通用户、12 字节公开标记的观测。

| 参数 | 断开后行为 |
| --- | --- |
| --disconnect | 旧句柄首次读取错误 59，新句柄读满，无 GET |
| --disconnect-deny | 文件元数据返回 403，仍有新句柄读满，无 GET |
| --disconnect-gone | 文件元数据返回 404，仍有新句柄读满，无 GET |
| --disconnect-section | 只留未映射的 section，首次映射后复制失败，错误 299 |
| --disconnect-warm-section | 先用 ReadFile 预读，保留未映射 section，复制仍失败，错误 299 |
| --disconnect-view | 保留已触页的映射，断开后从同一 section 新建映射与旧映射均读满，无 GET |

复制失败两例退出码 2，仅记录此次未取到内容。保留旧视图时新视图也可取值，足以排除依靠强制断开和服务端拒绝请求保证到期锁定。未测物理写盘，不外推到其他网络重定向器。

## 资源管理器虚拟文件

[跨进程流探针](../../test/windows_proxy.c) 由同一个 EXE 启动子进程，通过继承的匿名管道只传递 COM 封送包。父进程 MTA 提供 4096 字节锁页合成流，子进程 STA 使用系统 IStream 代理克隆流。原流先读出 1 字节，2 秒固定窗口结束后原流下一个字节和未读克隆的首字节都返回 STG_E_ACCESSDENIED。运行 `./test/native.ps1 -SkipPipes` 可复测，SkipPipes 只跳过独立的命名管道实验。

[Shell 文件内容格式](https://learn.microsoft.com/en-us/windows/win32/shell/clipboard)允许使用 TYMED_ISTREAM。[虚拟文件对象](../../test/virtual_file.h)实测跨进程 IDataObject 格式枚举和 FileGroupDescriptorW 名称读取。内容仅接受有效索引的 FileContents 流，拒绝 HGLOBAL 内容和错误索引。GetData、克隆、Stat、零长度读、Seek 和 EOF 探测后等 2.1 秒，首次有效 Read 仍成功，2.2 秒后仍可列名，重新取流被拒绝。[延迟填充](../../src/win32/locked_stream.c) 在首个有效读时才分配锁页，填充成功后开始固定计时。[并发测试](../../test/windows_stream.c) 验证等待填充时其他读立即拒绝，手动锁定取消未完成授权，成功后新读共享同一 900 秒截止时间。合成流长度公开。当前验证范围包括数据对象、私有 Shell 父目录与流代理，没有注册资源管理器入口或触发 Shell 复制。COM 传输缓冲、接收程序缓存和临时文件尚未验证，不能认定全链路明文不落盘。[传统 Shell 扩展处理程序](https://learn.microsoft.com/en-us/windows/win32/shell/int-shell-exts)需要进程内 DLL，与单 EXE 约束冲突。这一限制不能直接外推到所有虚拟文件入口。

[真实库流测试](../../test/vault-proxy.ps1) 使用 reader.ps1 的 KeePass 合成库和单独编译的 vault_proxy.exe。首次有效 Read 调用 CLI 的 read_snapshot，使用标准输入认证，按 UUID 分别查询 Password 和 Custom。AES-KDF、Argon2d、Argon2id 三组均通过。错误口令时原流、克隆与另一条记录合计仅一次认证。成功后分两段核对 UTF-8 字段，900 毫秒后按另一个 UUID 读取同名条目，复用同一会话密钥，随后等 1300 毫秒，两条记录、克隆与新取流均拒绝。[时钟测试](../../test/windows_deadline.c) 覆盖绝对截止时间不可延长、填充期间过期和取消。生产 EXE 未包含测试口令或虚拟文件入口。

探针在描述符中省略 FD_FILESIZE，首次有效读取前 Stat 和相对末尾定位返回 STG_E_INVALIDFUNCTION。取值后按实际大小分配锁页，原流和克隆共享真实长度，受 64 MiB 上限和锁页资源限制。第二条请求 160 字节只返回实际 137 字节及 S_FALSE。原生测试另覆盖空字段、缺失返回值、跨页及超限拒绝。单个数据对象提供两条记录。各流持有锁页字段，截止时间受同一密钥窗口约束。尚未验证 Explorer 实际浏览和未知大小流的兼容性。勿用于个人库。

[源文件替换测试](../../test/vault-proxy.ps1) 使用 30 秒窗口，两个条目均已读出后由外部进程原子换入字节相同的副本。三种 KDF 均在密钥仍有效时检测到版本变化，原流、克隆、另一条目及读失败后重新取流均拒绝。探针每次实际交付前打开源文件并检查文件标识、变更时间和摘要，复制期间持有只共享读的句柄。源文件校验失败时锁定共享密钥，其他流在下次读取时拒绝并清除本地缓存，未读缓存仍由各自定时器回收。每段都重新读取完整加密库，未测试大库性能。检查范围止于提供端复制，尚未覆盖 COM 返回后的客户端缓存。[模拟时钟](../../test/windows_deadline.c) 验证释放源句柄时跨过截止点会清零输出并返回拒绝。

[私有父目录](../../test/private_folder.h) 对照。普通 EXE 的 IDataObject 可以通过 [SHCreateShellItemArrayFromDataObject](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-shcreateshellitemarrayfromdataobject) 得到一个条目，只有文件描述符和内容的虚拟组则在此接口及 SHGetItemFromDataObject 均返回 0x80040064。提供 IShellFolder 但不提供父 PIDL 时 [SHCreateItemWithParent](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-shcreateitemwithparent) 返回 0x80004002。测试进程借用 EXE 所在目录的 PIDL 作为父标识并显式传入私有 IShellFolder 后，两项均可通过系统 IShellItem 读显示名并以 BHID_Stream 取得 IStream。三种 KDF 的错密、到期和同内容替换用例均从这些流读取并通过。子标识只在持有此父对象的测试进程内解释，未发布给系统。私有父目录已实现 EnumObjects、IEnumIDList 和 ParseDisplayName。三种 KDF 下均在首次读取前及错密、到期、同内容换库后验证批量枚举、游标克隆、显示名到相对标识往返和缺失文件拒绝。真实库探针的 [collect_public_tree](../../src/win32/index.c) 与 refs 共用目录扫描器，另包含分组路径。先用 index 生成公开名称树，锁定时扫描相对路径及引用 UUID，保留相对路径并将 .lkref 换为 .txt，通过跨进程 FileGroupDescriptorW 提供。测试核对同名中文标题和 UUID 后缀，按引用中的 UUID 查询字段。宿主只扫描一次，客户端从同一数据对象接收公开描述符，显示与解析均用本地快照。三种 KDF 的替换用例在宿主完成扫描后、客户端启动前移走测试名称树，仍能按原顺序显示并读取正确字段。目录变更不自动刷新。目录快照含空分组。探针限两个文件、最多 128 个目录，每条相对路径少于 MAX_PATH 个 UTF-16 单元。系统条目使用枚举结果创建。此处没有可从桌面独立解析的绝对路径，未验证 Explorer 独立可用。

[进程外激活](../../test/activation.c) 用 `gcc -std=c11 -O2 -Wall -Wextra -Werror -Wno-unused-function -static -municode src/win32/locked_stream.c test/activation.c -lole32 -luuid -lshell32 -ladvapi32 -loleaut32 -o build/activation.exe`。普通用户宿主以随机 CLSID 调用 CoRegisterClassObject，独立 STA 客户端通过 CLSCTX_LOCAL_SERVER 获得 IShellFolder，枚举并读取合成文件名。沙箱内对照为 0x80070005，沙箱外通过。SHParseDisplayName 解析 ::{CLSID} 返回 0x80070057，SHCoCreateInstance 返回 0x80040154。

在测试命令环境设置 LK_ISOLATED_CLASSES=1 后，用 [RegOverridePredefKey](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regoverridepredefkey) 仅替换子进程的 HKCR 视图，易失临时键提供 ShellFolder 和 LocalServer32。上述三项结果相同。两次类工厂调用，临时键清理和类工厂撤销成功。此视图缺少系统其他注册信息，也可能受进程缓存影响，不能据此推断正式注册的行为。没有注册真实桌面入口。

进程外类工厂现共享单一公开测试对象。普通用户 STA 进程直接 BindToStorage 取得流并克隆，释放首个目录后仍能读取。900 毫秒后再次独立激活同一类并读出公开标记。再过 1300 毫秒，首次流、未读克隆、第二个流和再次绑定均返回 STG_E_ACCESSDENIED。默认模式共 3 次工厂调用并成功撤销。不涉及真实密码库。

[命名空间扩展文档](https://learn.microsoft.com/en-us/windows/win32/shell/nse-implement)明确要求传统目录扩展采用进程内 DLL。单独的进程外对象不能直接替代此入口。[默认 Shell 视图](https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shcreateshellfolderview)另需 IShellFolder2、IPersistFolder 和 IPersistFolder2。已用 C 实现三者的目录标识和名称列相关方法，搜索接口仍返回 E_NOTIMPL。独立 STA 进程查询三者均成功。未初始化位置时 SHCreateShellFolderView 返回 0x80070002。借用测试 EXE 所在目录 PIDL 调用 Initialize 后，类标识、GetCurFolder 往返和 GetDetailsEx 名称列通过，系统成功创建默认 IShellView。仅验证合成目录视图对象，未创建窗口，借用位置不能让 Explorer 独立重新绑定。

[隐藏窗口对照](../../test/hidden_view.h) 设置 LK_VIEW_TEST=1 后执行 activation.exe。首次借用构建目录 PIDL 得到 26 项，合成对象仅提供 1 项。探针现改为新建空目录，退出删除。CreateViewWindow 成功，IFolderView 查询到的类标识与提供端相同，等待 5 秒仍为 0 项。通过该视图取回 IShellFolder 可直接枚举合成项，但 [SFVM_ADDOBJECT](https://learn.microsoft.com/en-us/windows/win32/shell/sfvm-addobject) 返回 0 后继续处理消息 1.5 秒仍为 0 项，旧的消息调用没有添加条目。改用 [IShellFolderView::AddObject](https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-ishellfolderview-addobject) 直接传入提供端枚举得到的相对标识，返回 S_OK 和索引 0，视图计数变为 1。MinGW 的 C 声明缺少继承的 IUnknown 槽位，探针对当前 SDK 布局作静态检查。核对标识和显示名后选中该项，经 IFolderView2::GetItem 和 BHID_Stream 直接取流。销毁窗口后等待 2.1 秒才首次读取，仍成功；第二次独立激活共享 2 秒窗口，过期均拒读，总填充次数 1。只覆盖隐藏窗口中的单个合成项，自动枚举仍为空，没有验证独立 Explorer 导航。

[真实库窗口测试](../../test/vault-proxy.ps1) 运行 `./test/vault-proxy.ps1 -View`。独立 STA 客户端从宿主接收名称快照，创建隐藏系统视图并显式添加全部枚举结果。检查每行相对标识唯一、中文名称和 UUID 后缀一致，逐行选中，经 IFolderView2::GetItem 和 BHID_Stream 取得两条流，按标识关联，避免依赖视图排序。释放视图并等待 2.1 秒后才读字段。普通用户下 AES-KDF、Argon2d、Argon2id 各自通过错误密码、2 秒固定到期、30 秒窗口内同内容替换三组验证。使用 KeePass 生成的合成记录，根分组下额外创建公开测试子目录「资料」和「空目录」。锁定前后递归验证三层目录、空目录、相对名称解析和文件夹拒绝流绑定。视图测试按第一条路径逐层进入父目录，枚举并选中同组的两个文件。加 `-SeparateGroups` 将第二条合成引用移入「资料」，只变更本次测试的公开名称树。依次创建两个隐藏视图，每个只列所属的一个文件，首个视图销毁后保留其流，第二个视图取得另一条流。两流共用认证和固定截止时间。两种布局、三种 KDF、三种认证及失效情形共 18 组通过。未验证同时显示窗口、交互式切换、外部 Explorer 双击或缓存落盘。

## 其他系统接口

- [WinRT 探针](../../test/streamed.ps1) 用 Windows PowerShell 5.1 调用 [CreateStreamedFileAsync](https://learn.microsoft.com/en-us/uwp/api/windows.storage.storagefile.createstreamedfileasync?view=winrt-26100)。本机普通用户可以创建空流对象，但 Path 长度为 0。同一测试从本地脚本创建 StorageFile 能返回原路径。按需流对象本身没有提供可交给 broot 和普通文件读取器的目录入口。加 -Read 运行 Windows PowerShell 5.1 的测试专用 C# 桥接。普通本地文件通过 [IStorageItemHandleAccess](https://learn.microsoft.com/en-us/windows/win32/api/windowsstoragecom/nn-windowsstoragecom-istorageitemhandleaccess) 取得句柄。按需文件在首次读取前后均返回 0x80070003。第一次读 1 字节后将提供程序切换为拒绝供数，旧流仍取得第二字节。关闭原流后对同一 StorageFile 再打开，新流读满 12 字节公开标记，供数回调累计仍为 1。两轮结果一致。不能用该回调实现到期逐次拒读。没有检查底层存储介质，脚本退出 0 表示观测完成。
- WebClient 和 MRxDAV 初始为手动启动、已停止。根据 [DavInvalidateCache](https://learn.microsoft.com/en-us/windows/win32/api/davclnt/nf-davclnt-davinvalidatecache) 的说明，任何进程仍持有该文件句柄时都无法用此调用使缓存失效。已实测不能依靠它实现到期撤销。
- [微软的 SMB 自定义端口流程](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)指示以管理员运行。Windows 10.0.26300 非提升令牌实测修正了此前判断。沙箱内 0 次连接、错误 1223。沙箱外 [本机探针](../../test/smb-port.ps1) 以 net use /TRANSPORT:TCP /TCPPORT /BLOCKNTLM 访问随机回环端口，立即断开时观察到 3 次连接。加 `-CheckNegotiate` 再测，3 次均收到多协议 NEGOTIATE 前缀。只查前 20 字节，未回复，预期错误 64。没有共享或驱动器映射成功，尚不证明认证、挂载或用户态文件服务可行。
- [同一探针](../../test/smb-port.ps1) 加 `-Dialects`，按[微软多协议协商示例](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/8df1a501-ce4e-4287-8848-5f1d4733e280)回复 0x02FF 通配版本。三次收到 SMB2 NEGOTIATE，均提供 0202、0210、0300、0302、0311，要求签名并支持租约。未选定版本，主动断开后 net use 返回 64。租约能力位只表示客户端支持，不说明文件缓存或失效行为。
- 本机 RequireSecuritySignature=True、EnableInsecureGuestLogons=False。验证须保持签名及系统安全策略，不能依赖访客访问。即使协商后能建立会话，也要验证不授予读缓存租约、关闭脱机缓存时的映射、预读、并发首读、旧句柄及到期后新开。仅统计服务端收到的请求不足以证明客户端没有绕过。

- 普通用户只读检查发现本机 445 已在 IPv4 和 IPv6 通配地址监听，LanmanServer 正在运行。不能假设标准端口可供进程独占。未修改服务或占用端口。P9RdrService 实例已停止，[微软的 Plan 9 路径](https://github.com/microsoft/WSL/blob/master/doc/docs/technical-documentation/plan9.md)依赖 WSL 服务和发行版，不满足原生约束。未找到可供普通 Windows 应用独立注册该路径的公开入口。

## CfAPI 并发读取

### 提供程序离线与注销

普通用户运行 `./test/windows.ps1 -Offline`。PARTIAL 下分别开关 STREAMING_ALLOWED，测试 4096 字节和 12 字节合成内容。模拟固定窗口到期，关闭原文件，不主动脱水，断开提供程序后重新打开，再注销独立测试同步根并重新打开。两轮四种组合均能在两个阶段读满且没有新回调。短字段最初仅读 1 字节。注销后重解析点标志消失，第二轮两个大样本用 FILE_FLAG_NO_BUFFERING 再读仍逐字节相符。所有根清理完成。退出 1 表示发现残留。

这与 [CfUnregisterSyncRoot 对完整水合文件的处理](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfunregistersyncroot)一致。该路径会留下可独立读取的普通文件，不能依赖退出时注销来保证保密。测试未模拟断电或检查物理扇区。

用普通用户运行 `./test/windows.ps1 -Concurrent` 或 `./test/windows.ps1 -PeerProcess`。前者在同一个进程里用两个线程，后者由子进程独立打开同一路径，未继承父进程文件句柄。只在新建同步根上使用 4096 字节合成标记，测试后注销并删除。两种测试都对比 PARTIAL 和 PARTIAL 加 STREAMING_ALLOWED。

- 本机在显式调用 ReadFile 之前，两个 GENERIC_READ 打开操作期间已经各出现一次 FETCH_DATA。打开阶段两次都拒绝。[回调参数](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/ns-cfapi-cf_callback_parameters)中的 FetchData.Flags 在打开和实际读取时均为 0，不能用这个值区分两者。
- 第一条读取触发回调后等待，第二条读取随后发起。模拟批准前通过 GetThreadIOPendingFlag 确认两个线程都有未完成的 I/O。只允许本进程第一条取数回调提交标记，其他进程的回调一律拒绝。
- 四组均只批准一次，两个读取均成功且逐字节匹配。跨进程测试里第二个进程也收到完整标记。返回码 1 表示复现了反例。仅靠限制取数回调的次数和来源，无法保证只放行首个等待读取。测试没有解密真实密码。

### 独占更新回收

运行 ./test/windows.ps1 -Oplock，普通用户、合成 4096 字节、模拟固定到期。按 [CfUpdatePlaceholder](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfupdateplaceholder) 的独占要求，先用 [CfOpenFileWithOplock](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfopenfilewithoplock) 请求 EXCLUSIVE 和 WRITE_ACCESS，成功才传 CF_UPDATE_FLAG_DEHYDRATE。两种 streaming 设置各五组，结果一致。

| 到期时仍保留 | 独占打开与回收 | 到期后读取 |
| --- | --- | --- |
| 普通读句柄 | 0x80070020，未执行更新 | 新旧句柄各读满，零回调 |
| 只有 section | 均成功 | 新映射复制失败 299，新句柄读取失败 395 |
| 已映射未触页，已关闭文件句柄 | 均成功 | 旧视图复制失败 299，新句柄读取失败 395 |
| 已触页，已关闭文件句柄 | 均成功 | 旧视图复制失败 299，新句柄读取失败 395 |
| 已触页且保持普通读句柄 | 0x80070020，未执行更新 | 旧映射及新旧句柄均读满，零回调 |

十组在最后关闭所有句柄与映射后独占更新均成功，临时同步根全部清理。探针退出码 1 表示不满足整体验收。映射失效不能推出持有普通读句柄时也能撤销，首次读取后系统仍报告 OnDiskDataSize 为 4096，未测物理介质。

## 零缓冲命名管道

普通用户运行 `./test/native.ps1 -Readers`。以下是 Windows 本机合成字节实验，产品没有把库内容暴露为管道路径。

- 零长度写入能否在不完成首次读取时检测待读请求？windows_channels.exe --capacity 交叉测试零容量字节和消息管道、先读和后读、同步和重叠读取，共八组。字节管道的 WriteFile 和 FlushFileBuffers 无论是否有待读都成功，首次读取继续等待，直到另发公开标记。消息管道无待读时刷新线程在 200 毫秒观察点仍运行（259），有待读时刷新成功，但两种顺序的首次读取都已经成功返回 0 字节。同步 32 字节缓冲同样复现。不能用这套操作保留首次读取等待解锁。
- [容量对照](../../test/windows_channels.c)采用字节管道和 PIPE_NOWAIT。没有待读请求时，容量 1、4096 都能缓存 1 字节，擦除源后仍可取出。容量 0 时写入 0 字节。客户待读 1、2、4、8、16、32 字节时分别只提交请求量。取消后无交付，模拟 900000 毫秒到期断开，尾部未排队。
- 同一句柄同时挂起 2 字节与 3 字节读取，一次写入即交付 5 字节。不能将一次 WriteFile 作为一次读取的授权边界。[FilePipeLocalInformation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/de9abdc7-b974-4ec3-a4dc-42853777f412) 的 WriteQuotaAvailable 在空闲和等待时都为 0。
- 同一程序 --capacity 还比较了零容量 PIPE_TYPE_MESSAGE，客户端维持普通 CreateFileW 的默认字节读取模式。七组重叠 I/O 均未见排队余量。一次写入 ABCDE，无请求、只等 2 字节或同时等 2+2 时均写入 0。等待 2+3 或 2+32 时一次写入拆为两个成功读取（2、3 字节）。等待 5+32 时首请求收满，断开后第二个失败（233）。单独等待 32 字节可读满 5 字节。
- 同步 ReadFile 对照中，1 和 2 字节缓冲各尝试整条发送 50 次均写入 0，改为按已知请求大小发送立即成功。5 和 32 字节缓冲第一次发送就读到完整标记。实际提供器并不知道请求大小。消息型写入未能把同一句柄上的多个等待请求隔离，也不能靠反复重试整条消息兼容小缓冲读取。此处只有公开标记，未实现密码库管道。
- [读取工具](../../test/pipe_paths.ps1)的 `-Direct` 用 1 个公开字节观察读取，模拟认证等待 150 毫秒，仅对首连接继续交付。`-Unlocked` 允许窗口中的多连接。合成标记共 19 字节。以下输出按实际内容核对。

| 本机工具 | 首连接模拟认证 | 已解锁 |
| --- | --- | --- |
| cmd type | 只有首字节，退出码却为 0 | 完整 |
| cat.exe | 无输出，退出码 1 | 完整，两条连接分别交付 3 和 19 字节 |
| bat.exe | 完整 | 完整 |
| Windows PowerShell Get-Content -Raw | 无输出，退出码 1 | 无输出，退出码 1 |

[非阻塞写入语义](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-type-read-and-wait-modes)不能保证所有系统和读取器都复现这些行为。未证明系统级不落盘，也没有解决目录内路径、任意读取触发、延迟写入跨界或按单次请求授权。为避免静默截断，不对真实密码启用该路径。

## 选择器键盘验证

[控制台探针](../../test/windows_console.c)在独立 ConPTY 内运行 watch 和 [PowerShell 调用脚本](../../test/pick.ps1)。fzf 使用 Esc 取消，选中后按 Enter。broot 用空格加 q 取消，用空格加 pp 返回路径。两个选择器先取消，再按 UUID 依次选择两条同名记录。一次主密码输入完成两次独立客户端读取，脚本核对 UTF-8 合成值，终端未回显口令或字段。选择器退出备用屏幕时可能重绘旧提示，判据是输入次数和实际完成的读取。此验证只覆盖显式 get 和 open，不涉及文件系统透明解密。

## 跨进程共享

客户端写标准输出管道时使用独立线程，每次写入前检查授权，单次至多 4096 字节。调用方每 20 毫秒检查一次，授权失效后通过 [CancelSynchronousIo](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelsynchronousio) 请求取消并等待线程结束，再擦除源缓冲。取消可以和写入完成竞争，20 毫秒是轮询间隔，不能视作最迟撤销时间。接收方已经获得的部分仍能读取。普通文件重定向和控制台不走这条管道路径。

目录输入由 [open_vault](../../src/win32/store.c) 持有目录、元数据目录和 HEAD 句柄。读取当前版本直接从所持 HEAD 读取 65 字节记录，校验完整文件长度。共享客户端从请求开始到输出结束保留句柄，普通写入实测返回共享冲突 32。目录和 HEAD 的文件身份均纳入宿主检查。源不可打开时，客户端向本次连接已取得的停止事件发信号。另比较所选 KDBX 或 HEAD 的 [ChangeTime 和 LastWriteTime](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_basic_info)，忽略上次访问时间和可见目录时间。本机测试可发现将同一文件移走再放回，或改写后还原原字节与最后写入时间的情况。属性变化也可能使窗口失效。没有后台监视，元数据不是不可篡改的操作记录，不能保证发现所有短暂变化。版本指针保护不阻止其他程序单独损坏密文对象，每次组装仍须验证对象散列和 KDBX 认证。

`watch` 在启动时记录库的文件 ID 和密文摘要，等待期间释放文件句柄。首次请求使用独立的单实例管道，认证并收到客户端确认后才开启共享管道。客户端记录进入共享读取时的性能计数，服务端拒绝早于本轮就绪时刻的请求，避免迟到的受控客户端跨轮次读取。这个时间由客户端提供，不用于鉴别不受信任的程序。上轮请求延迟到重新锁定后连接时，仅拒绝该请求，宿主继续等待。下一次新请求必须重新认证。已用延迟客户端验证。客户端进程退出或 lock 事件可中断宿主控制台输入。与 share 一样只适用于该 EXE。

[共享进程](../../src/win32/share.c)持有本库的派生密钥和固定截止时间。进程间按登录 ID、完整性级别和绝对路径摘要定位。只允许本机连接，双方核对进程的登录 ID、完整性级别和可执行文件路径。管道和锁定事件的访问控制限定为本次登录的 SID，管道写权限不含创建额外实例的权限，参见[微软管道访问控制说明](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)。

客户端以读权限打开库并发送文件 ID、UUID 和字段名。共享端独立打开同一路径、校验文件身份和完整密文摘要，认证成功才返回结果。主密码和库密钥不经管道传递。响应内容使用 [CryptProtectMemory 的 SAME_LOGON 模式](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectmemory)保护。请求元数据、响应长度、状态和截止时间不保密。客户端在解密和标准输出前核对宿主存活、锁定事件与截止时间。

任何可在同一登录和完整性级别下运行该 EXE 并读取库的程序都可能借此取得字段。未实测其他登录会话、远端或不同完整性级别的连接。锁定信号用于停止后续交付，无法撤回已开始的系统写操作，无法要求其他进程清空自己的副本。受控客户端通信通过不代表普通路径可读。

## 复现与边界

在项目根目录按 [README](../../README.md) 运行。CfAPI 使用独立脚本，复测两种策略均完成注销和清理。以下测试不需要挂载。

- [会话](../../src/win32/main.c)通过锁页流复用 32 字节外层加密密钥和 64 字节认证密钥。每次都读取并认证整个库，省去重复的口令派生。只有当前进程能访问该流。每次查询结束时清除临时密钥、文件缓冲和结果缓冲。已开始的操作系统输出可能在截止点以后完成，不能保证终端和接收方擦除副本。

- [KDBX 会话长测](../../test/session.ps1)未指定时长，实等 15 分钟。第 9 分钟读取第二个条目，第 898 秒仍解锁，第 900253 毫秒已锁定，下次读取要求重新认证。另用测试时钟覆盖解析跨过截止点的情况。
- 命名管道独立实等 900000 毫秒。截止时拒绝新发送，主动断开的一组丢弃了 31 个未读字节。对照组延迟断开，源页清零并释放后仍读到排队字节。客户端先前保存的副本也仍然可读。
- [流测试](../../test/windows_stream.c)核实私有页已锁定，锁页失败时实现拒绝填充。500 毫秒实时时限内再读不延长窗口。另设 250 毫秒空闲窗口，无读取时观察到回调在释放锁页前逐字节清零。重新解锁不会恢复旧对象。测试区间进程写操作和字节增量均为零。
- [边界测试](../../test/windows_deadline.c)禁用定时回调并注入时钟。第 899999 毫秒允许，第 900000 毫秒拒绝，复制跨界和时钟回退均拒绝。进程暂停可能延后清零，恢复后的真实系统挂起场景未验。
- [读取工具](../../test/pipe_paths.ps1)只测试当前登录会话中的合成管道路径。正常关闭时 cmd 的 type、cat.exe 和 bat.exe 返回完整标记并以 0 退出。Windows PowerShell 的 Get-Content -Raw 退出码为 1。工具可能先探测再打开，不能按连接次数判断用户读取意图。

[VirtualLock](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtuallock) 的保证限于锁定期间的源页和分页文件。进程写计数无法覆盖系统休眠、转储、调用方缓冲、终端历史或重定向。显式打开器配合名称目录仍是候选，未改变普通文件读取的目标。

### Shell 客户端临时写入观测

运行 ./test/vault-proxy.ps1 -View -SeparateGroups。三个合成库各测错密、正常到期、换库。父进程在 COM 初始化前将 TMP 和 TEMP 指向新建空目录，父子核对 GetTempPathW 结果。子进程仅继承代理通道、NUL 输入和两路输出，验证标准输入立即返回 EOF。客户端将两次字段接收缓冲锁页，用后清零释放。成功路径从首次读到第二个字段释放期间，客户端 WriteOperationCount 与 WriteTransferCount 增量均为零。

九次运行的 ReadDirectoryChangesW 子树监听均未检测到文件名、目录名、大小或最后写入变更。客户端退出且宿主解除 COM 初始化后，再创建写入并立即关闭自动删除的公开对照文件，九次均捕获正确文件名和新增事件。无窗口模式也通过了临时目录与写计数验证。

范围仅限测试进程和重定向临时目录。未覆盖独立 Explorer、系统缓存、其他路径、COM 中间副本分页、休眠与转储。流到期拒读不能撤回已交付给应用的副本。未据此开放普通文件明文。

### 默认视图实际枚举的目录

测试进程设置 LK_VIEW_TEST=1 运行 activation.exe。激活并刷新隐藏视图，空目录自动枚举为零，显式插入后可通过 GetItem 绑定流。再同时设置 LK_MARKER_TEST=1，测试在同类临时目录中创建自动删除的零字节 visible.txt。此时 GetFolder 返回的持久化类仍与提供器匹配，但唯一自动枚举的子 PIDL 并非提供器条目，与父 PIDL 合成后经 SHGetPathFromIDListW 解析为 visible.txt。未调用提供器枚举。此模式跳过插入和视图取流，后面的读取使用显式 BindToStorage。

因此不能用真实文件夹 PIDL 代替可由 Shell 独立绑定的虚拟目录地址。使用 .lkref 作为底层文件也只能证明引用可见，不能据此认为 Explorer 会从提供器读取字段。

### 网络文件关闭后首次映射

webdav.exe --section 在两个独立随机回环端口上以普通用户运行。仅对公开标记创建 PAGE_READONLY 文件映射对象，关闭原文件，服务端切换为拒读，再调用 DavInvalidateCache。此时没有客户端视图，失效返回 2401。首次 MapViewOfFile 后从当前进程视图取得全部 12 字节。取消映射并关闭对象，失效仍返回 2401，新打开也读到全部内容。两次读取均无新 GET。最后一次失效和断开均返回 0。两轮均退出 1，表示检测到过期内容。没有对数据是否写入磁盘作推断。

SMB 要分开核对[共享脱机缓存属性](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/dd34e26c-a75e-47fa-aab2-6efc27502e96)、[读取缓存租约](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/250a5100-f8b0-4b32-a202-f592ce4c05e7)和[文件映射](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createfilemappinga)。即使禁用脱机文件并拒绝授予租约，也要测保留 section 后首次映射、已映射未触页、旧句柄和新打开。WebDAV 结果不外推到 SMB。

### 资源管理器位置入口

可选 links-auto 生成 view 快捷方式。自动入口与 watch 共用 120 秒密码输入时限，直接 share 保留原输入行为。test/share.ps1 -PromptTimeout 保持输入管道开启不写入，120013 毫秒退出。随后同库再次启动，错误密码和手动锁定分别返回 3 和 0，三次均无字段输出且未进入 Sharing。新宿主先占用停止事件，直接认证首次字段，复核引用，再把锁页结果保护后交给窗口线程。共享管道在首次认证完成后才建立，已有服务时仍走普通客户端。首窗口使用可等待的真实进程句柄，伪句柄在本机消息等待中导致窗口退出。test/share.ps1 -Peek 读取生成的 .lnk 参数启动合成进程，认证中改指 UUID 会终止，并发请求被拒。首进程 4 秒、次进程指定 60 秒时两窗口仍按首次截止时间退出，手动锁定也通过。-Peek 的输入由测试管道提供。另用 test/share.ps1 -AutoConsole 在独立 ConPTY 中通过 ShellExecuteExW 和 SEE_MASK_NO_CONSOLE 打开生成的 .lnk，核对 900 秒共享提示，输入合成口令，验证回显恢复及记录无密码和测试字段前缀。只向目标进程的查看窗口发送 WM_CLOSE，关闭后另进程 list 成功，lock 后宿主退出。早期一次等待共享提示超时，加入 Shell 启动诊断后未再复现，原因未定。含 list 的版本连续两轮通过。随后增加 --seconds 参数，-Peek 核对所有快捷方式时长，包含和省略位置目录均通过，拒绝零值、负数、混合字符、缺值和溢出。-AutoConsole 用 Shell 启动默认与 4 秒入口，前者手动锁定，后者关闭窗口并执行 list 后仍于 4094 毫秒锁定。未人工验证资源管理器双击时系统另开控制台的行为。

links 可额外生成只读属性目录，含隐藏系统文件 desktop.ini 和指向公开分组树的 target.lnk。普通用户运行 test/share.ps1 -Peek，Shell.Application.NameSpace 枚举出的路径和公开目标第一层一致。实际移动并重命名位置后仍能枚举原目录。另用合成目录替换目标原路径，Shell 显示替换后的分组，不能把路径当作库身份。位置已存在或嵌套在目标下时拒绝创建。生成前比较卷 GUID 规范路径，实测两个输出通过目录联接指回引用树时均被拒绝。这项预检不能防止检查之后并发换目录。test/share.ps1 -AutoConsole 在锁定时从位置逐层枚举，所得快捷方式与目标树全部一致。ShellExecuteExW 直接启动枚举到的原始快捷方式，通过输入、关闭查看器和手动锁定验证。另一份 4 秒配置的原始快捷方式实测 4031 ms 到期。只测项目临时目录，未验证“此电脑”网络位置自动发现。文件系统直接枚举看到的是入口组件，不能据此推断任意程序可以透明读取条目。

### SMB 签名会话前提

Windows [RDBSS 缓冲管理器](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/buffering-state-control)协调网络缓存状态。[CcPurgeCacheSection](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccpurgecachesection)明确不清除映射文件。不能用缓存状态变更代替旧映射实测，也不能据此断言 SMB 一定使用该例程。

运行 ./test/smb-port.ps1 -PolicyOnly。非提升令牌实测 RequireSigning=True、InsecureGuestEnabled=False。按[微软 SMB 签名说明](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing)，不能依赖来宾登录完成本机要求的签名。系统 BlockNTLM=False，现有端口测试单独指定 /BLOCKNTLM。机器未加入域，LocalKdc 当时停止，这些状态不构成对所有认证途径的否定。New-SmbMapping 提供 TcpPort 和 BlockNTLM 参数，不代表已能建立会话。预检与协商开关互斥，创建监听器前返回，不请求凭据，不修改策略。未测试经认证的文件打开和缓存。

### 单进程签名对照

使用 gcc -std=c11 -Wall -Wextra -Werror -O2 -static test/sspi_local.c -lsecur32 -ladvapi32 -o build/probes/sspi_local.exe 构建。程序只在同一进程内把 SSPI 输出交给另一端，不启动网络监听，不导出会话密钥。仅在非提升令牌下运行。

普通用户运行默认模式对 cifs/localhost 两次协商到 NTLM，双方分别用 [MakeSignature](https://learn.microsoft.com/en-us/windows/win32/api/sspi/nf-sspi-makesignature) 和 VerifySignature 验证公开标记。加 --kerberos 后 AcquireCredentialsHandleW 的入站调用返回 SEC_E_NO_CREDENTIALS (0x8009030e)，未进入上下文交换。此前沙箱中 HOST/localhost 的 Negotiate 首次初始化也返回该错误，不能据此判定桌面用户能力。

这个对照验证 SSPI 上下文完整性，不覆盖 SMB 报文签名、网络重定向器、授权或缓存。现有 net use 探针保留 /BLOCKNTLM，绝不把单进程成功视为共享已可用。

### 临时盘符与命名管道

[普通用户探针](../../test/pipe_drive.c) 用 gcc -std=c11 -O2 -Wall -Wextra -Werror -static test/pipe_drive.c -o build/pipe_drive.exe -ladvapi32 编译。直接运行和附加 --nested 各一次。只选未占用的盘符，通过 [DefineDosDeviceW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-definedosdevicew) 临时指向本进程专用的管道名称前缀，禁止广播。退出前按完整目标精确撤销并确认盘符空闲。强制终止测试可能留下映射。初版重复使用已断开的实例得到 231，改为每次创建独立实例后复测。

普通用户实测 Z:\item.txt 与 Z:\group\item.txt 均可用 CreateFileW 打开并读取。GetFileType 返回 3，创建只读映射返回 193。FindFirstFileW 枚举父目录均返回 3，已知路径可访问不等于可浏览。发送两个公开字节后只读首字节，模拟截止时尚未执行断开则仍可取得第二字节，主动断开后再读失败 233。两个模式均退出 1，均已撤销映射。以上为缓冲管道对照。

同一探针另测零容量 PIPE_NOWAIT 字节管道。两种路径分别对照主动断开和直接关闭服务端句柄。无待读时写入 0 字节，挂起 1 字节读取后尝试写入 2 字节只交付 1 字节，PeekNamedPipe 余量为 0。再次发起读取并等待 150 毫秒，撤销旧实例，保留旧客户端并在同路径重建。新句柄能读取新标记，旧句柄的待处理读取和随后再读均失败，主动断开返回 233，直接关闭返回 109。四组对照均通过。实际进程崩溃、物理介质和真实密码库未测。此结果不解决同一句柄并发请求隔离、首次读取识别和枚举问题。

### 目录联接与命名管道

在项目根用 gcc -std=c11 -O2 -Wall -Wextra -Werror -static test/junction.c -ladvapi32 -o build/probes/junction.exe 编译，在 build/probes 下运行。沙箱内对照创建失败，普通用户沙箱外验证了两种独立条件。临时目录联接能在目标目录创建自动删除的空文件，GetFinalPathNameByHandleW 核实位置。专用本地字节管道可直接读取公开字节。

将同一空目录联接到该管道的完整名称后，设置重解析点成功。普通 CreateFileW 返回 5，另加 FILE_FLAG_BACKUP_SEMANTICS 返回 2。直接重试管道仍能连接。退出码 1 表示未实现普通路径读取，2 表示测试或清理失败。只测试本地单一管道，未映射整个管道命名空间。[微软目录联接说明](https://learn.microsoft.com/en-us/windows/win32/fileio/hard-links-and-junctions)描述本地目录目标，本实验不推断其他文件系统的行为。

#### 联接到专用前缀再打开子路径

同一探针加 --child，保留末尾的 control 作为普通文件名，联接只指向本次独有的管道前缀。普通用户实测父目录 FindFirstFileW 失败 3，但子路径 CreateFileW 成功，GetFileType 为 3。复跑不加参数的完整名称对照仍失败 5。两种形式均已清理。

与临时盘符共用[零容量对照](../../test/pipe_generations.h)。无待读时写入量为 0，挂起 1 字节读取后尝试写 2 字节，只发出 1 字节，队列剩余 0。撤销并在同一路径重建后新句柄读到第二代标记。旧句柄挂起读取与再次读取在主动断开时均失败 233，关闭服务端时均失败 109。

在项目根运行 ./test/junction.ps1，每种工具单独启动 --serve，最多等待 5 秒，仅提供 13 字节公开标记。Node fs.readFileSync 直接传路径、cmd 输入重定向给 findstr 均退出 0 且输出完全一致。type、Get-Content -LiteralPath -Raw、findstr 直接传路径均退出 1，服务端交付 0 字节。未定位各工具拒绝的具体原因。该路径仍是管道，未解决枚举、首次读取触发、同句柄并发隔离或截止时刻与写入之间的竞态。未接入真实条目，未测物理介质。

[多实例对照](../../test/junction.ps1)先在独立实例调用 GetFileAttributesW，返回 0x80，随后 ConnectNamedPipe 报 232。若复用该实例，真正打开得到 231。属性查询就能消耗一次连接，不能把连接当作解锁请求。

| 读取端 | 默认单实例 | -Pool 预留 16 个零容量实例 |
| --- | --- | --- |
| Node、.NET ReadAllText、cmd 重定向给 findstr | 完整 | 完整 |
| bat | 未交付 | 完整，另有 1 个关闭实例 |
| rg --no-mmap，分别默认编码和 --encoding none | 未交付 | 均完整，另有 5 个关闭实例 |
| Get-Content | 未交付 | 8 个实例关闭，无交付 |
| type、findstr 直接传路径 | 无连接 | 无连接 |
| Node 只打开立即关闭 | 无交付 | 无交付 |

探针以首次非零交付选定实例，其余实例不再送数。曾把之前关闭的实例误判为当前读端关闭，rg 只收到 3 字节，修正后两种配置均读满 13 字节。连接数为本机观测，不能据此推定各工具调用了哪些 API。-Pool -Selectors 让 broot 与 fzf 各从独立的公开测试树选择一个叶名，再由脚本拼接路径交给 bat，均得到完整标记。只测唯一叶名，不是管道目录直接枚举。探针以公开字节试写，不能用真实字段试探待读状态。

#### 公开 JSON 引号作为首次读取探针

运行 test/junction.ps1 -Gate 和 -Deny，可分别追加 -Selectors。只在合成测试中把内容表示为 JSON 字符串。16 个零容量实例只尝试交付公开的起始双引号。出现非零写入后模拟等待 750 ms，仅允许选中的实例接收其余 14 字节，或拒绝并关闭。没有调用真实认证。单纯打开后关闭没有触发提示。

Node、.NET、bat、rg 和 cmd 重定向给 findstr 均能等到完整结果。拒绝时只交付了引号，前三者仍以 0 退出，后两者退出 1。broot 和 fzf 选择后用 bat 读取也复现。退出 0 不能证明内容完整，读端还需验证 JSON。该做法改变了原始文本，并且在认证前就完成了一次读取。

--child 同时验证两个不同句柄。先打开但未读的句柄不抢占后打开的唯一读取者。两个句柄按打开顺序的逆序挂起读取再开始扫描，探针发现同一轮两个待读时拒绝全部，不提示，不发送正文。轮询不能恢复真实提交顺序，同句柄并发仍无法区分。未达到只放行首次请求的条件。

#### 完成端口不能还原跨实例的读取顺序

在 build/probes 运行 junction.exe --order。[顺序探针](../../test/pipe_order.h)对同一个联接子路径创建两个零容量字节管道实例。服务端使用重叠写入和单消费者 [I/O 完成端口](https://learn.microsoft.com/en-us/windows/win32/fileio/i-o-completion-ports)，只发送公开双引号。客户端单线程交替按 0、1 和 1、0 顺序提交两个异步读取。服务端按 0、1 顺序向指定实例先写入，再提交两次读取，最后补写其余实例。每种情况各 40 次。

| 在读取后才写入的实例 | 首个完成包选错读取者 |
| --- | --- |
| 无 | 0/40 |
| 仅 0 | 20/40 |
| 仅 1 | 20/40 |
| 两者 | 20/40 |

客户端连接前，直接写入和挂起 ConnectNamedPipe 后写入均失败 536，连接后队列长度 0。连接后先写时，PeekNamedPipe 可见 1 字节，写入未完成。这里用的是等待模式，即使容量为零也不能预交付受保护数据。读取已挂起再补写可立即完成，完成包的入队顺序不能证明跨实例的读取请求顺序。退出 1 表示预写或顺序条件不满足，2 表示实验异常。临时联接已清理。

### 源库校验超过截止时间

windows_stream.c 以 100 ms 窗口、250 ms 延迟分别覆盖 pin 和 unpin。修复前 pin 返回时已经到期，调用最终拒绝且清零，但 unpin 仍观察到输出中的测试字节。locked_stream.c 在 pin 成功后、复制前复查固定期限。复测 pin 超时输出哨兵从未被改写，unpin 超时则返回前清零，两个分支都成对释放并拒绝原流和克隆。native.ps1 -SkipPipes 与 vault-proxy.ps1 通过。此验证没有给跨线程观察调用方缓冲区提供原子性保证。

### 输出分块与撤销

控制台每次最多 4096 个 UTF-16 代码单元，避开代理对中间的边界。其他标准输出每次最多 4096 字节。每次同步写入前后检查授权；等待写线程时发现失效则尝试取消未完成的同步 I/O，等待线程结束再释放缓冲。已开始的写入不能保证及时取消。

test/output_writer.c 用模拟接收端验证代理对跨边界、首块返回前撤销、已锁定时零次提交。普通用户 ConPTY 和跨进程合成库测试通过。慢管道遇到手动锁定、宿主退出和到期时各已有 16384 字节交付。此变更限制后续提交，无法阻止接收端保存副本，也不能使显式文件重定向满足明文不落盘。

### Cloud Files 短字段与只打开对照

运行 ./test/windows.ps1 -Small。普通用户两次独立根，分别关闭和开启 STREAMING_ALLOWED。使用公开的 12 字节标记，要求提供请求进程信息。创建后静置 500 ms 无取数请求，仅以 GENERIC_READ 打开且不做读取或元数据查询，250 ms 内出现一次 FETCH_DATA，归属本进程，Flags=0。拒绝后打开仍成功。第二次打开同样触发，拒绝后 OnDiskDataSize=0。实际 ReadFile 仅请求首字节，回调也为 Flags=0，请求完整 12 字节，成功后 OnDiskDataSize 和 ValidatedDataSize 均为 12。

模拟到期后持有句柄时释放失败 0x80070187，旧句柄第一次访问偏移 1 的 11 字节完全匹配，新句柄 12 字节也全部匹配，两次回调增量为零。关闭后释放成功，后续读取返回 0 字节、错误 395。两个同步根均已注销删除。退出码 1 表示反例。不能把 FETCH_DATA 次数当作实际用户读取次数。

[微软 CfRegisterSyncRoot 说明](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfregistersyncroot)规定 VALIDATION_REQUIRED 在交付前持久化数据，与 STREAMING_ALLOWED 互斥。故无需为明文尝试此模式。

### 私有 Shell 快照身份

test/vault-proxy.ps1 -View -SeparateGroups 在三个合成库分别验证错密、过期和换库。客户端重复接收同一组公开描述符，重新分配每项 GUID。保留旧 PIDL 以及只改下标的当前 PIDL，取名称、比较、绑定流均拒绝。旧目录不能绑定新 PIDL，旧枚举器及刷新后从它克隆的对象 Next 返回 STG_E_REVERTED。当前目录仍可经两个隐藏视图各取一条记录。

GUID 用于识别过期的目录项，不作为访问授权。测试只覆盖同一个 STA 依次接收两个快照，不覆盖同时存在的多个库、真实 Explorer 刷新或重排，也不靠刷新撤回已交付的流。现有流继续按库版本和期限检查。

### 枚举完成通知

[隐藏视图](../../test/hidden_view.h)给每个窗口提供单独的 IShellFolderViewCB，超时 5 秒没有完成通知即失败。此前显式刷新时两次收到 SFVM_BACKGROUNDENUMDONE。无论准备对 [SFVM_BACKGROUNDENUM](https://learn.microsoft.com/en-us/windows/win32/shell/sfvm-backgroundenum) 返回 S_OK 还是 S_FALSE，本机均未收到该询问，仍列出 visible.txt。移除额外刷新后对照收到一次完成通知，唯一条目仍是物理文件。跨分组九组测试在收到通知后均为零项，显式插入后才能取流。排除等待时间不足导致空列表的解释，不视为独立 Explorer 支持。

### ExplorerBrowser 结果文件夹

仅设置 LK_RESULTS_TEST=1 运行 activation.exe。隐藏的 Windows 原生文件夹控件禁用拖放、历史导航及保存视图状态。对照使用新建目录和自动删除的 visible.txt。按[微软 FillFromObject 接口](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-iexplorerbrowser-fillfromobject)分别传入系统 IShellFolder 和进程外 IShellFolder，各自独立建视图。均返回 S_OK、计数 1。物理对照名称正确，虚拟组确实调用提供器 EnumObjects，flags=0x60，未用 AddObject。

虚拟结果经 SHGetIDListFromObject 取到标识，末级不能按原提供器子项解析。SHGetRealIDL、直接结果及选中项的名称与 BHID_Stream 绑定都返回 E_INVALIDARG。GetSelection 成功并不表示流可用。该模式退出 1，后续直接 BindToStorage 的过期测试独立计算。尚未实现可在独立 Explorer 重绑定的地址。

### 标准子项标识和宿主重绑定

同时设置 LK_RESULTS_TEST=1 与 LK_STANDARD_CHILD=1 运行 activation.exe。SHSimpleIDListFromPath 生成合成叶项，FillFromObject 直接调用远程 EnumObjects 后结果数为 1。直接结果和选中项的名称都正确，直接 BHID_Stream 都返回 0x80070002。宿主从选中项读取 SIGDN_FILESYSPATH，与原提供器父路径及预期名称逐字核对。测试先创建自动删除的同名空文件，此时拒绝重绑定。移除空文件，确认路径不存在后，用原 IShellFolder 解析叶名并验证子项标识，通过 SHCreateItemWithParent 和 BHID_Stream 成功取得受控流。关闭视图后等待 2100 ms 再开始读取，内容只生成一次。第二次激活共享窗口，过期后原流、克隆和重绑定均拒绝。

只验证隐藏宿主的一个合成项。宿主重绑定不依赖读取同名磁盘文件，也不能让独立 Explorer 或普通 CreateFile 调用自动找到提供器。临时同名对照不含任何条目数据。

### 自动枚举接入真实 KDBX 读取器

test/vault-proxy.ps1 -Results 与 -Results -SeparateGroups 均通过三种 KDF 的错密、到期和换库测试，共 18 组。从根目录开始，FillFromObject 自动枚举当前层文件和分组，不逐项插入。选中分组后经私有目录 BindToObject 得到子目录，宿主依次创建下一层隐藏视图。文件名包含标题和完整 UUID。同组视图逆序选两行，跨组视图各选第零行，分别映射到不同记录。仅凭行号不能选定条目。

直接 BHID_Stream 返回文件不存在。测试宿主校验选中路径、分组归属与唯一名称，交回私有目录生成当前快照的子项标识。只有私有标识用于绑定内容。通过同一宿主认证取得两条记录的 Password 与 Custom，沿用 2 秒固定到期和 30 秒换库测试。受监测的临时目录未见变动。只覆盖隐藏宿主、两个合成条目和指定字段，未提供独立 Explorer 的文件路径，未验证独立 Explorer 导航或普通程序透明读取。

[子目录元数据](../../test/result_metadata.h)使用 IFileSystemBindData 指定 FILE_ATTRIBUTE_DIRECTORY，仅给 SHSimpleIDListFromPath 路径加尾部分隔符时系统会当成普通文件。修正后结果视图中的三个分组均返回 SFGAO_FOLDER，进入空目录时零项。仅宿主视图使用临时空目录作为基址，不为每个结果项创建实体文件。跨组测试额外用继承的事件标识首次内容读取，若在浏览、选择、流克隆、零长度读取及 2.1 秒等待期间触发字段加载，服务端拒绝且测试失败。三种 KDF 共九组通过此检查。事件只在测试中使用。

[默认打开实验](../../test/result_site.h)使用 IObjectWithSite 提供 ICommDlgBrowser3。仅投递 Enter 按下时即使 TranslateAccelerator 返回成功，等待 1.2 秒仍未收到回调。激活隐藏视图焦点并向视图子控件定向传递按下和抬起后，每次收到一次 OnDefaultCommand，取出唯一选中项并由宿主接管。未使用全局键盘输入，未验证人工双击或独立 Explorer。

test/vault-proxy.ps1 -Results、追加 -SeparateGroups、追加 -Twins 三种布局各九例通过。-Twins 将不同层级的两个引用都重命名为同名.lkref。两个同名.txt 分别读取不同 Password，用预期目录核对内容，服务端仍按引用内的 UUID 取值。扁平名称查找拒绝 ERROR_DUP_NAME。错误密码、到期、换库分别测试。监测仅覆盖指定临时目录和限定时段进程写入计数，不能证明系统级明文不落盘。

跨组旧选中项检查保留第一个视图返回的 IShellItem，销毁视图并移除空目录后，将该对象与第二个分组的同名条目槽位一起交给绑定函数。各视图基址使用独立 GUID，避免快速重建时复用进程号、序号与时钟组合。-Results -Twins 九例均返回 E_INVALIDARG 且未产生流，同一槽位使用当前选中项可绑定。此检查约束宿主的路径重绑定，已打开流的到期由独立的读取检查负责。

### Shell 快捷方式调用单 EXE

test/share.ps1 -Peek 使用非提升进程、合成 AES 库和独立目录。share 模式分别检查 4 秒到期、主动 lock、终止共享进程。按进程 ID、窗口类、固定标题确认窗口可见，共享端仍接受 list，撤销后窗口退出且 stdout 为空。没有共享端时失败。watch 模式通过 UseShellExecute 打开临时 .lnk 两次，间隔 1.5 秒，只提供一次口令，两窗口均在首次解锁后约 4 秒退出，watch 返回 Waiting。未注册关联，测试后移除快捷方式。

未模拟物理空格键或人工双击，未验证屏幕像素、桌面合成器、系统级缓存或进程暂停时的清屏。peek 保留一次查询的加密响应，不能代替普通文件读取验收。

peek 接收后释放管道与源文件句柄，以免长时间阻止换库。消息循环每约 200 ms 及每次显示前重新打开源，检查文件标识、变化和写入时间，目录库检查根与 HEAD。版本不符或无法核对时通知本次共享停止。-Peek 另测单文件替换及追加内容，均返回 CHANGED 且宿主退出。普通单文件此检查不重算全文摘要。目录库额外检查 .lazykdbx 目录标识，并在首次核对、收到变更通知及绘制前校验当前清单和密文对象。

test/peek_draw.c 用合成 UTF-8 数据和系统内存保护 API，模拟按键、版本与绘制函数，核对三次绘制后原密文未变、临时缓冲区释放，最后一次截止时间检查失败时不绘制。未测物理按键、实际像素或系统绘图缓存。该测试使用模拟分配器，不用于证明锁页。

links 复用 collect_public_tree，由 IShellLinkW 和 IPersistStream 在内存生成快捷方式，使用 publish_new 写入新目录。参数只包含 peek、库路径、字段名、引用路径和公开 UUID，执行时按引用内容复核 UUID。test/share.ps1 -Peek 已改用程序在没有共享端时生成的两个不同分组的同名快捷方式，核对参数后分别由 Windows Shell 启动。普通用户测试通过，间隔 1.5 秒、一次输入、共享 4 秒截止时间。另测空分组、重复目标、嵌套目标、无后缀引用调换。未测试人工双击、系统全局关联或任意应用直接读取。生成目录须可信，快捷方式自身未签名。

test/share.ps1 -Peek 以三个合成独立目录核对上述变更。最初监视整个目录时，写入无关公开文件会误关窗口。改为按已打开的元数据目录句柄解析实际路径，递归监视该目录。写入公开侧无关文件后窗口仍在，共享端接受 list。保持 HEAD 内容不变，分别翻转对象末字节、翻转清单末字节、移走元数据目录再复制回原位置，三例均以 CHANGED 结束并通知宿主停止。目录替换案例同时改变了 HEAD 文件标识，不单独证明元数据标识检查。通知只用于触发复核，不能保证毫秒级撤销。校验期间再次收到通知时保守拒绝，持续写入其他快照可能提前锁定。只覆盖查看器运行期间，不代表任意外部程序的文件句柄。

test/share.ps1 -Peek 用两个跨组同名快捷方式验证认证等待。首进程触发口令提示，另一入口在提供口令前返回 6。修复前，认证期间把首引用换成另一合法 UUID，旧请求仍能保持窗口。现共享客户端在确认成功响应前复核引用，变化时通知停止并返回 CHANGED。open 当前与历史两例均无标准输出，宿主未报告 Sharing。peek 在窗口存续时和绘制前也复核。单次 open 已用 test/session.ps1 -Console 模拟口令提示后的引用替换。移走、当前值改指其他 UUID、历史值改指其他 UUID 均返回 CHANGED，终端没有合成字段值。换成相同 UUID 的新引用允许读取。复核针对引用内的 UUID，无法保证最后一次检查与输出间的路径原子性，不撤回已交付内容。

open 的 release_guard 在提交每块输出前后和等待阻塞写入时复查引用，复查后再次核对期限。test/share.ps1 中对 100003 字节合成字段只消费一个字节后暂停，原子换入另一有效 UUID。宿主停止，客户端返回 EXPIRED，未交付完整字段。已排队或交给接收者的字节仍可读取，复查与交付不构成原子操作。该检查只适用于按引用读取，直接按 UUID 查询不依赖名称树。
