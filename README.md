# ShareDock

**本机三协议共享坞** —— 在本机一键开一个只给自己用的文件共享，同时提供 **SMB2 / WebDAV / FTP** 三个协议入口，用来联调、验收"远程挂载"类客户端（网盘客户端、媒体库、阅读器、备份工具）。

三个服务端全部在程序内部实现，**不依赖 Windows 原生共享、不建系统账号、不需要管理员权限**。

- 单个 Go 编译产物，约 12 MB；运行时常驻内存不到 10 MB，无运行时依赖（不需要 .NET / Java / Node）。
- 三个协议各自独立监听端口，可单独开关；共用同一对账号密码。
- 全部配置落到一个 `config.json`，界面改完自动保存。
- 自带「只读」模式与 Windows 防火墙放行开关，便于验证客户端的权限边界与局域网访问。

## 为什么需要它

拿 Windows 自带共享做客户端联调会遇到一堆无关故障：445 端口被占用、必须管理员、必须建本机账号、不同系统版本对 NTLM 报文挑刺、开了共享就改不动权限。ShareDock 把这些变量收进一个绿色小工具里：目录、账号、端口、只读全在界面上，点一下就有三条可直接粘贴的地址，关掉窗口就停服、不留残留。

## 快速开始

### 图形界面

1. 双击 `ShareDock.exe`。
2. 「共享目录」点`浏览…`选要共享的目录。
3. 填「用户名 / 密码」（三种协议共用这一对）。
4. 确认端口（默认 FTP `2121`、WebDAV `8090`、SMB `1445`），按需要勾掉不用的协议。
5. 点「启动服务」，状态栏会列出三条可直接复制的地址。
6. 用完点「停止服务」，或者直接关窗口（关窗会自动停服）。

「复制访问地址」会把目录、账号、三条地址一起放进剪贴板。

### 命令行 / 无界面

```bat
ShareDock-console.exe -nogui -config .\tests\test-config.json -runfor 180
```

| 参数 | 说明 |
| --- | --- |
| `-nogui` | 不开界面，按配置文件直接起服务，日志打到 stdout |
| `-config` | 指定配置文件；不给就用 exe 同目录的 `config.json` |
| `-runfor N` | 跑 N 秒后自动退出，`0`（默认）表示一直跑到 Ctrl+C |

适合塞进脚本、CI 步骤或计划任务里当临时共享服务。

## 三种协议的地址

假设本机 IP 为 `10.0.0.17`，共享名 `ShareDock`，端口都取默认值：

| 协议 | 地址 | 说明 |
| --- | --- | --- |
| SMB | `\\10.0.0.17:1445\ShareDock` | **端口必须显式写在 IP 后面**，这是本程序自带的服务端，不是系统 445 |
| WebDAV | `http://10.0.0.17:8090/` | Basic 认证，账号密码同上 |
| FTP | `ftp://10.0.0.17:2121/` | 被动模式数据端口 `50000-50100` |

本机自测把「监听地址」填 `127.0.0.1`；要让局域网里的手机、平板、另一台电脑连进来就填 `0.0.0.0`。

在客户端里填的时候注意这几点：

- **SMB**：主机 `10.0.0.17`、端口 `1445`、共享名 `ShareDock`。端口不能留空——留空会走 445 连到系统自带服务上，必然失败。客户端需要支持 NTLMv2（现代 Windows 服务端只认 NTLMv2，很多老库只实现 NTLMv1，会在这一步被拒）。
- **WebDAV**：地址填 `http://10.0.0.17:8090/`，账号密码同上；支持 `PROPFIND`、`Range` 范围读、`PUT`/`DELETE`/`MOVE`。
- **FTP**：主机 `10.0.0.17`、端口 `2121`；被动模式端口范围由服务端下发，客户端不要写死。

## 内置 SMB 服务端的实现范围

`src/smbsrv.go` 是一个从零写的 SMB2 子集服务端（方言 2.0.2 / 2.1），按配置的共享目录做路径约束：

- 支持：`NEGOTIATE`、`SESSION_SETUP`（NTLMv2 校验）、`TREE_CONNECT`、`CREATE`、`READ`、`WRITE`、`CLOSE`、`QUERY_DIRECTORY`、`QUERY_INFO`、`SET_INFO`、`FLUSH`、`ECHO`、`TREE_DISCONNECT`、`LOGOFF`。
- 不支持：签名、加密、多通道、DFS、SMB1。
- 除共享名对应的树以外不暴露任何系统共享。

够用来验证客户端的登录、列目录、stat、范围读、整包读、写、改名、删除，但不是通用文件服务器。

## 配置项

`config.json`（界面会自动写回）：

| 字段 | 含义 |
| --- | --- |
| `root` | 共享目录，三个协议都从这里取内容 |
| `listenIp` | `0.0.0.0` 表示所有网卡；填具体 IP 就只在那张网卡上监听 |
| `user` / `pass` | 三种协议共用的账号（**明文保存**） |
| `ftpPort` / `davPort` / `smbPort` | 三个端口，互不能相同 |
| `smbName` | SMB 共享名，即 UNC 路径末尾那段 |
| `enableFtp` / `enableDav` / `enableSmb` | 各协议开关 |
| `readOnly` | 只读：三种协议统一拒绝写、删、改名、建目录 |
| `firewall` | 启动时用 `netsh advfirewall` 加放行规则（规则名前缀 `ShareDock-`） |
| `pasvFrom` / `pasvTo` | FTP 被动模式端口范围 |

相对路径（例如 `tests\\fixture`）按进程当前目录解析，所以命令行模式建议在仓库根目录执行。

## 从源码构建

需要 Go 1.21+（Windows）：

```bat
cd src
go build -trimpath -ldflags "-s -w -H windowsgui" -o ..\build\ShareDock.exe .
go build -trimpath -ldflags "-s -w" -o ..\build\ShareDock-console.exe .
```

两个产物只差一个 `-H windowsgui`：GUI 版不弹控制台窗口，控制台版带日志，适合命令行跑。

`src/app.manifest` 声明 Common-Controls v6、高 DPI 与 UTF-8 代码页，用 `akavel/rsrc` 编译成 `src/rsrc.syso` 后随包链接：

```bat
go run github.com/akavel/rsrc@latest -manifest app.manifest -arch amd64 -o rsrc.syso
```

## 端到端验收

`tests/e2e.mjs` 用真实客户端库（`webdav`、`basic-ftp`、`@marsaud/smb2`）跑一遍完整的读写链路，覆盖列目录、stat、整包读、Range 范围读、上传、删除、改名和错误密码拒绝。

```bat
cd tests
npm install

cd ..
build\ShareDock-console.exe -nogui -runfor 120 -config tests\test-config.json
:: 另开一个窗口
node tests\e2e.mjs
```

`tests/test-config.json` 默认指向仓库里的 `tests\fixture`（含示例文件和 `漫画测试` 子目录），端口沿用 2121 / 8090 / 1445。端口被占用时用 `SD_DAV` / `SD_FTP` / `SD_SMB` / `SD_SHARE` / `SD_HOST` / `SD_USER` / `SD_PASS` 覆盖。

## 故障排查

- **端口被占用**：`netstat -ano | findstr :8090` 看是谁，换个端口重启即可。
- **SMB 连不上**：先确认端口写在 IP 后面（`\\IP:1445\ShareDock`）；再看客户端是否只支持 NTLMv1——这类客户端会在 `SESSION_SETUP` 阶段被拒。
- **局域网访问不了**：监听地址填 `0.0.0.0`，并确认防火墙放行（`firewall` 开关需要管理员权限，普通权限下会跳过并记一行日志）。
- **启动失败**：GUI 版没有控制台，错误会写在 exe 同目录的 `startup-error.txt`。
- **SMB 报文排查**：设环境变量 `SHAREDOCK_DEBUG_SMB=1` 后运行控制台版，报文级错误会打到 stderr。

## 安全边界

这是**开发测试工具**，不是生产文件服务器：

- `config.json` 里的密码是明文；别把整个目录连带配置发给别人。
- 没有限流、防爆破、TLS，SMB 无签名无加密。
- 只在可信的本机或局域网里用，**不要暴露到公网**。
- 不注册系统服务、不开机自启；关掉窗口服务就停。

## 目录结构

```
build\                      编译产物（release 附件）
   ShareDock.exe            GUI 版
   ShareDock-console.exe    控制台版
config.json                 界面保存的运行时配置（不纳入版本库）
src\
  main.go                   walk GUI
  cli.go                    -nogui 无界面模式
  config.go                 配置结构与读写
  servers.go                FTP / WebDAV / SMB 的启停与地址生成
  smbsrv.go                 内置 SMB2 服务端
  ntlmhash.go               MD4 / NT 哈希、磁盘剩余空间
  smb.go                    Windows 小工具（防火墙、内网 IP、权限判断）
  folder.go                 目录选择框
  debug.go                  SHAREDOCK_DEBUG_SMB=1 时打印 SMB 报文级日志
  app.manifest / rsrc.syso  Common-Controls v6 + 高 DPI + UTF-8 代码页
tests\
  e2e.mjs                   端到端验收脚本
  smb-ntlm.mjs              @marsaud/smb2 的 NTLMv2 补丁
  test-config.json          验收用配置
  fixture\                  验收用示例目录
```

## 许可

[MIT](LICENSE) © 2026 newreport

这是本地测试工具，按"现状"提供，不附带任何担保；用它做共享目录的读写验证前，请确认目录内容可被测试客户端访问。
