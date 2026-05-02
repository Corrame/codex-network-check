# Codex Network Check

一个面向 Windows 的 Codex/OpenAI 网络全链路检查小工具。

它不会修复网络，也不会调用 LLM。它只在本机运行 PowerShell 检测，把结果整理成中文摘要，帮助判断 Codex 卡顿、超时、时好时坏时，问题更可能出在哪一层。

## 功能

- 检查本机网卡、IP、默认路由和代理环境变量
- 检查本地网关连通性
- 检查公共 DNS/IP 的延迟和丢包
- 检查 OpenAI、ChatGPT、GitHub、百度等目标的 DNS、TCP 443、TLS、HTTPS 可达性
- 输出中文摘要：测了什么、每个目标是否成功、哪里有问题、结论是什么
- 保存 JSON 明细和文本摘要，便于后续对比

## 快速使用

下载或克隆仓库后，双击运行：

```text
Run-Codex-NetworkFullCheck.cmd
```

运行完成后，窗口会显示中文摘要。报告会保存到同目录下的：

```text
network-check-reports
```

## 命令行使用

单次检查：

```powershell
powershell -ExecutionPolicy Bypass -File .\Codex-NetworkFullCheck.ps1
```

持续采样 5 分钟，用来抓间歇性问题：

```powershell
powershell -ExecutionPolicy Bypass -File .\Codex-NetworkFullCheck.ps1 -DurationSeconds 300 -IntervalSeconds 10
```

指定目标：

```powershell
powershell -ExecutionPolicy Bypass -File .\Codex-NetworkFullCheck.ps1 -Targets api.openai.com,chatgpt.com,www.baidu.com
```

## 结果怎么看

重点看这三段：

- `目标访问结果`：每个域名的 DNS、TCP443、TLS、HTTPS 是否成功
- `哪里有问题`：只列 FAIL/WARN 项
- `结论`：脚本根据固定规则给出的诊断摘要

常见判断：

- `local FAIL`：更像本机网卡、IP、路由配置问题
- `gateway FAIL`：更像路由器、Wi-Fi、网线或局域网问题
- `dns FAIL`：域名解析问题
- `internet WARN/FAIL`：公网出口、运营商或上游路径抖动
- `tcp/tls FAIL`：HTTPS 连接建立或安全握手异常，和 Codex 应用层问题相关性较高
- `http FAIL`：应用层访问失败，最直接影响 Codex

## 隐私说明

这个工具不调用 LLM，不上传报告，不修改系统网络设置。检测结果只保存在本机目录。

## License

MIT
