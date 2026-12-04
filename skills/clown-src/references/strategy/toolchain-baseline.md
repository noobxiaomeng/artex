# 平台工具链基准（2026-11-14 round16 装机，绝对路径以此为准）

> 来源: round16 实装验活。KB 旧命令里的裸命令名（nuclei/ffuf/sqlmap…）一律按本表路径替换执行；PATH 命中的 httpx 是 Python 库版，**渗透用途必须用 PD 版绝对路径**。

## 工具-路径-验活版本

| 工具 | 绝对路径 | 版本（实测） | 用途 | 速率纪律 |
|---|---|---|---|---|
| ffuf | `E:\gopath\bin\ffuf.exe` | 2.1.0-dev | 目录/参数/子域 fuzz | `-rate` 对齐 recon-active-probe-discipline 默认（串行/低速率起步），字典用小型高命中表 |
| nuclei | `E:\gopath\bin\nuclei.exe` | v3.11.1 | 1day/暴露面/误配扫描 | 模板已装 `~/nuclei-templates`；只跑 `-severity critical,high` 与 `http/exposures`、`http/misconfiguration`（模板路径必须带 `http/` 前缀，裸 `exposures/` 解析为 0），不当开场全量 |
| httpx (PD) | `E:\gopath\bin\httpx.exe` | v1.12.0 | 存活/标题/技术栈批量探 | 批量并发 `-t 10`（-threads）起步，目标敏感即降 |
| subfinder | `E:\gopath\bin\subfinder.exe` | v2.17.0 | 被动子域枚举 | 被动源无压力；结果过 httpx 探活再进队列 |
| sqlmap | `F:\pentools\sqlmap\sqlmap.py`（python） | 1.10.11 | 注入自动化利用 | 仅授权目标；`--delay` 显式设；禁 `--dump`/`--os-shell`/`--risk=3` 打生产（对齐 injection-test 本枪纪律） |
| jwt_tool | `F:\pentools\jwt_tool\jwt_tool.py`（python） | — | JWT 全家族篡改 | 本地操作无目标压力 |
| ysoserial | `F:\pentools\ysoserial-all-v0.0.6.jar`（`F:\jdk\jdk-21\bin\java -jar`） | v0.0.6 | Java 反序列化 payload 生成 | 仅生成；投递按各篇纪律 |
| dirsearch | `F:\python311\Scripts\dirsearch.exe` | v0.5.0 | 目录扫描（备用） | 默认全工具最慢档 |
| 竞态执行器 | `skills/clown-src/bin/single_packet_race.py` | — | 单包竞态（last-byte sync） | copies ≤20；消耗型资源先 2-3 副本确认可回滚 |
| ddddocr | `%USERPROFILE%\.ddddocr_cache\ddddocr.exe`（服务 127.0.0.1:8000） | v6.0.6 | 验证码 | 见 ddddocr skill |
| burp MCP | MCP `burp`（worker/pentest 可见） | 25+ 工具 | repeater/collaborator/history | 见 oob-detection.md |

## 调用约定

- KB/Playbook 里的裸命令（`nuclei …`/`ffuf …`/`java -jar ysoserial.jar`）= 按本表换成绝对路径后执行；
- 新 KB 优先直接写绝对路径；
- 工具升级/迁移只改本文件，KB 不逐篇改。

## 关联

- references/strategy/recon-active-probe-discipline.md（速率总纪律）
- references/playbooks/oob-detection.md（burp MCP 合同）
