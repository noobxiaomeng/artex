# OOB 带外检测：Burp Collaborator 优先

> 来源: round16（2026-11-14）——平台已接入 burp MCP（SSE 127.0.0.1:9876），OOB 检测从公共 dnslog 平台升级为自有 Collaborator。

## 何时用

- SSRF / XXE / JNDI / 反序列化 URLDNS / 盲注 XSS / SSRF-to-IMDS 等一切「回声在外部交互」的判活。
- 公共 dnslog（dnslog.cn / ceye.io / interact.sh）只在 burp MCP 不可用时兜底。

## 平台内标准流程（burp MCP）

```
1. generate_collaborator_payload
   → 得到唯一 payload 域（如 xxx.oastify.com）；每次判活用一个新 payload，
     多变体并发时给每个变体独立 payload（标识符写进子域前缀，如
     v1.xxx.oastify.com / v2.xxx.oastify.com），事后按前缀区分是哪一枪出网。
2. 注入目标（url= / jndi:ldap:// / URLDNS "http://<payload>" / XXE SYSTEM 等）。
3. get_collaborator_interactions
   → DNS/HTTP/SMTP 交互记录：有命中 = 带外通道成立。
4. 证据落盘：payload 值、交互类型与时间戳、对应请求整包，进 finding 的
   evidence（vuln-report-format 证据链要件）。
```

## 判读纪律

- **DNS 命中 ≠ 漏洞成立**：DNS 只证「出网请求发生」；SSRF 要补「内网可达性/协议可用」证据（如 IMDS 路径回显、内网端口差分），JNDI 要补「回连加载」证据链再定级 RCE；只有 DNS 的按 SSRF-盲出网/存在注入点 中低档记，报告写清「已证实出网，未证实回显」。
- 同 payload 复用会让归因变糊——一枪一 payload。
- Collaborator 无命中且目标疑似过滤出网：换 https/dns 两种载体再试一轮；仍无 → 记否定观察（带判据），不为「可能被过滤」硬报。

## 兜底（burp MCP 不可用）

申请公共 dnslog 域（dnslog.cn / ceye.io / interact.sh），流程同上，人工去平台页面查记录；判读纪律不变。

## 关联

- 知库/ssrf-test.md、jndi-injection-test.md、xxe-test.md、deserialization-test.md（各类型的注入点写法）
- burp MCP 工具（worker/pentest 可见）：generate_collaborator_payload / get_collaborator_interactions / create_repeater_tab（变体重放）
