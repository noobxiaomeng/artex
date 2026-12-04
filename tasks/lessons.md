# Lessons · 教训记录（被纠正后更新）

> 格式：日期 | 来源 | 教训 | 后续防线

2026-11-18 | 自查（过程教训） | Windows 下用 python 批量改 Go 源码时，CRLF 文件让精确文本替换静默失配（replace 不报错），且 git-bash heredoc 里的反引号会被 shell 吃掉 | 涉及既有文件的批量改动优先用 Edit 工具（自带行尾与精确匹配处理）；python 批改后必须 `go build` 立即验证并 grep 抽查替换计数
2026-11-18 | 自查 | Edit 的 old_string 若只覆盖函数头几行、new_string 却包含超出头部的结构（如完整 switch 分支），会在替换点留下孤儿旧函数体，造成括号失衡与连锁语法错误 | new_string 的结构边界必须与 old_string 完全对齐；大函数改造先读完整段再一次性替换
2026-11-18 | 自查 | 多轮 git stash 验证基线时，恢复命令用 `mv /tmp/tm/*.go server/` 通配把本应回 agent/、db/ 的测试文件错放进了 server/ | 恢复文件用显式逐文件 mv 并带目标目录；stash 流程后必跑 `go build ./...`（排除 data）确认无错位
2026-11-18 | 工程取舍 | findings 的 llm_profile/task_mode/src_rules_sha 三列暂不自动写入：pinned worker 的 profile 归因在落库点拿不到准确值，写错比不写糟 | 三列已建（schema 预留），待后续在 server 侧拿得到准确任务级 profile/mode 时回填；metrics 端点对空值维度自动跳过
2026-11-18 | 环境 | `go mod tidy` 在 data/ 污染的模块里不可安全执行（会尝试解析 data 下外部项目的 import 并写入 go.sum，且引发依赖漂移） | 主仓依赖整理前必须先解决 data/ 的模块隔离（迁移出模块根或加 go.work 排除）；本轮 go.mod 遗留依赖（gin/wire/redis/zap，无引用）按用户指示原样提交
2026-11-18 | 环境 | Clash Verge（verge-mihomo）进程在、端口监听在，但代理隧道完全不转发（国内外都 000）；而本机直连 github 反而可用 | 推送前先 `curl -x` 实测隧道；代理坏了先试一次直连再报告，不无限重试
