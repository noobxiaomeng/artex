export const settingsRuntimeMessages = {
  "settings.vulnIntel": ["漏洞情报", "Vulnerability intelligence"],
  "settings.keywords.vulnIntel": [
    "漏洞情报 CVE EPSS KEV NVD CISA 离线库 同步 提醒 search_cve",
    "vulnerability intelligence CVE EPSS KEV NVD CISA offline database sync notifications search_cve",
  ],
  "settings.keywords.evidence": ["证据 回验 evidence report_finding", "evidence verification report_finding"],
  "settings.keywords.idleStop": ["空转 止损 无写回 idle stop", "idle stop no writes inactivity"],
  "settings.keywords.budget": ["预算 token 调用上限 budget", "budget tokens call limits"],
  "settings.evidenceTitle": ["证据逐字回验", "Verbatim evidence verification"],
  "settings.evidenceHelp": [
    "Agent 上报漏洞（report_finding）时，把 evidence 里的关键片段（路径、域名、哈希、流量编号等）逐个到本意图的工具输出与绑定流量里找出处。",
    "When an Agent reports a finding, key evidence fragments (paths, domains, hashes and traffic IDs) are checked against this intent's tool output and bound traffic.",
  ],
  "settings.evidenceModesHelp": [
    "仅提示：只在返回里告诉 Agent 哪些片段没找到出处，漏洞照常入库；打回：一个出处都没有的上报不入库。",
    "Warn: tell the Agent which fragments lack a source but save the finding. Reject: do not save a report when no fragment has a source.",
  ],
  "settings.evidenceDefault": ["默认「仅提示」。切换对正在运行的任务立即生效。", "Warn is the default. Changes apply immediately to running tasks."],
  "settings.evidenceLevel": ["核对档位", "Verification level"],
  "settings.idleStopTitle": ["空转止损", "Idle-run stopping"],
  "settings.idleStopHelp": [
    "以「有没有写回」（事实 / 资产 / 漏洞 / 情报）判断 Agent 是不是在空转，三层各管各的：执行者一次运行里连续若干次调用工具都没有写回，先提示它把已经确认的结果写回再收手；规划者连续两轮没有派意图或判定目标，下一轮带硬指令；整个任务连续多久没有任何写回，自动收尾并留一条记录（显示为「空转停止」，可以继续）。",
    "Detect idle Agents by whether they write facts, assets, findings or intelligence. After repeated Worker calls without a write, prompt the Worker to save confirmed results. After two Planner rounds without an intent or goal decision, issue a firm instruction. Stop a task after the configured period without writes and retain a resumable idle-stop record.",
  ],
  "settings.idleStopZero": ["哪一项填 0 就关掉哪一层（规划者那一层只是一段提示，不单独设开关）。", "Set either limit to 0 to disable that layer. The Planner layer is only an instruction and has no separate switch."],
  "settings.idleStopReset": ["模型调用失败、人工续跑会让任务级的计时重新开始。", "Model-call failures and manual continuation reset the task-level timer."],
  "settings.idleWorkerCalls": ["执行者连续无写回的工具调用次数", "Consecutive Worker tool calls without a write"],
  "settings.idleTaskMinutes": ["任务连续无写回的时长（分钟）", "Task inactivity without writes (minutes)"],
  "settings.saveIdleStop": ["保存空转止损", "Save idle-run limits"],
  "settings.idleStopInvalid": ["空转止损：两项都要填 0 或正整数，任务时长填 0 或不小于 5 的分钟数", "Idle-run limits require zero or positive integers; task duration must be 0 or at least 5 minutes"],
  "settings.idleStopSaved": ["空转止损已保存：执行者 {{rounds}} 次 · 任务 {{duration}}", "Idle-run limits saved: {{rounds}} Worker calls · task {{duration}}"],
  "settings.idleTaskDisabled": ["关闭", "disabled"],
  "settings.idleTaskMinutesValue": ["{{count}} 分钟", "{{count}} minutes"],
  "settings.budgetTitle": ["预算网关", "Budget gateway"],
  "settings.budgetHelp": [
    "按 token 与模型调用数给 Agent 设上限，两层各管各的：整个任务一份、每条意图的一次运行一份。花到 80% 提醒一次（活动里留一条「预算提醒」，规划者接下来开始收尾），到 100% 自动收尾——任务级收尾后显示为「预算停止」，意图级收尾后该意图显示为「预算耗尽」，已写入的事实和资产都保留。",
    "Limit Agent tokens and model calls independently for each task and each intent run. At 80%, record a budget reminder and ask the Planner to wrap up. At 100%, finish automatically with a task budget-stop or intent budget-exhausted state. Saved facts and assets are retained.",
  ],
  "settings.budgetEffective": ["改了之后下一轮规划、下一条意图生效。时长不在这里设（任务是「超时时间」，意图是运行时长）。", "Changes apply to the next planning round or intent run. Configure task timeout and intent duration separately."],
  "settings.wholeTask": ["整个任务", "Whole task"],
  "settings.tokenLimitWan": ["token 上限（万）", "Token limit (10,000s)"],
  "settings.callLimit": ["调用数上限", "Model call limit"],
  "settings.singleIntent": ["单条意图（一次运行）", "Single intent run"],
  "settings.saveBudget": ["保存预算网关", "Save budget gateway"],
  "settings.budgetInvalid": ["预算网关：四项都要填 0 或正整数（token 填「万」，调用数填次数）", "All four budget fields require zero or positive integers; tokens are entered in units of 10,000"],
  "settings.callsValue": ["{{count}} 次", "{{count}} calls"],
  "settings.budgetSavedDetail": ["预算网关已保存：任务 {{task}} · 意图 {{intent}}", "Budget gateway saved: task {{task}} · intent {{intent}}"],
  "settings.progress.rollback_unprotected": [
    "警告：写入升级标记失败，本次升级将没有自动回滚保护",
    "Warning: The update marker could not be written. This update will not have automatic rollback protection.",
  ],
  "settings.searchTestSucceeded_one": [
    "搜索测试成功 · {{backend}} 返回 {{count}} 条结果",
    "Search test passed · {{backend}} returned {{count}} result",
  ],
  "settings.searchTestSucceeded_other": [
    "搜索测试成功 · {{backend}} 返回 {{count}} 条结果",
    "Search test passed · {{backend}} returned {{count}} results",
  ],
  "settings.egressSkip.no_proxy": ["输入框为空，未配置代理", "The field is empty; no proxy is configured"],
  "settings.egressSkip.saved_proxy_active": [
    "输入框为空；已保存的代理仍在生效",
    "The field is empty; the saved proxy is still active",
  ],
  "settings.egressWarning.pending_direct": [
    "此地址尚未保存，Agent 当前仍使用 {{proxy}}。保存后即改为直连。",
    "This change is not saved. Agents still use {{proxy}}. Saving will switch to a direct connection.",
  ],
  "settings.egressWarning.pending_proxy": [
    "此地址尚未保存，Agent 当前仍为直连。上方结果对应输入框中的值，保存后生效。",
    "This address is not saved. Agents still connect directly. The test uses the value in the field; save it to apply.",
  ],
  "settings.egressWarning.pending_change": [
    "此地址尚未保存，Agent 当前仍使用 {{proxy}}。上方结果对应输入框中的值，保存后生效。",
    "This address is not saved. Agents still use {{proxy}}. The test uses the value in the field; save it to apply.",
  ],
  "settings.egressWarning.socks_without_capture": [
    "当前是「关闭捕获 + socks5」：本测试用的是 Go 客户端（一定遵守代理），但 agent 的工具不一定——curl 能走，python urllib 会直接报错。所以这里通不代表工具都能走；要稳定生效请开启流量捕获（由 MITM 亲自拨号）。",
    "Traffic capture is disabled with SOCKS5. This test uses a Go client that respects the proxy, but Agent tools may behave differently: curl supports it, while Python urllib may fail. A successful test does not guarantee all tools will work. Enable traffic capture to let the MITM proxy handle connections.",
  ],
  "settings.egressWarning.same_ip": [
    "直连与代理的出口 IP 相同（{{ip}}）：可能代理未生效、只是透明转发，也可能跳板机与本机在同一 NAT 后面（出口本来就相同）。要区分：在「自定义 IP 探测服务」里填一台内网回显服务，看它看到的源 IP 是否变成了跳板机。",
    "Direct and proxy connections have the same outbound IP ({{ip}}). The proxy may be inactive, forwarding transparently, or sharing the same NAT as this computer. Use a private-network echo service as the custom probe and check whether it sees the proxy host’s source IP.",
  ],
  "settings.egressWarning.capture_direct": [
    "已开启流量捕获，但全局代理为空：捕获只负责记录，出口仍是直连。",
    "Traffic capture is enabled, but no global proxy is configured. Capture records traffic; outbound connections are still direct.",
  ],
  "settings.egressWarning.loopback_proxy": [
    "代理地址是回环地址（127.0.0.1 / localhost）。如果 ARTEX 跑在容器里，这里的 127.0.0.1 指容器自身，连不到宿主机上的代理；请改用宿主机的可达 IP（如 http://192.168.x.x:端口）。",
    "The proxy uses a loopback address (127.0.0.1 / localhost). Inside a container this refers to the container itself, not the host proxy. Use a reachable host IP, such as http://192.168.x.x:port.",
  ],
  "error.demo_basic_auth_disabled": [
    "演示模式不支持修改 HTTP Basic Auth，请在实际部署中配置",
    "HTTP Basic Auth cannot be changed in the demo. Configure it in a deployed instance.",
  ],
} satisfies Record<string, readonly [string, string]>;
