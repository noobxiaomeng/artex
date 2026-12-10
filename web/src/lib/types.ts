// ARTEX domain model — types used across the UI.
// Derived from the functional spec (section 7: 关键数据形状).

export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";

// Keep these limits aligned with db.MaxTaskRemarkRunes and db.MaxTaskWorkerCount.
export const MAX_TASK_REMARK_RUNES = 2000;
export const MAX_FINDING_REMARK_RUNES = 2000;
export const MAX_TASK_WORKER_COUNT = 50;

// Parse the optional worker-count input without silently changing invalid values.
// An empty field means 0 (use the global default); every other value must be an
// integer in the backend's accepted range.
export function parseWorkerCountInput(value: string): number | null {
  const trimmed = value.trim();
  if (trimmed === "") return 0;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed)) return null;
  if (parsed < 0 || parsed > MAX_TASK_WORKER_COUNT) return null;
  return parsed;
}

export interface Task {
  numeric_id?: number; // Underlying numeric identity when demo route IDs use aliases.
  distinct_findings?: FindingDistinctStats;
  id: string;
  remark?: string;
  worker_count?: number; // 本任务 Worker 数;0/缺省=用全局默认
  worker_actual_count?: number; // 当前存活的 Worker pool loops，含缩容退出中的 loops
  worker_target_count?: number; // 当前期望的 Worker slots 数量
  name?: string; // 可选任务名称;空/缺省=未命名,展示时回退到描述
  category_id?: number;
  category_name?: string;
  mode?: "standard" | "src"; // standard(默认省略)=通用渗透;src=SRC 提交导向(低危不写报告/规则强约束)
  engagement_mode?: string; // 作战模式 key（后端内置定义）；缺省=没绑
  engagement_stage?: string; // 作战进度的当前阶段 id；缺省=还没推导过
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  no_result_seconds?: number;
  no_result_min_findings?: number;
  no_result_min_severity?: "" | "low" | "medium" | "high" | "critical";
  stop_reason?: string;
  created_at: string;
  created_unix?: number;
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  run_seconds?: number; // backend-computed active runtime seconds
  active_run_seconds?: number; // completed running segments in seconds
  run_segment_started_unix?: number; // current running segment start; 0 when inactive
  paused?: boolean;
  pause_reason?: string;
  reconnect?: { attempt: number; max: number; next_at?: number; exhausted: boolean; last_error?: string };
  queued?: boolean;
  active?: boolean;
  in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; // 已登记漏洞数(按严重度分档)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[] | null; // associated company scopes; backend sends null when none (no omitempty); current company assets join the task at creation
  share_global_assets?: boolean; // opt-in global asset visibility; default false
  coverage_enabled?: boolean; // 资产覆盖度功能开关(创建时定,默认开)；false=不计算/不展示覆盖度
  profile?: string; // 档位 key（general|src|redteam）；空串或缺省=未挂档位
  stance?: string; // 执行口径（standard|no_refusal）
  profile_version?: string; // 档位定义版本；空串=无快照
  scope_frozen_at?: string; // 初始范围冻结时间（RFC3339）；缺省=未冻结
  proxy_route?: TaskProxyRoute;
}

export interface TaskProxyRoute {
  mode: "inherit" | "direct" | "pool" | "proxy" | string;
  proxy_pool_id?: string;
  proxy_url?: string;
  effective_proxy?: string;
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  goal: string;
  remark?: string; // 预设备注
  category_id?: number | null; // 预设分类；null/缺省=无
  intercept_rules?: AssetInterceptRuleInput[]; // 预设的任务级拦截/允许规则
  worker_count?: number; // 预设 Worker 数;0/缺省=用全局默认
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  cleanup_warning?: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // 归属公司资产 id；空=未归属
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: Record<string, unknown>[];
  method?: string;
  params?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// 力导向「资产覆盖图」的一个节点。key 唯一：资产="a:<id>"、公司="c:<id>"、
// 无资产行的根域名="r:<domain>"。in_scope=false 的是仅用于连线的灰色上下文节点。
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
  zone?: "internet" | "boundary" | "internal";
  zone_reason?: string;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
  truncated?: boolean;
}

// 某资产在本任务探索图里关联到的意图/事实/发现（覆盖图节点抽屉用）。
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// 任务测试范围的一条（覆盖度分母 + 授权边界）。
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // 后端 JOIN companies 解析，仅 kind=company 有值
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual" | "pending";
  reason?: string;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

// 新增企业时提交的结构化资产范围规则。
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// 资产范围写入的结果。errors 是本次提交里不合法的行；warnings 是与本次提交无关、
// 但会让归属结果不符合预期的既有数据问题（如 ip 字段存了主机名的资产）。
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// 公司资产范围规则的一条（归属唯一真值来源）。
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // kind=domain 时有值
  net?: string; // kind=ip|cidr 时有值
  value?: string; // kind=icp|keyword 时可能由后端直接返回
  raw: string; // 原始用户输入，用于显示和回填
  reason?: string;
}

// 企业：type=company 的资产节点 + 图标 + 资产计数 + 资产范围规则。
export interface Company {
  id: number;
  name: string;
  logo?: string; // 远程图标 URL；空则前端用名称首字母
  asset_count: number;
  scope?: ScopeRow[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // 意图假删除(state='deleted')时的删除原因
}

// 播报板一页:按创建顺序分页的节点 + 这一页涉及的边 + 边另一端的节点(refs,按 id 索引),
// 这样每条播报都能说清「从哪来、产出了什么」,而不用把整张图拉下来。
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // 节点 id → 该节点锚定的资产(播报板展开时顺带展示,含本页节点与其邻居)。
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// 目标管理卡片用的目标(后端已把 payload 拆成 text/vulnclass)。
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  state: string; // GoalState
  origin?: string;
  ts: string;
}

// 约束管理卡片用的操作约束(allow=允许 / deny=禁止)。
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// 漏洞处置状态:待处理 / 处理中 / 已确认 / 已处理 / 已修复 / 误报 / 忽略 / 重复 / 风险接受。
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted";

// FindingAsset 是一个漏洞绑定的资产(已在后端预渲染 label)。
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

export interface Finding {
  case_id?: string;
  traffic_count?: number;
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  id: string;
  finding_id?: string; // 独立 findings 表的行 id,状态更新的句柄(任务内旧节点可能缺失)
  vulnclass: string;
  name?: string; // 漏洞名称;为空时展示回退到 vulnclass
  severity: Severity;
  cvss4_vector?: string;
  cvss4_score?: number;
  cvss4_nomenclature?: string;
  cve?: string; // 关联的 CVE 编号(模型上报时给了才有)
  kev?: boolean; // 关联的 CVE 在 CISA 已知在野利用目录里(给了编号才带这一项,true / false 都明写)
  kev_added?: string; // 在野利用目录的收录日期(YYYY-MM-DD),不在目录里没有
  status: FindingStatus;
  intake_status?: "unevaluated" | "eligible" | "rejected" | "needs_review"; // SRC 收录裁决(与技术复现分开)
  intake_reason?: string;
  summary: string;
  evidence: string;
  remark?: string; // 人工备注
  report?: string; // 详细报告(Markdown);仅详情接口返回,列表为空
  report_conversation_id?: number;
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  ts: string;
}

// FindingsPage 是发现列表的服务端分页响应。
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // 可选任务名称;空/缺省=未命名
  task_description: string;
  task_status: string;
  task_stop_reason?: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats 的计数跟随列表筛选，不受分页影响；类型和任务选项保留全局范围。
export interface FindingStats {
  distinct?: FindingDistinctStats;
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
  /** 当前筛选口径下的收录裁决漏斗计数 */
  intake_eligible: number;
  intake_rejected: number;
  intake_needs_review: number;
  intake_unevaluated: number;
}

// FindingTaskOption 是发现页「按任务」筛选下拉的一项:有漏洞的任务(描述为空表示任务已删除,
// 前端回退展示 id)及其漏洞条数。
export interface FindingTaskOption {
  id: string | number;
  name?: string; // 可选任务名称;空/缺省=未命名
  description: string;
  count: number;
}

// FindingQuery 是发现列表分页/筛选/排序参数。
export type FindingIntake = "eligible" | "rejected" | "needs_review" | "unevaluated";

export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  /** SRC 收录裁决维度（与 status 正交）；"all"/缺省 = 不过滤 */
  intake?: "all" | FindingIntake;
  vulnclass?: string;
  task?: string; // 任务 id;"all"/空 = 不按任务筛选
  query?: string;
  sort?: "severity" | "time";
  timeDirection?: "asc" | "desc"; // Missing = newest first; secondary to severity when sort="severity".
  from?: string; // ISO timestamp, inclusive
  to?: string; // ISO timestamp, inclusive
  // 资产树节点 key;选中一个节点 = 选中它的整棵子树。空 = 不按资产筛选。
  assetScope?: string;
}

// ---- Findings by asset (资产视图) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode 是资产树的一个节点。key 形如 a:<id>(资产)、c:<id>(企业)、
// r:<domain>(库里没有资产行的根域名)、__none__(未关联资产)。
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // 直接挂在该资产上的发现数
  total: number; // 含子孙、按发现去重
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET 与后端 db.FindingUnassignedAsset 对应。
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request"; // user-approval request from the intercept layer

// ChatAttachment 是一次上传的文件:path 相对该会话/任务工作目录(即 agent 的 CWD)。
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // 绝对路径(scope=staging 暂存上传时返回;建任务前把它写进描述)
}

export interface Activity {
  seq: number;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
  // 全员轮转时这个角色的请求由这些配置轮流应答（从任务链游标起、未耗尽的）；
  // 缺省 = 始终跑在上面那一个配置上。
  rotating?: string[];
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 调度，仅自定义 agent) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // 定时:每 N 秒(0=不定时)
  on_finding: boolean; // 任意任务发现 finding 时触发
  on_goal_met: boolean; // 任意任务达成目标时触发
  on_task_timeout: boolean; // 任意任务超时时触发
  on_tool_call: boolean; // 选中工具被调用(执行完成)时触发
  on_task_create: boolean; // 任意任务被创建时触发
  interval_message: string; // 各触发条件的独立用户消息
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // on_tool_call 选中的工具 key(至少一个)
  last_fire?: string;
}

export interface TaskSchedule {
  id: number;
  name: string;
  remark?: string;
  enabled: boolean;
  timezone_mode: "beijing" | "system";
  timezone?: string;
  schedule_type: "once" | "weekly";
  run_date?: string;
  end_date?: string;
  weekdays: number[];
  start_time: string;
  end_time?: string;
  start_immediately: boolean;
  proxy_mode?: "inherit" | "direct" | "pool" | "proxy" | string;
  proxy_pool_id?: string;
  proxy_url?: string;
  effective_proxy?: string;
  status: "waiting" | "running" | "outside" | "completed" | "error" | "paused";
  last_window_key?: string;
  last_transition_at?: string;
  last_error?: string;
  next_start?: string;
  next_end?: string;
  run_count?: number;
  last_run_at?: string;
  task_ids: number[];
  history?: Array<{
    id: number;
    task_id?: number;
    action: string;
    success: boolean;
    message: string;
    created_at: string;
  }>;
}

// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive" | "not_reproduced";
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

/** 漏洞时间线上的一笔（GET /api/exploration/findings/{id}/events；事件从哪来见 db/finding_events.go）。 */
export interface FindingEvent {
  id: string; // 后端按字符串给（json:"id,string"），与 FindingCaseEvent 一致
  actor: string; // system / auto_intake / auto_review / retester / user / worker …
  kind: string; // created / status_changed / intake_changed / retest_verdict / evidence_verified …
  from_value?: string;
  to_value?: string;
  evidence_version?: number;
  meta: Record<string, unknown>;
  created_at: string;
}

export interface Conversation {
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  agent_key: string;
  title: string;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  // Sandbox the conversation's commands actually use. task → that task's container.
  sandbox_scope?: string;
  sandbox_owner_id?: string;
  created_at: string;
  updated_at: string;
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

// 批量改分类的逐任务结果。失败只可能是任务已被删除，分类本身的写入是原子的。
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  daily: ProfileDayUsage[];
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

/** 一个任务的预算用量（GET /api/budget/usage）。花销聚合自同一张 llm_usage；限额 0 = 不设；
 *  state 是服务端按 80% / 100% 判的任务级位置（只看 token 与调用数，不看时长）。 */
export interface BudgetUsage {
  spent_tokens: number;
  spent_calls: number;
  task_budget_tokens: number;
  task_budget_calls: number;
  intent_budget_tokens: number;
  intent_budget_calls: number;
  timeout_seconds: number;
  first_run_at: number; // unix 秒；0 = 还没起跑
  state: "ok" | "warn" | "exhausted";
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
  sandbox_scope?: string;
  sandbox_owner_id?: string;
  container_id?: string;
  session_id?: string;
  intent_id?: number;
  src_ip?: string;
}

export interface TrafficResp {
  enabled: boolean;
  store_error_traffic?: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
}

// Full raw request/response of one exchange (lazy-loaded on row select).
export interface TrafficDetail {
  req: string;
  resp: string;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// ---- App settings (runtime toggles) ----
/** 证据逐字回验的档位（Settings.evidence_verify）。 */
export type EvidenceVerifyMode = "off" | "warn" | "block";

export interface Settings {
  traffic_capture: boolean;
  /** 是否向可见 Agent 暴露浏览器 MCP 的截图工具。默认开启。 */
  browser_screenshot_enabled?: boolean;
  /** 是否在报告截图右上角显示截图保存时间。默认开启。 */
  browser_screenshot_timestamp_enabled?: boolean;
  /** 是否向 Agent 注入统一 OPSEC 准则。默认关闭。 */
  opsec_enabled?: boolean;
  credential_agent_enabled: boolean;
  credential_traffic_binding: boolean;
  task_intelligence_enabled: boolean; // 默认开启；关闭不注入情报工具或提示
  task_auto_title_enabled: boolean; // Agent 创建任务时自动生成任务名称
  chat_auto_title_enabled: boolean; // 对话首条消息后自动生成会话标题
  agent_traffic_binding: boolean; // Agent 自动绑定流量证据；不影响人工绑定
  evidence_verify: EvidenceVerifyMode; // 证据逐字回验档位：off 不核对 / warn 提示 / block 入库前打回
  idle_stop_rounds: number; // 空转止损：执行者连续多少次工具调用没写回就收场
  idle_stop_seconds: number; // 空转止损：任务连续多少秒没写回就自动收尾
  task_budget_tokens: number; // 预算网关：整个任务的 token 上限
  task_budget_calls: number; // 预算网关：整个任务的模型调用数上限
  intent_budget_tokens: number; // 预算网关：单条意图一次运行的 token 上限
  intent_budget_calls: number; // 预算网关：单条意图一次运行的调用数上限
  llm_record: boolean; // LLM 录制开关（默认关）；关闭时不记录任何 LLM 调用
  // Web search. brave_key_set / tavily_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "deepseek"
  brave_key_set: boolean;
  tavily_key_set: boolean;
  deepseek_search_key_set: boolean;
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  deepseek_search_api_key?: string;
  // 独立出口代理(http/https/socks5)，用于访问搜索端点；与记录流量的 MITM 代理无关。空=直连。
  web_search_proxy?: string;
  // 全局出口代理(http/https/socks5，可带 user:pass)，所有目标流量走它。开启流量捕获时作为
  // MITM 上游；关闭捕获时直接注入 agent 的 bash/WebFetch。空=直连。
  global_proxy?: string;
  proxy_pool?: ProxyPoolEntry[];
  proxy_pool_active_id?: string;
  proxy_pool_switch_log?: ProxySwitchLog[];
  proxy_rotate_timed_enabled?: boolean;
  proxy_rotate_interval_seconds?: number;
  proxy_rotate_on_failure?: boolean;
  proxy_rotate_strategy?: "sequential" | "random";
  proxy_health_fail_threshold?: number;
  proxy_health_cooldown_seconds?: number;
  proxy_health_check_interval_seconds?: number;
  proxy_reconnect_max_attempts?: number;
  proxy_reconnect_interval_seconds?: number;
  show_egress_ip?: boolean; // 在顶栏显示直连 / 全局代理出口 IP；默认关闭
  egress_probe_url?: string; // 自定义 IP 探测服务；空=默认公共回显服务
  python_interpreter?: string; // 自定义脚本工具的 python 解释器路径(空=运行时检测)
  workers?: number; // 并发工作 agent 数(默认3)；热更新跟随全局配置的任务
  worker_pools: WorkerPool[];
  // 任务并发上限:同时「运行中」的任务数上限。关闭=不限;开启后新建任务超限则排队,有空位自动启动。
  task_concurrency_enabled?: boolean; // 默认 false
  task_concurrency_limit?: number; // 开启后默认 5
  // LLM 轮询(故障转移)。默认关；开启后「未指定模型」的 agent 在当前配置不可用
  // （余额不足/key 失效/限流/服务异常）时自动切到下一个配置。
  llm_pool_enabled?: boolean; // 默认 false
  // 绑定了指定配置的 agent/任务失败时是否也回落到轮询链。默认 false = 绑定即独占。
  llm_pool_bind_fallback?: boolean;
  // 全员轮转：每次调用在轮询链的配置间轮流选链首（任务自己的 LLM 配置链同理）。
  // 默认 false；仅在 llm_pool_enabled 时生效；指定了模型的 agent 不受影响。
  llm_pool_rotate?: boolean;
  // 操作约束注入范围(默认都开):把任务的 allow/deny 约束拼进对应 agent 的系统提示。
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // 实验功能:noa 模型驱动上下文压缩(默认关)。开启后平台接入的四类 agent(planner/
  // worker/主 agent/对话)由 noa 接管上下文压缩,取代内置 compaction;每 run 读一次,对
  // 之后启动的 run 生效。
  noa_compaction?: boolean;
  // ---- 漏洞 IM 推送（渠道本身是独立资源，见 /api/notify/*，这里只有三项全局配置）----
  notify_enabled?: boolean; // 推送总开关，默认开；用于维护期一键止血
  notify_public_base_url?: string; // 漏洞详情回链的外部访问地址；空=消息不带回链
  notify_digest_interval_min?: number; // 汇总模式周期（分钟），默认 30
}

export interface ProxyPoolEntry {
  id: string;
  url: string;
  name?: string;
  remark?: string;
  enabled: boolean;
  egress_ip?: string;
  latency_ms?: number;
  last_error?: string;
  last_checked_at?: string;
  consecutive_failures: number;
  health: "healthy" | "unhealthy-cooling" | "disabled" | string;
}

export interface ProxySwitchLog {
  at: string;
  from: string;
  to: string;
  reason: string;
}

export interface WorkerPool {
  profile_id: string;
  workers: number;
}

// ---- 漏洞 IM 推送 ----

// NotificationFilter 是渠道的过滤条件，字段全部可选，缺省即不过滤。
// 后端对所有字段都不加校验：配置畸形时按「命中」处理（宁可多推不可漏推）。
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // 空=不限；非空则要求与漏洞所属任务有交集
  asset_ids?: number[]; // 空=不限；非空则要求与漏洞锚定资产有交集
  vulnclass_include?: string[]; // 空=全收；非空则要求漏洞类型命中任一关键词（大小写不敏感子串）
  vulnclass_exclude?: string[]; // 命中任一关键词即排除（排除优先于包含）
  on_status_change?: boolean; // 是否也接收漏洞处置状态变更事件
}

// NotificationChannel 是一个渠道实例。config 的字段随 kind 而异，
// 且凭据字段在读取时被替换成 "__masked__" 开头的掩码值——原样回传即表示「不改」。
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys 由后端按渠道类型给出，前端据此渲染密码框与「留空即不改」提示，
  // 不硬编码任何渠道知识。
  secret_keys: string[];
}

// NotificationKind 是 /api/notify/meta 返回的渠道类型元数据。
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery 是一条投递记录，用于投递历史与失败重发。
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
}

// ---- LLM config ----
export interface LLMProfile {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses" | "gemini" | "jev";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // 思考开关(thinking.type): ""=不发送(默认) | "disabled"=关闭 | "enabled"=开启
  thinking_type?: string;
  // 思考强度: ""=不发送(默认) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  is_default: boolean;
  // 轮询顺位：越大越先被选中。激活配置恒为链首，与本值无关。
  priority?: number;
  // true = 不作为故障转移目标（仍可被 agent/任务显式绑定使用）。
  pool_exclude?: boolean;
  // true（默认）= 流式(SSE) | false = 真·非流式(stream:false，一次性返回)。
  streaming?: boolean;
  // 单次回复的输出上限(token)。0 = 不发送该字段，由服务端默认值决定。
  // 注意与 context_window_k 区分：后者是模型总容量，只在本地用于压缩阈值。
  max_tokens?: number;
  // 上限用哪个请求字段名，仅 format="openai" 有意义：
  // ""=max_tokens(默认) | "max_completion_tokens"(OpenAI 推理模型只认它)
  max_tokens_field?: string;
  // 自定义会话头名：非空时每次请求带该 HTTP 头，头值=当前会话/意图的 session id。
  // ""=不发送。用于按 session-id 头做提示缓存/粘性路由的网关。
  session_header_key?: string;
  // 本配置对重试的覆盖（建连/空响应/同 provider 安全窗口）。留空/全 0 = 跟随全局策略。
  retry?: LLMRetryOverride;
}

// ---- LLM 重试策略 ----
// 一层重试的两个旋钮。两者都是「0 = 未配置」：
//   attempts    0=用默认次数 | -1=关闭该层重试 | >0=重试次数
//   interval_ms 0=用默认的指数退避 | >0=改用这个固定毫秒间隔
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// 单个 LLM 配置能覆盖的三层（都是「跟着端点走」的重试）。
export interface LLMRetryOverride {
  connect: LLMRetryRule; // 建连重试：连接重置/超时/429/5xx，流开始前
  empty: LLMRetryRule; // 空响应重试：完成但没有任何内容（仅 openai 格式）
  stream: LLMRetryRule; // 同 provider 安全窗口重试：未交付输出前的断流重放
}

// 全局策略 = 上面三层的默认值 + 两层只有全局的：
//   breaker 轮询熔断（attempts=连续几次瞬时失败熔断，interval_ms=固定冷却时长）
//   intent  意图重跑（worker 以 model_error 收场后整条意图重跑）
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM 轮询（故障转移）----
// 一个配置在轮询链中的位置与健康状态。state:
//   ok       正常
//   degraded 有连续失败但未达熔断阈值
//   tripped  已熔断，冷却期内被跳过（cooldown_secs 为剩余秒数）
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // 是否为当前激活配置（恒为链首）
  excluded: boolean; // pool_exclude：不参与轮询
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  rotate: boolean; // 全员轮转（存着的值；仅 enabled 时生效）
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  id: string;
  key: string; // 内置为 goals/planner/mainagent/worker；自定义为用户自定 key
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // 绑定的 LLM 配置；null/absent = 跟随任务/会话/全局
  max_turns?: number; // 0 = 无限制
  run_seconds?: number; // worker 单次运行墙钟上限(秒)；0 = 无限制
  web_search?: boolean; // 是否启用网络搜索(受系统全局开关门控)
  interactive_shell?: boolean; // 是否启用交互式 shell(持久 PTY 会话工具族)
  // P3 触发后处理策略(仅自定义 agent 有意义)
  trigger_run_mode?: "serial" | "parallel"; // 串行排队 / 每次触发各自并发一个会话
  trigger_merge_mode?: "by_task" | "all" | "none"; // 仅 serial：同任务合并 / 全部合并 / 不合并
  trigger_max_parallel?: number; // 仅 parallel：每 agent 并发上限；0=不限
  // 绑定数量(仅列表接口返回)：可见 MCP / 可见 Skill / 绑定工具
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // 可绑定的 LLM 配置候选(供「默认模型」下拉)；当前绑定见 agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // 已保存的收尾提示词(空=用内置默认)
  wrapup_default?: string; // 内置默认收尾提示词(占位/恢复默认)
  wrapup_max_turns?: number; // 已保存的收尾轮数(0=用内置默认)
  wrapup_max_turns_default?: number; // 内置默认收尾轮数(供 "0=默认N" 提示)
  // 任务级超时收尾词(仅 worker/planner，task_timeout_wrapup_supported=true 时才显示该分区)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- MCP ----
export interface MCPServer {
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  tools?: string[]; // mcp_tools_cache (names only, for the count)
}

export interface MCPTool {
  name: string;
  description: string;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  files: string[]; // files in the skill directory
  // 调用统计（skill_usage 账本）。从未被调用过的 skill：calls=0、last_used 缺省。
  calls: number;
  tasks: number; // 加载过它的任务数（chat 会话不计入）
  usage_agents: string[]; // 加载过它的 agent key
  last_used?: string;
}

// SkillCall 是一次 Skill() 调用（单个 skill 的最近调用列表）。
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = 非任务场景（对话会话）
  session_id: string;
  args_len: number;
}

// MissingSkill 是被点名但不存在的 skill —— "想用但没有"的缺口。
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- Tools (内置工具目录) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // 自定义工具类型
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // 自定义工具执行规格(kind!=builtin)
  deferred?: boolean; // schema 延迟(SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
}

// ---- Stats ----
export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  active_task?: Partial<Task>;
}

export interface SystemMetricValue {
  used_bytes: number;
  total_bytes: number;
  percent: number;
}

export interface SystemMetrics {
  scope: "container" | "unsupported" | string;
  supported: boolean;
  timestamp: string;
  container_metrics: boolean;
  cpu: SystemMetricValue;
  memory: SystemMetricValue;
  disk: SystemMetricValue;
  data_disk: SystemMetricValue;
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  created_at: string;
  updated_at: string;
}

// ---- Asset Intercept Rules（资产拦截：全局黑名单） ----
export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

// action 仅用于任务级规则：block=拦截(禁止测试) allow=允许(白名单)。
export type AssetInterceptAction = "block" | "allow";

// 任务级资产拦截/允许规则的录入项（创建任务、任务详情编辑使用）。
export interface AssetInterceptRuleInput {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  enabled: boolean;
}

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  action?: AssetInterceptAction; // 全局规则不带此字段（恒为拦截）；任务级规则区分 block/allow
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "manual" | "unknown" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "allowed" | "denied" | "timeout";
  reason: string; // 规则 message 或模型判定理由(模型判定带 [模型] 前缀)
  decided_at?: string;
  created_at: string;
}

export interface InterceptPendingSummary {
  count: number;
  agent_names: string[];
}

// JudgeConfig: 模型兜底审批(仅当没有任何拦截规则命中时由模型判断)的全局配置。
export interface JudgeConfig {
  enabled: boolean;
  // 判定方式：closed = 闭式问句(模型只答 8 个固定问题,裁决由服务端代码做出,失败一律转人工)；
  // freeform = 自由策略(模型直接给 allow/ask/deny)。缺省读作 closed。
  mode: "closed" | "freeform";
  profile_id: number; // 0 = 跟随激活/默认配置
  // 判定提示词;GET 未设置时后端回填内置模板全文。闭式下只有定制过的提示词才作为「操作者策略」随输入发送。
  prompt: string;
  // 只读(GET 才有)：库里存的提示词是不是定制过的。闭式下界面据此只显示操作者策略,不显示内置模板。
  prompt_customized?: boolean;
  timeout_seconds: number; // 每次模型审批调用的超时
  retry_count: number; // 审批失败后的额外重试次数，0 = 不重试
  retry_interval_ms: number; // 审批重试间隔（毫秒），0 = 立即重试
  fail_action: "allow" | "ask" | "deny"; // 模型出错/超时/不可解析时的回退
  // 任务里（不是对话里）模型出错 / 超时时的回退；旧后端不返回这一项，按后端的默认值「放行」处理。
  task_fail_action?: "allow" | "ask" | "deny";
  ask_timeout_seconds: number; // 模型判 ask 转人工后的审批等待超时
  ask_timeout_action: "allow" | "deny"; // 审批超时后的默认动作
  incomplete_script_action: "ask" | "model"; // 脚本快照不完整时：人工审查或继续模型审查
  confidence_threshold: number; // Jev 置信度低于此值时转人工
}

// JudgeAnswer: 闭式问句判官对一个固定问题的回答(服务端 intercept/closed_judge.go)。
// answer 只会是 yes / no / unknown；evidence 是不超过 200 字的一行证据。
export interface JudgeAnswer {
  id: string;
  answer: string;
  evidence: string;
}

// JudgeUsage: 模型兜底审批(judge 通道)的累计 token 用量 + 近 N 天每日序列。
export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}
export interface JudgeUsage {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "manual" | "unknown";
  q?: string;
  from?: string;
  to?: string;
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
}

export interface InterceptApprovalPage {
  items: InterceptApprovalRow[];
  total: number;
  total_approximate?: boolean;
  total_capped?: boolean;
  has_more?: boolean;
}

// ── 资产同步 (ScopeSentry 数据源) ──────────────────────────────────────────────
export interface SSProject {
  id: string; // MongoDB ObjectID — used as filter.project
  name: string;
  logo?: string;
  AssetCount?: number;
  tag?: string;
}

export interface SSTask {
  id: string;
  name: string; // used as filter.task
  status?: number;
  progress?: number;
  creatTime?: string;
  endTime?: string;
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// 单个工具的调用统计（/commands/stats）；errors 为其中失败的次数。
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // provider 实际收发的 HTTP 原文：请求为 buildBody() 发出的完整 body（含工具
  // schema），响应为原始 SSE 帧。上面的 request_body/response_body 是归一化视图，
  // 丢弃了工具 schema 与 tool_use 块。旧记录为空。
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  script_capture_status?: "not_applicable" | "complete" | "incomplete";
  script_files?: {
    path: string;
    source?: "file" | "command";
    sha256?: string;
    bytes?: number;
    content?: string;
    complete?: boolean;
    truncated?: boolean;
    read_error?: string;
  }[];
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
  // 闭式问句判官的八问答案(按问题顺序)；规则、自由策略判官和老记录没有。
  judge_answers?: JudgeAnswer[];
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

export interface RepeaterSendRequest {
  method: string;
  http_version?: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  timeout_ms?: number;
  insecure_skip_verify?: boolean;
  use_recording_proxy?: boolean;
  // 归属任务：带了就留档（发送前先过该任务的范围闸门），不带不留。
  task_id?: string;
}

export interface RepeaterSendResponse {
  status: number;
  status_text: string;
  proto: string;
  headers: Record<string, string[]>;
  body: string;
  body_truncated: boolean;
  body_bytes: number;
  elapsed_ms: number;
  url: string;
  error?: string;
  // 留档结果，只在带了归属任务时出现。redacted 表示入库前遮掉了凭据。
  task_id?: string;
  replay_id?: number;
  redacted?: boolean;
  archive_error?: string;
}

// 粘贴解析（Burp 原始报文 / curl 命令）的结果，字段与后端 ReplayParsed 一致。
export interface ReplayParsed {
  format: "burp" | "curl";
  scheme: "http" | "https";
  method: string;
  url: string;
  host: string;
  headers: Record<string, string>;
  header_names: string[];
  body: string;
  content_type?: string;
}

// 请求重发的一条留档：请求、响应与归属任务。凭据在后端入库前已遮掉。
export interface ReplayRecord {
  id: number;
  task_id?: string;
  format: string;
  scheme: string;
  method: string;
  url: string;
  req_headers: Record<string, string>;
  req_body: string;
  status: number;
  status_text: string;
  resp_headers: Record<string, string>;
  resp_body: string;
  resp_body_truncated: boolean;
  duration_ms: number;
  resp_len: number;
  error?: string;
  created_at: string;
  redacted: boolean;
  proto: string;
  final_url: string;
}

// 留档列表里的一条：不带两个正文，几十条一起拉也不重。
export type ReplayListItem = Omit<ReplayRecord, "req_body" | "resp_body"> & { req_len: number };

export interface ReplayListResponse {
  items: ReplayListItem[] | null;
  total: number;
}

// 漏洞的结构化复现：入口、前置条件、逐步的请求 / 响应 / 预期 / 证明点。
// traffic / replay 两个摘要只有读接口带；引用还在却带不出摘要，说明流量已解绑或留档已删除。
export interface ReproductionTrafficRef {
  binding_id: string;
  source_traffic_id?: string;
  role: string;
  method: string;
  url: string;
  status: number;
}

export interface ReproductionReplayRef {
  id: number;
  method: string;
  url: string;
  status: number;
}

export interface ReproductionStep {
  traffic_id?: string;
  replay_id?: number;
  request?: string;
  response?: string;
  expected?: string;
  proves: string;
  traffic?: ReproductionTrafficRef;
  replay?: ReproductionReplayRef;
}

export interface FindingReproduction {
  finding_id?: string;
  entry_point?: string;
  prerequisites: string[];
  steps: ReproductionStep[];
  source?: "agent" | "manual";
  updated_at?: string;
}

// 交付报告的输入：漏洞固定五段（标题 / 危害 / 描述 / 复现 / 修复建议）与就绪度。
// source 是这一段内容的来源：override 人工 / report 详细报告 / reproduction 结构化复现 / evidence 证据原文。
export type DeliverySource = "override" | "report" | "reproduction" | "evidence";

export interface DeliverySection {
  text?: string;
  source?: DeliverySource;
  steps?: FindingReproduction;
}

export interface DeliveryFinding {
  /** 后端给整数；演示模式的编号是 "f-12" 这样的字符串。页面一律转成字符串再比对。 */
  finding_id: number | string;
  number: number;
  title: string;
  target?: string;
  name: string;
  vulnclass?: string;
  severity: Severity;
  severity_label: string;
  cvss4_score?: number;
  cvss4_vector?: string;
  cvss4_nomenclature?: string;
  status: FindingStatus;
  hazard: DeliverySection;
  description: DeliverySection;
  reproduction: DeliverySection;
  remediation: DeliverySection;
  evidence_version: number;
  report_evidence_version: number;
  /** 硬门槛：误报 / 已忽略 / 重复 / SRC 拒收的漏洞进不了交付报告。 */
  eligible: boolean;
  ineligible_reason?: string;
  /** 四段内容齐不齐；不齐的可以带进报告，但会标 incomplete 并列出 missing。 */
  ready: boolean;
  missing: string[];
  incomplete: boolean;
  detailed?: string;
}

export interface DeliveryOverride {
  finding_id: number;
  title: string;
  hazard: string;
  description: string;
  reproduction: string;
  remediation: string;
  updated_at: string;
}

export interface FindingDeliveryResponse {
  delivery: DeliveryFinding;
  override: DeliveryOverride | null;
}

// 生成过的交付报告：内容冻结成快照入库，预览与下载都从快照渲染。
export interface ReportRecord {
  id: string;
  task_id?: string;
  title: string;
  client: string;
  created_by: string;
  finding_ids: string[];
  finding_count: number;
  include_detailed: boolean;
  include_overview: boolean;
  incomplete: number;
  stats: Record<string, number>;
  created_at: string;
}

export interface DeliveryDoc {
  title: string;
  client?: string;
  generated_at: string;
  include_detailed: boolean;
  include_overview: boolean;
  findings: DeliveryFinding[];
  stats: Record<string, number>;
  incomplete: number;
}

export interface ReportCreateRequest {
  /** 真后端是数字编号；演示模式的任务编号是字符串，原样交给 mock。 */
  task_id?: number | string;
  finding_ids: Array<number | string>;
  title?: string;
  client?: string;
  allow_incomplete?: boolean;
  include_detailed?: boolean;
  include_overview?: boolean;
}

export interface ReportDetail {
  record: ReportRecord;
  doc: DeliveryDoc;
}

export interface ReportListResponse {
  reports: ReportRecord[];
  total: number;
}

// 生成报告被拦下时，逐条说明是哪个漏洞、为什么进不了。
export interface DeliveryProblem {
  finding_id: number | string;
  title: string;
  reason: string;
  missing?: string[];
  eligible: boolean;
  ready: boolean;
}

/** 人工触发详细报告补写的返回；上一次还没跑完时不再入队（status = running）。 */
export interface GenerateReportResponse {
  queued: boolean;
  status: "started" | "running";
  agent_key: "reporter";
  finding_id: number;
  finding_node_id: number;
  conversation_id?: number;
}

/** 详细报告的现状与补写状态（GET /exploration/findings/{id}/report-status）。 */
export interface FindingReportStatus {
  finding_id: number;
  has_report: boolean;
  report_chars: number;
  evidence_version: number;
  report_evidence_version: number;
  /** 有报告，但比当前证据旧（绑定流量变了之后报告没跟着更新）。 */
  stale: boolean;
  report_conversation_id?: number;
  /** 正在补写（排队或运行中）。 */
  regenerating: boolean;
  started_at?: string;
  last_run?: {
    started_at: string;
    finished_at?: string;
    conversation_id: number;
    /** 报告和入队时不一样了。 */
    report_changed: boolean;
    /** 超过时限才结束，或到现在还没结束。 */
    timed_out: boolean;
  };
}

/** 批量回填挑哪些漏洞：没有报告 / 报告比证据旧 / 两者都要。 */
export type ReportBackfillMode = "missing" | "stale" | "all";

export interface ReportBackfillResult {
  mode: ReportBackfillMode;
  task_id?: number;
  /** 这次入队的个数与漏洞编号。 */
  started: number;
  finding_ids: number[];
  already_running: number;
  /** SRC 模式的任务里，低危默认不写。 */
  skipped_low_src: number;
  skipped_no_node: number;
  /** 没排进去（服务在停、任务没配 LLM）。 */
  rejected: number;
}

// ---- 作战模式 ----
// 7 个内置模式的定义只在后端一份（engagement 包，内嵌 YAML），前端只读。
// 模式管「怎么打」（阶段、闸门、演进），档位（profile）管「能做什么」；每个模式绑一个默认档位。

export type EngagementBox = "black" | "grey" | "white" | "hybrid";
export type EngagementExposure = "stealth" | "balanced" | "aggressive";
export type EngagementCategory = "bounty" | "audit" | "offensive" | "compliance" | "lab";

export interface EngagementConstraint {
  /** deny 的会随任务落库成任务约束；must 只留在作战简报里。 */
  kind: "deny" | "must";
  text: string;
}

export interface EngagementGate {
  id: string;
  label: string;
  /** artifact 产物 / evidence 证据 / approval 审批（只认人工，不阻塞推进）/ signal 数据信号。 */
  kind: "artifact" | "evidence" | "approval" | "signal";
  /** 能不能由人工确认。 */
  manual: boolean;
  /** 数据条件表达式；空 = 只能人工确认。 */
  when?: string;
  criterion: string;
}

export interface EngagementStage {
  id: string;
  name: string;
  short: string;
  intent: string;
  box: EngagementBox;
  actions: string[];
  /** 时间预算占比。 */
  budget: number;
  deliverables: string[];
  gates: EngagementGate[];
}

/** 演进规则：命中信号后转入某个阶段 / 模式 / 盒型。 */
export interface EngagementEvolution {
  id: string;
  trigger: string;
  signals: string[];
  /** 命中后把本任务的当前阶段定成它。 */
  to_stage?: string;
  /** 建议转入的模式——只记录，不改本任务；要换模式得另起任务。 */
  to_mode?: string;
  to_box?: EngagementBox;
  action: "suggest" | "auto";
  rationale: string;
}

export interface EngagementMode {
  key: string;
  name: string;
  tagline: string;
  description: string;
  category: EngagementCategory;
  entry_box: EngagementBox;
  target_box: EngagementBox;
  exposure: EngagementExposure;
  /** 默认档位（profile 的 key）；建任务没显式给档位时用它。 */
  profile: string;
  /** 建任务表单里 Worker 数的默认下限：只用于预填，引擎不改并发。 */
  min_workers?: number;
  url_list?: boolean;
  fit: string[];
  constraints: EngagementConstraint[];
  deliverables: string[];
  default_goal: string;
  default_description: string;
  /** 新建任务表单里「下发种子意图」的默认值。 */
  seed_first_intent: boolean;
  /** 开启种子意图时下发的「第一阶段第一步」；空 = 用默认的种子意图。 */
  first_intent?: string;
  /** 执行纪律；profiles 非空时只在这些档位的简报里出现。 */
  execution_notes: { text: string; profiles?: string[] }[];
  stages: EngagementStage[];
  evolutions: EngagementEvolution[];
  /** 阶段路线，如「清单(黑盒) → 分诊(黑盒) → …」。 */
  route: string;
  /** 会随任务落库的禁止项。 */
  deny_constraints: string[];
  /** 模式对平台自动化动作的取舍；不写或某一项缺省 = 全开。 */
  automation?: { coverage?: boolean; auto_review?: boolean };
  /** 按档位生成的作战简报（建任务时拼进任务描述）；只有详情接口带。 */
  brief?: string;
}

export interface EngagementMeta {
  boxes: Record<EngagementBox, string>;
  exposures: Record<EngagementExposure, string>;
  categories: Record<EngagementCategory, string>;
}

/** GET /api/engagement/modes */
export interface EngagementModesResponse {
  /** 按展示顺序。 */
  modes: EngagementMode[];
  meta: EngagementMeta;
}

/** 推导阶段进度所用的任务数据。 */
export interface EngagementSignals {
  assets: number;
  facts: number;
  src_triage_done: boolean;
  findings: number;
  confirmed: number;
  evidenced: number;
  reported: number;
  intents: number;
  intent_done: number;
  goals_met: number;
  goals_total: number;
  task_terminal: boolean;
}

export interface EngagementGateState extends EngagementGate {
  passed: boolean;
  /** 怎么过的：signal 按数据 / manual 人工确认；空 = 还没过。 */
  by: "" | "signal" | "manual";
}

export interface EngagementStageState {
  id: string;
  name: string;
  short: string;
  intent: string;
  box: EngagementBox;
  budget: number;
  gates: EngagementGateState[];
  done: boolean;
  /** 过了的 / 一共的阻塞闸门数（审批类不算）。 */
  passed: number;
  blocking: number;
}

export interface EngagementProgress {
  mode: string;
  mode_name: string;
  stages: EngagementStageState[];
  /** 第一个没走完的阶段（都走完了就是最后一个）；采纳过带 to_stage 的演进后以人定的为准。 */
  current_index: number;
  current_stage: string;
  all_done: boolean;
  signals: EngagementSignals;
}

/** 一个任务的作战状态（GET /api/tasks/{id}/engagement）。没绑模式的任务回 404。 */
export interface TaskEngagement {
  task_id: string;
  mode: string;
  mode_name: string;
  /** 采纳过带 to_stage 的演进后，当前阶段以它为准。 */
  stage_override?: string;
  progress: EngagementProgress;
  /** 人工确认过的闸门：过 / 没过。 */
  manual_gates: Record<string, boolean>;
  /** 模式的全部演进规则；adopted_at 非空表示这个任务采纳过。 */
  evolutions: (EngagementEvolution & { adopted_at?: string })[];
}

export interface UpdateSettings {
  proxy: string;
}

/** GET /api/update/check —— 当前版本与 GitHub 最新正式版的比较结果。 */
export interface UpdateCheck {
  /** 当前运行的版本；开发构建为 "dev" 或 git describe 的带后缀形式。 */
  current: string;
  /** 运行形态。docker 下换装只作用于容器可写层，重建容器会退回镜像版本。 */
  mode: "docker" | "binary";
  os: string;
  arch: string;
  repo: string;
  /** 是否存在可回滚的上一版本（artex.old）。 */
  has_backup: boolean;
  /** 本次启动时自更新自举的结论（换装失败 / 已回滚等），无事发生时为空。 */
  boot_notice?: string;
  rolled_back?: boolean;
  /** 查询 GitHub 失败时给出原因，此时下面的字段都不会有。 */
  error?: string;
  latest?: string;
  notes?: string;
  html_url?: string;
  published_at?: string;
  /** 当前平台对应的发布包名，以及该 Release 是否真的带了它。 */
  asset?: string;
  asset_available?: boolean;
  size?: number;
  has_update?: boolean;
  /** 双方版本号是否可比较；开发构建为 false，此时禁用一键更新。 */
  comparable?: boolean;
  /** comparable 为 false 时的说明。 */
  reason?: string;
}

/** /api/update/stream 推送的一条更新进度。 */
export interface UpdateProgress {
  phase: "idle" | "downloading" | "verifying" | "extracting" | "staged" | "failed";
  /** 仅下载阶段有意义（0-100）；其余阶段为 -1。 */
  percent: number;
  message: string;
  version?: string;
  error?: string;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}

export interface FindingDistinctStats {
  total: number;
  reports: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unassessed: number;
}
export interface FindingCase {
  id: string;
  task_id: string | null;
  title: string;
  reason: string;
  severity: Severity | "";
  severity_reason: string;
  report?: string;
  version: number;
  report_version: number;
  active: boolean;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  created_at: string;
}
export interface FindingCaseListRow {
  task_name?: string;
  task_description?: string;
  assets?: FindingAsset[];
  asset_count?: number;
  last_found_at?: string;
  case?: FindingCase | null;
  finding?: Finding;
  matched_ids: number[];
}
export interface FindingCasePage {
  matching_reports?: number;
  items: FindingCaseListRow[];
  total: number;
  page: number;
  page_size: number;
  stats: FindingDistinctStats;
}
export interface FindingCaseEvent {
  id: string;
  action: string;
  actor: string;
  reason: string;
  finding_ids: number[];
  created_at: string;
}
export interface FindingCaseDetail {
  case: FindingCase;
  events: FindingCaseEvent[];
}
export interface FindingCaseReviewRun {
  conversation_id: number;
  task_id: string;
  state: "queued" | "running" | "done" | "failed";
  error: string;
}

export type IntelligenceKind = "credential" | "lead" | "sensitive_data";
export interface CredentialAccount {
  label?: string;
  username?: string;
  password?: string;
  token?: string;
  cookie?: string;
  endpoint?: string;
  protocol?: string;
}
export interface CredentialTraffic {
  id: string;
  url: string;
  method: string;
  status: number;
  side: string;
  excerpt: string;
  accounts: number[];
}
export interface CredentialAnalysis {
  state: "queued" | "processing" | "ready" | "error";
  method?: "rules" | "agent";
  accounts: CredentialAccount[] | null;
  traffic: CredentialTraffic[] | null;
  traffic_state: string;
  traffic_note?: string;
  note?: string;
  error?: string;
  model?: string;
  input_tokens: number;
  output_tokens: number;
  processed_at?: string;
}
export interface CredentialTrafficDetail {
  reference: CredentialTraffic;
  req?: string;
  resp?: string;
  unavailable: boolean;
}
export interface TaskIntelligence {
  credentials?: CredentialAnalysis;
  source_session?: string;
  id: number;
  task_id: number;
  node_id?: number;
  kind: IntelligenceKind;
  title: string;
  content: string;
  evidence: string;
  confidence: "observed" | "inferred";
  status: string;
  asset_ids: number[];
  worker: string;
  created_at: string;
  updated_at: string;
  inherited: boolean;
}
export interface IntelligencePage {
  credential_agent_enabled: boolean;
  credential_traffic_binding: boolean;
  items: TaskIntelligence[];
  total: number;
  counts: Record<IntelligenceKind, number>;
  enabled: boolean;
}

// ---- 出口代理连通性测试（POST /api/settings/proxy/test）----
export interface EgressProbeResult {
  ok: boolean;
  exit_ip?: string;
  via?: "direct" | "http" | "https" | "socks5";
  via_label?: string;
  latency_ms: number;
  error?: string;
  // 每个地址的明细：区分"连不上代理"和"代理通但出不了网"。
  probes: {
    url: string;
    ok: boolean;
    ip?: string;
    latency_ms: number;
    error?: string;
  }[];
}

// 报告里的一行：① 直连 / ② 经全局代理。
export interface EgressCheck {
  key: "direct" | "global";
  label: string;
  path?: string;
  skipped?: boolean;
  skip_reason?: string;
  skip_code?: string;
  result: EgressProbeResult;
}

export interface EgressReport {
  ok: boolean;
  capture: boolean;
  configured: string;
  // agent_proxy 是 Agent 实际使用的代理地址：捕获开时是流量捕获的地址，不是输入框里的值。
  agent_proxy: string;
  checks: EgressCheck[];
  warnings?: string[];
  warning_details?: { code: string; params?: Record<string, unknown>; message: string }[];
}

// Task-relative, read-only file browser.
export interface TaskFileEntry extends WorkspaceEntry {
  symlink: boolean;
  intent_id?: number;
  intent_title?: string;
  intent_state?: string;
}
export interface TaskFileListing {
  path: string;
  entries: TaskFileEntry[];
  total: number;
  size: number;
  truncated: boolean;
  missing: boolean;
}

// ---- Sandbox Container Isolation ----
export interface SandboxContainerInfo {
  scope: "task" | "session" | "ephemeral" | string;
  owner_id: string;
  owner_title?: string;
  task_running?: boolean;
  name: string;
  container_id?: string;
  short_id?: string;
  image: string;
  state: "running" | "exited" | "created" | "missing" | "local" | "error" | string;
  status_text?: string;
  created_at?: string;
  started_at?: string;
  active_runs: number;
  cpu_percent?: number;
  mem_usage_bytes?: number;
  mem_limit_bytes?: number;
  pids_current?: number;
  work_dir_container: string;
  network?: string;
  runtime?: string;
  error?: string;
}

export interface SandboxGlobalStatus {
  mode: "local" | "docker" | string;
  enabled: boolean;
  available: boolean;
  error?: string;
  docker_proxy_needs_upgrade?: boolean;
  image: string;
  network: string;
  runtime: string;
  memory_mb: number;
  cpus: number;
  pids_limit: number;
  shm_size_mb: number;
  auto_stop_on_complete: boolean;
  session_idle_minutes: number;
  containers: SandboxContainerInfo[];
}

export interface SandboxRuntimeOverrides {
  image?: string;
  memory_mb?: number;
  cpus?: number;
  pids_limit?: number;
  shm_size_mb?: number;
  runtime?: string;
  auto_stop_on_complete?: boolean;
  session_idle_minutes?: number;
}

// ---- Proxy Egress Blacklist (#218) ----
export interface EgressBlacklistRule {
  id: string;
  enabled: boolean;
  kind: "domain" | "suffix" | "ip" | "cidr" | string;
  pattern: string;
  port?: number;
  note?: string;
  source?: "custom" | "asset_intercept" | string;
  created_at?: string;
  updated_at?: string;
}

export interface EgressBlockEvent {
  at: string;
  host: string;
  port?: string;
  method?: string;
  url?: string;
  src_ip?: string;
  scope?: string;
  owner_id?: string;
  reason: string;
  rule_kind?: string;
  rule_id?: string;
  pattern?: string;
  source?: "ssrf_guard" | "custom" | "asset_intercept" | string;
}

export interface EgressBlacklistState {
  rules: EgressBlacklistRule[];
  synced_rules: EgressBlacklistRule[];
  sync_asset_intercept: boolean;
  events: EgressBlockEvent[];
}

// ---- Non-HTTP Traffic (TCP/UDP/TLS Flows & DNS Queries, #218 Phase 3/4) ----
export interface TrafficNetFlow {
  id: string;
  ts: number;
  ended_at?: number;
  duration_ms: number;
  protocol: "tcp" | "tls" | "udp" | string;
  dst_ip: string;
  dst_port: number;
  dst_host?: string;
  sni?: string;
  action: "allow" | "block" | "error" | "passthrough" | string;
  block_reason?: string;
  upstream_proxy?: string;
  bytes_tx: number;
  bytes_rx: number;
  tx_preview_text?: string;
  tx_preview_hex?: string;
  tx_binary?: boolean;
  rx_preview_text?: string;
  rx_preview_hex?: string;
  rx_binary?: boolean;
  sandbox_scope?: string;
  sandbox_owner_id?: string;
  container_id?: string;
  session_id?: string;
  intent_id?: number;
  src_ip?: string;
  src_port?: number;
  error?: string;
}

export interface TrafficNetFlowsResp {
  enabled: boolean;
  store_error_traffic?: boolean;
  count: number;
  total: number;
  page: number;
  size: number;
  flows: TrafficNetFlow[];
}

export interface TrafficDNSQuery {
  id: string;
  ts: number;
  duration_ms: number;
  qname: string;
  qtype: string;
  rcode: string;
  answers: string[];
  action: "allow" | "block" | "error" | string;
  block_reason?: string;
  upstream?: string;
  sandbox_scope?: string;
  sandbox_owner_id?: string;
  container_id?: string;
  session_id?: string;
  intent_id?: number;
  src_ip?: string;
  error?: string;
}

export interface TrafficDNSResp {
  enabled: boolean;
  store_error_traffic?: boolean;
  count: number;
  total: number;
  page: number;
  size: number;
  queries: TrafficDNSQuery[];
}

// ---- Per-Container Proxy Routes & Transparent Gateway (#218 Phase 3/4) ----
export interface ContainerProxyRoute {
  scope: "task" | "session" | string;
  owner_id: string;
  mode: "inherit" | "direct" | "pool" | "proxy" | string;
  proxy_pool_id?: string;
  proxy_url?: string;
  note?: string;
  updated_at?: string;
}

export interface ContainerRouteStatusItem extends ContainerProxyRoute {
  container_name?: string;
  container_id?: string;
  state?: string;
  ip?: string;
  effective_proxy: string;
}

export interface TransparentGatewayStatus {
  connected: boolean;
  embedded: boolean;
  gateway_id?: string;
  last_seen?: string;
  udp_policy: "block_on_proxy" | "block" | "direct" | string;
  dns_upstream?: string;
  store_error_traffic?: boolean;
}

export interface ProxyRoutesState {
  global_proxy: string;
  routes: ContainerProxyRoute[];
  containers: ContainerRouteStatusItem[];
  gateway: TransparentGatewayStatus;
}

// ---- Annual Wrapped Report (#229, count-only, zero sensitive details) ----
export interface AnnualNamedCount {
  name: string;
  count: number;
}

export interface AnnualModelUsage {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  total_tokens: number;
}

export interface AnnualMonthStat {
  month: number;
  findings: number;
  tasks: number;
  conversations: number;
  total: number;
}

export interface AnnualHourStat {
  hour: number;
  count: number;
}

export interface AnnualDailyStat {
  date: string;
  count: number;
}

export interface AnnualFindingsStats {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  confirmed: number;
  fixed: number;
  retests_total: number;
  retests_fixed: number;
  retests_reproduced: number;
  top_vuln_classes: AnnualNamedCount[];
  first_finding_at?: string;
  peak_day?: string;
  peak_day_count: number;
  peak_month: number;
  peak_month_count: number;
}

export interface AnnualTasksStats {
  total: number;
  completed: number;
  active_run_seconds: number;
  exploration_nodes: number;
  schedules_total: number;
  scheduled_tasks: number;
  companies_total: number;
}

export interface AnnualAssetsStats {
  total: number;
  by_type: AnnualNamedCount[];
}

export interface AnnualConversationsStats {
  total: number;
  turns: number;
  main_sessions: number;
  side_questions: number;
  top_agents: AnnualNamedCount[];
}

export interface AnnualArsenalStats {
  tool_calls_total: number;
  top_tools: AnnualNamedCount[];
  skill_calls_total: number;
  top_skills: AnnualNamedCount[];
  llm_calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  total_tokens: number;
  cache_hit_rate: number;
  top_models: AnnualModelUsage[];
}

export interface AnnualTrafficStats {
  available: boolean;
  http_exchanges: number;
  net_flows: number;
  dns_queries: number;
  total_records: number;
}

export interface AnnualRhythmStats {
  active_days: number;
  longest_streak: number;
  streak_start?: string;
  streak_end?: string;
  best_month: number;
  best_month_activity: number;
  best_weekday: number;
  best_weekday_count: number;
  peak_hour: number;
  first_activity_date?: string;
  monthly: AnnualMonthStat[];
  hourly: AnnualHourStat[];
  daily_heatmap: AnnualDailyStat[];
}

export interface AnnualReport {
  year: number;
  generated_at: string;
  window_start: string;
  window_end: string;
  timezone: string;
  has_data: boolean;
  seen: boolean;
  persona_code: string;
  rank_tier: string;
  findings: AnnualFindingsStats;
  tasks: AnnualTasksStats;
  assets: AnnualAssetsStats;
  conversations: AnnualConversationsStats;
  arsenal: AnnualArsenalStats;
  traffic: AnnualTrafficStats;
  rhythm: AnnualRhythmStats;
}

// ---- 发现度量（GET /api/metrics/findings，聚合逻辑 db/finding_events.go）----

export interface FindingMetricRow {
  dim: string;
  dim2?: string;
  count: number;
  eligible?: number;
  rejected?: number;
  needs_review?: number;
  /** eligible / (eligible + rejected)，分母为 0 时后端省略该字段 */
  rate?: number;
}

export interface FindingMetrics {
  totals: Record<string, number>;
  intake_funnel: FindingMetricRow[];
  gate_top: FindingMetricRow[];
  by_severity: FindingMetricRow[];
  by_vulnclass: FindingMetricRow[];
  by_model: FindingMetricRow[];
  by_task_mode: FindingMetricRow[];
  submission_stats: FindingMetricRow[];
  per_task: FindingMetricRow[];
  period_days: number;
}

// ---- 多场景档位（GET /api/task-profiles、PUT /api/tasks/{id}/profile）----

export interface TaskProfile {
  key: string;
  name: string;
  summary: string;
  version: string;
}

// 两种 200 回包（主 agent 2026-11-29 裁定，补 R10）：真换了带 from/to/effects；
// 同档幂等（15.md:314）只带 profile/stance。changed 是必填的判别字段。
export type ProfileSwitchOk =
  | {
      ok: boolean;
      changed: true;
      from: { profile: string; version: string };
      to: { profile: string; version: string };
      stance?: string; // 200 回包带（15.md:316）；旧后端不带也算合法
      effects: { immediate: string[]; next_run: string[] };
      repaired?: boolean; // 同档但快照读不出：没有换档，只是按当前档重建了快照；旧后端不带
    }
  | {
      ok: boolean;
      changed: false; // 目标档与口径都与当前相同（15.md:314 的幂等分支）
      profile: string;
      stance?: string;
    };

// ---- PoC 知识库（/api/pocs…，后端 server/pocs.go、server/poc_import.go）----

/** 一条 PoC 做到哪一步；空串是未分类。 */
export type PocCategory = "" | "recon" | "verify" | "exploit";

/**
 * 库里的一条 PoC。列表接口不带 content（列表只要元数据），详情接口才带。
 * 条目内容是不可信的导入素材：界面一律当纯文本渲染。cve / tags / refs 可能来成 null，取用统一成 []。
 */
export interface Poc {
  id: number;
  key: string;
  name: string;
  cve: string[] | null;
  product: string;
  vuln_type: string;
  severity: string;
  tags: string[] | null;
  description: string;
  content: string;
  refs: string[] | null;
  source: string;
  category: PocCategory;
  verified: boolean;
  enabled: boolean;
  kev?: boolean; // 关联的 CVE 里有在 CISA 在野利用目录里的(列表 / 详情 / 写接口带出)
  kev_added?: string; // 其中最早的收录日期(YYYY-MM-DD)
  created_at: string;
  updated_at: string;
}

/** 新建与整体替换的可写部分（POST /api/pocs、PUT /api/pocs/{id}）。身份（key）不由请求给。 */
export interface PocInput {
  name: string;
  cve: string[];
  product: string;
  vuln_type: string;
  severity: string;
  tags: string[];
  description: string;
  content: string;
  refs: string[];
  source: string;
  category: PocCategory;
  verified: boolean;
  enabled?: boolean;
}

/** PATCH /api/pocs/{id}：只改快捷开关，带了才改；category 给空串是改回未分类。 */
export interface PocFlags {
  enabled?: boolean;
  verified?: boolean;
  category?: PocCategory;
}

/**
 * 把漏洞组沉淀为 PoC 的返回（POST /api/exploration/finding-cases/{id}/poc），与 Agent 的 add_poc 同形。
 * action 是「已新增」或「已更新」；verified / category 是库里实际的样子——已有的条目被再次沉淀时，
 * 人工改过的启用 / 已验证不会被改回去。
 */
export interface PocSaveResult {
  ok: boolean;
  id: number;
  inserted: boolean;
  name: string;
  category: PocCategory;
  source: string;
  verified: boolean;
  action: string;
  hint: string;
}

export interface PocListResponse {
  pocs: Poc[] | null;
  total: number;
  limit: number;
  offset: number;
}

export interface PocStats {
  total: number;
  enabled: number;
  verified: number;
  with_cve: number;
  // 各筛选项的分布；键就是筛选值，空串是「未标注」/「未分类」。
  by_severity: Record<string, number>;
  by_vuln_type: Record<string, number>;
  by_category: Record<string, number>;
  by_source: Record<string, number>;
  // trigram = 检索走三元组索引；scan = 索引没装上，检索是全表扫（结果相同，只是慢）。
  search_index: "trigram" | "scan";
}

export interface PocImportError {
  file: string;
  error: string;
}

/** 一次导入的计数：同步上传 / JSON 的一批，或目录导入任务到某一刻。 */
export interface PocImportOutcome {
  inserted: number;
  updated: number;
  failed: number;
  errors: PocImportError[] | null;
  // 每种格式各解析了多少份文件。
  formats?: Record<string, number>;
}

export type PocImportState = "running" | "done" | "cancelled" | "failed";

/** 目录导入任务：POST /api/pocs/import-dir 的回包，也是任务列表 / 单个任务的形状。 */
export interface PocImportJob extends PocImportOutcome {
  id: string;
  path: string;
  state: PocImportState;
  // 看过的文件数（含跳过的）。
  scanned: number;
  // 实际解析的。
  files: number;
  // 碰到文件数上限停下：这次没导完。
  truncated: boolean;
  // 正在处理的文件（只有进行中才有）。
  current?: string;
  // 任务级的失败原因。
  error?: string;
  started_at: string;
  finished_at?: string;
}

export interface PocImportJobList {
  jobs: PocImportJob[] | null;
}

/** 配置好的导入根目录，以及它在不在。 */
export interface PocImportRoot {
  path: string;
  exists: boolean;
}

// ---- 漏洞情报（/api/vulnintel…，后端 server/vulnintel_sync.go、server/vulnintel_cves.go）----

/** 三个数据源：NVD（CVE 主数据）、CISA KEV（在野利用目录）、EPSS（利用概率评分）。 */
export type VulnIntelSource = "nvd" | "kev" | "epss";

/** 一个源的同步状态：full_load = NVD 全量加载中；incremental = NVD 已全量过、在增量；idle = 不在跑。 */
export type VulnIntelPhase = "full_load" | "incremental" | "idle";

export type VulnIntelSort = "priority" | "newest";

/** 版本约束的一条：op 是 any / exact / range / unknown；range 的两头按含不含写（与后端 vulnintel.Rule 同形）。 */
export interface VulnIntelRule {
  affected?: boolean;
  op: string;
  version?: string;
  start?: string;
  end?: string;
  start_incl?: boolean;
  end_incl?: boolean;
  raw?: string;
}

/** 某个产品在这条 CVE 上的版本约束；source 是 nvd（CPE 匹配）或 cna（affected）。 */
export interface VulnIntelConstraint {
  source: string;
  vendor_key: string;
  product_key: string;
  cpe_uri?: string;
  rules: VulnIntelRule[] | null;
}

export interface VulnIntelRef {
  url: string;
  tags?: string[] | null;
}

/**
 * 库里的一条 CVE（来自 NVD；KEV / EPSS 的字段由各自的源回填）。cvss_score 是 v3.1 的分值，没有 v3.1 的记 v3.0。
 * 列表接口带 products，不带 refs / constraints 与 KEV 的处置细节；详情才带全。
 * 内容是外部数据：界面一律当纯文本渲染。数组字段可能来成 null，取用统一成 []。
 */
export interface VulnIntelCVE {
  id: string;
  published_at: string;
  last_modified_at: string;
  status?: string;
  summary?: string;
  cvss_score: number;
  cvss_severity?: string;
  cvss_vector?: string;
  cvss2_score?: number;
  cvss4_score?: number;
  cwe?: string[] | null;
  kev: boolean;
  kev_added?: string;
  kev_due?: string;
  kev_name?: string;
  kev_required_action?: string;
  kev_ransomware?: string;
  epss?: number;
  epss_percentile?: number;
  // NVD 的 SSVC 判定：active / poc / none。
  ssvc_exploitation?: string;
  has_exploit_ref?: boolean;
  first_seen_at: string;
  products?: string[] | null;
  refs?: VulnIntelRef[] | null;
  constraints?: VulnIntelConstraint[] | null;
}

/** 本地 PoC 库里引用这条 CVE 的条目（启用中的；管理员页面不按档位收窄）。 */
export interface VulnIntelLocalPoc {
  cve: string;
  id: number;
  key: string;
  name: string;
  severity: string;
  verified: boolean;
}

export interface VulnIntelCVEListItem extends VulnIntelCVE {
  local_pocs: number;
}

/** GET /api/vulnintel/cves 的回包。total 是分页前的总数。 */
export interface VulnIntelCVEListResponse {
  items: VulnIntelCVEListItem[] | null;
  total: number;
}

/** GET /api/vulnintel/cves/{id} 的回包。 */
export interface VulnIntelCVEDetail extends VulnIntelCVE {
  local_pocs: VulnIntelLocalPoc[] | null;
}

/** NVD 的断点，同时就是全量加载的进度。 */
export interface VulnIntelNVDProgress {
  // full = 全量；incremental = 增量。
  mode: string;
  from?: string;
  to?: string;
  window_start?: string;
  index: number;
  windows_done: number;
  windows_total: number;
  pages: number;
  records: number;
  inserted: number;
}

export interface VulnIntelSourceState {
  source: VulnIntelSource;
  phase: VulnIntelPhase;
  // 只有 NVD 带。
  progress?: VulnIntelNVDProgress;
  last_success_at?: string;
  last_error?: string;
  updated_at?: string;
}

export interface VulnIntelCounts {
  total: number;
  kev: number;
  epss_rows: number;
  epss_at?: string;
  // 与 PoC 库同一个口径：trigram = 检索走三元组索引；scan = 索引没装上，检索是全表扫。
  search_index: "trigram" | "scan";
}

/** GET /api/vulnintel/status：开关、此刻在不在跑、库里的条数、三个源各自的状态。 */
export interface VulnIntelStatus {
  enabled: boolean;
  running: boolean;
  // 此刻在跑哪一步。
  step?: VulnIntelSource;
  round_started_at?: string;
  sync_interval_minutes: number;
  // NVD 的 key 只说设没设。
  nvd_api_key_set: boolean;
  proxy?: string;
  counts: VulnIntelCounts;
  sources: VulnIntelSourceState[];
  // 提醒（同步一轮之后给相关任务排的提醒）的开关与 CVSS 阈值。
  hints_enabled: boolean;
  hint_min_cvss: number;
}

export interface VulnIntelSettings {
  enabled: boolean;
  sync_interval_minutes: number;
  nvd_api_key_set: boolean;
  proxy?: string;
  hints_enabled: boolean;
  hint_min_cvss: number;
}

/** PUT /api/vulnintel/settings：只改带了的那几项；nvd_api_key 给空串是清掉；阈值 0–10。 */
export interface VulnIntelSettingsInput {
  enabled?: boolean;
  sync_interval_minutes?: number;
  nvd_api_key?: string;
  proxy?: string;
  hints_enabled?: boolean;
  hint_min_cvss?: number;
}
