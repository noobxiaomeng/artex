package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

type taskLLMResolution struct {
	ProfileID *int64 `json:"profile_id,omitempty"`
	Name      string `json:"name"`
	Format    string `json:"format"`
	Model     string `json:"model"`
	Source    string `json:"source"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	// Rotating names the profiles this role takes turns leading with (全员轮转,
	// from the chain cursor on). Empty = the role always runs on the one profile
	// described above; only the task-chain source ever rotates.
	Rotating []string `json:"rotating,omitempty"`
}

func (s *Server) resolutionFromProfile(p *db.LLMProfile, source string) taskLLMResolution {
	if p == nil {
		return taskLLMResolution{Source: source, Reason: "LLM 配置不存在"}
	}
	id := p.ID
	result := taskLLMResolution{
		ProfileID: &id,
		Name:      p.Name,
		Format:    p.Format,
		Model:     p.Model,
		Source:    source,
	}
	if p.APIKey == "" {
		result.Reason = "LLM 配置未设置 API Key"
		return result
	}
	if _, _, ok := s.providerForProfile(p.ID); !ok {
		result.Reason = "LLM 配置格式或参数无效"
		return result
	}
	result.Available = true
	return result
}

// resolveTaskRoleLLM mirrors taskLLMRuntime.current without creating a provider:
// role Agent binding -> explicit task chain -> active/global environment config.
// Database failures are returned rather than represented as an unavailable model.
func (s *Server) resolveTaskRoleLLM(t *Task, agentKey string) (taskLLMResolution, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return taskLLMResolution{}, fmt.Errorf("database unavailable")
	}
	a, err := s.m.pg.GetAgentByKey(agentKey)
	if err != nil {
		return taskLLMResolution{}, fmt.Errorf("load agent %q: %w", agentKey, err)
	}
	if a != nil && a.LLMProfileID != nil {
		p, err := s.m.pg.ProfileByID(*a.LLMProfileID)
		if err != nil {
			return taskLLMResolution{}, fmt.Errorf("load agent LLM profile: %w", err)
		}
		if p != nil {
			resolved := s.resolutionFromProfile(p, "agent_binding")
			if resolved.Available {
				return resolved, nil
			}
		}
	}
	state := t.llmStateSnapshot()
	if len(state.ProfileIDs) > 0 {
		if state.ActiveID == nil {
			return taskLLMResolution{Source: "task_chain", Reason: "任务 LLM 配置链额度已耗尽"}, nil
		}
		p, err := s.m.pg.ProfileByID(*state.ActiveID)
		if err != nil {
			return taskLLMResolution{}, fmt.Errorf("load task LLM profile: %w", err)
		}
		resolved := s.resolutionFromProfile(p, "task_chain")
		resolved.Rotating = s.rotatingChainNames(t.ID, state.ActiveID, len(state.ProfileIDs))
		return resolved, nil
	}
	p, err := s.m.pg.ActiveProfile()
	if err != nil {
		return taskLLMResolution{}, fmt.Errorf("load global LLM profile: %w", err)
	}
	if p != nil {
		resolved := s.resolutionFromProfile(p, "global_profile")
		if resolved.Available {
			return resolved, nil
		}
	}
	s.cfgMu.Lock()
	on, name, cfg := s.llmOn, s.llmProf, s.llmCfg
	s.cfgMu.Unlock()
	if on {
		if name == "" {
			name = "全局配置"
		}
		return taskLLMResolution{
			Name: name, Format: cfg.Provider(), Model: cfg.Model,
			Source: "environment", Available: true,
		}, nil
	}
	return taskLLMResolution{Source: "global", Reason: "没有可用的 LLM 配置"}, nil
}

// rotatingChainNames names the profiles a task's chain takes turns leading with
// (see rotatingChain); nil when it doesn't rotate.
func (s *Server) rotatingChainNames(taskID string, cursor *int64, chainLen int) []string {
	taskNum, err := parseTaskID(taskID)
	if err != nil {
		return nil
	}
	turn, ok := s.rotatingChain(taskNum, cursor, chainLen)
	if !ok {
		return nil
	}
	names := make([]string, 0, len(turn))
	for _, entry := range turn {
		if p, err := s.m.pg.ProfileByID(entry.ProfileID); err == nil && p != nil {
			names = append(names, p.Name)
		}
	}
	return names
}

func (s *Server) taskLLMResolutionHandler(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	// 档位不可用前置判（裁定 §9/§10:102）：任务档位快照坏（ErrTaskProfileSnapshotMissing）时，
	// 任务根本不会启动，可用性提示必须体现这一点，否则前端看到「模型可用」却永远等不到运行。
	// 只认这个数据态错误：真正的数据库故障（如连接已关闭 sql: database is closed）必须照旧走
	// 下面的 500 路径——把「库坏了」伪装成「档位不可用」会掩盖后端故障（与 resolveTaskRoleLLM
	// 顶注「数据库故障返回错误、不表示成不可用模型」一致，见 TestTaskLLMResolutionReportsDatabaseFailure）。
	// GetTaskProfile 对无行返回 sql.ErrNoRows，此处不特殊处理：它会落到原逻辑照旧处理。
	// 数据库连接为 nil（离屏构造的 Server）时跳过这道前置判，交给下面的既有路径回 500。
	if n, perr := strconv.ParseInt(r.PathValue("id"), 10, 64); perr == nil && s.m.pg != nil {
		if _, gerr := s.m.pg.GetTaskProfile(n); errors.Is(gerr, db.ErrTaskProfileSnapshotMissing) {
			reason := "任务档位快照读不到，任务不会启动：" + gerr.Error()
			roles := map[string]taskLLMResolution{}
			for _, key := range []string{"mainagent", "planner", "worker"} {
				roles[key] = taskLLMResolution{Source: "task_profile", Available: false, Reason: reason}
			}
			writeJSON(w, http.StatusOK, roles)
			return
		}
	}
	roles := map[string]taskLLMResolution{}
	for responseKey, agentKey := range map[string]string{
		"mainagent": "mainagent",
		"planner":   "planner",
		"worker":    "worker",
	} {
		resolved, err := s.resolveTaskRoleLLM(t, agentKey)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		roles[responseKey] = resolved
	}
	writeJSON(w, http.StatusOK, roles)
}
