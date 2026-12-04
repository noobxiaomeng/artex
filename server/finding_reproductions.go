package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// 漏洞的结构化复现：读、写、删的接口，加上给 Agent 用的写工具。
//
//	GET    /api/exploration/findings/{id}/reproduction   读；没有记录时 404
//	PUT    /api/exploration/findings/{id}/reproduction   整体替换（人工，来源记 manual）
//	DELETE /api/exploration/findings/{id}/reproduction   删除
//
// 第三个写入入口是 report_finding 的可选 reproduction 参数，在 agent/tools.go 里。
// 读写权限沿用流量证据那一套（findingTrafficAccess）：context_task 下继承来的漏洞只读。

func (s *Server) registerFindingReproductions(mux *http.ServeMux) {
	base := "/api/exploration/findings/{id}/reproduction"
	mux.HandleFunc("GET "+base, s.getFindingReproduction)
	mux.HandleFunc("PUT "+base, s.putFindingReproduction)
	mux.HandleFunc("DELETE "+base, s.deleteFindingReproduction)
}

func (s *Server) getFindingReproduction(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	out, err := s.m.pg.GetFindingReproduction(r.Context(), id)
	if err != nil {
		evidenceError(w, err)
		return
	}
	if out == nil {
		writeErr(w, http.StatusNotFound, "该漏洞还没有结构化复现")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) putFindingReproduction(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	// 每步请求 / 响应各 64 KiB、最多 50 步，留出余量。
	var body db.FindingReproduction
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON，或超过 8 MB")
		return
	}
	saved, err := s.m.pg.SetFindingReproduction(r.Context(), id, body, db.ReproductionSourceManual)
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) deleteFindingReproduction(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	if err := s.m.pg.DeleteFindingReproduction(r.Context(), id); err != nil {
		evidenceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) toolSetFindingReproduction() actool.CoreTool {
	return wrTool("set_finding_reproduction",
		"为一个已登记的漏洞保存结构化复现步骤（入口 / 前置条件 / 逐步的请求、响应、预期、证明点）。可选：只在执行记录里已有明确步骤时调用，只写实际执行并确认过的内容，不为凑步骤重新探测。finding_id 使用独立漏洞记录 ID。步骤里的 traffic_id 必须是该漏洞已绑定的流量，replay_id 必须是本任务的请求重发留档；引用不合法会整体拒绝。已有人工编辑的版本不会被覆盖。失败不影响漏洞与报告，不要重复尝试。",
		objSchema(map[string]any{
			"finding_id":   strParam("独立漏洞记录 ID，从 list_task_findings / get_task_node_detail 的 finding_id 字段读取"),
			"reproduction": agent.ReproductionSchema(),
		}, "finding_id", "reproduction"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				FindingID    json.RawMessage `json:"finding_id"`
				Reproduction json.RawMessage `json:"reproduction"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := parseProfileID(args.FindingID)
			if err := s.agentFindingTrafficAccess(ctx, id, true); err != nil {
				return evidenceToolFailure("set_finding_reproduction", setReproductionFailure, err), nil
			}
			var reproduction db.FindingReproduction
			if err := json.Unmarshal(args.Reproduction, &reproduction); err != nil {
				return actool.Errorf("reproduction 参数格式不对：" + err.Error()), nil
			}
			saved, err := s.m.pg.SetFindingReproduction(ctx, id, reproduction, db.ReproductionSourceAgent)
			switch {
			case errors.Is(err, db.ErrReproductionManual):
				return actool.Errorf("该漏洞的复现步骤已被人工编辑，Agent 不能覆盖；需要修改请到漏洞页面人工处理。不要重复调用。"), nil
			case err != nil:
				return evidenceToolFailure("set_finding_reproduction", setReproductionFailure, err), nil
			}
			return jsonResult(saved)
		})
}

// seedFindingReproductionTools 给老库里的 report_finding 补上可选的 reproduction 参数。
// 工具说明与其它参数可能被用户改过，所以只加这一个属性，其余不动；一次性标记防止覆盖之后的用户改动。
func (s *Server) seedFindingReproductionTools() {
	s.upsertToolProperty("report_finding", "reproduction", agent.ReproductionSchema(), "finding_reproduction_tools_v1")
}

// seedFindingCVETool 给老库里的 report_finding 补上可选的 cve 参数（关联的 CVE 编号）——与 reproduction 同一个做法：
// 只加这一个属性，播过一次就不再碰。
func (s *Server) seedFindingCVETool() {
	s.upsertToolProperty("report_finding", "cve", agent.FindingCVESchema(), "finding_cve_tools_v1")
}

func (s *Server) upsertToolProperty(key, name string, value any, flag string) {
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	row, err := s.m.pg.GetTool(key)
	if err != nil {
		log.Printf("[reproduction] load %s: %v", key, err)
		return
	}
	if row != nil && row.System {
		var schema map[string]any
		if err := json.Unmarshal(row.Schema, &schema); err != nil {
			log.Printf("[reproduction] invalid schema for %s: %v", key, err)
			return
		}
		if schema == nil {
			log.Printf("[reproduction] missing object schema for %s", key)
			return
		}
		props := objectProperty(schema, "properties")
		if _, exists := props[name]; !exists {
			props[name] = value
			raw, _ := json.Marshal(schema)
			result, err := s.m.pg.Exec(`UPDATE tools SET schema=$2::jsonb,updated_at=now() WHERE key=$1 AND system AND schema=$3::jsonb`, key, string(raw), string(row.Schema))
			if err != nil {
				log.Printf("[reproduction] upgrade %s: %v", key, err)
				return
			}
			if n, _ := result.RowsAffected(); n != 1 {
				return
			} // 保留并发产生的用户改动，下次启动再试
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
