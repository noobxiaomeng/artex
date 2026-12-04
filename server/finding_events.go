package server

import (
	"net/http"
)

// listFindingEvents 回一条漏洞的时间线（GET /api/exploration/findings/{id}/events）：处置状态的变化、
// 复测结论、证据回验这些，按写入顺序（db/finding_events.go）。没有记录回空数组。
func (s *Server) listFindingEvents(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	events, err := s.m.pg.FindingEvents(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, events)
}
