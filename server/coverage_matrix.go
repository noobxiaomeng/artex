package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// coverageMatrixResponse is what GET /api/tasks/{id}/coverage-matrix returns:
// the full asset × dimension matrix, the dimension catalog and the latest
// terminal reflections — the one read behind the coverage tab's「维度覆盖」.
type coverageMatrixResponse struct {
	Enabled     bool                  `json:"enabled"`
	Note        string                `json:"note,omitempty"`
	Dimensions  []agent.DimensionInfo `json:"dimensions"`
	Reflections []map[string]any      `json:"reflections"`
	agent.CoverageMatrix
}

// matrixReflectionsLimit is how many recent lessons the endpoint returns.
const matrixReflectionsLimit = 20

// taskCoverageMatrix serves the coverage matrix for a task. 资产覆盖度功能关闭 →
// enabled=false 且矩阵为空；反思不随这个开关，照给。
func (s *Server) taskCoverageMatrix(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	out := coverageMatrixResponse{
		Enabled:        t.CoverageEnabled,
		Dimensions:     agent.DimensionCatalog(),
		Reflections:    []map[string]any{},
		CoverageMatrix: agent.CoverageMatrix{Cells: []agent.CoverageCell{}, ByDimension: []agent.CoverageDimensionSummary{}, TopGaps: []agent.CoverageGap{}},
	}
	if t.CoverageEnabled {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		matrix := agent.CoverageMatrixForTask(s.m.Assets(), t.Store, taskID)
		if matrix == nil {
			writeErr(w, 500, "覆盖矩阵取数失败")
			return
		}
		out.CoverageMatrix = *matrix
		out.Note = matrix.Overview().Note
	}
	if nodes, err := t.Store.ListByKind(db.KindIntent, 300); err == nil {
		out.Reflections = agent.CompactReflections(agent.RecentReflections(nodes, matrixReflectionsLimit))
	}
	writeJSON(w, 200, out)
}
