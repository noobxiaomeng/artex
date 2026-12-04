package server

import (
	"context"
	"log"
	"net/http"

	"github.com/Autumn-27/artex/poc"
)

// PoC 页面的条目带「在野利用」标记（路线 3.8 的 a 档）：条目关联的 CVE 里有在 CISA 已知在野利用目录里的就标出来，
// kev_added 是其中最早的收录日期。与模型的 search_poc 工具同一个口径（pocEntryCVEIDs / pocKEVFlag），标记现查、跟着目录走。

// pocMarkedEntry 是回给 PoC 页面的一条：条目本身加标记。
type pocMarkedEntry struct {
	*poc.Entry
	KEV      bool   `json:"kev"`
	KEVAdded string `json:"kev_added,omitempty"`
}

// markPocKEV 给一批条目补上在野利用标记：整批的编号一次查库。查库出错就都不标（原因只进日志）——页面少一个徽章，
// 不能因此整页报错。
func (s *Server) markPocKEV(ctx context.Context, list []*poc.Entry) []pocMarkedEntry {
	dates := map[string]string{}
	if ids := pocEntryCVEIDs(list); len(ids) > 0 {
		found, err := s.m.pg.KEVAddedDates(ctx, ids)
		if err != nil {
			log.Printf("[pocs] 查在野利用标记失败，这次不带标记: %v", err)
		}
		if found != nil {
			dates = found
		}
	}
	out := make([]pocMarkedEntry, 0, len(list))
	for _, entry := range list {
		if entry == nil {
			continue
		}
		hit, added := pocKEVFlag(entry.CVE, dates)
		out = append(out, pocMarkedEntry{Entry: entry, KEV: hit, KEVAdded: added})
	}
	return out
}

// writePoc 回一条带在野利用标记的条目。
func (s *Server) writePoc(w http.ResponseWriter, r *http.Request, status int, entry *poc.Entry) {
	if entry == nil {
		writeJSON(w, status, nil)
		return
	}
	writeJSON(w, status, s.markPocKEV(r.Context(), []*poc.Entry{entry})[0])
}
