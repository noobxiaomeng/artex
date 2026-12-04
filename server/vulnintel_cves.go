package server

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vulnintel"
)

// 漏洞情报的检索接口（登录后），给「漏洞情报」页面用；筛选口径与工具层（search_cve）是同一份 db.CVEFilter：
//
//	GET /api/vulnintel/cves[?q=&product=&cve=&kev=1&min_cvss=&days=&sort=priority|newest&limit=&offset=]
//	GET /api/vulnintel/cves/{id}
//
// 列表条目是库里的行加上本地 PoC 的条数（只要启用中的）；详情带版本约束、参考链接与本地 PoC 的引用。
// 本地 PoC 不按档位收窄：这是管理员的页面，上下文上没有档位。

// vulnintelCVEFilter 解析列表的查询参数；不合法的参数回一句原因（范围越界的由库层判，同样回 400）。
func vulnintelCVEFilter(q url.Values) (db.CVEFilter, error) {
	f := db.CVEFilter{
		Query:   strings.TrimSpace(q.Get("q")),
		ID:      strings.TrimSpace(q.Get("cve")),
		Product: strings.TrimSpace(q.Get("product")),
		Sort:    strings.ToLower(strings.TrimSpace(q.Get("sort"))),
		Limit:   db.CVEDefaultListLimit,
	}
	for param, dst := range map[string]*int{"limit": &f.Limit, "offset": &f.Offset} {
		n, err := pocQueryInt(q.Get(param), *dst)
		if err != nil {
			return f, errors.New(param + err.Error())
		}
		*dst = n
	}
	switch strings.ToLower(strings.TrimSpace(q.Get("kev"))) {
	case "":
	case "1", "true":
		f.KEVOnly = true
	case "0", "false":
	default:
		return f, errors.New("kev 只认 1 / 0 / true / false")
	}
	if raw := strings.TrimSpace(q.Get("min_cvss")); raw != "" {
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return f, errors.New("min_cvss " + strconv.Quote(raw) + " 不是数字")
		}
		f.MinCVSS = v
	}
	if raw := strings.TrimSpace(q.Get("days")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return f, errors.New("days " + strconv.Quote(raw) + " 不是整数")
		}
		f.Days = n
	}
	return f, nil
}

// vulnintelCVEListItem 是列表里的一条：只带列表用得上的字段，加本地 PoC 库里对应的条目数（只要启用中的）。
// 参考链接、版本约束与 KEV 的处置细节不带——详情才带全：一页几十条各带几十条链接，回包白胖。
type vulnintelCVEListItem struct {
	ID               string    `json:"id"`
	Published        time.Time `json:"published_at"`
	LastModified     time.Time `json:"last_modified_at"`
	Status           string    `json:"status,omitempty"`
	Summary          string    `json:"summary,omitempty"`
	CVSSScore        float64   `json:"cvss_score"`
	CVSSSeverity     string    `json:"cvss_severity,omitempty"`
	CVSSVector       string    `json:"cvss_vector,omitempty"`
	CWE              []string  `json:"cwe,omitempty"`
	KEV              bool      `json:"kev"`
	KEVAdded         string    `json:"kev_added,omitempty"`
	EPSS             float64   `json:"epss,omitempty"`
	SSVCExploitation string    `json:"ssvc_exploitation,omitempty"`
	HasExploitRef    bool      `json:"has_exploit_ref,omitempty"`
	FirstSeenAt      time.Time `json:"first_seen_at"`
	Products         []string  `json:"products,omitempty"`
	LocalPocs        int       `json:"local_pocs"`
}

func newVulnIntelCVEListItem(c *vulnintel.CVE, localPocs int) vulnintelCVEListItem {
	return vulnintelCVEListItem{
		ID: c.ID, Published: c.Published, LastModified: c.LastModified, Status: c.Status, Summary: c.Summary,
		CVSSScore: c.CVSS31Score, CVSSSeverity: c.CVSS31Severity, CVSSVector: c.CVSS31Vector, CWE: c.CWE,
		KEV: c.KEV, KEVAdded: c.KEVAdded, EPSS: c.EPSS, SSVCExploitation: c.SSVCExploitation, HasExploitRef: c.HasExploitRef,
		FirstSeenAt: c.FirstSeenAt, Products: c.Products, LocalPocs: localPocs,
	}
}

func (s *Server) listVulnIntelCVEs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	f, err := vulnintelCVEFilter(r.URL.Query())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	list, total, err := pg.SearchCVEs(r.Context(), f)
	if err != nil {
		if errors.Is(err, vulnintel.ErrInvalid) {
			writeErr(w, http.StatusBadRequest, vulnIntelReason(err))
			return
		}
		log.Printf("[vulnintel] 检索失败: %v", err)
		writeErr(w, http.StatusInternalServerError, "检索离线漏洞库失败")
		return
	}
	ids := make([]string, 0, len(list))
	for _, cve := range list {
		ids = append(ids, cve.ID)
	}
	pocs, err := pg.PocsForCVEs(r.Context(), ids, nil, 0)
	if err != nil {
		log.Printf("[vulnintel] 取本地 PoC 条数失败: %v", err)
		writeErr(w, http.StatusInternalServerError, "检索离线漏洞库失败")
		return
	}
	items := make([]vulnintelCVEListItem, 0, len(list))
	for _, cve := range list {
		items = append(items, newVulnIntelCVEListItem(cve, len(pocs[cve.ID])))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (s *Server) getVulnIntelCVE(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := vulnintel.NormalizeCVEID(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "CVE 编号要写全，如 CVE-2024-3400")
		return
	}
	cve, err := pg.GetCVE(r.Context(), id)
	if err != nil {
		log.Printf("[vulnintel] 读 %s 失败: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "读取离线漏洞库失败")
		return
	}
	if cve == nil {
		writeErr(w, http.StatusNotFound, "离线漏洞库里没有这条")
		return
	}
	pocs, err := pg.PocsForCVEs(r.Context(), []string{id}, nil, 0)
	if err != nil {
		log.Printf("[vulnintel] 读 %s 的本地 PoC 失败: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "读取离线漏洞库失败")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		*vulnintel.CVE
		LocalPocs []db.CVEPoc `json:"local_pocs"`
	}{cve, append([]db.CVEPoc{}, pocs[id]...)})
}
