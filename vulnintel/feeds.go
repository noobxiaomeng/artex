package vulnintel

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// KEVEntry 是 CISA「在野利用漏洞目录」里的一条。日期是 YYYY-MM-DD。
type KEVEntry struct {
	CVE             string `json:"cve"`
	Vendor          string `json:"vendor"`
	Product         string `json:"product"`
	Name            string `json:"name"`
	DateAdded       string `json:"date_added"`
	DueDate         string `json:"due_date"`
	RequiredAction  string `json:"required_action"`
	KnownRansomware string `json:"known_ransomware_campaign_use"`
}

const (
	kevNameRunes        = 300
	kevActionRunes      = 500
	kevRansomwareRunes  = 64
	epssMaxDecompressed = int64(256) << 20 // 解压后的 CSV 上限（真实文件不到 100 MB）
)

type kevFeed struct {
	Vulnerabilities []struct {
		CVEID                   string `json:"cveID"`
		VendorProject           string `json:"vendorProject"`
		Product                 string `json:"product"`
		VulnerabilityName       string `json:"vulnerabilityName"`
		DateAdded               string `json:"dateAdded"`
		DueDate                 string `json:"dueDate"`
		RequiredAction          string `json:"requiredAction"`
		KnownRansomwareCampaign string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

var dateOnlyRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}`)

// ParseKEV 解析 CISA 的 known_exploited_vulnerabilities.json：没有 CVE 编号（或编号不合法）的条目丢掉，
// 其余照收；一条都没有也算成功（空切片）。坏 JSON 报错。
func ParseKEV(raw []byte) ([]KEVEntry, error) {
	var feed kevFeed
	if err := json.Unmarshal(raw, &feed); err != nil {
		return nil, fmt.Errorf("kev 响应不是合法的 JSON：%w", err)
	}
	entries := []KEVEntry{}
	for _, v := range feed.Vulnerabilities {
		id := normalizeCVEID(v.CVEID)
		if id == "" {
			continue
		}
		entries = append(entries, KEVEntry{
			CVE:             id,
			Vendor:          truncateRunes(strings.TrimSpace(v.VendorProject), MaxProductRunes),
			Product:         truncateRunes(strings.TrimSpace(v.Product), MaxProductRunes),
			Name:            truncateRunes(cleanText(v.VulnerabilityName), kevNameRunes),
			DateAdded:       dateOnly(v.DateAdded),
			DueDate:         dateOnly(v.DueDate),
			RequiredAction:  truncateRunes(cleanText(v.RequiredAction), kevActionRunes),
			KnownRansomware: truncateRunes(strings.TrimSpace(v.KnownRansomwareCampaign), kevRansomwareRunes),
		})
	}
	return entries, nil
}

// dateOnly 把 "2025-10-09T00:00:00.0000Z" 收成 "2025-10-09"；不是这个形态的原样截短。
func dateOnly(s string) string {
	if m := dateOnlyRE.FindString(s); m != "" {
		return m
	}
	return truncateRunes(s, 32)
}

// EPSSRow 是一条利用概率：Score 是 0–1 的概率，Percentile 是它在全部 CVE 里的分位。
type EPSSRow struct {
	CVE        string  `json:"cve"`
	Score      float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
}

// ParseEPSS 解析 EPSS 的整份 CSV（模型行、表头行、然后每行 "CVE,分数,分位"），可以直接喂 .gz。
// 坏行跳过、好行照收；一行都解不出时报错——免得把整库的分数清成空。
func ParseEPSS(raw []byte) ([]EPSSRow, error) {
	data, err := maybeGunzip(raw)
	if err != nil {
		return nil, err
	}
	rows := []EPSSRow{}
	scanner := bufio.NewScanner(data)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "CVE-") {
			continue
		}
		fields := strings.Split(line, ",")
		if len(fields) != 3 {
			continue
		}
		score, errScore := strconv.ParseFloat(fields[1], 64)
		percentile, errPercentile := strconv.ParseFloat(fields[2], 64)
		if errScore != nil || errPercentile != nil || score < 0 || score > 1 || percentile < 0 || percentile > 1 {
			continue
		}
		if id := normalizeCVEID(fields[0]); id != "" {
			rows = append(rows, EPSSRow{CVE: id, Score: score, Percentile: percentile})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("读 EPSS 数据出错：%w", err)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("EPSS 数据里一行都解不出")
	}
	return rows, nil
}

func maybeGunzip(raw []byte) (io.Reader, error) {
	if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		return bytes.NewReader(raw), nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("EPSS 的 gzip 解不开：%w", err)
	}
	defer zr.Close()
	// 整份读出来再给出去，顺便卡上限：解压后超过上限就报错——悄悄截断会把半份当成整份，整表替换之后全库的分数
	// 缺一大截还看不出错（真实文件解压后十几 MB）。
	data, err := io.ReadAll(io.LimitReader(zr, epssMaxDecompressed+1))
	if err != nil {
		return nil, fmt.Errorf("EPSS 的 gzip 读不出：%w", err)
	}
	if int64(len(data)) > epssMaxDecompressed {
		return nil, fmt.Errorf("EPSS 解压后超过 %d MiB 上限", epssMaxDecompressed>>20)
	}
	return bytes.NewReader(data), nil
}

var cveIDRE = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// normalizeCVEID 统一大写并校验形态；不合法的返回空串。
func normalizeCVEID(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if !cveIDRE.MatchString(s) {
		return ""
	}
	return s
}

// ErrBadCVEID 是 ParseCVEID 对「写了但形态不对」的编号给的错；没写不算错。
var ErrBadCVEID = errors.New("CVE 编号形态不对，要写全，如 CVE-2021-44228")

// ParseCVEID 规范一个 CVE 编号：没给（空、全空白）返回空串且不出错；写了但形态不对返回 ErrBadCVEID。
// 给「模型自己填编号」的地方用（report_finding 的 cve）：要能分清没填与填错。
func ParseCVEID(s string) (string, error) {
	id := normalizeCVEID(s)
	if id == "" && strings.TrimSpace(s) != "" {
		return "", ErrBadCVEID
	}
	return id, nil
}

// truncateRunes 按字符数截断（不切坏多字节字符）。
func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max])
}

// cleanText 去掉 PostgreSQL 的 text 存不了的控制字符（NUL 与除制表、换行、回车以外的控制字符）并剪首尾空白。
func cleanText(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return r
		case r < 0x20 || r == 0x7f:
			return -1
		}
		return r
	}, s))
}

// NormalizeCVEID 统一大写并校验形态（给工具层按编号取详情用）；不合法的返回空串。
func NormalizeCVEID(s string) string {
	return normalizeCVEID(s)
}
