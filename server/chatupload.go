package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// maxChatUpload caps a single chat-attachment upload request (memory + spill).
const maxChatUpload = 128 << 20 // 128 MiB

// safeChatID guards the {id} path segment against traversal — task ids are numeric,
// session ids are alnum/_/- ; anything with "/" or ".." is rejected.
var safeChatID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// chatAttachment is one uploaded file as the frontend + agent see it. Path is relative
// to the chat's working dir (e.g. "uploads/report.txt"), which is the agent's CWD, so
// it can Read/Bash the file directly; Name/Size drive the UI card.
type chatAttachment struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	// Abs 是落盘的绝对路径(m.dir 已是绝对)。建任务前暂存(scope=staging)时前端要用它把
	// 提示词写进描述;task/session 走 composeAgentMessage 在后端拼路径,不依赖此字段。
	Abs string `json:"abs,omitempty"`
}

// chatUpload implements method-1 file support: it saves one or more files into a chat's
// working dir under uploads/, so the agent opens them with its existing Read/Bash tools
// and the sent message carries their paths. No LLM-layer change, no multimodal.
//
// POST /api/chat/upload?scope=task|session|staging&id=<id>, multipart field "file"
// (repeatable). Returns {attachments:[{name,path,size,abs}]}. Target dir mirrors the
// agent CWD layout:
//
//	scope=task    → <workDir>/tasks/<id>/uploads/
//	scope=session → <workDir>/sessions/<id>/uploads/
//	scope=staging → <workDir>/drafts/<id>/uploads/   (建任务前暂存:任务尚无 ID,
//	                文件先落这里,前端按返回的 abs 绝对路径写进任务描述)
func (s *Server) chatUpload(w http.ResponseWriter, r *http.Request) {
	var sub string
	taskScoped := false
	switch r.URL.Query().Get("scope") {
	case "task":
		sub = "tasks"
		taskScoped = true
	case "session":
		sub = "sessions"
	case "staging":
		sub = "drafts"
	default:
		writeErr(w, 400, "scope 必须是 task / session / staging")
		return
	}
	id := r.URL.Query().Get("id")
	if !safeChatID.MatchString(id) {
		writeErr(w, 400, "非法 id")
		return
	}
	if taskScoped {
		if s.m.ResolveTask(id) == nil {
			writeErr(w, 404, "task not found")
			return
		}
		if !s.engine.beginTaskOperation(id) {
			writeErr(w, http.StatusConflict, "任务正在删除，无法上传附件")
			return
		}
		defer s.engine.decInflight(id)
	}
	dir := filepath.Join(s.m.dir, sub, id, "uploads")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeErr(w, 500, "建目录失败: "+err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxChatUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "解析上传失败或超出大小限制: "+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "缺少上传文件(表单字段 file)")
		return
	}
	out := make([]chatAttachment, 0, len(files))
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if !safeUploadName(name) {
			continue
		}
		dest, err := uniqueUploadPath(dir, name)
		if err != nil {
			writeErr(w, 500, "保存失败: "+err.Error())
			return
		}
		if err := saveUpload(hdr, dest); err != nil {
			writeErr(w, 500, "保存失败: "+err.Error())
			return
		}
		base := filepath.Base(dest)
		out = append(out, chatAttachment{Name: base, Path: "uploads/" + base, Size: hdr.Size, Abs: dest})
	}
	writeJSON(w, 200, map[string]any{"attachments": out})
}

// uploadNameGOOS is the platform whose filename rules apply. It is a variable so
// tests can exercise the Windows rules on a Linux host (the guard must be
// regression-tested in CI, not only on the developer's machine).
var uploadNameGOOS = runtime.GOOS

// safeUploadName rejects names that cannot be created as files on the host this
// binary runs on. On Windows os.Stat on a name containing ? * | < > or a control
// character returns "The filename, directory name, or volume label syntax is
// incorrect" — not NotExist — so such a name used to send uniqueUploadPath into
// an endless loop. Trailing dots/spaces are also invalid there (Windows silently
// strips them, so the name would not round-trip). Linux accepts all of these, so
// the extra filter is applied only on Windows: a legitimate "report?.txt" must
// still upload on the Linux deployments.
func safeUploadName(name string) bool {
	return safeUploadNameOn(uploadNameGOOS, name)
}

func safeUploadNameOn(goos, name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	if goos != "windows" {
		return true
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`?*|<>`, r) {
			return false
		}
	}
	return !strings.HasSuffix(name, ".") && !strings.HasSuffix(name, " ")
}

// statPath is os.Stat behind a variable so the Windows-only "invalid name"
// behaviour (a stat error that is neither success nor NotExist) can be exercised
// on any platform: the regression guard must run in Linux CI too.
var statPath = os.Stat

// uniqueUploadPath returns dir/name, or dir/name-1, dir/name-2… when it already exists,
// so re-uploading the same filename never clobbers a prior attachment. A stat error
// that is neither success nor NotExist (an invalid name, a permission problem) is
// returned instead of being retried forever, and the candidate search is bounded.
func uniqueUploadPath(dir, name string) (string, error) {
	const maxAttempts = 1000
	dest := filepath.Join(dir, name)
	free, err := uploadPathFree(dest)
	if err != nil {
		return "", err
	}
	if free {
		return dest, nil
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i <= maxAttempts; i++ {
		cand := filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, i, ext))
		free, err := uploadPathFree(cand)
		if err != nil {
			return "", err
		}
		if free {
			return cand, nil
		}
	}
	return "", fmt.Errorf("无法为 %q 找到可用的文件名", name)
}

// uploadPathFree reports whether path does not exist yet, surfacing any stat
// error other than NotExist (which is what a Windows-invalid name produces).
func uploadPathFree(path string) (bool, error) {
	_, err := statPath(path)
	if err == nil {
		return false, nil
	}
	if os.IsNotExist(err) {
		return true, nil
	}
	return false, err
}

// composeAgentMessage appends an attachment manifest to the user's message so the agent
// knows which files were uploaded and where to Read them. baseDir is the agent's working
// dir (its CWD); we emit ABSOLUTE paths (baseDir + relative) so the agent can Read/Bash
// them unambiguously regardless of how it interprets relative paths.
func composeAgentMessage(msg string, atts []chatAttachment, baseDir string) string {
	if len(atts) == 0 {
		return msg
	}
	var b strings.Builder
	b.WriteString(msg)
	b.WriteString("\n\n【用户上传的附件】(绝对路径，需要时用 Read/Bash 查看)：")
	for _, a := range atts {
		// Attachment paths stay relative to this task's working directory.
		if p := safeAttachmentPath(a.Path); p != "" {
			fmt.Fprintf(&b, "\n- %s（%s）", filepath.Join(baseDir, p), humanBytes(a.Size))
		}
	}
	return b.String()
}

// userActivityWithAttachments builds the persisted 'user' activity. With attachments,
// Detail holds JSON {text, attachments} so the transcript renders text + attachment
// cards; Summary stays the plain text (the list payload omits Detail, lazy-loaded).
// safeAttachmentPath 把用户上传的附件路径归一成安全的相对路径；不安全的返回空串。
// 只认「文件名」或「相对子目录/文件名」，拒绝：.. 段、绝对路径（/ 或 盘符）、卷名。
func safeAttachmentPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "." || p == ".." {
		return ""
	}
	// 统一成 / 分隔，再按段检查。
	p = strings.ReplaceAll(p, `\`, "/")
	// 绝对路径（/ 开头或 盘符: 开头）拒绝。
	if strings.HasPrefix(p, "/") || (len(p) >= 2 && p[1] == ':') {
		return ""
	}
	// 按段检查：有 .. 段就拒绝。
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return ""
		}
	}
	// 目录不是附件：path.Clean 会抹掉尾斜杠，所以必须在清理前拒绝。
	if strings.HasSuffix(p, "/") {
		return ""
	}
	// 去掉开头的 ./（合法但没必要），并清理中段 ./ 与重复分隔。
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	p = path.Clean(p)
	if p == "" || p == "." || p == ".." || strings.HasSuffix(p, "/") {
		return ""
	}
	return p
}

// userActivityWithAttachments builds the persisted 'user' activity. With attachments,
// Detail holds JSON {text, attachments} so the transcript renders text + attachment
// cards; Summary stays the plain text (the list payload omits Detail, lazy-loaded).
func userActivityWithAttachments(worker, text string, atts []chatAttachment) db.Activity {
	a := db.Activity{Worker: worker, Kind: "user", Summary: text}
	if len(atts) > 0 {
		blob, _ := json.Marshal(map[string]any{"text": text, "attachments": atts})
		a.Detail = string(blob)
	}
	return a
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
