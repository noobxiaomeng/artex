package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/taskprofile"
)

// 本文件钉住旧接口 PUT /api/tasks/{id}/mode 的两条约束（评审 #21、#26）：
//  1. 当前档位不是 src 也不是 general（例如 redteam）时回 409，库里的档位与快照一个字节都不动；
//  2. 切模式成功后内存句柄上的档位字段立即刷新，列表与详情接口马上按新档出，不用等进程重启。

// modeSwitchTask 建一个指定档位的任务并登记清理（直接走 Manager，不经 HTTP —— 建任务接口
// 对红队档的拦截是另一条裁定，这条路专供旧接口的复现）。
func modeSwitchTask(t *testing.T, s *Server, profile string) *Task {
	t.Helper()
	task, err := s.m.CreateTaskWithOptions("切模式接口约束", "验证旧接口与内存刷新", db.TaskCreateOptions{
		Profile: profile,
		Stance:  "standard",
	})
	if err != nil {
		t.Fatalf("创建任务: %v", err)
	}
	id := task.ID
	t.Cleanup(func() {
		lastProfileRuntime.Delete(id)
		if _, err := s.m.DeleteTask(id, DeleteTaskOptions{}); err != nil {
			t.Errorf("清理任务 %s: %v", id, err)
		}
	})
	return task
}

// taskProfileRow 直读库里的档位四列（含快照原文），作为「什么都没写」的判据。
func taskProfileRow(t *testing.T, d *db.DB, id int64) (profile, stance, mode, snapshot string) {
	t.Helper()
	err := d.QueryRow(`SELECT COALESCE(profile,''), COALESCE(stance,''), COALESCE(mode,''),
 COALESCE(profile_snapshot,'{}'::jsonb)::text
FROM tasks WHERE id=$1`, id).Scan(&profile, &stance, &mode, &snapshot)
	if err != nil {
		t.Fatalf("读取任务档位列: %v", err)
	}
	return profile, stance, mode, snapshot
}

func putTaskModeHTTP(t *testing.T, h http.Handler, token string, id int64, mode string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"mode": mode})
	req := httptest.NewRequest(http.MethodPut, "/api/tasks/"+strconv.FormatInt(id, 10)+"/mode", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func errorText(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var resp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode error body: %v (%s)", err, rec.Body.String())
	}
	return resp.Error
}

// TestPutTaskModeRejectsRedteamTask 红队档任务经旧接口切模式必须 409，且档位/口径/快照/mode
// 四列与失败前逐字节一致（裁定 4：从红队档换到更宽的档只能走带确认的换档接口）。
func TestPutTaskModeRejectsRedteamTask(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "redteam")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	profileBefore, stanceBefore, modeBefore, snapBefore := taskProfileRow(t, d, id)

	for _, mode := range []string{"src", "standard"} {
		rec := putTaskModeHTTP(t, h, token, id, mode)
		if rec.Code != http.StatusConflict {
			t.Fatalf("红队档任务切 mode=%s = %d，want 409：%s", mode, rec.Code, rec.Body.String())
		}
		msg := errorText(t, rec)
		if !strings.Contains(msg, "redteam") || !strings.Contains(msg, "换档") {
			t.Fatalf("409 说明不可读（应点明当前档位与换档通道）：%s", msg)
		}
	}
	profileAfter, stanceAfter, modeAfter, snapAfter := taskProfileRow(t, d, id)
	if profileAfter != profileBefore || stanceAfter != stanceBefore || modeAfter != modeBefore || snapAfter != snapBefore {
		t.Fatalf("被拒的切模式改动了库里的档位列：\nbefore profile=%q stance=%q mode=%q snap=%s\nafter  profile=%q stance=%q mode=%q snap=%s",
			profileBefore, stanceBefore, modeBefore, snapBefore, profileAfter, stanceAfter, modeAfter, snapAfter)
	}
	if live := s.m.tasks[task.ID]; live == nil || live.profileView().Profile != profileBefore {
		t.Fatalf("被拒的切模式改动了内存句柄：%+v", live)
	}
}

// TestPutTaskModeRejectsRedteamTaskLeavesSnapshotBytes 单独再钉一次「快照一个字节都不动」：
// 上面的四列比对已覆盖，这里用快照原文的前后相等做一条独立、可读的断言。
func TestPutTaskModeRejectsRedteamTaskLeavesSnapshotBytes(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "redteam")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, before := taskProfileRow(t, d, id)
	rec := putTaskModeHTTP(t, h, token, id, "src")
	if rec.Code != http.StatusConflict {
		t.Fatalf("红队档任务切 mode=src = %d，want 409：%s", rec.Code, rec.Body.String())
	}
	profile, _, _, after := taskProfileRow(t, d, id)
	if after != before {
		t.Fatalf("快照被改写：\nbefore %s\nafter  %s", before, after)
	}
	if profile != "redteam" {
		t.Fatalf("profile = %q，want redteam", profile)
	}
}

// taskDTOFields 从详情/列表响应里取出档位四字段（与 TaskDTO 的 json 名一致）。
type taskDTOFields struct {
	ID             string `json:"id"`
	Mode           string `json:"mode"`
	Profile        string `json:"profile"`
	Stance         string `json:"stance"`
	ProfileVersion string `json:"profile_version"`
}

func getTaskProfileDTO(t *testing.T, h http.Handler, token, id string) taskDTOFields {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/tasks/%s = %d：%s", id, rec.Code, rec.Body.String())
	}
	var dto taskDTOFields
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode TaskDTO: %v", err)
	}
	return dto
}

func listTaskProfileDTO(t *testing.T, h http.Handler, token, id string) taskDTOFields {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/tasks = %d：%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Tasks []taskDTOFields `json:"tasks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode task list: %v", err)
	}
	for _, item := range resp.Tasks {
		if item.ID == id {
			return item
		}
	}
	t.Fatalf("任务列表里没有 #%s", id)
	return taskDTOFields{}
}

// TestPutTaskModeRefreshesInMemoryProfile general 切到 src 以后，不重启就调详情与列表接口，
// 档位、档位版本与 mode 镜像都必须是新值（裁定：内存句柄立即刷新）。
func TestPutTaskModeRefreshesInMemoryProfile(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "general")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	def, err := taskprofile.Load("src")
	if err != nil {
		t.Fatal(err)
	}
	if before := getTaskProfileDTO(t, h, token, task.ID); before.Profile != "general" {
		t.Fatalf("前置不成立：详情档位 = %q，want general", before.Profile)
	}

	rec := putTaskModeHTTP(t, h, token, id, "src")
	if rec.Code != http.StatusOK {
		t.Fatalf("general 档切 mode=src = %d，want 200：%s", rec.Code, rec.Body.String())
	}

	detail := getTaskProfileDTO(t, h, token, task.ID)
	if detail.Profile != "src" || detail.Mode != "src" {
		t.Fatalf("换档后详情 profile/mode = %q/%q，want src/src（内存句柄未刷新）", detail.Profile, detail.Mode)
	}
	if detail.ProfileVersion != def.Version {
		t.Fatalf("换档后详情 profile_version = %q，want %q", detail.ProfileVersion, def.Version)
	}
	listed := listTaskProfileDTO(t, h, token, task.ID)
	if listed.Profile != "src" || listed.Mode != "src" || listed.ProfileVersion != def.Version {
		t.Fatalf("换档后列表 profile/mode/version = %q/%q/%q，want src/src/%q",
			listed.Profile, listed.Mode, listed.ProfileVersion, def.Version)
	}
	// 库与内存一致：避免「内存刷新了但库里没写」这类反方向偏差。
	if profile, _, mode, _ := taskProfileRow(t, d, id); profile != "src" || mode != "src" {
		t.Fatalf("库里档位 = %q/%q，want src/src", profile, mode)
	}
}

// TestPutTaskModeGeneralFromSrcKeepsResponseProfile src 切回 standard 时响应里的 profile 也必须是
// general（同一口径 src→src、standard→general），且内存与库同步。
func TestPutTaskModeGeneralFromSrcKeepsResponseProfile(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "src")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	rec := putTaskModeHTTP(t, h, token, id, "standard")
	if rec.Code != http.StatusOK {
		t.Fatalf("src 档切 mode=standard = %d，want 200：%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Mode    string `json:"mode"`
		Profile string `json:"profile"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	wantProfile := taskprofile.DefaultKey
	if resp.Profile != wantProfile || resp.Mode != "standard" {
		t.Fatalf("响应 profile/mode = %q/%q，want %q/standard", resp.Profile, resp.Mode, wantProfile)
	}
	detail := getTaskProfileDTO(t, h, token, task.ID)
	if detail.Profile != wantProfile || detail.Mode != "standard" {
		t.Fatalf("换档后详情 profile/mode = %q/%q，want %q/standard", detail.Profile, detail.Mode, wantProfile)
	}
	if profile, _, mode, _ := taskProfileRow(t, d, id); profile != wantProfile || mode != "standard" {
		t.Fatalf("库里档位 = %q/%q，want %q/standard", profile, mode, wantProfile)
	}
}

// TestPutTaskModeRejectsBadModeHTTP 入参非法（既不是 standard 也不是 src）仍回 400——409 只用于
// 「当前档位换不过去」这类状态冲突，两者不能混。
func TestPutTaskModeRejectsBadModeHTTP(t *testing.T) {
	s, _, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "general")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	rec := putTaskModeHTTP(t, h, token, id, "yolo")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mode=yolo = %d，want 400：%s", rec.Code, rec.Body.String())
	}
	if msg := errorText(t, rec); !strings.Contains(msg, "standard") || !strings.Contains(msg, "src") {
		t.Fatalf("400 说明没列出合法值：%s", msg)
	}
}
