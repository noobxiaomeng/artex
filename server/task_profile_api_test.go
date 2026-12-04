package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/taskprofile"
)

// profileAPITestServer 构造轻量 Server：不起调度器与归档 worker，也不触达 engine 的
// 真实启动路径。schedule.start_immediately=false 让 createTask 落到 s.engine.Pause。
func profileAPITestServer(t *testing.T) (*Server, *db.DB, http.Handler, string) {
	t.Helper()
	d, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	assertIsolatedPostgres(t, d)
	m := &Manager{pg: d, tasks: map[string]*Task{}, interceptor: intercept.New(d)}
	s := &Server{m: m, engine: NewEngine(m), jwtKey: []byte("profile-api-test-signing-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, d, s.Handler(), token
}

func postProfileTask(t *testing.T, h http.Handler, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// profileScheduleJSON 给出一条能过 normalizeScheduleInput 的一次性计划（未来日期、不立即启动）。
func profileScheduleJSON(name string) string {
	return fmt.Sprintf(`"schedule":{"name":%q,"schedule_type":"once","run_date":%q,"start_time":"00:00","start_immediately":false}`,
		name, time.Now().AddDate(0, 0, 1).Format("2006-01-02"))
}

// profileCreateBody 拼出 createTask 请求体，profile/stance/mode 由调用方决定（留空即不传）。
func profileCreateBody(description, goal, profile, stance, mode, scheduleName string) string {
	parts := []string{
		fmt.Sprintf("%q:%q", "description", description),
		fmt.Sprintf("%q:%q", "goal", goal),
	}
	for _, field := range [][2]string{{"profile", profile}, {"stance", stance}, {"mode", mode}} {
		if field[1] != "" {
			parts = append(parts, fmt.Sprintf("%q:%q", field[0], field[1]))
		}
	}
	parts = append(parts, profileScheduleJSON(scheduleName))
	return "{" + strings.Join(parts, ",") + "}"
}

func cleanupProfileTask(t *testing.T, d *db.DB, taskID int64, scheduleName string) {
	t.Helper()
	if err := d.DeleteTask(taskID); err != nil {
		t.Error(err)
	}
	if _, err := d.Exec(`DELETE FROM task_schedules WHERE name=$1`, scheduleName); err != nil {
		t.Error(err)
	}
}

func taskIDFromBody(t *testing.T, body []byte) int64 {
	t.Helper()
	var resp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode create response: %v (%s)", err, body)
	}
	id, err := strconv.ParseInt(resp.ID, 10, 64)
	if err != nil {
		t.Fatalf("task id %q 不可解析：%v", resp.ID, err)
	}
	return id
}

// TestTaskProfilesCatalogHTTP 目录接口只读内嵌 yaml，顺序稳定且字段齐备。
func TestTaskProfilesCatalogHTTP(t *testing.T) {
	_, _, h, token := profileAPITestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/task-profiles", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/task-profiles = %d：%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Profiles []struct {
			Key     string `json:"key"`
			Name    string `json:"name"`
			Summary string `json:"summary"`
			Version string `json:"version"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode catalog: %v", err)
	}
	want := []string{"general", "redteam", "src"}
	if len(resp.Profiles) != len(want) {
		t.Fatalf("目录档位数 = %d，want %d（%v）", len(resp.Profiles), len(want), resp.Profiles)
	}
	for i, key := range want {
		item := resp.Profiles[i]
		if item.Key != key {
			t.Fatalf("第 %d 项 key = %q，want %q（顺序即 taskprofile.Keys）", i, item.Key, key)
		}
		if item.Name == "" || item.Summary == "" || item.Version == "" {
			t.Fatalf("档位 %s 的 name/summary/version 有空值：%+v", key, item)
		}
		def, err := taskprofile.Load(key)
		if err != nil {
			t.Fatal(err)
		}
		if item.Version != def.Version {
			t.Fatalf("档位 %s version = %q，want %q", key, item.Version, def.Version)
		}
	}
}

// TestCreateTaskProfileHTTP 新入参 profile/stance 落库并回显，mode 由档位派生。
//
// 档位取 general（不带 src 派生），本用例钉的是「非 SRC 档的 profile/stance 落库 +
// mode 镜像派生（general→standard）」；redteam 建档已由任务 15 放开，见
// TestCreateTaskAcceptsRedteamProfileHTTP。
func TestCreateTaskProfileHTTP(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	name := fmt.Sprintf("profile-create-%d", time.Now().UnixNano())
	body := profileCreateBody("档位创建", "验证 profile 入参", "general", "no_refusal", "", name)
	rec := postProfileTask(t, h, token, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/tasks = %d：%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		ID             string `json:"id"`
		Profile        string `json:"profile"`
		Stance         string `json:"stance"`
		ProfileVersion string `json:"profile_version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if resp.Profile != "general" || resp.Stance != "no_refusal" {
		t.Fatalf("响应 profile/stance = %q/%q，want general/no_refusal", resp.Profile, resp.Stance)
	}
	def, err := taskprofile.Load("general")
	if err != nil {
		t.Fatal(err)
	}
	if resp.ProfileVersion == "" || resp.ProfileVersion != def.Version {
		t.Fatalf("响应 profile_version = %q，want %q", resp.ProfileVersion, def.Version)
	}
	id, err := strconv.ParseInt(resp.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupProfileTask(t, d, id, name) })
	if mode, err := d.GetTaskMode(id); err != nil || mode != "standard" {
		t.Fatalf("库里 mode = %q err=%v，want standard", mode, err)
	}
	if s.taskIsSrcMode(strconv.FormatInt(id, 10)) {
		t.Fatal("profile=general 的任务不该被认成 SRC 模式")
	}
	if task, ok := s.m.Task(resp.ID); !ok || task.profileView().Stance != "no_refusal" {
		t.Fatalf("内存句柄的 stance 未跟上：%+v", task)
	}
}

// TestCreateTaskLegacyModeCompatHTTP 只传 mode 的老调用仍落到 src 档并保持 mode=src。
func TestCreateTaskLegacyModeCompatHTTP(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	name := fmt.Sprintf("legacy-mode-%d", time.Now().UnixNano())
	body := profileCreateBody("老调用创建", "验证 mode 兼容", "", "", "src", name)
	rec := postProfileTask(t, h, token, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/tasks = %d：%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		ID             string `json:"id"`
		Profile        string `json:"profile"`
		Mode           string `json:"mode"`
		ProfileVersion string `json:"profile_version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if resp.Profile != "src" {
		t.Fatalf("响应 profile = %q，want src", resp.Profile)
	}
	if resp.ProfileVersion == "" {
		t.Fatal("响应缺 profile_version")
	}
	id, err := strconv.ParseInt(resp.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupProfileTask(t, d, id, name) })
	if mode, err := d.GetTaskMode(id); err != nil || mode != "src" {
		t.Fatalf("库里 mode = %q err=%v，want src", mode, err)
	}
	// SRC 纪律块与低危闸的读取点本版不改，仍看 mode 列（契约裁定 7）：这里直接查
	// 它们的判定函数，确认「只传 mode 的老调用」与新建 profile='src' 走的是同一条路。
	if !s.taskIsSrcMode(strconv.FormatInt(id, 10)) {
		t.Fatal("只传 mode:src 创建的任务未被 taskIsSrcMode 认成 SRC 模式")
	}
}

// TestCreateTaskRejectsUnknownProfileHTTP 未知档位一律 400 并列出合法值。
func TestCreateTaskRejectsUnknownProfileHTTP(t *testing.T) {
	_, _, h, token := profileAPITestServer(t)
	rec := postProfileTask(t, h, token, `{"description":"坏档位","goal":"应被拒","profile":"yolo"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/tasks profile=yolo = %d，want 400：%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	for _, want := range []string{"general", "redteam", "src"} {
		if !strings.Contains(resp.Error, want) {
			t.Fatalf("错误消息缺 %q：%s", want, resp.Error)
		}
	}
}

// TestTaskDTOProfileVersionFromSnapshotHTTP TaskDTO 四字段由 GET /api/tasks/{id} 断言。
func TestTaskDTOProfileVersionFromSnapshotHTTP(t *testing.T) {
	_, d, h, token := profileAPITestServer(t)
	name := fmt.Sprintf("dto-profile-%d", time.Now().UnixNano())
	body := profileCreateBody("DTO 档位", "验证四字段", "src", "", "", name)
	rec := postProfileTask(t, h, token, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/tasks = %d：%s", rec.Code, rec.Body.String())
	}
	created := taskIDFromBody(t, rec.Body.Bytes())
	t.Cleanup(func() { cleanupProfileTask(t, d, created, name) })

	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+strconv.FormatInt(created, 10), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	detail := httptest.NewRecorder()
	h.ServeHTTP(detail, req)
	if detail.Code != http.StatusOK {
		t.Fatalf("GET /api/tasks/{id} = %d：%s", detail.Code, detail.Body.String())
	}
	var dto struct {
		Profile        string `json:"profile"`
		Stance         string `json:"stance"`
		ProfileVersion string `json:"profile_version"`
		ScopeFrozenAt  string `json:"scope_frozen_at"`
	}
	if err := json.Unmarshal(detail.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode TaskDTO: %v", err)
	}
	def, err := taskprofile.Load("src")
	if err != nil {
		t.Fatal(err)
	}
	if dto.Profile != "src" || dto.Stance != "standard" {
		t.Fatalf("TaskDTO profile/stance = %q/%q，want src/standard", dto.Profile, dto.Stance)
	}
	if dto.ProfileVersion != def.Version {
		t.Fatalf("TaskDTO profile_version = %q，want %q", dto.ProfileVersion, def.Version)
	}
	if dto.ScopeFrozenAt != "" {
		t.Fatalf("新建任务 TaskDTO scope_frozen_at = %q，want 缺省", dto.ScopeFrozenAt)
	}
}
