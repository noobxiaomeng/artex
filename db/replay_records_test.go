package db

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"
)

func replayTestTask(t *testing.T, d *DB) *Task {
	t.Helper()
	task, err := d.CreateTask("replay records fixture", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task
}

func replayTestRecord(taskID, url string) ReplayRecord {
	return ReplayRecord{
		TaskID: taskID, Format: "repeater", Scheme: "https", Method: "POST", URL: url,
		ReqHeaders: map[string]string{"Host": "app.example.test", "Cookie": "[REDACTED]"},
		ReqBody:    "username=admin&password=[REDACTED]",
		Status:     200, StatusText: "200 OK",
		RespHeaders: map[string]string{"Content-Type": "text/html", "Set-Cookie": "[REDACTED]"},
		RespBody:    "<html>ok</html>", DurationMs: 12, RespLen: 15,
		Redacted: true, Proto: "HTTP/1.1", FinalURL: "https://app.example.test/login",
	}
}

func TestReplayRecordsRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	task := replayTestTask(t, d)
	taskID := strconv.FormatInt(task.ID, 10)

	saved, err := d.CreateReplay(ctx, replayTestRecord(taskID, "https://app.example.test/login?token=%5BREDACTED%5D"))
	if err != nil {
		t.Fatal(err)
	}
	if saved.ID <= 0 || saved.CreatedAt.IsZero() {
		t.Fatalf("保存后应带回自增编号与时间：id=%d created_at=%v", saved.ID, saved.CreatedAt)
	}
	got, err := d.GetReplay(ctx, saved.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := replayTestRecord(taskID, "https://app.example.test/login?token=%5BREDACTED%5D")
	want.ID, want.CreatedAt = got.ID, got.CreatedAt
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("读回来的记录与写进去的不一致：\n got %+v\nwant %+v", got, want)
	}

	// 不带凭据的记录：redacted 为 false，也要原样读回。
	plain := replayTestRecord("", "http://other.example.test/x")
	plain.Redacted, plain.ReqHeaders, plain.ReqBody = false, map[string]string{}, ""
	plain.Error = "发送失败：dial tcp: connection refused"
	plainSaved, err := d.CreateReplay(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}
	plainGot, err := d.GetReplay(ctx, plainSaved.ID)
	if err != nil || plainGot.Error == "" || plainGot.Redacted || plainGot.TaskID != "" || plainGot.ReqHeaders == nil {
		t.Fatalf("不带任务的失败记录：err=%v got=%+v", err, plainGot)
	}
	if _, err := d.GetReplay(ctx, 1<<40); !errors.Is(err, ErrReplayNotFound) {
		t.Fatalf("不存在的编号应报 ErrReplayNotFound，got %v", err)
	}
}

func TestReplayRecordsListFilters(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	task := replayTestTask(t, d)
	taskID := strconv.FormatInt(task.ID, 10)

	before, _, err := d.ListReplays(ctx, "", 200, 0, ReplayIDRange{})
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := range 3 {
		saved, err := d.CreateReplay(ctx, replayTestRecord(taskID, "https://app.example.test/"+strconv.Itoa(i)))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, saved.ID)
	}
	other, err := d.CreateReplay(ctx, replayTestRecord("", "http://unfiled.example.test/"))
	if err != nil {
		t.Fatal(err)
	}

	mine, total, err := d.ListReplays(ctx, taskID, 50, 0, ReplayIDRange{})
	if err != nil || total != 3 || len(mine) != 3 {
		t.Fatalf("按任务过滤：total=%d len=%d err=%v", total, len(mine), err)
	}
	for i, rec := range mine { // 倒序：最新的在前
		if rec.ID != ids[2-i] {
			t.Fatalf("第 %d 条应是编号 %d，got %d", i, ids[2-i], rec.ID)
		}
	}
	// 分页。
	page, total, err := d.ListReplays(ctx, taskID, 2, 2, ReplayIDRange{})
	if err != nil || total != 3 || len(page) != 1 {
		t.Fatalf("分页：total=%d len=%d err=%v", total, len(page), err)
	}
	// 编号过滤：闭区间与单值。
	rng, err := ParseReplayIDRange(strconv.FormatInt(ids[0], 10) + "-" + strconv.FormatInt(ids[1], 10))
	if err != nil {
		t.Fatal(err)
	}
	ranged, _, err := d.ListReplays(ctx, taskID, 50, 0, rng)
	if err != nil || len(ranged) != 2 {
		t.Fatalf("按编号区间过滤：len=%d err=%v", len(ranged), err)
	}
	one, err := ParseReplayIDRange(strconv.FormatInt(other.ID, 10))
	if err != nil || one.From != other.ID || one.To != other.ID {
		t.Fatalf("单值编号：%+v err=%v", one, err)
	}
	if _, err := ParseReplayIDRange("12-"); err == nil {
		t.Fatal("残缺的区间应报错")
	}
	// 不过滤时总数至少多出这 4 条（隔离库里可能还有别的用例留下的不带任务的记录）。
	_, total, err = d.ListReplays(ctx, "", 200, 0, ReplayIDRange{})
	if err != nil || total < len(before)+4 {
		t.Fatalf("不过滤的总数：%d，之前 %d，err=%v", total, len(before), err)
	}
}

func TestReplayRecordsDelete(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	task := replayTestTask(t, d)
	taskID := strconv.FormatInt(task.ID, 10)

	newRecord := func(url string) ReplayRecord {
		saved, err := d.CreateReplay(ctx, replayTestRecord(taskID, url))
		if err != nil {
			t.Fatal(err)
		}
		return saved
	}
	a, b := newRecord("https://app.example.test/a"), newRecord("https://app.example.test/b")
	if err := d.DeleteReplay(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetReplay(ctx, a.ID); !errors.Is(err, ErrReplayNotFound) {
		t.Fatalf("删掉之后应读不到，got %v", err)
	}
	if err := d.DeleteReplay(ctx, a.ID); !errors.Is(err, ErrReplayNotFound) {
		t.Fatalf("重复删除应报 ErrReplayNotFound，got %v", err)
	}
	if _, err := d.GetReplay(ctx, b.ID); err != nil {
		t.Fatalf("删 a 不应影响 b：%v", err)
	}

	c := newRecord("https://app.example.test/c")
	n, err := d.DeleteReplays(ctx, "", []int64{b.ID, c.ID}, ReplayIDRange{})
	if err != nil || n != 2 {
		t.Fatalf("按编号批量删除：n=%d err=%v", n, err)
	}
	e, f := newRecord("https://app.example.test/e"), newRecord("https://app.example.test/f")
	rng := ReplayIDRange{From: e.ID, To: f.ID}
	if n, err = d.DeleteReplays(ctx, "", nil, rng); err != nil || n != 2 {
		t.Fatalf("按区间批量删除：n=%d err=%v", n, err)
	}
	g := newRecord("https://app.example.test/g")
	if n, err = d.DeleteReplays(ctx, taskID, nil, ReplayIDRange{}); err != nil || n != 1 {
		t.Fatalf("按任务清空：n=%d err=%v", n, err)
	}
	if _, err = d.GetReplay(ctx, g.ID); !errors.Is(err, ErrReplayNotFound) {
		t.Fatalf("按任务清空后 g 应已被删除，got %v", err)
	}
	// 三个都空 = 清空全部：数据层直接拒绝，谁调用都删不了。
	if n, err = d.DeleteReplays(ctx, "", nil, ReplayIDRange{}); !errors.Is(err, ErrReplayDeleteScopeEmpty) || n != 0 {
		t.Fatalf("不带任何范围应报 ErrReplayDeleteScopeEmpty：n=%d err=%v", n, err)
	}
	if _, err := d.CreateReplay(ctx, replayTestRecord(taskID, "https://app.example.test/kept")); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteTaskRemovesReplayRecords(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	task := replayTestTask(t, d)
	taskID := strconv.FormatInt(task.ID, 10)

	mine, err := d.CreateReplay(ctx, replayTestRecord(taskID, "https://app.example.test/mine"))
	if err != nil {
		t.Fatal(err)
	}
	// 归属别的任务号（库里并不存在这个任务）的记录不应被连带删掉。
	theirs, err := d.CreateReplay(ctx, replayTestRecord("999999999", "https://app.example.test/theirs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteReplay(ctx, theirs.ID) })

	if _, err := d.DeleteTaskCascade(task.ID, true, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetReplay(ctx, mine.ID); !errors.Is(err, ErrReplayNotFound) {
		t.Fatalf("彻底删除任务后它的留档应一并删除，got %v", err)
	}
	if _, err := d.GetReplay(ctx, theirs.ID); err != nil {
		t.Fatalf("别的任务的留档不应受影响：%v", err)
	}
}
