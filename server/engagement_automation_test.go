package server

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 作战模式的 automation 段在 server 侧的消费点（2026-12-10 老大定，任务 #30 复盘 R9 / R10）：
// 建任务时覆盖度的默认值、调度器的触发器要不要为这个任务派会话、发现登记后要不要自动复核。

func automationTaskID(t *testing.T, dto TaskDTO) int64 {
	t.Helper()
	id, err := strconv.ParseInt(dto.ID, 10, 64)
	if err != nil {
		t.Fatalf("任务 id %q：%v", dto.ID, err)
	}
	return id
}

// coverageOf 读任务行上的覆盖度开关。
func coverageOf(t *testing.T, f *engagementFixture, id int64) bool {
	t.Helper()
	return f.m.assets.CoverageEnabled(id)
}

// TestCreateTaskCoverageFollowsModeAutomation 建任务没明说 coverage_enabled 时按模式：CTF 竞赛默认不算资产覆盖度
// （也就不催覆盖），别的模式与不选模式照旧算；明说了就按明说的来。
func TestCreateTaskCoverageFollowsModeAutomation(t *testing.T) {
	f := newEngagementFixture(t)
	ctf := f.createTask(t, `{"description":"ctf","goal":"g","engagement_mode":"ctf"}`)
	if coverageOf(t, f, automationTaskID(t, ctf)) {
		t.Fatal("CTF 竞赛建任务默认不算资产覆盖度")
	}
	on := f.createTask(t, `{"description":"ctf","goal":"g","engagement_mode":"ctf","coverage_enabled":true}`)
	if !coverageOf(t, f, automationTaskID(t, on)) {
		t.Fatal("明说了要算覆盖度就按明说的来")
	}
	off := f.createTask(t, `{"description":"src","goal":"g","engagement_mode":"src","coverage_enabled":false}`)
	if coverageOf(t, f, automationTaskID(t, off)) {
		t.Fatal("别的模式明说了不算就按明说的来")
	}
	for _, dto := range []TaskDTO{
		f.createTask(t, `{"description":"src","goal":"g","engagement_mode":"src"}`),
		f.createTask(t, `{"description":"plain","goal":"g"}`),
	} {
		if !coverageOf(t, f, automationTaskID(t, dto)) {
			t.Fatalf("没写 automation 的模式与不选模式：覆盖度照旧算（%s）", dto.EngagementMode)
		}
	}
}

// TestCTFTaskDoesNotDeriveConversations CTF 竞赛的任务不自动派生会话：调度器的触发（报告等）算送过但不入队，
// 自动复核发现也不起复测会话；不选模式的任务、定时触发（没有任务号）照旧。
func TestCTFTaskDoesNotDeriveConversations(t *testing.T) {
	f := newEngagementFixture(t)
	ctfID := automationTaskID(t, f.createTask(t, `{"description":"ctf","goal":"g","engagement_mode":"ctf"}`))
	plainID := automationTaskID(t, f.createTask(t, `{"description":"plain","goal":"g"}`))

	if f.s.taskDerivesConversations(ctfID) {
		t.Fatal("CTF 竞赛的任务不该自动派生会话")
	}
	if !f.s.taskDerivesConversations(plainID) || !f.s.taskDerivesConversations(0) {
		t.Fatal("不选模式的任务与定时触发应照旧派生会话")
	}

	// 跳过要返回 true：调度器把它当成送过，水位照常前移；返回 false 会让每个 tick 重扫这条事件。
	if !f.s.StartTriggeredRun("reporter", "finding 触发", "写报告", ctfID, true, "", "") {
		t.Fatal("CTF 任务的触发被跳过时应返回 true")
	}
	if n := len(f.s.triggerQ["reporter"]); n != 0 {
		t.Fatalf("CTF 任务的触发不该入队：队列里有 %d 条", n)
	}

	expID := explorationIDOf(t, f, ctfID)
	recorded, err := f.d.Exploration(expID).RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: ctfID, ExplorationID: expID, Summary: "flag{automation-probe}", Severity: "high",
	})
	if err != nil || recorded == nil {
		t.Fatalf("登记发现：%v", err)
	}
	// 自动复核的协程开头就看根上下文：夹具的根上下文一建好就取消了（不让引擎真跑），这里换成活到用例结束的。
	live, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	f.s.ctx = live
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f.s.autoReviewFinding(recorded.FindingID)
	skipped := fmt.Sprintf("finding %d 跳过：任务所用作战模式不自动派生会话", recorded.FindingID)
	waitForLog(t, &logs, skipped)
	if strings.Contains(logs.String(), fmt.Sprintf("finding %d 自动复核已启动", recorded.FindingID)) {
		t.Fatalf("CTF 任务的发现不该启动自动复核：%s", logs.String())
	}

	// 不选模式的任务不被这一步拦下：复核走到后面的前置检查（未启用 / 模型不可用 / 已启动都算）。
	plainExpID := explorationIDOf(t, f, plainID)
	plainRecorded, err := f.d.Exploration(plainExpID).RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: plainID, ExplorationID: plainExpID, Summary: "flag{automation-probe-plain}", Severity: "high",
	})
	if err != nil || plainRecorded == nil {
		t.Fatalf("登记发现：%v", err)
	}
	logs.Reset()
	f.s.autoReviewFinding(plainRecorded.FindingID)
	reached := waitForLog(t, &logs, fmt.Sprintf("[auto-review] finding %d ", plainRecorded.FindingID))
	if strings.Contains(reached, "任务所用作战模式不自动派生会话") {
		t.Fatalf("不选模式的任务不该被模式这一步拦下：%s", reached)
	}
}

// waitForLog 等日志里出现 want，返回当时的全文；3 秒还没出现就判失败。
func waitForLog(t *testing.T, logs *bytes.Buffer, want string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(logs.String(), want) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := logs.String(); !strings.Contains(got, want) {
		t.Fatalf("日志里应有 %q：%s", want, got)
	}
	return logs.String()
}
