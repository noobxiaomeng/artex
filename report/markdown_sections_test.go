package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 认不出的 1/2 级标题不能把后续正文丢掉：它只是普通正文的一部分，后面的
// 已知章节照常切分。模型常写「## 前置条件」「## 漏洞影响概述（平台A）」这类表外标题。
func TestSplitSectionsKeepsTextUnderUnknownHeading(t *testing.T) {
	md := "## 概述\n一句话概述。\n\n" +
		"## 前置条件\n需要一个低权会话。\n\n" +
		"## 复现步骤\n### 步骤 1：登录\n\n请求如下。\n\n" +
		"## 修复建议\n加校验。\n"
	s := SplitSections(md)
	if !strings.Contains(s["overview"], "一句话概述。") {
		t.Fatalf("overview = %q", s["overview"])
	}
	// 认不出的标题下面的正文不能丢：按现实现它并进上一个已识别章节（overview）。
	if !strings.Contains(s["overview"], "需要一个低权会话。") {
		t.Fatalf("「## 前置条件」下面的正文应并进 overview：overview = %q", s["overview"])
	}
	if got := s["repro"]; !strings.Contains(got, "### 步骤 1：登录") || !strings.Contains(got, "请求如下。") {
		t.Fatalf("repro = %q（未知标题之后的正文被丢了）", got)
	}
	if s["remediation"] != "加校验。" {
		t.Fatalf("remediation = %q", s["remediation"])
	}
}

// # 后没有空格的 #include 不是标题；## 步骤 N 这种三级写法照常是标题。
func TestHeadingRequiresSpace(t *testing.T) {
	for _, line := range []string{"#include <stdio.h>", "##include x", "#hashtag", "#!/bin/sh"} {
		if isHeadingLine(line) {
			t.Fatalf("%q 不应算标题", line)
		}
	}
	for _, line := range []string{"## 概述", "### 步骤 1：准备", "##", "#### 4. 修复建议（含加固）"} {
		if !isHeadingLine(line) {
			t.Fatalf("%q 应算标题", line)
		}
	}
	if blocks := ParseBlocks("#include <stdio.h>\nint main(void) {}"); len(blocks) != 1 || blocks[0].Kind != "p" {
		t.Fatalf("#include 不应渲染成标题：%+v", blocks)
	}
	if blocks := ParseBlocks("## 步骤 1：准备\n正文"); len(blocks) != 2 || blocks[0].Kind != "h" || blocks[0].Level != 2 || blocks[0].Text != "步骤 1：准备" {
		t.Fatalf("## 步骤 1 应是二级标题：%+v", blocks)
	}
}

// # 后不带空格的 CJK 标题（模型写中文报告时常省略空格）必须照常算标题，
// 否则它下面的正文会并进上一章节、复现段被截断却仍判 Ready。
func TestHeadingWithoutSpaceCJK(t *testing.T) {
	for _, tc := range []struct {
		line  string
		level int
		text  string
	}{
		{"##复现步骤", 2, "复现步骤"},
		{"##概述", 2, "概述"},
		{"##一、漏洞描述", 2, "一、漏洞描述"},
		{"##1. 概述", 2, "1. 概述"},
		{"###步骤 1：登录", 3, "步骤 1：登录"},
		{"#影响与危害#", 1, "影响与危害"},
	} {
		level, text, ok := headingAt(tc.line)
		if !ok || level != tc.level || text != tc.text {
			t.Fatalf("headingAt(%q) = (%d,%q,%v)，want (%d,%q,true)", tc.line, level, text, ok, tc.level, tc.text)
		}
	}
	md := "## 概述\n概述正文。\n\n##影响与危害\n危害正文。\n\n##复现步骤\n步骤1：登录。\n\n## 修复建议\n加校验。\n"
	s := SplitSections(md)
	for key, want := range map[string]string{
		"overview": "概述正文。", "impact": "危害正文。", "repro": "步骤1：登录。", "remediation": "加校验。",
	} {
		if s[key] != want {
			t.Fatalf("sections[%s] = %q，want %q（全部：%v）", key, s[key], want, s)
		}
	}
	// 复现段切得出来 → 交付判 Ready（不再退回证据原文）。
	got := DeriveDeliveryFinding(DeliveryInput{Finding: &db.DBFinding{
		ID: 1, Name: "越权", Severity: "high", Status: db.FindingConfirmed, Report: md,
	}})
	if got.Reproduction.Source != "report" || !strings.Contains(got.Reproduction.Text, "步骤1：登录") {
		t.Fatalf("无空格 CJK 标题的复现段没切出来：source=%q text=%q", got.Reproduction.Source, got.Reproduction.Text)
	}
	if !got.Ready {
		t.Fatalf("四段齐全应判 Ready，Missing=%v", got.Missing)
	}
}
