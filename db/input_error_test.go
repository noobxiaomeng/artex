package db

import (
	"errors"
	"testing"
)

// InputErr 的文字就是原因本身（给提交者看的），errors.Is 认得出哨兵；同文案的普通错误不被误认。
func TestInputErr(t *testing.T) {
	err := InputErr("第 %d 步缺少 proves", 1)
	if err.Error() != "第 1 步缺少 proves" {
		t.Fatalf("文字应只是原因：%q", err.Error())
	}
	if !errors.Is(err, ErrInputInvalid) {
		t.Fatal("应带 ErrInputInvalid")
	}
	if errors.Is(errors.New(ErrInputInvalid.Error()), ErrInputInvalid) {
		t.Fatal("同文案的普通错误不该被认成内容不合法")
	}
	if _, err := NormalizeTrafficRefs([]TrafficRef{{TrafficID: " "}}); !errors.Is(err, ErrInputInvalid) || err.Error() != "traffic_id 不能为空" {
		t.Fatalf("空的 traffic_id 应是内容不合法：%v", err)
	}
	if _, err := NormalizeTrafficRefs([]TrafficRef{{TrafficID: "t", Role: "nope"}}); !errors.Is(err, ErrInputInvalid) {
		t.Fatalf("无效的流量用途应是内容不合法：%v", err)
	}
}
