package db

import (
	"errors"
	"fmt"
)

// ErrInputInvalid 表示交来的内容不合法（形态、取值、引用）。带它的错误，文字是写给提交者看的——
// 说明差在哪、怎么改——可以原样回给模型与界面。库与驱动的失败不带它：那些原文有表名、约束名、SQL 细节，
// 调用方按 errors.Is 区分这两类，决定原样回还是只进日志。
var ErrInputInvalid = errors.New("交来的内容不合法")

// InputError 是一条写给提交者看的校验错误：Error() 只给原因，errors.Is 认得出 ErrInputInvalid。
type InputError struct{ Reason string }

func (e *InputError) Error() string { return e.Reason }
func (e *InputError) Unwrap() error { return ErrInputInvalid }

// InputErr 造一条校验错误，用法同 fmt.Errorf。
func InputErr(format string, args ...any) error {
	return &InputError{Reason: fmt.Sprintf(format, args...)}
}
