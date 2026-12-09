//go:build !unix

package server

import "errors"

// makeFIFO 在非 POSIX 平台上不可用：Windows 造不出 FIFO，用例据此 t.Skip。
var errNoFIFO = errors.New("mkfifo unsupported on this platform")

func makeFIFO(string) error { return errNoFIFO }
