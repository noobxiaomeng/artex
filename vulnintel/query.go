package vulnintel

import "errors"

// ErrInvalid 是「检索条件不合法」：库的检索层（db.CVEFilter）用它包上原因，工具层据此只把原因回给模型，
// 别的错误（库的原始错误）只进日志。
var ErrInvalid = errors.New("invalid cve query")
