package server

import (
	"encoding/json"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// taskProfileView 是 Task 上五个档位展示字段的一致性快照：Mode/Profile/Stance/
// ProfileSnapshot/ScopeFrozenAt。它们只供 DTO 展示与「有没有档位」的快速预判，运行期
// 判定每 run 直读 DB（GetTaskProfile），所以刷新它们不影响任何安全面。
type taskProfileView struct {
	Mode            string
	Profile         string
	Stance          string
	ProfileSnapshot json.RawMessage
	ScopeFrozenAt   int64
}

// profileView 取一份带锁的档位展示快照。返回值里的快照是拷贝：调用方（DTO 渲染、
// 版本号解析）不该拿到与内存对象共享的底层数组。
func (t *Task) profileView() taskProfileView {
	if t == nil {
		return taskProfileView{}
	}
	t.profileMu.RLock()
	defer t.profileMu.RUnlock()
	return taskProfileView{
		Mode:            t.Mode,
		Profile:         t.Profile,
		Stance:          t.Stance,
		ProfileSnapshot: append(json.RawMessage(nil), t.ProfileSnapshot...),
		ScopeFrozenAt:   t.ScopeFrozenAt,
	}
}

// setProfileView 整体替换档位展示字段。传入 nil 快照时按「没有快照」写 nil，
// 不保留旧值——半新半旧的字段是这条 fix 要消掉的东西。
func (t *Task) setProfileView(view taskProfileView) {
	if t == nil {
		return
	}
	t.profileMu.Lock()
	t.Mode = view.Mode
	t.Profile = view.Profile
	t.Stance = view.Stance
	t.ProfileSnapshot = append(json.RawMessage(nil), view.ProfileSnapshot...)
	t.ScopeFrozenAt = view.ScopeFrozenAt
	t.profileMu.Unlock()
}

// refreshTaskProfileView 在库里换了档位之后把内存句柄刷新到同一份值。
//
// 值从 DB 回读而不是用调用方算出来的 key 手拼：换档写入点不止一个（旧切模式接口、
// 任务 15 的换档接口、归档恢复），回读能让「库是唯一真值」这条约定在展示面上也成立。
// 任务不在内存里（已删或从未加载）时什么都不做。
func (s *Server) refreshTaskProfileView(id int64, fallbackProfile string) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	task, ok := s.m.Task(strconv.FormatInt(id, 10))
	if !ok || task == nil {
		return nil
	}
	tp, err := s.m.pg.GetTaskProfile(id)
	if err != nil {
		// 快照读不到时不能把内存写成「没有档位」：那会让详情页把红队档显示成通用档。
		// 只把能确定的 profile/mode 镜像写进去，快照保持原值，等下一次重启从库里读。
		mode := db.ModeForTaskProfile(fallbackProfile)
		current := task.profileView()
		current.Profile = fallbackProfile
		current.Mode = mode
		task.setProfileView(current)
		return err
	}
	view := taskProfileView{
		Mode:            db.ModeForTaskProfile(tp.Key),
		Profile:         tp.Key,
		Stance:          tp.Stance,
		ProfileSnapshot: tp.Snapshot,
	}
	if tp.ScopeFrozenAt != nil {
		view.ScopeFrozenAt = unixOrZero(tp.ScopeFrozenAt)
	}
	task.setProfileView(view)
	return nil
}
