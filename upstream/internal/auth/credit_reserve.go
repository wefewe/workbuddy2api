package auth

import (
	"errors"
	"strconv"
)

// MaxCreditReserve 与面板的积分保底上限一致。
const MaxCreditReserve = 1_000_000

var errInvalidCreditReserve = errors.New("credit_reserve 必须是 0..1000000 的整数")

// 直接解码进 int64 时 null 会被当作零。重复键也不能以后一个值静默关掉保护。
type creditReserve struct {
	set   bool
	value int64
}

func (r *creditReserve) UnmarshalJSON(raw []byte) error {
	v, err := strconv.ParseInt(string(raw), 10, 64)
	if r.set || err != nil || v < 0 || v > MaxCreditReserve {
		return errInvalidCreditReserve
	}
	r.set, r.value = true, v
	return nil
}
