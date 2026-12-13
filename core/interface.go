package core

import (
	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
)

type AddUsersParams struct {
	Tag   string
	Users []panel.UserInfo
	*panel.NodeInfo
}

type Core interface {
	Start() error
	Close() error
	AddNode(tag string, info *panel.NodeInfo, config *conf.Options) error
	DelNode(tag string) error
	AddUsers(p *AddUsersParams) (added int, err error)
	GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error)
	DelUsers(users []panel.UserInfo, tag string, info *panel.NodeInfo) error
	Protocols() []string
	Type() string
}

// TrafficDrainer drains remaining user traffic counters without applying
// ReportMinTraffic thresholds before user deletion, node reload, or shutdown.
// When users is empty, all users on tag with non-zero bytes are drained.
// UserTrafficRetirer returns bytes collected while removing user authorization.
type UserTrafficRetirer interface {
	DelUsersWithTraffic(users []panel.UserInfo, tag string, info *panel.NodeInfo) ([]panel.UserTraffic, error)
}

// NodeTrafficRetirer captures accounting after the inbound has stopped.
type NodeTrafficRetirer interface {
	DelNodeWithTraffic(tag string) ([]panel.UserTraffic, error)
}

type TrafficDrainer interface {
	DrainUserTraffic(tag string, users []panel.UserInfo) ([]panel.UserTraffic, error)
}
