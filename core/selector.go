package core

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
)

type Selector struct {
	cores map[string]Core
	nodes sync.Map
}

func NewSelector(c []conf.CoreConfig) (result Core, err error) {
	cs := make(map[string]Core, len(c))
	defer func() {
		if err != nil {
			for _, instance := range cs {
				_ = instance.Close()
			}
		}
	}()
	for _, t := range c {
		name := t.Name
		if name == "" {
			name = t.Type
		}
		if _, exists := cs[name]; exists {
			return nil, fmt.Errorf("duplicate core name %q", name)
		}
		f, ok := cores[strings.ToLower(t.Type)]
		if !ok {
			return nil, errors.New("unknown core type: " + t.Type)
		}
		core1, err := f(&t)
		if err != nil {
			return nil, err
		}
		if t.Name == "" {
			cs[t.Type] = core1
		} else {
			cs[t.Name] = core1
		}
	}
	return &Selector{
		cores: cs,
	}, nil
}

func (s *Selector) Start() error {
	for i := range s.cores {
		err := s.cores[i].Start()
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Selector) Close() error {
	var errs []error
	for i := range s.cores {
		if err := s.cores[i].Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func isSupported(protocol string, protocols []string) bool {
	for i := range protocols {
		if protocol == protocols[i] {
			return true
		}
	}
	return false
}

func (s *Selector) AddNode(tag string, info *panel.NodeInfo, option *conf.Options) (err error) {
	var core Core
	if len(option.CoreName) > 0 {
		// use name to select core
		if c, ok := s.cores[option.CoreName]; ok {
			core = c
		}
	} else {
		// use type to select core
		for _, c := range s.cores {
			if len(option.Core) == 0 {
				if !isSupported(info.Type, c.Protocols()) {
					continue
				}
			} else if option.Core != c.Type() {
				continue
			}
			core = c
		}
	}
	if core == nil {
		return errors.New("the node type is not support")
	}
	if len(option.Core) == 0 {
		option.Core = core.Type()
		err := option.UnmarshalJSON(option.RawOptions)
		if err != nil {
			return fmt.Errorf("unmarshal option error: %s", err)
		}
		option.RawOptions = nil
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			addErr := fmt.Errorf("add node %q panic: %v", tag, recovered)
			err = errors.Join(addErr, cleanupFailedNode(core, tag))
		}
	}()
	if err = core.AddNode(tag, info, option); err != nil {
		return errors.Join(err, cleanupFailedNode(core, tag))
	}
	s.nodes.Store(tag, core)
	return nil
}

func cleanupFailedNode(core Core, tag string) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("cleanup failed node %q panic: %v", tag, recovered)
		}
	}()
	if cleanupErr := core.DelNode(tag); cleanupErr != nil {
		return fmt.Errorf("cleanup failed node %q: %w", tag, cleanupErr)
	}
	return nil
}

func (s *Selector) DelNode(tag string) error {
	if t, e := s.nodes.Load(tag); e {
		err := t.(Core).DelNode(tag)
		if err != nil {
			return err
		}
		s.nodes.Delete(tag)
		return nil
	}
	return errors.New("the node is not have")
}

func (s *Selector) AddUsers(p *AddUsersParams) (added int, err error) {
	t, e := s.nodes.Load(p.Tag)
	if !e {
		return 0, errors.New("the node is not have")
	}
	return t.(Core).AddUsers(p)
}

func (s *Selector) DelNodeWithTraffic(tag string) ([]panel.UserTraffic, error) {
	t, ok := s.nodes.Load(tag)
	if !ok {
		return nil, fmt.Errorf("node %s not found", tag)
	}
	if retirer, ok := t.(NodeTrafficRetirer); ok {
		traffic, err := retirer.DelNodeWithTraffic(tag)
		if err == nil {
			s.nodes.Delete(tag)
		}
		return traffic, err
	}
	traffic, err := s.DrainUserTraffic(tag, nil)
	return traffic, errors.Join(err, s.DelNode(tag))
}

func (s *Selector) GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error) {
	t, e := s.nodes.Load(tag)
	if !e {
		return nil, errors.New("the node is not have")
	}
	return t.(Core).GetUserTrafficSlice(tag, reset)
}

func (s *Selector) DrainUserTraffic(tag string, users []panel.UserInfo) ([]panel.UserTraffic, error) {
	t, e := s.nodes.Load(tag)
	if !e {
		return nil, errors.New("the node is not have")
	}
	if drainer, ok := t.(TrafficDrainer); ok {
		return drainer.DrainUserTraffic(tag, users)
	}
	if len(users) == 0 {
		return t.(Core).GetUserTrafficSlice(tag, true)
	}
	return nil, nil
}

func (s *Selector) DelUsersWithTraffic(users []panel.UserInfo, tag string, info *panel.NodeInfo) ([]panel.UserTraffic, error) {
	t, ok := s.nodes.Load(tag)
	if !ok {
		return nil, fmt.Errorf("node %s not found", tag)
	}
	if retirer, ok := t.(UserTrafficRetirer); ok {
		return retirer.DelUsersWithTraffic(users, tag, info)
	}
	traffic, err := s.DrainUserTraffic(tag, users)
	return traffic, errors.Join(err, t.(Core).DelUsers(users, tag, info))
}

func (s *Selector) DelUsers(users []panel.UserInfo, tag string, info *panel.NodeInfo) error {
	t, e := s.nodes.Load(tag)
	if !e {
		return errors.New("the node is not have")
	}
	return t.(Core).DelUsers(users, tag, info)
}

func (s *Selector) Protocols() []string {
	protocols := make([]string, 0)
	for i := range s.cores {
		protocols = append(protocols, s.cores[i].Protocols()...)
	}
	return protocols
}

func (s *Selector) Type() string {
	t := "Selector("
	var flag bool
	for n, c := range s.cores {
		if flag {
			t += " "
		} else {
			flag = true
		}
		if len(n) == 0 {
			t += c.Type()
		} else {
			t += n
		}
	}
	t += ")"
	return t
}
