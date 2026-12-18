package fake

import (
	"reflect"
	"slices"
	"strings"

	"github.com/CS-5/brocadectl/internal/brocade/runcfg"
	"github.com/CS-5/brocadectl/internal/model"
)

func (l *lag) portSet() map[model.PortID]bool {
	set := map[model.PortID]bool{}
	for _, p := range l.ports {
		set[p] = true
	}
	return set
}

func (l *lag) kind() string {
	if l.dynamic {
		return "dynamic"
	}
	return "static"
}

func (l *lag) has(p model.PortID) bool {
	for _, m := range l.ports {
		if m == p {
			return true
		}
	}
	return false
}

func (d *device) lagOf(p model.PortID) *lag {
	for _, l := range d.lags {
		if l.has(p) {
			return l
		}
	}
	return nil
}

// vlanShape is what FastIron compares before it lets a port join a LAG.
type vlanShape struct {
	tagged   []int
	untagged int
	dual     int
}

func (d *device) shape(p model.PortID) vlanShape {
	var s vlanShape
	for id, v := range d.vlans {
		if v.tagged[p] {
			s.tagged = append(s.tagged, id)
		}
		if v.untagged[p] {
			s.untagged = id
		}
	}
	slices.Sort(s.tagged)
	if ic := d.ifaces[p]; ic != nil {
		s.dual = ic.dualMode
	}
	return s
}

// expandLAG maps config on a deployed LAG's primary port to every member and rejects
// secondary members, as the switch does.
func (s *interp) expandLAG(ports []model.PortID) []model.PortID {
	var out []model.PortID
	for _, p := range ports {
		l := s.d.lagOf(p)
		switch {
		case l == nil || !l.deployed:
			out = append(out, p)
		case l.primary != p:
			s.errf("port %s is a secondary port of LAG %s", p, l.name)
		default:
			out = append(out, l.ports...)
		}
	}
	return out
}

func (s *interp) runLAGDef(cmd string) {
	del := strings.HasPrefix(cmd, "no ")
	name, dynamic, id, ok := runcfg.ParseLAGHeader(strings.TrimPrefix(cmd, "no "))
	if !ok {
		s.fail(cmd)
		return
	}
	var cur *lag
	for _, l := range s.d.lags {
		if l.name == name {
			cur = l
		}
	}
	switch {
	case del && cur == nil:
		s.errf("LAG %s does not exist", name)
	case del && (cur.dynamic != dynamic || cur.id != id):
		s.errf("LAG %s is %s id %d", name, cur.kind(), cur.id)
	case del && cur.deployed:
		s.errf("LAG %s is deployed; undeploy it first", name)
	case del:
		delete(s.d.lags, cur.id)
	case id < 1 || id > 256:
		s.fail(cmd)
	case cur != nil && (cur.dynamic != dynamic || cur.id != id):
		s.errf("LAG %s already exists as %s id %d", name, cur.kind(), cur.id)
	case cur != nil:
		s.lag = cur
	case s.d.lags[id] != nil:
		s.errf("LAG id %d is already used by %s", id, s.d.lags[id].name)
	default:
		cur = &lag{name: name, dynamic: dynamic, id: id}
		s.d.lags[id] = cur
		s.lag = cur
	}
}

func (s *interp) runLAG(cmd string, f []string) {
	l := s.lag
	del := f[0] == "no"
	if del {
		f = f[1:]
	}
	if len(f) == 0 {
		s.fail(cmd)
		return
	}
	switch f[0] {
	case "ports":
		ports := runcfg.ParsePortList(f[1:])
		if len(ports) == 0 || !s.allExist(ports) {
			s.fail(cmd)
			return
		}
		for _, p := range ports {
			if del {
				s.removePort(l, p)
			} else {
				s.addPort(l, p)
			}
		}
	case "primary-port":
		p, ok := model.PortID{}, len(f) == 2 && !del
		if ok {
			p, ok = model.ParsePortID(f[1])
		}
		switch {
		case !ok:
			s.fail(cmd)
		case l.deployed:
			s.errf("cannot change the primary port of a deployed LAG")
		case !l.has(p):
			s.errf("port %s is not a member of LAG %s", p, l.name)
		default:
			l.primary = p
		}
	case "deploy":
		if del {
			if !l.deployed {
				s.errf("LAG %s is not deployed", l.name)
			}
			l.deployed = false
			return
		}
		s.deploy(l)
	default:
		s.fail(cmd)
	}
}

func (s *interp) addPort(l *lag, p model.PortID) {
	switch other := s.d.lagOf(p); {
	case other == l:
	case other != nil:
		s.errf("port %s is already in LAG %s", p, other.name)
	case l.deployed && !reflect.DeepEqual(s.d.shape(p), s.d.shape(l.primary)):
		s.errf("port %s VLAN membership differs from primary port %s", p, l.primary)
	default:
		l.ports = append(l.ports, p)
		model.SortPortIDs(l.ports)
	}
}

func (s *interp) removePort(l *lag, p model.PortID) {
	switch {
	case !l.has(p):
		s.errf("port %s is not a member of LAG %s", p, l.name)
	case l.deployed && p == l.primary:
		s.errf("cannot remove the primary port %s from a deployed LAG", p)
	default:
		for i, m := range l.ports {
			if m == p {
				l.ports = append(l.ports[:i], l.ports[i+1:]...)
				break
			}
		}
		if p == l.primary {
			l.primary = model.PortID{}
		}
	}
}

func (s *interp) deploy(l *lag) {
	switch {
	case l.deployed:
		s.errf("LAG %s is already deployed", l.name)
	case l.primary == (model.PortID{}):
		s.errf("LAG %s has no primary port", l.name)
	default:
		want := s.d.shape(l.primary)
		for _, p := range l.ports {
			if !reflect.DeepEqual(s.d.shape(p), want) {
				s.errf("port %s VLAN membership differs from primary port %s", p, l.primary)
				return
			}
		}
		l.deployed = true
	}
}
