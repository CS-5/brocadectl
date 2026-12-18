package fake

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/CS-5/brocadectl/internal/brocade/runcfg"
	"github.com/CS-5/brocadectl/internal/model"
)

func (c *CLI) Exec(ctx context.Context, cmds ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	var outs []string
	for _, cmd := range cmds {
		cmd = strings.TrimSpace(cmd)
		switch cmd {
		case "show running-config", "show run":
			outs = append(outs, c.d.render())
		case "show version":
			outs = append(outs, showVersion)
		case "write memory", "write mem":
			outs = append(outs, "Write startup-config done.")
		default:
			line := "Invalid input -> " + cmd
			outs = append(outs, line)
			return strings.Join(outs, "\n"), rejected(cmd, line)
		}
	}
	return strings.Join(outs, "\n"), nil
}

const showVersion = `  Copyright (c) Ruckus Networks, Inc. All rights reserved.
    UNIT 1: compiled on Mar 13 2020 at 12:00:00 labeled as ICX64R08030u
  System: ICX6450-48P, IronWare Version 08.0.30uT313
  HW: Stackable ICX6450-48P
  Serial #: FEK0000A000
  800 MHz ARM processor, 512 MB DRAM`

func rejected(cmd, line string) error {
	return fmt.Errorf("switch rejected %q: %s", cmd, line)
}

// Configure interprets the commands the plan package emits. It stops at the first command
// the switch would reject, returning the output so far and an error.
func (c *CLI) Configure(ctx context.Context, cmds ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	s := &interp{d: c.d}
	for _, cmd := range cmds {
		cmd = strings.TrimSpace(cmd)
		s.run(cmd)
		if s.errLine != "" {
			return strings.Join(s.out, "\n"), rejected(cmd, s.errLine)
		}
	}
	return strings.Join(s.out, "\n"), nil
}

// interpContext identifies the active FastIron configuration sub-mode.
type interpContext uint8

const (
	ctxConfig interpContext = iota
	ctxVLAN
	ctxInterface
	ctxLAG
)

type interp struct {
	d     *device
	out   []string
	ctx   interpContext
	vlan  int
	lag   *lag
	ports []model.PortID

	errLine string // first error line the current command produced
}

func (s *interp) exit() {
	s.ctx, s.vlan, s.lag, s.ports = ctxConfig, 0, nil, nil
}

func (s *interp) enterVLAN(id int) {
	s.exit()
	s.ctx, s.vlan = ctxVLAN, id
}

func (s *interp) enterInterface(ports []model.PortID) {
	s.exit()
	s.ctx, s.ports = ctxInterface, ports
}

func (s *interp) enterLAG(l *lag) {
	s.exit()
	s.ctx, s.lag = ctxLAG, l
}

func (s *interp) emit(line string) {
	s.out = append(s.out, line)
	if s.errLine == "" {
		s.errLine = line
	}
}

func (s *interp) fail(cmd string)         { s.emit("Invalid input -> " + cmd) }
func (s *interp) errf(f string, a ...any) { s.emit("Error - " + fmt.Sprintf(f, a...)) }

func (s *interp) run(cmd string) {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return
	}
	if cmd == "end" || cmd == "exit" {
		s.exit()
		return
	}
	switch s.ctx {
	case ctxLAG:
		s.runLAG(cmd, f)
	case ctxVLAN:
		s.runVLAN(cmd, f)
	case ctxInterface:
		s.runIface(cmd, f)
	case ctxConfig:
		s.runConfig(cmd, f)
	}
}

func (s *interp) runConfig(cmd string, f []string) {
	switch {
	case f[0] == "vlan" && len(f) >= 2:
		id, err := strconv.Atoi(f[1])
		if err != nil || id < 1 || id > 4094 {
			s.fail(cmd)
			return
		}
		v := s.d.vlans[id]
		if v == nil {
			v = &vlan{tagged: map[model.PortID]bool{}, untagged: map[model.PortID]bool{}}
			s.d.vlans[id] = v
		}
		rest := f[2:]
		if n := len(rest); n >= 2 && rest[n-2] == "by" {
			rest = rest[:n-2]
		}
		if len(rest) >= 2 && rest[0] == "name" {
			v.name = strings.Join(rest[1:], " ")
		} else if len(rest) > 0 {
			s.fail(cmd)
			return
		}
		s.enterVLAN(id)
	case len(f) == 3 && f[0] == "no" && f[1] == "vlan":
		id, err := strconv.Atoi(f[2])
		switch {
		case err != nil:
			s.fail(cmd)
		case id == 1:
			s.errf("cannot delete the default VLAN")
		case s.d.vlans[id] == nil:
			s.errf("VLAN %d does not exist", id)
		default:
			delete(s.d.vlans, id)
		}
	case f[0] == "lag" || (f[0] == "no" && len(f) > 1 && f[1] == "lag"):
		s.runLAGDef(cmd)
	case f[0] == "interface" && len(f) >= 3 && (f[1] == "ethe" || f[1] == "ethernet"):
		ports := runcfg.ParsePortList(f[1:])
		if len(ports) == 0 || !s.allExist(ports) {
			s.fail(cmd)
			return
		}
		s.enterInterface(ports)
	default:
		s.fail(cmd)
	}
}

func (s *interp) allExist(ports []model.PortID) bool {
	for _, p := range ports {
		if s.d.byID[p] == nil {
			return false
		}
	}
	return true
}

func (s *interp) runVLAN(cmd string, f []string) {
	del := f[0] == "no"
	if del {
		f = f[1:]
	}
	if len(f) < 2 || (f[0] != "tagged" && f[0] != "untagged") {
		s.fail(cmd)
		return
	}
	ports := runcfg.ParsePortList(f[1:])
	if len(ports) == 0 || !s.allExist(ports) {
		s.fail(cmd)
		return
	}
	ports = s.expandLAG(ports)
	v := s.d.vlans[s.vlan]
	set := v.tagged
	other := v.untagged
	if f[0] == "untagged" {
		set, other = v.untagged, v.tagged
	}
	for _, p := range ports {
		switch {
		case del && !set[p]:
			s.errf("port %s is not a %s member of VLAN %d", p, f[0], s.vlan)
		case del:
			if ic := s.d.ifaces[p]; f[0] == "tagged" && ic != nil && ic.dualMode == s.vlan {
				s.errf("port %s is dual-mode in VLAN %d; remove dual-mode first", p, s.vlan)
				continue
			}
			delete(set, p)
		case other[p]:
			s.errf("port %s is already a %s member of VLAN %d", p, map[string]string{"tagged": "untagged", "untagged": "tagged"}[f[0]], s.vlan)
		case f[0] == "untagged":
			if ic := s.d.ifaces[p]; ic != nil && ic.dualMode != 0 {
				s.errf("port %s is in dual-mode; remove dual-mode before configuring untagged membership", p)
				continue
			}
			// A port has at most one untagged VLAN; the default VLAN's membership is implicit.
			for _, ov := range s.d.vlans {
				delete(ov.untagged, p)
			}
			if s.vlan != 1 {
				set[p] = true
			}
		default:
			set[p] = true
		}
	}
}

func (s *interp) runIface(cmd string, f []string) {
	for _, p := range s.expandLAG(s.ports) {
		ic := s.d.ifaces[p]
		if ic == nil {
			ic = &iface{}
			s.d.ifaces[p] = ic
		}
		switch {
		case f[0] == "port-name" && len(f) >= 2:
			ic.name = strings.TrimSpace(strings.TrimPrefix(cmd, "port-name"))
		case cmd == "no port-name":
			ic.name = ""
		case cmd == "disable":
			ic.disabled = true
		case cmd == "enable":
			ic.disabled = false
		case cmd == "no dual-mode":
			ic.dualMode = 0
		case f[0] == "dual-mode" && len(f) <= 2:
			id := model.DualModeDefault
			if len(f) == 2 {
				n, err := strconv.Atoi(f[1])
				if err != nil {
					s.fail(cmd)
					return
				}
				id = n
			}
			if v := s.d.vlans[id]; id != model.DualModeDefault && (v == nil || (id != 1 && !v.tagged[p])) {
				s.errf("port %s must be a tagged member of VLAN %d to use dual-mode", p, id)
				continue
			}
			ic.dualMode = id
		default:
			s.fail(cmd)
			return
		}
		if *ic == (iface{}) {
			delete(s.d.ifaces, p)
		}
	}
}

// render writes the running-config in FastIron layout: default VLAN membership is
// implicit, consecutive ports are collapsed with "to", and only non-default
// interfaces get a block.
func (d *device) render() string {
	var b strings.Builder
	b.WriteString("Current configuration:\n!\nver 08.0.30uT313\n!\nstack unit 1\n  module 1 icx6450-48p-poe-port-management-module\n  module 2 icx6450-sfp-plus-4port-40g-module\n!\n")
	for _, id := range slices.Sorted(maps.Keys(d.vlans)) {
		v := d.vlans[id]
		b.WriteString("vlan " + strconv.Itoa(id))
		if v.name != "" {
			b.WriteString(" name " + v.name)
		}
		b.WriteString(" by port\n")
		if l := portList(v.tagged); l != "" {
			b.WriteString(" tagged " + l + "\n")
		}
		if l := portList(v.untagged); l != "" {
			b.WriteString(" untagged " + l + "\n")
		}
		b.WriteString("!\n")
	}
	b.WriteString("hostname ICX6450-48P\n!\n")
	for _, id := range slices.Sorted(maps.Keys(d.lags)) {
		l := d.lags[id]
		fmt.Fprintf(&b, "lag \"%s\" %s id %d\n", l.name, l.kind(), l.id)
		if len(l.ports) > 0 {
			b.WriteString(" ports " + portList(l.portSet()) + "\n")
		}
		if l.primary != (model.PortID{}) {
			b.WriteString(" primary-port " + l.primary.String() + "\n")
		}
		if l.deployed {
			b.WriteString(" deploy\n")
		}
		b.WriteString("!\n")
	}
	for _, p := range slices.SortedFunc(maps.Keys(d.ifaces), model.PortID.Compare) {
		ic := d.ifaces[p]
		b.WriteString("interface ethernet " + p.String() + "\n")
		if ic.name != "" {
			b.WriteString(" port-name " + ic.name + "\n")
		}
		switch ic.dualMode {
		case 0:
		case model.DualModeDefault:
			b.WriteString(" dual-mode\n")
		default:
			b.WriteString(" dual-mode " + strconv.Itoa(ic.dualMode) + "\n")
		}
		if ic.disabled {
			b.WriteString(" disable\n")
		}
		b.WriteString("!\n")
	}
	b.WriteString("end\n")
	return b.String()
}

func portList(set map[model.PortID]bool) string {
	var groups []string
	for _, r := range model.PortRuns(slices.Collect(maps.Keys(set))) {
		if r[0] == r[1] {
			groups = append(groups, "ethe "+r[0].String())
		} else {
			groups = append(groups, "ethe "+r[0].String()+" to "+r[1].String())
		}
	}
	return strings.Join(groups, " ")
}
