package plan

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/CS-5/brocadectl/internal/model"
)

// ICX6450 on 08.0.30 numbers LAG ids 1-256; the upper bound is an assumption.
const maxLAGID = 256

// minLAGPorts is a deliberate restriction: a one-port LAG is legal on some FastIron
// releases, but this tool treats it as a mistake.
const minLAGPorts = 2

// ValidateLAG checks a LAG intent. ID 0 means "pick one" and is only meaningful to LAGCreate.
func ValidateLAG(want model.LAGIntent) error {
	if want.Name == "" {
		return errors.New("LAG name is required")
	}
	if strings.Contains(want.Name, `"`) {
		return errors.New("LAG name must not contain quotes")
	}
	if err := validText(want.Name, 64); err != nil {
		return fmt.Errorf("LAG name: %w", err)
	}
	if want.ID < 0 || want.ID > maxLAGID {
		return fmt.Errorf("LAG id %d out of range 1-%d", want.ID, maxLAGID)
	}
	if len(want.Ports) < minLAGPorts {
		return fmt.Errorf("a LAG needs at least %d ports", minLAGPorts)
	}
	seen := map[model.PortID]bool{}
	for _, p := range want.Ports {
		switch {
		case p.Unit < 1 || p.Module < 1 || p.Port < 1:
			return fmt.Errorf("invalid port %s", p)
		case seen[p]:
			return fmt.Errorf("port %s listed twice", p)
		}
		seen[p] = true
	}
	if !seen[want.Primary] {
		return fmt.Errorf("primary port %s is not one of the LAG ports", want.Primary)
	}
	return nil
}

func lagKind(dynamic bool) string {
	if dynamic {
		return "dynamic"
	}
	return "static"
}

func lagHeader(name string, dynamic bool, id int) string {
	return fmt.Sprintf(`lag "%s" %s id %d`, name, lagKind(dynamic), id)
}

func portsLine(verb string, ports []model.PortID) string {
	var b strings.Builder
	b.WriteString(verb)
	for _, p := range ports {
		b.WriteString(" ethernet " + p.String())
	}
	return b.String()
}

func sortedPorts(in []model.PortID) []model.PortID {
	out := slices.Clone(in)
	model.SortPortIDs(out)
	return out
}

// alignMembers returns the commands that make each member's VLAN membership equal to the
// primary's. FastIron refuses to form or extend a LAG otherwise. Members keep their own
// description and enabled state.
func alignMembers(cfg *model.SwitchConfig, primary model.PortID, members []model.PortID, opts Options) ([]string, error) {
	native, tagged := cfg.PortMembership(primary, opts.def())
	var cmds []string
	for _, m := range members {
		ic := cfg.Interfaces[m]
		memberCmds, err := Port(cfg, model.PortIntent{Port: m, Enabled: !ic.Disabled, Description: ic.Name, Native: native, Tagged: tagged}, opts)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", m, err)
		}
		cmds = append(cmds, memberCmds...)
	}
	return cmds, nil
}

// LAGCreate creates and deploys a LAG. An empty Primary defaults to the lowest port and
// ID 0 to the lowest free id.
func LAGCreate(cfg *model.SwitchConfig, want model.LAGIntent, opts Options) ([]string, error) {
	want.Ports = sortedPorts(want.Ports)
	if want.Primary == (model.PortID{}) && len(want.Ports) > 0 {
		want.Primary = want.Ports[0]
	}
	if err := ValidateLAG(want); err != nil {
		return nil, err
	}
	used := map[int]bool{}
	for _, l := range cfg.LAGs {
		used[l.ID] = true
		switch {
		case strings.EqualFold(l.Name, want.Name):
			return nil, fmt.Errorf("a LAG named %q already exists (id %d)", l.Name, l.ID)
		case l.ID == want.ID:
			return nil, fmt.Errorf("LAG id %d is already used by %q", l.ID, l.Name)
		}
	}
	for _, p := range want.Ports {
		if l := cfg.LAGOf(p); l != nil {
			return nil, fmt.Errorf("port %s is already in LAG %s", p, l.Name)
		}
	}
	if want.ID == 0 {
		for id := 1; id <= maxLAGID && want.ID == 0; id++ {
			if !used[id] {
				want.ID = id
			}
		}
		if want.ID == 0 {
			return nil, errors.New("no free LAG id")
		}
	}

	var members []model.PortID
	for _, p := range want.Ports {
		if p != want.Primary {
			members = append(members, p)
		}
	}
	cmds, err := alignMembers(cfg, want.Primary, members, opts)
	if err != nil {
		return nil, err
	}
	return append(cmds,
		lagHeader(want.Name, want.Dynamic, want.ID),
		portsLine("ports", want.Ports),
		"primary-port "+want.Primary.String(),
		"deploy",
		"exit"), nil
}

// LAGUpdate changes the member set of the LAG with id want.ID. An empty Name or zero
// Primary means "unchanged". Name, type and primary changes are refused: FastIron does
// not support them on a deployed LAG, so the LAG must be deleted and recreated.
// Removed members emit no other commands and keep the VLAN config they had.
func LAGUpdate(cfg *model.SwitchConfig, want model.LAGIntent, opts Options) ([]string, error) {
	var cur *model.LAG
	for i := range cfg.LAGs {
		if cfg.LAGs[i].ID == want.ID {
			cur = &cfg.LAGs[i]
		}
	}
	if cur == nil {
		return nil, fmt.Errorf("no LAG with id %d", want.ID)
	}
	if want.Name == "" {
		want.Name = cur.Name
	}
	if want.Primary == (model.PortID{}) {
		want.Primary = cur.Primary
	}
	want.Ports = sortedPorts(want.Ports)
	if err := ValidateLAG(want); err != nil {
		return nil, err
	}
	switch {
	case want.Name != cur.Name:
		return nil, errors.New("renaming a LAG is not supported; delete and recreate it")
	case want.Dynamic != cur.Dynamic:
		return nil, errors.New("changing a LAG between static and dynamic is not supported; delete and recreate it")
	case want.Primary != cur.Primary:
		return nil, fmt.Errorf("changing the primary port of LAG %s is not supported; delete and recreate it", cur.Name)
	}

	var added, removed []model.PortID
	for _, p := range want.Ports {
		if slices.Contains(cur.Ports, p) {
			continue
		}
		if l := cfg.LAGOf(p); l != nil {
			return nil, fmt.Errorf("port %s is already in LAG %s", p, l.Name)
		}
		added = append(added, p)
	}
	for _, p := range sortedPorts(cur.Ports) {
		if !slices.Contains(want.Ports, p) {
			removed = append(removed, p)
		}
	}
	if len(added) == 0 && len(removed) == 0 {
		return nil, nil
	}

	cmds, err := alignMembers(cfg, cur.Primary, added, opts)
	if err != nil {
		return nil, err
	}
	cmds = append(cmds, lagHeader(cur.Name, cur.Dynamic, cur.ID))
	if len(added) > 0 {
		cmds = append(cmds, portsLine("ports", added))
	}
	if len(removed) > 0 {
		cmds = append(cmds, portsLine("no ports", removed))
	}
	return append(cmds, "exit"), nil
}

// LAGDelete undeploys and removes a LAG. Members keep their VLAN configuration.
// The "no lag" syntax follows the 08.0.30 CLI reference but is unverified on hardware.
func LAGDelete(cfg *model.SwitchConfig, id int) ([]string, error) {
	for _, l := range cfg.LAGs {
		if l.ID != id {
			continue
		}
		hdr := lagHeader(l.Name, l.Dynamic, l.ID)
		var cmds []string
		if l.Deployed {
			cmds = append(cmds, hdr, "no deploy", "exit")
		}
		return append(cmds, "no "+hdr), nil
	}
	return nil, fmt.Errorf("no LAG with id %d", id)
}
