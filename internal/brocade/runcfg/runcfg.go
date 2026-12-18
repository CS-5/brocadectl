// Package runcfg parses the VLAN and interface parts of a FastIron running-config.
package runcfg

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CS-5/brocadectl/internal/brocade"
	"github.com/CS-5/brocadectl/internal/model"
)

// Fetch reads and parses "show running-config".
func Fetch(ctx context.Context, cli brocade.CLI) (*model.SwitchConfig, error) {
	out, err := cli.Exec(ctx, "show running-config")
	if err != nil {
		return nil, err
	}
	return Parse(out)
}

// Parse extracts VLAN names, tagged/untagged membership, per-interface
// port-name, disable and dual-mode settings, and lag blocks (name, type, id, ports,
// primary-port, deploy). Lines it does not understand are ignored.
//
// A bare "dual-mode" (no VLAN id) means the untagged VLAN is the default VLAN; the
// parser does not know which VLAN that is, so it records model.DualModeDefault.
//
// VLAN 1 membership is implicit on FastIron and is never listed in the output;
// model.SwitchConfig.PortMembership accounts for that.
func Parse(raw string) (*model.SwitchConfig, error) {
	cfg := &model.SwitchConfig{
		FetchedAt:  time.Now(),
		Interfaces: map[model.PortID]model.InterfaceConfig{},
		Raw:        raw,
	}
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("empty running-config")
	}
	vlans := map[int]*model.VLAN{}
	var curVLAN *model.VLAN
	var curPorts []model.PortID
	var curLAG *model.LAG

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r", ""), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		indented := line[0] == ' ' || line[0] == '\t'
		f := strings.Fields(trimmed)

		if !indented {
			curVLAN, curPorts, curLAG = nil, nil, nil
			switch {
			case f[0] == "lag":
				if name, dynamic, id, ok := ParseLAGHeader(trimmed); ok {
					cfg.LAGs = append(cfg.LAGs, model.LAG{Name: name, Dynamic: dynamic, ID: id})
					curLAG = &cfg.LAGs[len(cfg.LAGs)-1]
				}
			case f[0] == "vlan" && len(f) >= 2:
				id, err := strconv.Atoi(f[1])
				if err != nil {
					continue
				}
				v := vlans[id]
				if v == nil {
					v = &model.VLAN{ID: id}
					vlans[id] = v
				}
				v.Name = vlanName(f[2:])
				curVLAN = v
			case f[0] == "interface" && len(f) >= 3 && (f[1] == "ethe" || f[1] == "ethernet"):
				curPorts = ParsePortList(f[1:])
			}
			continue
		}

		switch {
		case curLAG != nil:
			switch {
			case f[0] == "ports":
				curLAG.Ports = append(curLAG.Ports, ParsePortList(f[1:])...)
			case f[0] == "primary-port" && len(f) >= 2:
				curLAG.Primary, _ = model.ParsePortID(f[1])
			case f[0] == "deploy":
				curLAG.Deployed = true
			}
		case curVLAN != nil && len(f) >= 2 && (f[0] == "tagged" || f[0] == "untagged"):
			ports := ParsePortList(f[1:])
			if f[0] == "tagged" {
				curVLAN.Tagged = append(curVLAN.Tagged, ports...)
			} else {
				curVLAN.Untagged = append(curVLAN.Untagged, ports...)
			}
		case len(curPorts) > 0:
			for _, p := range curPorts {
				ic := cfg.Interfaces[p]
				ic.Port = p
				switch f[0] {
				case "port-name":
					ic.Name = strings.TrimSpace(strings.TrimPrefix(trimmed, "port-name"))
				case "disable":
					ic.Disabled = true
				case "dual-mode":
					ic.DualMode = model.DualModeDefault
					if len(f) > 1 {
						if id, err := strconv.Atoi(f[1]); err == nil {
							ic.DualMode = id
						}
					}
				}
				cfg.Interfaces[p] = ic
			}
		}
	}

	for _, v := range vlans {
		model.SortPortIDs(v.Tagged)
		model.SortPortIDs(v.Untagged)
		cfg.VLANs = append(cfg.VLANs, *v)
	}
	slices.SortFunc(cfg.VLANs, func(a, b model.VLAN) int { return cmp.Compare(a.ID, b.ID) })
	for i := range cfg.LAGs {
		model.SortPortIDs(cfg.LAGs[i].Ports)
	}
	slices.SortFunc(cfg.LAGs, func(a, b model.LAG) int { return cmp.Compare(a.ID, b.ID) })
	return cfg, nil
}

var lagHeaderRe = regexp.MustCompile(`^lag\s+(?:"([^"]*)"|(\S+))\s+(static|dynamic)\s+id\s+(\d+)\s*$`)

// ParseLAGHeader reads `lag "<name>" <static|dynamic> id <n>`; the name may be bare.
func ParseLAGHeader(line string) (name string, dynamic bool, id int, ok bool) {
	m := lagHeaderRe.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return "", false, 0, false
	}
	name = m[1]
	if m[2] != "" {
		name = m[2]
	}
	id, _ = strconv.Atoi(m[4])
	return name, m[3] == "dynamic", id, true
}

// vlanName takes the tokens after the vlan id: [name <text...>] [by port].
func vlanName(f []string) string {
	if len(f) >= 2 && f[len(f)-2] == "by" {
		f = f[:len(f)-2]
	}
	if len(f) >= 2 && f[0] == "name" {
		return strings.Trim(strings.Join(f[1:], " "), `"`)
	}
	return ""
}

// ParsePortList reads groups like "ethe 1/1/1 to 1/1/4 ethernet 1/2/1"; lag and other
// non-ethernet groups are skipped.
func ParsePortList(f []string) []model.PortID {
	var out []model.PortID
	var last model.PortID
	var inEth, haveLast, rng bool
	for _, tok := range f {
		switch {
		case tok == "ethe" || tok == "ethernet":
			inEth, rng = true, false
		case tok == "to":
			rng = inEth && haveLast
		case inEth && strings.Count(tok, "/") == 2:
			p, ok := model.ParsePortID(tok)
			if !ok {
				inEth = false
				continue
			}
			if rng {
				out = append(out, expand(last, p)[1:]...)
			} else {
				out = append(out, p)
			}
			last, haveLast, rng = p, true, false
		default:
			inEth, rng = false, false
		}
	}
	return out
}

// expand lists a..b inclusive when both are on the same module, else just the endpoints.
func expand(a, b model.PortID) []model.PortID {
	if a.Unit != b.Unit || a.Module != b.Module || b.Port < a.Port {
		return []model.PortID{a, b}
	}
	out := make([]model.PortID, 0, b.Port-a.Port+1)
	for p := a.Port; p <= b.Port; p++ {
		out = append(out, model.PortID{Unit: a.Unit, Module: a.Module, Port: p})
	}
	return out
}
