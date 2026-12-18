package plan

import (
	"fmt"
	"slices"

	"github.com/CS-5/brocadectl/internal/model"
)

// CheckPortTarget rejects a port that cannot be configured directly. Once a LAG is
// deployed FastIron applies VLAN and interface settings from the primary port to every
// member and errors on direct changes to a secondary member. The error does not name
// the port; callers that handle several ports prefix it.
func CheckPortTarget(cfg *model.SwitchConfig, p model.PortID) error {
	if l := cfg.LAGOf(p); l != nil && l.Deployed && l.Primary != p {
		return fmt.Errorf("port is a member of LAG %s; configure its primary port %s", l.Name, l.Primary)
	}
	return nil
}

// Bulk applies one VLAN change to every target and returns the concatenated commands in
// ascending port order. It returns no commands when nothing would change.
func Bulk(cfg *model.SwitchConfig, op model.BulkOp, opts Options) ([]string, error) {
	targets := slices.Clone(op.Targets)
	model.SortPortIDs(targets)
	targets = slices.Compact(targets)
	if len(targets) == 0 {
		return nil, fmt.Errorf("no ports selected")
	}
	vlans := slices.Clone(op.VLANs)
	slices.Sort(vlans)
	vlans = slices.Compact(vlans)
	switch op.Kind {
	case model.BulkAddTagged, model.BulkRemove:
		if len(vlans) == 0 {
			return nil, fmt.Errorf("no VLANs given")
		}
	case model.BulkSetNative, model.BulkReplace:
	default:
		return nil, fmt.Errorf("unknown bulk operation %q", op.Kind)
	}
	def := opts.def()

	var cmds []string
	for _, t := range targets {
		native, tagged := cfg.PortMembership(t, def)
		ic := cfg.Interfaces[t]
		want := model.PortIntent{Port: t, Enabled: !ic.Disabled, Description: ic.Name, Native: native, Tagged: tagged}
		switch op.Kind {
		case model.BulkAddTagged:
			for _, v := range vlans {
				if v != native && !slices.Contains(want.Tagged, v) {
					want.Tagged = append(want.Tagged, v)
				}
			}
			slices.Sort(want.Tagged)
		case model.BulkRemove:
			for _, v := range vlans {
				want.Tagged = slices.DeleteFunc(want.Tagged, func(x int) bool { return x == v })
				if v == native {
					want.Native = 0
				}
			}
		case model.BulkSetNative:
			want.Native = op.Native
			want.Tagged = slices.DeleteFunc(want.Tagged, func(x int) bool { return x == op.Native })
		case model.BulkReplace:
			want.Native, want.Tagged = op.Native, vlans
		}
		portCmds, err := Port(cfg, want, opts)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t, err)
		}
		cmds = append(cmds, portCmds...)
	}
	return cmds, nil
}
