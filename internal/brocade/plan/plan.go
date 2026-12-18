// Package plan turns port and VLAN intents into FastIron CLI commands, emitting only the delta from the current config.
package plan

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/CS-5/brocadectl/internal/model"
)

type Options struct {
	DefaultVLAN int  // 0 means 1
	DualMode    bool // FastIron before 08.0.80: a port with a native VLAN plus tagged VLANs needs dual-mode
}

// OptionsFor builds Options for a switch running the given FastIron version. A
// defaultVLAN of 0 means 1.
func OptionsFor(version string, defaultVLAN int) Options {
	o := Options{DefaultVLAN: defaultVLAN, DualMode: DualModeRequired(version)}
	o.DefaultVLAN = o.def()
	return o
}

func (o Options) def() int {
	if o.DefaultVLAN == 0 {
		return 1
	}
	return o.DefaultVLAN
}

var versionRe = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)`)

// DualModeRequired reports whether a port carrying an untagged VLAN plus tagged VLANs
// needs the dual-mode command. Ruckus dropped dual-mode in FastIron 08.0.80, after which a
// port can be untagged in one VLAN and tagged in others directly. The ICX6450 tops out at
// 08.0.30, so it always needs dual-mode. An unparseable version returns true, because the
// legacy commands are the ones that fail loudly rather than silently on a newer release.
func DualModeRequired(version string) bool {
	m := versionRe.FindStringSubmatch(strings.TrimSpace(version))
	if m == nil {
		return true
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	for i, want := range [3]int{8, 0, 80} {
		if v[i] != want {
			return v[i] < want
		}
	}
	return false
}

func validVLAN(id int) bool { return id >= 1 && id <= 4094 }

// Validate rejects intents that cannot be expressed as FastIron commands.
func Validate(want model.PortIntent) error {
	if want.Native != 0 && !validVLAN(want.Native) {
		return fmt.Errorf("native VLAN %d out of range 1-4094", want.Native)
	}
	seen := map[int]bool{}
	for _, t := range want.Tagged {
		switch {
		case !validVLAN(t):
			return fmt.Errorf("tagged VLAN %d out of range 1-4094", t)
		case t == want.Native:
			return fmt.Errorf("VLAN %d is both native and tagged", t)
		case seen[t]:
			return fmt.Errorf("tagged VLAN %d listed twice", t)
		}
		seen[t] = true
	}
	if err := validText(want.Description, 255); err != nil {
		return fmt.Errorf("description: %w", err)
	}
	return nil
}

func validText(s string, maxLen int) error {
	if len(s) > maxLen {
		return fmt.Errorf("longer than %d characters", maxLen)
	}
	if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return errors.New("contains control characters or newlines")
	}
	return nil
}

// ValidateVLAN checks an id and name for create/rename/delete.
func ValidateVLAN(id int, name string, opts Options) error {
	if !validVLAN(id) {
		return fmt.Errorf("VLAN %d out of range 1-4094", id)
	}
	if id == opts.def() {
		return fmt.Errorf("VLAN %d is the default VLAN", id)
	}
	return validVLANName(name)
}

func validVLANName(name string) error {
	if err := validText(name, 32); err != nil {
		return fmt.Errorf("name: %w", err)
	}
	return nil
}

func hasVLAN(cfg *model.SwitchConfig, id int) bool {
	return cfg != nil && slices.ContainsFunc(cfg.VLANs, func(v model.VLAN) bool { return v.ID == id })
}

type state struct {
	untagged int // 0 when none (or implicit default)
	tagged   map[int]bool
	dual     int
}

// Port returns the commands that move the port from its configured state to want.
// Order matters on FastIron: a changed dual-mode is cleared before memberships are
// removed, memberships are removed before new ones are added, and dual-mode is set only
// once the port is tagged in that VLAN.
// In dual-mode the native VLAN is configured as tagged plus "dual-mode <vid>"; when the
// native VLAN is the default VLAN the port is already an implicit member, so a bare
// "dual-mode" is used instead. Native 0 with tagged VLANs is a trunk with no untagged VLAN.
// A deployed LAG's primary port is planned like any other port; the switch applies the
// result to the other members (see CheckPortTarget).
// Port rejects ports that CheckPortTarget refuses, intents that fail Validate and VLANs
// that are not configured on the switch. Errors carry no port prefix.
func Port(cfg *model.SwitchConfig, want model.PortIntent, opts Options) ([]string, error) {
	def := opts.def()
	if err := CheckPortTarget(cfg, want.Port); err != nil {
		return nil, err
	}
	if err := Validate(want); err != nil {
		return nil, err
	}
	for _, id := range append([]int{want.Native}, want.Tagged...) {
		if id != 0 && id != def && !hasVLAN(cfg, id) {
			return nil, fmt.Errorf("VLAN %d is not configured on the switch", id)
		}
	}
	p := want.Port
	port := "ethernet " + p.String()
	cur := currentState(cfg, p, def)
	var ic model.InterfaceConfig
	if cfg != nil {
		ic = cfg.Interfaces[p]
	}

	native := want.Native
	if native == 0 && len(want.Tagged) == 0 {
		native = def
	}
	des := state{tagged: map[int]bool{}}
	for _, t := range want.Tagged {
		des.tagged[t] = true
	}
	switch model.PortModeFor(native, want.Tagged) {
	case model.PortModeAccess:
		if native != def {
			des.untagged = native
		}
	case model.PortModeTrunk:
		// Tagged-only trunk: no untagged or dual-mode membership.
	case model.PortModeHybrid:
		if opts.DualMode {
			if native != def {
				des.tagged[native] = true
			}
			des.dual = native
		} else if native != def {
			des.untagged = native
		}
	}

	var cmds []string
	vlanCmd := func(id int, line string) { cmds = append(cmds, fmt.Sprintf("vlan %d", id), line, "exit") }

	if cur.dual != 0 && cur.dual != des.dual {
		cmds = append(cmds, "interface "+port, "no dual-mode", "exit")
	}
	if cur.untagged != 0 && cur.untagged != des.untagged {
		vlanCmd(cur.untagged, "no untagged "+port)
	}
	for _, id := range slices.Sorted(maps.Keys(cur.tagged)) {
		if !des.tagged[id] {
			vlanCmd(id, "no tagged "+port)
		}
	}
	if des.untagged != 0 && des.untagged != cur.untagged {
		vlanCmd(des.untagged, "untagged "+port)
	}
	for _, id := range slices.Sorted(maps.Keys(des.tagged)) {
		if !cur.tagged[id] {
			vlanCmd(id, "tagged "+port)
		}
	}

	var iface []string
	switch des.dual {
	case 0, cur.dual:
	case def:
		iface = append(iface, "dual-mode")
	default:
		iface = append(iface, fmt.Sprintf("dual-mode %d", des.dual))
	}
	if want.Description != ic.Name {
		if want.Description == "" {
			iface = append(iface, "no port-name")
		} else {
			iface = append(iface, "port-name "+want.Description)
		}
	}
	switch {
	case !want.Enabled && !ic.Disabled:
		iface = append(iface, "disable")
	case want.Enabled && ic.Disabled:
		iface = append(iface, "enable")
	}
	if len(iface) > 0 {
		cmds = append(cmds, "interface "+port)
		cmds = append(cmds, iface...)
		cmds = append(cmds, "exit")
	}
	return cmds, nil
}

// currentState reads explicit membership. An explicit untagged entry in the default
// VLAN is the same as the implicit one, so it is reported as none.
func currentState(cfg *model.SwitchConfig, p model.PortID, def int) state {
	untagged, tagged, dual := cfg.Explicit(p, def)
	s := state{tagged: map[int]bool{}, dual: dual}
	for _, id := range tagged {
		s.tagged[id] = true
	}
	if untagged != def {
		s.untagged = untagged
	}
	return s
}

// VLANCreate creates a port-based VLAN. An empty name leaves it unnamed.
func VLANCreate(cfg *model.SwitchConfig, id int, name string, opts Options) ([]string, error) {
	if err := ValidateVLAN(id, name, opts); err != nil {
		return nil, err
	}
	if hasVLAN(cfg, id) {
		return nil, fmt.Errorf("VLAN %d already exists", id)
	}
	line := fmt.Sprintf("vlan %d", id)
	if name != "" {
		line += " name " + name
	}
	return []string{line + " by port", "exit"}, nil
}

// VLANRename renames an existing VLAN, including the default VLAN.
func VLANRename(cfg *model.SwitchConfig, id int, name string, opts Options) ([]string, error) {
	switch {
	case !validVLAN(id):
		return nil, fmt.Errorf("VLAN %d out of range 1-4094", id)
	case name == "":
		return nil, errors.New("VLAN name is required")
	case !hasVLAN(cfg, id):
		return nil, fmt.Errorf("VLAN %d does not exist", id)
	}
	if err := validVLANName(name); err != nil {
		return nil, err
	}
	return []string{fmt.Sprintf("vlan %d name %s", id, name), "exit"}, nil
}

// VLANDelete removes an existing VLAN other than the default VLAN.
func VLANDelete(cfg *model.SwitchConfig, id int, opts Options) ([]string, error) {
	if err := ValidateVLAN(id, "", opts); err != nil {
		return nil, err
	}
	if !hasVLAN(cfg, id) {
		return nil, fmt.Errorf("VLAN %d does not exist", id)
	}
	return []string{fmt.Sprintf("no vlan %d", id)}, nil
}
