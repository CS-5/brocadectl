// Package model holds the switch data shared by the collectors, the web UI and the inform reporter.
package model

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// PortID is a FastIron unit/module/port triple, e.g. 1/1/5 or 1/2/1.
type PortID struct {
	Unit, Module, Port int
}

var portIDRe = regexp.MustCompile(`(\d+)/(\d+)/(\d+)`)

// ParsePortID extracts the first unit/module/port triple from s, so it accepts
// "1/1/5", "GigabitEthernet1/1/5" and "ethe 1/1/5".
func ParsePortID(s string) (PortID, bool) {
	m := portIDRe.FindStringSubmatch(s)
	if m == nil {
		return PortID{}, false
	}
	u, _ := strconv.Atoi(m[1])
	mod, _ := strconv.Atoi(m[2])
	p, _ := strconv.Atoi(m[3])
	return PortID{u, mod, p}, true
}

func (p PortID) String() string { return fmt.Sprintf("%d/%d/%d", p.Unit, p.Module, p.Port) }

// Compare orders by unit, then module, then port.
func (p PortID) Compare(o PortID) int {
	return cmp.Or(cmp.Compare(p.Unit, o.Unit), cmp.Compare(p.Module, o.Module), cmp.Compare(p.Port, o.Port))
}

func SortPortIDs(ids []PortID) { slices.SortFunc(ids, PortID.Compare) }

// PortRuns collapses ids into inclusive [first, last] runs of consecutive port numbers
// within one unit/module. ids need not be sorted or unique.
func PortRuns(ids []PortID) [][2]PortID {
	sorted := slices.Clone(ids)
	SortPortIDs(sorted)
	sorted = slices.Compact(sorted)
	var runs [][2]PortID
	for _, id := range sorted {
		if n := len(runs); n > 0 {
			last := runs[n-1][1]
			if last.Unit == id.Unit && last.Module == id.Module && last.Port+1 == id.Port {
				runs[n-1][1] = id
				continue
			}
		}
		runs = append(runs, [2]PortID{id, id})
	}
	return runs
}

// NormalizeMAC accepts a MAC as colon, dash, dot (Cisco) or bare hex notation and
// returns it in lowercase colon form.
func NormalizeMAC(s string) (string, bool) {
	clean := strings.NewReplacer(":", "", "-", "", ".", "").Replace(s)
	if len(clean) != 12 {
		return "", false
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return "", false
	}
	return net.HardwareAddr(b).String(), true
}

// Snapshot is one SNMP poll of operational state.
type Snapshot struct {
	CollectedAt time.Time
	System      System
	Ports       []Port // physical ports only, sorted by PortID
	LLDP        []LLDPNeighbor
	MACs        []MACEntry
}

type System struct {
	Name       string
	Descr      string
	Version    string // FastIron version parsed from sysDescr, e.g. "08.0.30u"
	Location   string
	Uptime     time.Duration
	ChassisMAC string // lowercase colon form, from lldpLocChassisId
}

type Port struct {
	ID          PortID
	IfIndex     int
	Name        string // ifDescr, e.g. GigabitEthernet1/1/5
	Description string // ifAlias (FastIron port-name)
	AdminUp     bool
	OperUp      bool
	SpeedMbps   int
	InOctets    uint64
	OutOctets   uint64
	InUcast     uint64
	OutUcast    uint64
	InMcast     uint64
	OutMcast    uint64
	InBcast     uint64
	OutBcast    uint64
	InErrors    uint64
	OutErrors   uint64
	InDiscards  uint64
	OutDiscards uint64
}

// LinkState classifies a port's operational link status.
type LinkState string

const (
	LinkUp       LinkState = "up"       // administratively enabled with active link
	LinkDown     LinkState = "down"     // administratively enabled with no link
	LinkDisabled LinkState = "disabled" // administratively shut down
)

// LinkState returns the port's effective link state from AdminUp and OperUp.
func (p Port) LinkState() LinkState {
	switch {
	case !p.AdminUp:
		return LinkDisabled
	case p.OperUp:
		return LinkUp
	default:
		return LinkDown
	}
}

// PortMode describes how a switchport carries VLAN traffic.
type PortMode string

const (
	PortModeAccess PortMode = "access" // untagged in one VLAN only
	PortModeTrunk  PortMode = "trunk"  // tagged in one or more VLANs, no native VLAN
	PortModeHybrid PortMode = "hybrid" // native (untagged) VLAN plus one or more tagged VLANs
)

// PortModeFor classifies a port's Cisco-style VLAN membership into its explicit mode.
func PortModeFor(native int, tagged []int) PortMode {
	switch {
	case len(tagged) == 0:
		return PortModeAccess
	case native == 0:
		return PortModeTrunk
	default:
		return PortModeHybrid
	}
}

type LLDPNeighbor struct {
	LocalPort PortID
	ChassisID string // MAC addresses are lowercase colon form; other subtypes verbatim
	PortID    string
	PortDescr string
	SysName   string
	MgmtIP    string
}

type MACEntry struct {
	MAC  string // lowercase colon form
	VLAN int
	Port PortID
}

// SwitchConfig is VLAN and interface configuration parsed from the running-config.
type SwitchConfig struct {
	FetchedAt  time.Time
	VLANs      []VLAN // sorted by ID
	Interfaces map[PortID]InterfaceConfig
	LAGs       []LAG // sorted by ID
	Raw        string
}

// LAG is a FastIron link aggregation group (08.0.x "lag" syntax). VLAN membership and
// interface settings of a deployed LAG are configured on its primary port and copied
// by the switch to the other members.
type LAG struct {
	Name     string
	ID       int
	Dynamic  bool // LACP; false is a static LAG
	Ports    []PortID
	Primary  PortID
	Deployed bool
}

// LAGRole describes a port's role inside a LAG.
type LAGRole string

const (
	LAGRoleNone      LAGRole = ""
	LAGRolePrimary   LAGRole = "primary"
	LAGRoleSecondary LAGRole = "secondary"
)

// PortLAGMembership captures a port's LAG relationship in one place so the planner and
// UI agree on editability and primary delegation.
type PortLAGMembership struct {
	LAG  *LAG
	Role LAGRole
}

// ManagedByPrimary reports whether FastIron rejects direct edits to this port because its
// deployed LAG copies configuration from the primary port.
func (m PortLAGMembership) ManagedByPrimary() bool {
	return m.LAG != nil && m.LAG.Deployed && m.Role == LAGRoleSecondary && m.LAG.Primary != (PortID{})
}

// LAGOf returns the LAG that p belongs to, or nil.
func (c *SwitchConfig) LAGOf(p PortID) *LAG {
	if c == nil {
		return nil
	}
	for i := range c.LAGs {
		if slices.Contains(c.LAGs[i].Ports, p) {
			return &c.LAGs[i]
		}
	}
	return nil
}

// PortLAG returns the port's explicit LAG membership and role.
func (c *SwitchConfig) PortLAG(p PortID) PortLAGMembership {
	l := c.LAGOf(p)
	if l == nil {
		return PortLAGMembership{Role: LAGRoleNone}
	}
	if l.Primary == p {
		return PortLAGMembership{LAG: l, Role: LAGRolePrimary}
	}
	return PortLAGMembership{LAG: l, Role: LAGRoleSecondary}
}

// LAGIntent is the desired state of a LAG. ID 0 on create lets the planner pick the lowest free id.
type LAGIntent struct {
	Name    string
	ID      int
	Dynamic bool
	Ports   []PortID
	Primary PortID
}

// BulkKind selects how a bulk VLAN change modifies each target's membership.
type BulkKind string

const (
	BulkAddTagged BulkKind = "add-tagged" // add VLANs as tagged, keep everything else
	BulkRemove    BulkKind = "remove"     // remove VLANs whether tagged or native
	BulkSetNative BulkKind = "set-native" // set the native VLAN (0 clears it), keep tagged
	BulkReplace   BulkKind = "replace"    // exactly Native + VLANs as tagged
)

// BulkOp is one VLAN change applied to many ports. Targets are physical ports or LAG
// primary ports; other LAG members are rejected by the planner.
type BulkOp struct {
	Kind    BulkKind
	Targets []PortID
	VLANs   []int
	Native  int
}

type VLAN struct {
	ID       int
	Name     string
	Tagged   []PortID
	Untagged []PortID
}

// DualModeDefault marks a bare "dual-mode" (no VLAN id): the native VLAN is the switch's
// default VLAN, which the running-config does not name.
const DualModeDefault = -1

type InterfaceConfig struct {
	Port     PortID
	Name     string // port-name
	Disabled bool
	DualMode int // 0 when not set, DualModeDefault for a bare dual-mode; FastIron before 08.0.80 needs it for a port with a native VLAN plus tagged VLANs
}

// PortIntent is the desired Cisco-style state of one port. Native 0 with tagged VLANs is a
// trunk that carries no untagged VLAN; Native 0 with no tagged VLANs means the default VLAN.
type PortIntent struct {
	Port        PortID
	Enabled     bool
	Description string
	Native      int
	Tagged      []int
}

// Explicit reports the port's configured membership without applying defaults:
// the VLAN it is explicitly untagged in (0 when none), its tagged VLAN ids in
// ascending order, and its dual-mode VLAN (0 when unset; a bare dual-mode resolves to
// defaultVLAN).
func (c *SwitchConfig) Explicit(p PortID, defaultVLAN int) (untagged int, tagged []int, dual int) {
	if c == nil {
		return 0, nil, 0
	}
	for _, v := range c.VLANs {
		if slices.Contains(v.Tagged, p) {
			tagged = append(tagged, v.ID)
		}
		if slices.Contains(v.Untagged, p) {
			untagged = v.ID
		}
	}
	slices.Sort(tagged)
	dual = c.Interfaces[p].DualMode
	if dual == DualModeDefault {
		dual = defaultVLAN
	}
	return untagged, tagged, dual
}

// PortMembership reports the port's native VLAN and tagged VLANs as configured.
// A port with no explicit untagged membership is native in defaultVLAN unless it is tagged
// somewhere, in which case it is a trunk with no native VLAN (0): without dual-mode,
// FastIron drops untagged frames on a tagged port.
func (c *SwitchConfig) PortMembership(p PortID, defaultVLAN int) (native int, tagged []int) {
	if c == nil {
		return defaultVLAN, nil
	}
	native, tagged, dual := c.Explicit(p, defaultVLAN)
	if dual != 0 {
		native = dual
		tagged = slices.DeleteFunc(tagged, func(v int) bool { return v == dual })
	}
	if native == 0 && len(tagged) == 0 {
		native = defaultVLAN
	}
	return native, tagged
}
