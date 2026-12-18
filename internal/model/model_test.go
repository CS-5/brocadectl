package model

import (
	"reflect"
	"testing"
)

func pid(u, m, p int) PortID { return PortID{u, m, p} }

func TestPortIDCompare(t *testing.T) {
	ids := []PortID{pid(1, 2, 1), pid(1, 1, 10), pid(2, 1, 1), pid(1, 1, 2)}
	SortPortIDs(ids)
	want := []PortID{pid(1, 1, 2), pid(1, 1, 10), pid(1, 2, 1), pid(2, 1, 1)}
	if !reflect.DeepEqual(ids, want) {
		t.Errorf("%v", ids)
	}
	if pid(1, 1, 1).Compare(pid(1, 1, 1)) != 0 || pid(1, 1, 1).Compare(pid(1, 1, 2)) >= 0 || pid(1, 2, 1).Compare(pid(1, 1, 9)) <= 0 {
		t.Error("Compare")
	}
}

func TestPortRuns(t *testing.T) {
	got := PortRuns([]PortID{pid(1, 1, 3), pid(1, 1, 1), pid(1, 1, 2), pid(1, 1, 2), pid(1, 1, 5), pid(1, 2, 1), pid(1, 2, 2), pid(2, 2, 3)})
	want := [][2]PortID{
		{pid(1, 1, 1), pid(1, 1, 3)}, {pid(1, 1, 5), pid(1, 1, 5)}, {pid(1, 2, 1), pid(1, 2, 2)}, {pid(2, 2, 3), pid(2, 2, 3)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v", got)
	}
	if PortRuns(nil) != nil {
		t.Error("empty")
	}
	in := []PortID{pid(1, 1, 2), pid(1, 1, 1)}
	PortRuns(in)
	if in[0] != pid(1, 1, 2) {
		t.Error("input mutated")
	}
}

func TestNormalizeMAC(t *testing.T) {
	for in, want := range map[string]string{
		"02:AB:CD:EF:12:34": "02:ab:cd:ef:12:34",
		"02-ab-cd-ef-12-34": "02:ab:cd:ef:12:34",
		"02ab.cdef.1234":    "02:ab:cd:ef:12:34",
		"02ABCDEF1234":      "02:ab:cd:ef:12:34",
	} {
		if got, ok := NormalizeMAC(in); !ok || got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "switch-1", "02:ab:cd:ef:12", "02:ab:cd:ef:12:3g", "02:ab:cd:ef:12:34:00"} {
		if got, ok := NormalizeMAC(in); ok {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestExplicitAndPortMembership(t *testing.T) {
	p := pid(1, 1, 5)
	cfg := &SwitchConfig{
		VLANs: []VLAN{
			{ID: 10, Tagged: []PortID{p}},
			{ID: 20, Untagged: []PortID{p}},
			{ID: 30, Tagged: []PortID{p}},
		},
		Interfaces: map[PortID]InterfaceConfig{p: {DualMode: 10}},
	}
	u, tg, d := cfg.Explicit(p, 1)
	if u != 20 || !reflect.DeepEqual(tg, []int{10, 30}) || d != 10 {
		t.Errorf("%d %v %d", u, tg, d)
	}
	if n, tg := cfg.PortMembership(p, 1); n != 10 || !reflect.DeepEqual(tg, []int{30}) {
		t.Errorf("dual: %d %v", n, tg)
	}
	other := pid(1, 1, 6)
	if u, tg, d := cfg.Explicit(other, 1); u != 0 || tg != nil || d != 0 {
		t.Errorf("empty: %d %v %d", u, tg, d)
	}
	if n, tg := cfg.PortMembership(other, 1); n != 1 || tg != nil {
		t.Errorf("default: %d %v", n, tg)
	}
	var nilCfg *SwitchConfig
	if u, tg, d := nilCfg.Explicit(p, 1); u != 0 || tg != nil || d != 0 {
		t.Error("nil config")
	}
	if n, _ := nilCfg.PortMembership(p, 7); n != 7 {
		t.Error("nil config default")
	}
}

func TestBareDualModeResolvesToDefaultVLAN(t *testing.T) {
	p := pid(1, 1, 5)
	cfg := &SwitchConfig{
		VLANs:      []VLAN{{ID: 20, Tagged: []PortID{p}}},
		Interfaces: map[PortID]InterfaceConfig{p: {DualMode: DualModeDefault}},
	}
	if _, _, d := cfg.Explicit(p, 10); d != 10 {
		t.Errorf("dual %d, want 10", d)
	}
	if n, tg := cfg.PortMembership(p, 10); n != 10 || !reflect.DeepEqual(tg, []int{20}) {
		t.Errorf("membership %d %v", n, tg)
	}
}

func TestPortStatesAndLAGMembership(t *testing.T) {
	if got := (Port{AdminUp: false, OperUp: true}).LinkState(); got != LinkDisabled {
		t.Errorf("disabled port link state = %q, want %q", got, LinkDisabled)
	}
	if got := (Port{AdminUp: true, OperUp: false}).LinkState(); got != LinkDown {
		t.Errorf("down port link state = %q, want %q", got, LinkDown)
	}
	if got := (Port{AdminUp: true, OperUp: true}).LinkState(); got != LinkUp {
		t.Errorf("up port link state = %q, want %q", got, LinkUp)
	}

	if got := PortModeFor(10, nil); got != PortModeAccess {
		t.Errorf("access mode = %q", got)
	}
	if got := PortModeFor(0, []int{10, 20}); got != PortModeTrunk {
		t.Errorf("trunk mode = %q", got)
	}
	if got := PortModeFor(10, []int{20}); got != PortModeHybrid {
		t.Errorf("hybrid mode = %q", got)
	}

	p1, p2, p3, p4, p5 := pid(1, 1, 1), pid(1, 1, 2), pid(1, 1, 3), pid(1, 1, 4), pid(1, 1, 5)
	cfg := &SwitchConfig{
		LAGs: []LAG{
			{Name: "deployed", ID: 1, Ports: []PortID{p1, p2}, Primary: p1, Deployed: true},
			{Name: "staging", ID: 2, Ports: []PortID{p3, p4}, Primary: p3, Deployed: false},
		},
	}
	if m := cfg.PortLAG(p5); m.Role != LAGRoleNone || m.ManagedByPrimary() {
		t.Errorf("standalone port: %+v", m)
	}
	if m := cfg.PortLAG(p1); m.Role != LAGRolePrimary || m.ManagedByPrimary() {
		t.Errorf("deployed primary: %+v", m)
	}
	if m := cfg.PortLAG(p2); m.Role != LAGRoleSecondary || !m.ManagedByPrimary() {
		t.Errorf("deployed secondary should be managed by primary: %+v", m)
	}
	if m := cfg.PortLAG(p4); m.Role != LAGRoleSecondary || m.ManagedByPrimary() {
		t.Errorf("undeployed secondary must not be locked by primary: %+v", m)
	}
}
