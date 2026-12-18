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
		"CC:4E:24:A2:CC:40": "cc:4e:24:a2:cc:40",
		"cc-4e-24-a2-cc-40": "cc:4e:24:a2:cc:40",
		"cc4e.24a2.cc40":    "cc:4e:24:a2:cc:40",
		"CC4E24A2CC40":      "cc:4e:24:a2:cc:40",
	} {
		if got, ok := NormalizeMAC(in); !ok || got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "switch-1", "cc:4e:24:a2:cc", "cc:4e:24:a2:cc:4g", "cc:4e:24:a2:cc:40:00"} {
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
