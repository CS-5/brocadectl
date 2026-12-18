package plan

import (
	"reflect"
	"strings"
	"testing"

	"github.com/CS-5/brocadectl/internal/model"
)

var p5 = model.PortID{Unit: 1, Module: 1, Port: 5}

func cfgOf(untagged int, tagged []int, ic model.InterfaceConfig) *model.SwitchConfig {
	c := &model.SwitchConfig{Interfaces: map[model.PortID]model.InterfaceConfig{}}
	ids := map[int]*model.VLAN{}
	get := func(id int) *model.VLAN {
		if ids[id] == nil {
			ids[id] = &model.VLAN{ID: id}
		}
		return ids[id]
	}
	if untagged != 0 {
		get(untagged).Untagged = []model.PortID{p5}
	}
	for _, t := range tagged {
		get(t).Tagged = []model.PortID{p5}
	}
	for _, v := range ids {
		c.VLANs = append(c.VLANs, *v)
	}
	if ic != (model.InterfaceConfig{}) {
		ic.Port = p5
		c.Interfaces[p5] = ic
	}
	return c
}

func TestPort(t *testing.T) {
	dual := model.InterfaceConfig{DualMode: 10}
	tests := []struct {
		name string
		cfg  *model.SwitchConfig
		want model.PortIntent
		opts Options
		out  []string
	}{
		{"noop default", cfgOf(0, nil, model.InterfaceConfig{}), model.PortIntent{Port: p5, Enabled: true, Native: 1}, Options{}, nil},
		{"noop native 0 means default", cfgOf(0, nil, model.InterfaceConfig{}), model.PortIntent{Port: p5, Enabled: true}, Options{}, nil},
		{
			"noop full", cfgOf(10, []int{20, 30}, model.InterfaceConfig{Name: "ap", Disabled: true}),
			model.PortIntent{Port: p5, Description: "ap", Native: 10, Tagged: []int{30, 20}},
			Options{},
			nil,
		},
		{
			"move native", cfgOf(10, nil, model.InterfaceConfig{}),
			model.PortIntent{Port: p5, Enabled: true, Native: 20},
			Options{},
			[]string{"vlan 10", "no untagged ethernet 1/1/5", "exit", "vlan 20", "untagged ethernet 1/1/5", "exit"},
		},
		{
			"default to native", cfgOf(0, nil, model.InterfaceConfig{}),
			model.PortIntent{Port: p5, Enabled: true, Native: 50},
			Options{},
			[]string{"vlan 50", "untagged ethernet 1/1/5", "exit"},
		},
		{
			"native back to default", cfgOf(10, nil, model.InterfaceConfig{}),
			model.PortIntent{Port: p5, Enabled: true, Native: 1},
			Options{},
			[]string{"vlan 10", "no untagged ethernet 1/1/5", "exit"},
		},
		{
			"add and remove tagged", cfgOf(0, []int{20, 30}, model.InterfaceConfig{}),
			model.PortIntent{Port: p5, Enabled: true, Native: 0, Tagged: []int{30, 40}},
			Options{},
			[]string{"vlan 20", "no tagged ethernet 1/1/5", "exit", "vlan 40", "tagged ethernet 1/1/5", "exit"},
		},
		{
			"tagged becomes native", cfgOf(0, []int{20}, model.InterfaceConfig{}),
			model.PortIntent{Port: p5, Enabled: true, Native: 20},
			Options{},
			[]string{"vlan 20", "no tagged ethernet 1/1/5", "exit", "vlan 20", "untagged ethernet 1/1/5", "exit"},
		},
		{
			"set description", cfgOf(0, nil, model.InterfaceConfig{}),
			model.PortIntent{Port: p5, Enabled: true, Description: "Uplink to core", Native: 1},
			Options{},
			[]string{"interface ethernet 1/1/5", "port-name Uplink to core", "exit"},
		},
		{
			"clear description", cfgOf(0, nil, model.InterfaceConfig{Name: "x"}),
			model.PortIntent{Port: p5, Enabled: true, Native: 1},
			Options{},
			[]string{"interface ethernet 1/1/5", "no port-name", "exit"},
		},
		{
			"disable", cfgOf(0, nil, model.InterfaceConfig{}),
			model.PortIntent{Port: p5, Native: 1},
			Options{},
			[]string{"interface ethernet 1/1/5", "disable", "exit"},
		},
		{
			"enable", cfgOf(0, nil, model.InterfaceConfig{Disabled: true}),
			model.PortIntent{Port: p5, Enabled: true, Native: 1},
			Options{},
			[]string{"interface ethernet 1/1/5", "enable", "exit"},
		},
		{
			"dual-mode enter", cfgOf(10, nil, model.InterfaceConfig{}),
			model.PortIntent{Port: p5, Enabled: true, Native: 10, Tagged: []int{20}},
			Options{DualMode: true},
			[]string{"vlan 10", "no untagged ethernet 1/1/5", "exit", "vlan 10", "tagged ethernet 1/1/5", "exit", "vlan 20", "tagged ethernet 1/1/5", "exit", "interface ethernet 1/1/5", "dual-mode 10", "exit"},
		},
		{"dual-mode noop", cfgOf(0, []int{10, 20}, dual), model.PortIntent{Port: p5, Enabled: true, Native: 10, Tagged: []int{20}}, Options{DualMode: true}, nil},
		{
			"dual-mode leave", cfgOf(0, []int{10, 20}, dual),
			model.PortIntent{Port: p5, Enabled: true, Native: 10},
			Options{DualMode: true},
			[]string{"interface ethernet 1/1/5", "no dual-mode", "exit", "vlan 10", "no tagged ethernet 1/1/5", "exit", "vlan 20", "no tagged ethernet 1/1/5", "exit", "vlan 10", "untagged ethernet 1/1/5", "exit"},
		},
		{
			"dual-mode native change", cfgOf(0, []int{10, 20}, dual),
			model.PortIntent{Port: p5, Enabled: true, Native: 20, Tagged: []int{10}},
			Options{DualMode: true},
			[]string{"interface ethernet 1/1/5", "no dual-mode", "exit", "interface ethernet 1/1/5", "dual-mode 20", "exit"},
		},
		{
			"dual-mode trunk description only", cfgOf(0, []int{10, 20}, model.InterfaceConfig{}),
			model.PortIntent{Port: p5, Enabled: true, Description: "uplink", Tagged: []int{10, 20}},
			Options{DualMode: true},
			[]string{"interface ethernet 1/1/5", "port-name uplink", "exit"},
		},
		{
			"dual-mode native default", cfgOf(0, []int{10}, model.InterfaceConfig{}),
			model.PortIntent{Port: p5, Enabled: true, Native: 1, Tagged: []int{10}},
			Options{DualMode: true},
			[]string{"interface ethernet 1/1/5", "dual-mode", "exit"},
		},
		{
			"no dual-mode needed on new firmware", cfgOf(10, nil, model.InterfaceConfig{}),
			model.PortIntent{Port: p5, Enabled: true, Native: 10, Tagged: []int{20}},
			Options{},
			[]string{"vlan 20", "tagged ethernet 1/1/5", "exit"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, id := range append([]int{tc.want.Native}, tc.want.Tagged...) {
				if id != 0 && !hasVLAN(tc.cfg, id) {
					tc.cfg.VLANs = append(tc.cfg.VLANs, model.VLAN{ID: id})
				}
			}
			got, err := Port(tc.cfg, tc.want, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.out) {
				t.Errorf("got  %q\nwant %q", got, tc.out)
			}
		})
	}
}

func TestDualModeRequired(t *testing.T) {
	for v, want := range map[string]bool{
		"08.0.20a": true, "07.4.00": true, "08.0.10": true, "08.0.30": true, "08.0.30u": true,
		"08.0.30uT313": true, "08.0.70": true, "08.0.80": false, "08.0.95b": false, "09.0.10": false, "": true, "garbage": true,
	} {
		if got := DualModeRequired(v); got != want {
			t.Errorf("%q: got %v", v, got)
		}
	}
}

func TestValidate(t *testing.T) {
	bad := []model.PortIntent{
		{Native: 4095},
		{Native: -1},
		{Tagged: []int{0}},
		{Native: 10, Tagged: []int{10}},
		{Tagged: []int{5, 5}},
		{Description: "a\nb"},
		{Description: "a\rb"},
	}
	for i, w := range bad {
		if Validate(w) == nil {
			t.Errorf("case %d should fail", i)
		}
	}
	if err := Validate(model.PortIntent{Native: 10, Tagged: []int{20, 4094}, Description: "ok"}); err != nil {
		t.Error(err)
	}
}

func TestPortErrors(t *testing.T) {
	cfg := lagCfg()
	tests := []struct {
		name string
		want model.PortIntent
		opts Options
		err  string
	}{
		{"lag member", model.PortIntent{Port: pid(32), Enabled: true, Native: 1}, Options{}, "port is a member of LAG Proxmox; configure its primary port 1/1/31"},
		{"invalid", model.PortIntent{Port: pid(33), Enabled: true, Native: 5000}, Options{}, "out of range"},
		{"unknown native", model.PortIntent{Port: pid(33), Enabled: true, Native: 77}, Options{}, "VLAN 77 is not configured on the switch"},
		{"unknown tagged", model.PortIntent{Port: pid(33), Enabled: true, Tagged: []int{20, 77}}, Options{}, "VLAN 77 is not configured on the switch"},
		{"missing default is fine", model.PortIntent{Port: pid(33), Enabled: true, Native: 1, Tagged: []int{50}}, Options{}, ""},
		{"custom default is fine", model.PortIntent{Port: pid(33), Enabled: true, Native: 4, Tagged: []int{50}}, Options{DefaultVLAN: 4}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Port(cfg, tc.want, tc.opts)
			switch {
			case tc.err == "" && err != nil:
				t.Fatal(err)
			case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
				t.Fatalf("err %v, want %q", err, tc.err)
			}
		})
	}
}

func TestOptionsFor(t *testing.T) {
	for _, tc := range []struct {
		version string
		def     int
		want    Options
	}{
		{"08.0.30u", 0, Options{DefaultVLAN: 1, DualMode: true}},
		{"08.0.30u", 4, Options{DefaultVLAN: 4, DualMode: true}},
		{"08.0.95b", 1, Options{DefaultVLAN: 1}},
		{"", 0, Options{DefaultVLAN: 1, DualMode: true}},
	} {
		if got := OptionsFor(tc.version, tc.def); got != tc.want {
			t.Errorf("%q/%d: %+v, want %+v", tc.version, tc.def, got, tc.want)
		}
	}
}

func TestVLANCommands(t *testing.T) {
	cfg := &model.SwitchConfig{VLANs: []model.VLAN{{ID: 1}, {ID: 60}}}
	opts := Options{}
	cmds := func(out []string, err error) any {
		if err != nil {
			return err.Error()
		}
		return out
	}
	for _, tc := range []struct {
		name string
		got  any
		want any
	}{
		{"create", cmds(VLANCreate(cfg, 70, "Guest", opts)), []string{"vlan 70 name Guest by port", "exit"}},
		{"create unnamed", cmds(VLANCreate(cfg, 70, "", opts)), []string{"vlan 70 by port", "exit"}},
		{"create exists", cmds(VLANCreate(cfg, 60, "x", opts)), "VLAN 60 already exists"},
		{"create default", cmds(VLANCreate(cfg, 1, "x", opts)), "VLAN 1 is the default VLAN"},
		{"create bad name", cmds(VLANCreate(cfg, 70, "a\nb", opts)), "name: contains control characters or newlines"},
		{"create range", cmds(VLANCreate(cfg, 4095, "x", opts)), "VLAN 4095 out of range 1-4094"},
		{"rename", cmds(VLANRename(cfg, 60, "G", opts)), []string{"vlan 60 name G", "exit"}},
		{"rename default", cmds(VLANRename(cfg, 1, "Main", opts)), []string{"vlan 1 name Main", "exit"}},
		{"rename missing", cmds(VLANRename(cfg, 61, "G", opts)), "VLAN 61 does not exist"},
		{"rename empty", cmds(VLANRename(cfg, 60, "", opts)), "VLAN name is required"},
		{"delete", cmds(VLANDelete(cfg, 60, opts)), []string{"no vlan 60"}},
		{"delete default", cmds(VLANDelete(cfg, 1, opts)), "VLAN 1 is the default VLAN"},
		{"delete custom default", cmds(VLANDelete(cfg, 60, Options{DefaultVLAN: 60})), "VLAN 60 is the default VLAN"},
		{"delete missing", cmds(VLANDelete(cfg, 61, opts)), "VLAN 61 does not exist"},
	} {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, tc.got, tc.want)
		}
	}
	if ValidateVLAN(1, "x", Options{}) == nil || ValidateVLAN(5, "a\nb", Options{}) == nil || ValidateVLAN(5, "ok", Options{}) != nil || ValidateVLAN(5, "ok", Options{DefaultVLAN: 5}) == nil {
		t.Error("ValidateVLAN")
	}
}

func TestBareDualModeUsesConfiguredDefaultVLAN(t *testing.T) {
	p5 := model.PortID{Unit: 1, Module: 1, Port: 5}
	cfg := &model.SwitchConfig{
		VLANs:      []model.VLAN{{ID: 10}, {ID: 20, Tagged: []model.PortID{p5}}},
		Interfaces: map[model.PortID]model.InterfaceConfig{p5: {Port: p5, DualMode: model.DualModeDefault}},
	}
	want := model.PortIntent{Port: p5, Enabled: true, Native: 10, Tagged: []int{20}}
	got, err := Port(cfg, want, Options{DefaultVLAN: 10, DualMode: true})
	if err != nil || len(got) != 0 {
		t.Errorf("default VLAN 10: got %q, %v; want no commands", got, err)
	}
	got, err = Port(cfg, want, Options{DefaultVLAN: 1, DualMode: true})
	if err != nil || !reflect.DeepEqual(got[:3], []string{"interface ethernet 1/1/5", "no dual-mode", "exit"}) {
		t.Errorf("default VLAN 1: got %q, %v", got, err)
	}
}
