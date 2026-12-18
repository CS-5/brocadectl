package plan

import (
	"reflect"
	"strings"
	"testing"

	"github.com/CS-5/brocadectl/internal/model"
)

func pid(p int) model.PortID { return model.PortID{Unit: 1, Module: 1, Port: p} }

func pids(ps ...int) []model.PortID {
	out := make([]model.PortID, 0, len(ps))
	for _, p := range ps {
		out = append(out, pid(p))
	}
	return out
}

// lagCfg has Proxmox (dynamic, id 1) on 31+32, a hybrid dual-mode 10 + tagged 50, plus
// plain ports elsewhere.
func lagCfg() *model.SwitchConfig {
	return &model.SwitchConfig{
		VLANs: []model.VLAN{
			{ID: 10, Tagged: pids(31, 32)},
			{ID: 20, Untagged: pids(33)},
			{ID: 50, Tagged: pids(31, 32)},
		},
		Interfaces: map[model.PortID]model.InterfaceConfig{
			pid(31): {Port: pid(31), Name: "Proxmox", DualMode: 10},
			pid(32): {Port: pid(32), Name: "Proxmox", DualMode: 10},
			pid(34): {Port: pid(34), Name: "spare", Disabled: true},
		},
		LAGs: []model.LAG{{Name: "Proxmox", ID: 1, Dynamic: true, Ports: pids(31, 32), Primary: pid(31), Deployed: true}},
	}
}

var dual = Options{DualMode: true}

func TestCheckPortTarget(t *testing.T) {
	cfg := lagCfg()
	cfg.LAGs = append(cfg.LAGs, model.LAG{Name: "Draft", ID: 2, Ports: pids(40, 41), Primary: pid(40)})
	for p, want := range map[int]string{
		31: "", 32: "port is a member of LAG Proxmox; configure its primary port 1/1/31", 33: "", 41: "",
	} {
		err := CheckPortTarget(cfg, pid(p))
		if (err == nil) != (want == "") || (err != nil && err.Error() != want) {
			t.Errorf("port %d: %v, want %q", p, err, want)
		}
	}
	if CheckPortTarget(nil, pid(32)) != nil {
		t.Error("nil config")
	}
}

func TestBulk(t *testing.T) {
	cfg := lagCfg()
	cfg.VLANs = append(cfg.VLANs, model.VLAN{ID: 30}, model.VLAN{ID: 60, Tagged: pids(35), Untagged: nil}, model.VLAN{ID: 70, Untagged: pids(36)})
	tests := []struct {
		name string
		op   model.BulkOp
		out  []string
		err  string
	}{
		{
			"add tagged to access port",
			model.BulkOp{Kind: model.BulkAddTagged, Targets: pids(33), VLANs: []int{50}},
			[]string{"vlan 20", "no untagged ethernet 1/1/33", "exit", "vlan 20", "tagged ethernet 1/1/33", "exit", "vlan 50", "tagged ethernet 1/1/33", "exit", "interface ethernet 1/1/33", "dual-mode 20", "exit"},
			"",
		},
		{"add tagged skips native and existing", model.BulkOp{Kind: model.BulkAddTagged, Targets: pids(31), VLANs: []int{10, 50}}, nil, ""},
		{
			"dedupe and order",
			model.BulkOp{Kind: model.BulkAddTagged, Targets: pids(36, 33, 36), VLANs: []int{60, 60}},
			[]string{
				"vlan 20", "no untagged ethernet 1/1/33", "exit", "vlan 20", "tagged ethernet 1/1/33", "exit", "vlan 60", "tagged ethernet 1/1/33", "exit", "interface ethernet 1/1/33", "dual-mode 20", "exit",
				"vlan 70", "no untagged ethernet 1/1/36", "exit", "vlan 60", "tagged ethernet 1/1/36", "exit", "vlan 70", "tagged ethernet 1/1/36", "exit", "interface ethernet 1/1/36", "dual-mode 70", "exit",
			},
			"",
		},
		{
			"remove tagged",
			model.BulkOp{Kind: model.BulkRemove, Targets: pids(31), VLANs: []int{50}},
			[]string{"interface ethernet 1/1/31", "no dual-mode", "exit", "vlan 10", "no tagged ethernet 1/1/31", "exit", "vlan 50", "no tagged ethernet 1/1/31", "exit", "vlan 10", "untagged ethernet 1/1/31", "exit"},
			"",
		},
		{
			"remove native becomes default",
			model.BulkOp{Kind: model.BulkRemove, Targets: pids(33), VLANs: []int{20}},
			[]string{"vlan 20", "no untagged ethernet 1/1/33", "exit"},
			"",
		},
		{"remove absent", model.BulkOp{Kind: model.BulkRemove, Targets: pids(33), VLANs: []int{99}}, nil, ""},
		{
			"set native",
			model.BulkOp{Kind: model.BulkSetNative, Targets: pids(33), Native: 30},
			[]string{"vlan 20", "no untagged ethernet 1/1/33", "exit", "vlan 30", "untagged ethernet 1/1/33", "exit"},
			"",
		},
		{
			"set native to a tagged VLAN leaves an access port",
			model.BulkOp{Kind: model.BulkSetNative, Targets: pids(31), Native: 50},
			[]string{"interface ethernet 1/1/31", "no dual-mode", "exit", "vlan 10", "no tagged ethernet 1/1/31", "exit", "vlan 50", "no tagged ethernet 1/1/31", "exit", "vlan 50", "untagged ethernet 1/1/31", "exit"},
			"",
		},
		{"set native 0 clears", model.BulkOp{Kind: model.BulkSetNative, Targets: pids(35), Native: 0}, nil, ""},
		{
			"replace",
			model.BulkOp{Kind: model.BulkReplace, Targets: pids(33), Native: 0, VLANs: []int{10}},
			[]string{"vlan 20", "no untagged ethernet 1/1/33", "exit", "vlan 10", "tagged ethernet 1/1/33", "exit"},
			"",
		},
		{"replace noop", model.BulkOp{Kind: model.BulkReplace, Targets: pids(31), Native: 10, VLANs: []int{50}}, nil, ""},
		{
			"keeps disabled and name",
			model.BulkOp{Kind: model.BulkSetNative, Targets: pids(34), Native: 20},
			[]string{"vlan 20", "untagged ethernet 1/1/34", "exit"},
			"",
		},
		{"lag member rejected", model.BulkOp{Kind: model.BulkAddTagged, Targets: pids(33, 32), VLANs: []int{50}}, nil, "1/1/32: port is a member of LAG Proxmox"},
		{"no targets", model.BulkOp{Kind: model.BulkAddTagged, VLANs: []int{50}}, nil, "no ports"},
		{"no vlans", model.BulkOp{Kind: model.BulkRemove, Targets: pids(33)}, nil, "no VLANs"},
		{"bad kind", model.BulkOp{Kind: "nope", Targets: pids(33)}, nil, "unknown bulk operation"},
		{"invalid vlan names target", model.BulkOp{Kind: model.BulkAddTagged, Targets: pids(33), VLANs: []int{5000}}, nil, "1/1/33: tagged VLAN 5000"},
		{"replace native also tagged", model.BulkOp{Kind: model.BulkReplace, Targets: pids(33), Native: 10, VLANs: []int{10}}, nil, "1/1/33: VLAN 10 is both"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Bulk(cfg, tc.op, dual)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.out) {
				t.Errorf("got  %q\nwant %q", got, tc.out)
			}
		})
	}
}

func TestValidateLAG(t *testing.T) {
	ok := model.LAGIntent{Name: "Proxmox", ID: 1, Ports: pids(1, 2), Primary: pid(1)}
	if err := ValidateLAG(ok); err != nil {
		t.Fatal(err)
	}
	mut := func(f func(*model.LAGIntent)) model.LAGIntent { w := ok; f(&w); return w }
	for name, w := range map[string]model.LAGIntent{
		"empty name":     mut(func(w *model.LAGIntent) { w.Name = "" }),
		"quote":          mut(func(w *model.LAGIntent) { w.Name = `a"b` }),
		"newline":        mut(func(w *model.LAGIntent) { w.Name = "a\nb" }),
		"long":           mut(func(w *model.LAGIntent) { w.Name = strings.Repeat("x", 65) }),
		"id too big":     mut(func(w *model.LAGIntent) { w.ID = 257 }),
		"negative id":    mut(func(w *model.LAGIntent) { w.ID = -1 }),
		"one port":       mut(func(w *model.LAGIntent) { w.Ports = pids(1); w.Primary = pid(1) }),
		"dup port":       mut(func(w *model.LAGIntent) { w.Ports = pids(1, 1) }),
		"zero port":      mut(func(w *model.LAGIntent) { w.Ports = []model.PortID{pid(1), {}} }),
		"primary not in": mut(func(w *model.LAGIntent) { w.Primary = pid(9) }),
		"primary unset":  mut(func(w *model.LAGIntent) { w.Primary = model.PortID{} }),
	} {
		if ValidateLAG(w) == nil {
			t.Errorf("%s should fail", name)
		}
	}
	if ValidateLAG(mut(func(w *model.LAGIntent) { w.ID = 0; w.Name = strings.Repeat("x", 64) })) != nil {
		t.Error("id 0 and 64-char name are valid")
	}
}

func TestLAGCreate(t *testing.T) {
	cfg := lagCfg()
	tests := []struct {
		name string
		want model.LAGIntent
		out  []string
		err  string
	}{
		{
			"aligns member to primary (hybrid is not needed for access)",
			model.LAGIntent{Name: "Storage", Dynamic: false, Ports: pids(34, 33), Primary: pid(33)},
			[]string{"vlan 20", "untagged ethernet 1/1/34", "exit", `lag "Storage" static id 2`, "ports ethernet 1/1/33 ethernet 1/1/34", "primary-port 1/1/33", "deploy", "exit"},
			"",
		},
		{
			"default primary and id",
			model.LAGIntent{Name: "Uplink", Dynamic: true, Ports: pids(42, 41)},
			[]string{`lag "Uplink" dynamic id 2`, "ports ethernet 1/1/41 ethernet 1/1/42", "primary-port 1/1/41", "deploy", "exit"},
			"",
		},
		{
			"explicit id",
			model.LAGIntent{Name: "U", ID: 9, Ports: pids(41, 42)},
			[]string{`lag "U" static id 9`, "ports ethernet 1/1/41 ethernet 1/1/42", "primary-port 1/1/41", "deploy", "exit"},
			"",
		},
		{"name clash", model.LAGIntent{Name: "proxmox", Ports: pids(41, 42)}, nil, "already exists"},
		{"id clash", model.LAGIntent{Name: "X", ID: 1, Ports: pids(41, 42)}, nil, "id 1 is already used"},
		{"port in lag", model.LAGIntent{Name: "X", Ports: pids(32, 42)}, nil, "port 1/1/32 is already in LAG Proxmox"},
		{"too few", model.LAGIntent{Name: "X", Ports: pids(41)}, nil, "at least 2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := LAGCreate(cfg, tc.want, dual)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.out) {
				t.Errorf("got  %q\nwant %q", got, tc.out)
			}
		})
	}
}

func TestLAGUpdate(t *testing.T) {
	cfg := lagCfg()
	cfg.LAGs = append(cfg.LAGs, model.LAG{Name: "Other", ID: 2, Ports: pids(40, 41), Primary: pid(40), Deployed: true})
	in := func(mod func(*model.LAGIntent)) model.LAGIntent {
		w := model.LAGIntent{Name: "Proxmox", ID: 1, Dynamic: true, Ports: pids(31, 32), Primary: pid(31)}
		mod(&w)
		return w
	}
	hdr := `lag "Proxmox" dynamic id 1`
	tests := []struct {
		name string
		want model.LAGIntent
		out  []string
		err  string
	}{
		{"unchanged", in(func(*model.LAGIntent) {}), nil, ""},
		{"unchanged with defaults", model.LAGIntent{ID: 1, Dynamic: true, Ports: pids(32, 31)}, nil, ""},
		{
			"add aligned member", in(func(w *model.LAGIntent) { w.Ports = pids(31, 32, 43) }),
			[]string{
				"vlan 10", "tagged ethernet 1/1/43", "exit", "vlan 50", "tagged ethernet 1/1/43", "exit", "interface ethernet 1/1/43", "dual-mode 10", "exit",
				hdr, "ports ethernet 1/1/43", "exit",
			},
			"",
		},

		{"unknown id", in(func(w *model.LAGIntent) { w.ID = 5 }), nil, "no LAG with id 5"},
		{"rename", in(func(w *model.LAGIntent) { w.Name = "Other" }), nil, "renaming"},
		{"type change", in(func(w *model.LAGIntent) { w.Dynamic = false }), nil, "static and dynamic"},
		{"primary change", in(func(w *model.LAGIntent) { w.Primary = pid(32) }), nil, "primary port"},
		{"remove primary", in(func(w *model.LAGIntent) { w.Ports = pids(32, 43); w.Primary = pid(31) }), nil, "not one of the LAG ports"},
		{"member of another lag", in(func(w *model.LAGIntent) { w.Ports = pids(31, 32, 41) }), nil, "already in LAG Other"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := LAGUpdate(cfg, tc.want, dual)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.out) {
				t.Errorf("got  %q\nwant %q", got, tc.out)
			}
		})
	}

	cfg3 := lagCfg()
	cfg3.LAGs[0].Ports = pids(31, 32, 33)
	got, err := LAGUpdate(cfg3, model.LAGIntent{ID: 1, Dynamic: true, Ports: pids(31, 32)}, dual)
	if want := []string{hdr, "no ports ethernet 1/1/33", "exit"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("remove: %q %v", got, err)
	}
}

func TestLAGDelete(t *testing.T) {
	cfg := lagCfg()
	cfg.LAGs = append(cfg.LAGs, model.LAG{Name: "Draft", ID: 2, Ports: pids(40, 41), Primary: pid(40)})
	got, err := LAGDelete(cfg, 1)
	if want := []string{`lag "Proxmox" dynamic id 1`, "no deploy", "exit", `no lag "Proxmox" dynamic id 1`}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%q %v", got, err)
	}
	got, err = LAGDelete(cfg, 2)
	if want := []string{`no lag "Draft" static id 2`}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%q %v", got, err)
	}
	if _, err := LAGDelete(cfg, 9); err == nil {
		t.Error("unknown id")
	}
}

func TestBulkIgnoresIrrelevantFields(t *testing.T) {
	cfg := lagCfg()
	cfg.VLANs = append(cfg.VLANs, model.VLAN{ID: 30})
	for _, tc := range []struct {
		name         string
		clean, noisy model.BulkOp
	}{
		{"add ignores native", model.BulkOp{Kind: model.BulkAddTagged, Targets: pids(33), VLANs: []int{30}}, model.BulkOp{Kind: model.BulkAddTagged, Targets: pids(33), VLANs: []int{30}, Native: 99}},
		{"remove ignores native", model.BulkOp{Kind: model.BulkRemove, Targets: pids(33), VLANs: []int{20}}, model.BulkOp{Kind: model.BulkRemove, Targets: pids(33), VLANs: []int{20}, Native: 99}},
		{"set-native ignores vlans", model.BulkOp{Kind: model.BulkSetNative, Targets: pids(33), Native: 30}, model.BulkOp{Kind: model.BulkSetNative, Targets: pids(33), Native: 30, VLANs: []int{99, 5000}}},
	} {
		want, err := Bulk(cfg, tc.clean, dual)
		if err != nil || len(want) == 0 {
			t.Fatalf("%s: %v %q", tc.name, err, want)
		}
		if got, err := Bulk(cfg, tc.noisy, dual); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q %v, want %q", tc.name, got, err, want)
		}
	}
	if _, err := Bulk(cfg, model.BulkOp{Kind: model.BulkAddTagged, Targets: pids(33), VLANs: []int{77}}, dual); err == nil || !strings.Contains(err.Error(), "1/1/33: VLAN 77 is not configured") {
		t.Errorf("unknown vlan: %v", err)
	}
}
