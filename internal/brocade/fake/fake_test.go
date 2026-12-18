package fake

import (
	"context"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/CS-5/brocadectl/internal/brocade/plan"
	"github.com/CS-5/brocadectl/internal/model"
)

var ctx = context.Background()

func TestCollect(t *testing.T) {
	col, _ := New()
	s1, err := col.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(s1.Ports) != 52 || s1.System.ChassisMAC != "cc:4e:24:a2:cc:40" || s1.System.Version != "08.0.30u" || len(s1.LLDP) != 3 || len(s1.MACs) < 18 {
		t.Fatalf("ports=%d sys=%+v lldp=%d macs=%d", len(s1.Ports), s1.System, len(s1.LLDP), len(s1.MACs))
	}
	if s1.Ports[0].ID != pid(1, 1, 1) || s1.Ports[51].ID != pid(1, 2, 4) || s1.Ports[48].SpeedMbps != 10000 {
		t.Errorf("port order/speed: %v %v", s1.Ports[0].ID, s1.Ports[51].ID)
	}
	s2, _ := col.Collect(ctx)
	if s2.Ports[0].InOctets <= s1.Ports[0].InOctets || s2.Ports[3].InOctets != s1.Ports[3].InOctets {
		t.Error("counters should grow on up ports only")
	}
	if !s1.Ports[0].OperUp || s1.Ports[3].OperUp || s1.Ports[47].AdminUp {
		t.Error("link/admin state")
	}
}

func TestReadConfig(t *testing.T) {
	_, cli := New()
	cfg, err := cli.ReadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.VLANs) != 4 || cfg.VLANs[1].Name != "Lab" {
		t.Fatalf("%+v", cfg.VLANs)
	}
	if n, tg := cfg.PortMembership(pid(1, 1, 10), 1); n != 10 || len(tg) != 0 {
		t.Errorf("1/1/10: %d %v", n, tg)
	}
	if n, tg := cfg.PortMembership(pid(1, 1, 1), 1); n != 0 || !reflect.DeepEqual(tg, []int{10, 50, 99}) {
		t.Errorf("1/1/1: %d %v", n, tg)
	}
	if n, _ := cfg.PortMembership(pid(1, 1, 30), 1); n != 1 {
		t.Errorf("1/1/30: %d", n)
	}
	if !cfg.Interfaces[pid(1, 1, 48)].Disabled || cfg.Interfaces[pid(1, 1, 24)].Name != "SW-Cameras" {
		t.Errorf("%+v", cfg.Interfaces)
	}
	if !strings.Contains(cfg.Raw, " untagged ethe 1/1/10 to 1/1/12") {
		t.Errorf("range rendering:\n%s", cfg.Raw)
	}
}

func apply(t *testing.T, cli *CLI, want model.PortIntent, opts plan.Options) {
	t.Helper()
	cfg, err := cli.ReadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cmds, err := plan.Port(cfg, want, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) == 0 {
		t.Fatalf("expected commands for %+v", want)
	}
	if out, err := cli.Configure(ctx, cmds...); err != nil || out != "" {
		t.Fatalf("configure %q: out=%q err=%v", cmds, out, err)
	}
	cfg, _ = cli.ReadConfig(ctx)
	if again, err := plan.Port(cfg, want, opts); err != nil || len(again) != 0 {
		t.Fatalf("not idempotent after %q: %q", cmds, again)
	}
}

func TestPlanRoundTrip(t *testing.T) {
	col, cli := New()
	p := pid(1, 1, 10)
	std := plan.Options{DefaultVLAN: 1}
	dual := plan.Options{DefaultVLAN: 1, DualMode: true}

	steps := []struct {
		want model.PortIntent
		opts plan.Options
	}{
		{model.PortIntent{Port: p, Enabled: true, Description: "Lab server", Native: 50, Tagged: []int{10, 99}}, std},
		{model.PortIntent{Port: p, Enabled: true, Description: "Lab server", Native: 10, Tagged: []int{50}}, dual},
		{model.PortIntent{Port: p, Enabled: true, Description: "Lab server", Native: 50, Tagged: []int{10}}, dual},
		{model.PortIntent{Port: p, Enabled: true, Description: "Lab server", Native: 50}, dual},
		{model.PortIntent{Port: p, Enabled: false, Description: "", Native: 1}, std},
		{model.PortIntent{Port: p, Enabled: true, Native: 0, Tagged: []int{10, 50}}, std},
		{model.PortIntent{Port: p, Enabled: true, Native: 10}, std},
	}
	for i, st := range steps {
		apply(t, cli, st.want, st.opts)
		cfg, _ := cli.ReadConfig(ctx)
		n, tg := cfg.PortMembership(p, 1)
		wantNative := st.want.Native
		if wantNative == 0 && len(st.want.Tagged) == 0 {
			wantNative = 1
		}
		if n != wantNative || (len(tg) != len(st.want.Tagged)) {
			t.Errorf("step %d: membership %d %v, want %+v", i, n, tg, st.want)
		}
	}

	apply(t, cli, model.PortIntent{Port: p, Native: 10}, std)
	snap, _ := col.Collect(ctx)
	for _, sp := range snap.Ports {
		if sp.ID == p && sp.AdminUp {
			t.Error("disable not reflected in Collect")
		}
	}
}

func TestInterpreterErrors(t *testing.T) {
	cases := []struct {
		cmds []string
		want string
	}{
		{[]string{"frobnicate"}, "Invalid input -> frobnicate"},
		{[]string{"vlan 10", "untagged ethe 1/1/1", "exit"}, "already a tagged member"},
		{[]string{"vlan 10", "no tagged ethe 1/1/30", "exit"}, "not a tagged member"},
		{[]string{"interface ethernet 9/9/9"}, "Invalid input -> interface ethernet 9/9/9"},
		{[]string{"no vlan 1"}, "default VLAN"},
	}
	for _, tc := range cases {
		_, cli := New()
		out, err := cli.Configure(ctx, tc.cmds...)
		if err == nil || !strings.Contains(out, tc.want) {
			t.Errorf("%q: err=%v out=%q, want %q", tc.cmds, err, out, tc.want)
		}
	}

	_, cli := New()
	out, err := cli.Configure(ctx, "frobnicate", "vlan 77", "exit")
	if err == nil || !strings.Contains(err.Error(), `switch rejected "frobnicate"`) {
		t.Errorf("err = %v", err)
	}
	if strings.Contains(out, "77") {
		t.Errorf("continued past the error: %q", out)
	}
	if run, _ := cli.Exec(ctx, "show running-config"); strings.Contains(run, "vlan 77") {
		t.Error("command after the error was applied")
	}

	out, err = cli.Exec(ctx, "show clock", "write memory")
	if err == nil || out != "Invalid input -> show clock" {
		t.Errorf("%q %v", out, err)
	}
	if out, err = cli.Exec(ctx, "write memory"); err != nil || out != "Write startup-config done." {
		t.Errorf("%q %v", out, err)
	}
	if out, _ = cli.Exec(ctx, "show version"); !strings.Contains(out, "08.0.30u") {
		t.Errorf("%q", out)
	}
}

func TestBareDualModeRoundTrip(t *testing.T) {
	_, cli := New()
	if out, err := cli.Configure(ctx, "interface ethernet 1/1/5", "dual-mode", "exit"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	run, _ := cli.Exec(ctx, "show running-config")
	if !strings.Contains(run, "\n dual-mode\n") {
		t.Errorf("bare dual-mode not rendered:\n%s", run)
	}
	cfg, _ := cli.ReadConfig(ctx)
	if got := cfg.Interfaces[model.PortID{Unit: 1, Module: 1, Port: 5}].DualMode; got != model.DualModeDefault {
		t.Errorf("DualMode = %d", got)
	}
}

func TestVLANLifecycle(t *testing.T) {
	_, cli := New()
	opts := plan.Options{DefaultVLAN: 1}
	steps := []func(*model.SwitchConfig) ([]string, error){
		func(c *model.SwitchConfig) ([]string, error) { return plan.VLANCreate(c, 60, "Guest", opts) },
		func(c *model.SwitchConfig) ([]string, error) { return plan.VLANRename(c, 60, "Visitors", opts) },
		func(c *model.SwitchConfig) ([]string, error) { return plan.VLANCreate(c, 61, "", opts) },
	}
	for _, step := range steps {
		cfg, _ := cli.ReadConfig(ctx)
		cmds, err := step(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if out, _ := cli.Configure(ctx, cmds...); out != "" {
			t.Fatalf("%q: %s", cmds, out)
		}
	}
	cfg, _ := cli.ReadConfig(ctx)
	if len(cfg.VLANs) != 6 || cfg.VLANs[3].Name != "Visitors" || cfg.VLANs[4].Name != "" {
		t.Fatalf("%+v", cfg.VLANs)
	}
	del, err := plan.VLANDelete(cfg, 60, opts)
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := cli.Configure(ctx, del...); out != "" {
		t.Fatal(out)
	}
	if cfg, _ = cli.ReadConfig(ctx); len(cfg.VLANs) != 5 {
		t.Fatalf("%+v", cfg.VLANs)
	}
}

func TestConcurrent(t *testing.T) {
	col, cli := New()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); col.Collect(ctx) }()
		go func() { defer wg.Done(); cli.Configure(ctx, "interface ethernet 1/1/3", "port-name x") }()
	}
	wg.Wait()
}

// Editing a port without changing anything must never emit commands, whatever its shape
// (access, trunk with no native VLAN, dual-mode hybrid, disabled).
func TestDisplayedStateIsNoOp(t *testing.T) {
	col, cli := New()
	ctx := context.Background()
	snap, err := col.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := cli.ReadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.DualModeRequired(snap.System.Version) {
		t.Fatalf("ICX6450 firmware %q must require dual-mode", snap.System.Version)
	}
	for _, dual := range []bool{true, false} {
		for _, p := range snap.Ports {
			if plan.CheckPortTarget(cfg, p.ID) != nil {
				continue
			}
			ic := cfg.Interfaces[p.ID]
			if !dual && ic.DualMode != 0 {
				continue
			}
			native, tagged := cfg.PortMembership(p.ID, 1)
			want := model.PortIntent{Port: p.ID, Enabled: !ic.Disabled, Description: ic.Name, Native: native, Tagged: tagged}
			if err := plan.Validate(want); err != nil {
				t.Fatalf("%s: displayed state does not validate: %v", p.ID, err)
			}
			if cmds, err := plan.Port(cfg, want, plan.Options{DefaultVLAN: 1, DualMode: dual}); err != nil || len(cmds) != 0 {
				t.Errorf("dual=%v %s (native %d tagged %v): unchanged edit emitted %q (err %v)", dual, p.ID, native, tagged, cmds, err)
			}
		}
	}
}

func TestTrunkHasNoNative(t *testing.T) {
	_, cli := New()
	cfg, _ := cli.ReadConfig(context.Background())
	if n, tg := cfg.PortMembership(model.PortID{Unit: 1, Module: 1, Port: 1}, 1); n != 0 || len(tg) != 3 {
		t.Fatalf("uplink trunk: native %d tagged %v", n, tg)
	}
	if n, tg := cfg.PortMembership(model.PortID{Unit: 1, Module: 1, Port: 31}, 1); n != 10 || len(tg) != 1 || tg[0] != 50 {
		t.Fatalf("dual-mode hybrid: native %d tagged %v", n, tg)
	}
}
