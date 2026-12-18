package fake

import (
	"reflect"
	"strings"
	"testing"

	"github.com/CS-5/brocadectl/internal/brocade/plan"
	"github.com/CS-5/brocadectl/internal/model"
)

var dualOpts = plan.Options{DefaultVLAN: 1, DualMode: true}

func mustApply(t *testing.T, cli *CLI, cmds []string, err error) *model.SwitchConfig {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) == 0 {
		t.Fatal("no commands")
	}
	if out, _ := cli.Configure(ctx, cmds...); out != "" {
		t.Fatalf("configure %q:\n%s", cmds, out)
	}
	cfg, err := cli.ReadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestFixtureLAG(t *testing.T) {
	_, cli := New()
	cfg, _ := cli.ReadConfig(ctx)
	want := []model.LAG{{Name: "Proxmox", ID: 1, Dynamic: true, Ports: []model.PortID{pid(1, 1, 31), pid(1, 1, 32)}, Primary: pid(1, 1, 31), Deployed: true}}
	if !reflect.DeepEqual(cfg.LAGs, want) {
		t.Fatalf("%+v", cfg.LAGs)
	}
	for _, p := range want[0].Ports {
		if n, tg := cfg.PortMembership(p, 1); n != 10 || !reflect.DeepEqual(tg, []int{50}) {
			t.Errorf("%s: %d %v", p, n, tg)
		}
	}
	if !strings.Contains(cfg.Raw, "lag \"Proxmox\" dynamic id 1\n ports ethe 1/1/31 to 1/1/32\n primary-port 1/1/31\n deploy\n") {
		t.Errorf("raw:\n%s", cfg.Raw)
	}
}

func TestLAGInterpreterErrors(t *testing.T) {
	cases := []struct {
		want string
		cmds []string
	}{
		{"port 1/1/32 is a secondary port of LAG Proxmox", []string{"vlan 10", "tagged ethe 1/1/32", "exit"}},
		{"port 1/1/32 is a secondary port of LAG Proxmox", []string{"interface ethernet 1/1/32", "port-name x"}},
		{"port 1/1/32 is a secondary port of LAG Proxmox", []string{"interface ethernet 1/1/32", "disable"}},
		{"already exists as dynamic id 1", []string{`lag "Proxmox" static id 1`}},
		{"LAG id 1 is already used by Proxmox", []string{`lag "Other" dynamic id 1`}},
		{"port 1/1/31 is already in LAG Proxmox", []string{`lag "Other" dynamic id 2`, "ports ethernet 1/1/31"}},
		{"port 1/1/40 is not a member of LAG Other", []string{`lag "Other" dynamic id 2`, "primary-port 1/1/40"}},
		{"LAG Other has no primary port", []string{`lag "Other" dynamic id 2`, "ports ethernet 1/1/40", "deploy"}},
		{"port 1/1/33 VLAN membership differs from primary port 1/1/31", []string{`lag "Proxmox" dynamic id 1`, "ports ethernet 1/1/33"}},
		{"cannot remove the primary port", []string{`lag "Proxmox" dynamic id 1`, "no ports ethernet 1/1/31"}},
		{"cannot change the primary port", []string{`lag "Proxmox" dynamic id 1`, "primary-port 1/1/32"}},
		{"already deployed", []string{`lag "Proxmox" dynamic id 1`, "deploy"}},
		{"is deployed; undeploy it first", []string{`no lag "Proxmox" dynamic id 1`}},
		{"LAG Nope does not exist", []string{`no lag "Nope" dynamic id 9`}},
	}
	for _, tc := range cases {
		_, cli := New()
		out, err := cli.Configure(ctx, tc.cmds...)
		if err == nil || !strings.Contains(out, tc.want) {
			t.Errorf("%q: err=%v, want %q in\n%s", tc.cmds, err, tc.want, out)
		}
	}
}

func TestLAGPropagation(t *testing.T) {
	col, cli := New()
	cfg := mustApply(t, cli, []string{"vlan 99", "tagged ethernet 1/1/31", "exit", "interface ethernet 1/1/31", "port-name Pve", "disable", "exit"}, nil)
	for _, p := range []model.PortID{pid(1, 1, 31), pid(1, 1, 32)} {
		if _, tg := cfg.PortMembership(p, 1); !reflect.DeepEqual(tg, []int{50, 99}) {
			t.Errorf("%s tagged %v", p, tg)
		}
		if ic := cfg.Interfaces[p]; ic.Name != "Pve" || !ic.Disabled {
			t.Errorf("%s %+v", p, ic)
		}
	}
	snap, _ := col.Collect(ctx)
	for _, p := range snap.Ports {
		if (p.ID == pid(1, 1, 31) || p.ID == pid(1, 1, 32)) && p.AdminUp {
			t.Errorf("%s should be admin down", p.ID)
		}
	}
}

func TestLAGLifecycle(t *testing.T) {
	_, cli := New()
	opts := dualOpts

	// 1/1/40 starts as a plain access port and must be aligned to the primary's untagged VLAN 10.
	want := model.LAGIntent{Name: "Lab", Ports: []model.PortID{pid(1, 1, 40), pid(1, 1, 11), pid(1, 1, 10)}, Primary: pid(1, 1, 10)}
	cfg, _ := cli.ReadConfig(ctx)
	cmds, err := plan.LAGCreate(cfg, want, opts)
	cfg = mustApply(t, cli, cmds, err)
	if len(cfg.LAGs) != 2 || cfg.LAGs[1].ID != 2 || cfg.LAGs[1].Dynamic || !cfg.LAGs[1].Deployed || len(cfg.LAGs[1].Ports) != 3 {
		t.Fatalf("%+v", cfg.LAGs)
	}
	if n, tg := cfg.PortMembership(pid(1, 1, 40), 1); n != 10 || len(tg) != 0 {
		t.Errorf("1/1/40 not aligned: %d %v", n, tg)
	}
	if _, err := plan.LAGCreate(cfg, want, opts); err == nil {
		t.Error("recreate should fail")
	}
	if cmds, err := plan.LAGUpdate(cfg, model.LAGIntent{ID: 2, Ports: want.Ports}, opts); err != nil || cmds != nil {
		t.Errorf("update not idempotent: %q %v", cmds, err)
	}

	// Bulk on the primary reaches every member; a secondary member is refused.
	bulk := model.BulkOp{Kind: model.BulkAddTagged, Targets: []model.PortID{pid(1, 1, 10), pid(1, 1, 16), pid(1, 1, 17)}, VLANs: []int{50, 99}}
	cmds, err = plan.Bulk(cfg, bulk, opts)
	cfg = mustApply(t, cli, cmds, err)
	for _, p := range []model.PortID{pid(1, 1, 10), pid(1, 1, 11), pid(1, 1, 40)} {
		if n, tg := cfg.PortMembership(p, 1); n != 10 || !reflect.DeepEqual(tg, []int{50, 99}) {
			t.Errorf("%s: %d %v", p, n, tg)
		}
	}
	if n, tg := cfg.PortMembership(pid(1, 1, 16), 1); n != 50 || !reflect.DeepEqual(tg, []int{99}) {
		t.Errorf("1/1/16: %d %v", n, tg)
	}
	if cmds, err := plan.Bulk(cfg, bulk, opts); err != nil || cmds != nil {
		t.Errorf("bulk not idempotent: %q %v", cmds, err)
	}
	bad := bulk
	bad.Targets = []model.PortID{pid(1, 1, 11)}
	if _, err := plan.Bulk(cfg, bad, opts); err == nil || !strings.Contains(err.Error(), "primary port 1/1/10") {
		t.Errorf("secondary accepted: %v", err)
	}

	for _, op := range []model.BulkOp{
		{Kind: model.BulkSetNative, Targets: []model.PortID{pid(1, 1, 10)}, Native: 99},
		{Kind: model.BulkRemove, Targets: []model.PortID{pid(1, 1, 10)}, VLANs: []int{99, 50}},
		{Kind: model.BulkReplace, Targets: []model.PortID{pid(1, 1, 10)}, Native: 50, VLANs: []int{10}},
	} {
		cmds, err := plan.Bulk(cfg, op, opts)
		cfg = mustApply(t, cli, cmds, err)
		if cmds, err := plan.Bulk(cfg, op, opts); err != nil || cmds != nil {
			t.Errorf("%s not idempotent: %q %v", op.Kind, cmds, err)
		}
		a, at := cfg.PortMembership(pid(1, 1, 10), 1)
		for _, p := range []model.PortID{pid(1, 1, 11), pid(1, 1, 40)} {
			if n, tg := cfg.PortMembership(p, 1); n != a || !reflect.DeepEqual(tg, at) {
				t.Errorf("%s after %s: %d %v, primary %d %v", p, op.Kind, n, tg, a, at)
			}
		}
	}

	// Extend the Proxmox LAG with a plain port, then shrink the new LAG.
	cmds, err = plan.LAGUpdate(cfg, model.LAGIntent{ID: 1, Dynamic: true, Ports: []model.PortID{pid(1, 1, 31), pid(1, 1, 32), pid(1, 1, 33)}}, opts)
	cfg = mustApply(t, cli, cmds, err)
	if n, tg := cfg.PortMembership(pid(1, 1, 33), 1); n != 10 || !reflect.DeepEqual(tg, []int{50}) {
		t.Errorf("1/1/33: %d %v", n, tg)
	}
	if cmds, err := plan.LAGUpdate(cfg, model.LAGIntent{ID: 1, Dynamic: true, Ports: cfg.LAGs[0].Ports}, opts); err != nil || cmds != nil {
		t.Errorf("update not idempotent: %q %v", cmds, err)
	}
	cmds, err = plan.LAGUpdate(cfg, model.LAGIntent{ID: 2, Ports: []model.PortID{pid(1, 1, 10), pid(1, 1, 11)}}, opts)
	cfg = mustApply(t, cli, cmds, err)
	if l := cfg.LAGOf(pid(1, 1, 40)); l != nil {
		t.Errorf("1/1/40 still in %v", l)
	}
	if err := plan.CheckPortTarget(cfg, pid(1, 1, 40)); err != nil {
		t.Error(err)
	}

	for _, id := range []int{2, 1} {
		cmds, err := plan.LAGDelete(cfg, id)
		cfg = mustApply(t, cli, cmds, err)
	}
	if len(cfg.LAGs) != 0 || strings.Contains(cfg.Raw, "lag ") {
		t.Errorf("lags remain: %+v\n%s", cfg.LAGs, cfg.Raw)
	}
	if cmds, err := plan.LAGDelete(cfg, 1); err == nil {
		t.Errorf("delete twice: %q", cmds)
	}
}
