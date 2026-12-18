package runcfg

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/CS-5/brocadectl/internal/model"
)

const fixture = `Current configuration:
!
ver 08.0.30uT313
!
stack unit 1
  module 1 icx6450-48p-poe-port-management-module
  module 2 icx6450-sfp-plus-4port-40g-module
!
vlan 1 name DEFAULT-VLAN by port
!
vlan 10 name Lab by port
 tagged ethe 1/2/1 ethe 1/1/24
 untagged ethe 1/1/2 to 1/1/4 ethernet 1/1/9
 spanning-tree
!
vlan 50 name IoT by port
 tagged ethe 1/1/1 to 1/1/3 ethe 1/2/1 lag 1
 untagged ethe 1/1/10
!
vlan 99 by port
 untagged lag 2
!
aaa authentication web-server default local
!
interface ethernet 1/1/5
 port-name Office AP upstairs
 dual-mode 50
!
interface ethernet 1/1/6
 disable
 dual-mode
!
interface ethernet 1/2/1
 port-name Uplink to SW-Lab
!
interface ve 10
 ip address 10.0.10.1 255.255.255.0
 disable
!
end
`

func TestParse(t *testing.T) {
	cfg, err := Parse(fixture)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]int, 0, len(cfg.VLANs))
	for _, v := range cfg.VLANs {
		ids = append(ids, v.ID)
	}
	if !reflect.DeepEqual(ids, []int{1, 10, 50, 99}) {
		t.Fatalf("vlans %v", ids)
	}
	v10 := cfg.VLANs[1]
	if v10.Name != "Lab" {
		t.Errorf("name %q", v10.Name)
	}
	wantU := []model.PortID{pid(1, 1, 2), pid(1, 1, 3), pid(1, 1, 4), pid(1, 1, 9)}
	if !reflect.DeepEqual(v10.Untagged, wantU) {
		t.Errorf("untagged %v", v10.Untagged)
	}
	wantT := []model.PortID{pid(1, 1, 24), pid(1, 2, 1)}
	if !reflect.DeepEqual(v10.Tagged, wantT) {
		t.Errorf("tagged %v", v10.Tagged)
	}
	v50 := cfg.VLANs[2]
	if len(v50.Tagged) != 4 || v50.Tagged[2] != pid(1, 1, 3) || v50.Tagged[3] != pid(1, 2, 1) {
		t.Errorf("v50 tagged %v", v50.Tagged)
	}
	if v99 := cfg.VLANs[3]; v99.Name != "" || len(v99.Untagged) != 0 {
		t.Errorf("v99 %+v", v99)
	}
	if ic := cfg.Interfaces[pid(1, 1, 5)]; ic.Name != "Office AP upstairs" || ic.DualMode != 50 {
		t.Errorf("1/1/5 %+v", ic)
	}
	if ic := cfg.Interfaces[pid(1, 1, 6)]; !ic.Disabled || ic.DualMode != model.DualModeDefault {
		t.Errorf("1/1/6 %+v", ic)
	}
	if len(cfg.Interfaces) != 3 {
		t.Errorf("interfaces %v", cfg.Interfaces)
	}
	if n, tg := cfg.PortMembership(pid(1, 1, 5), 1); n != 50 || len(tg) != 0 {
		t.Errorf("membership %d %v", n, tg)
	}
	if n, _ := cfg.PortMembership(pid(1, 1, 30), 1); n != 1 {
		t.Errorf("default native %d", n)
	}
}

func TestParseEmpty(t *testing.T) {
	if _, err := Parse("  \n"); err == nil {
		t.Fatal("want error")
	}
}

type stubCLI struct{ out string }

func (s stubCLI) Exec(context.Context, ...string) (string, error)      { return s.out, nil }
func (s stubCLI) Configure(context.Context, ...string) (string, error) { return "", nil }

func TestFetch(t *testing.T) {
	cfg, err := Fetch(t.Context(), stubCLI{fixture})
	if err != nil || len(cfg.VLANs) != 4 || cfg.Raw != fixture {
		t.Fatalf("%v %v", cfg, err)
	}
}

func pid(u, m, p int) model.PortID { return model.PortID{Unit: u, Module: m, Port: p} }

func TestParseLAGs(t *testing.T) {
	raw := `vlan 10 by port
 tagged ethe 1/1/31 to 1/1/32
!
lag "Storage Pool" static id 7
 ports ethernet 1/1/40 ethernet 1/1/41
 primary-port 1/1/40
 lacp-timeout short
 port-name ignored
 deploy
!
lag Proxmox dynamic id 1
 ports ethe 1/1/31 to 1/1/32
 primary-port 1/1/31
 mystery-command
!
lag broken dynamic
 ports ethe 1/1/50
!
interface ethernet 1/1/31
 port-name Proxmox
!
end
`
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.LAG{
		{Name: "Proxmox", ID: 1, Dynamic: true, Ports: []model.PortID{pid(1, 1, 31), pid(1, 1, 32)}, Primary: pid(1, 1, 31)},
		{Name: "Storage Pool", ID: 7, Ports: []model.PortID{pid(1, 1, 40), pid(1, 1, 41)}, Primary: pid(1, 1, 40), Deployed: true},
	}
	if !reflect.DeepEqual(cfg.LAGs, want) {
		t.Errorf("got  %+v\nwant %+v", cfg.LAGs, want)
	}
	if l := cfg.LAGOf(pid(1, 1, 41)); l == nil || l.ID != 7 || cfg.LAGOf(pid(1, 1, 50)) != nil {
		t.Errorf("LAGOf: %v", l)
	}
	if ic := cfg.Interfaces[pid(1, 1, 31)]; ic.Name != "Proxmox" {
		t.Errorf("interface after lag block: %+v", ic)
	}
}

func TestParseLAGHeader(t *testing.T) {
	for line, want := range map[string]string{
		`lag "a b" dynamic id 3`: "a b/true/3", `lag x static id 256`: "x/false/256", `lag "" dynamic id 1`: "/true/1",
		`lag x id 3`: "", `lag x dynamic id z`: "", `vlan 10`: "",
	} {
		name, dyn, id, ok := ParseLAGHeader(line)
		got := ""
		if ok {
			got = fmt.Sprintf("%s/%v/%d", name, dyn, id)
		}
		if got != want {
			t.Errorf("%q: got %q want %q", line, got, want)
		}
	}
}
