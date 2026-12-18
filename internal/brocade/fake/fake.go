// Package fake is an offline stand-in for an ICX6450-48P, used when BROCADE_FAKE=true.
// The collector and CLI share one in-memory device, so configuration changes show up in
// subsequent reads.
package fake

import (
	"context"
	"math/rand"
	"slices"
	"sync"
	"time"

	"github.com/CS-5/brocadectl/internal/brocade/runcfg"
	"github.com/CS-5/brocadectl/internal/model"
)

const (
	chassisMAC = "cc:4e:24:a2:cc:40"
	sysDescr   = "Brocade Communications Systems, Inc. Stacking System ICX6450-48P, IronWare Version 08.0.30uT313 Compiled on Mar 13 2020 at 12:00:00 labeled as ICX64R08030u"
)

type vlan struct {
	name     string
	tagged   map[model.PortID]bool
	untagged map[model.PortID]bool
}

type iface struct {
	name     string
	disabled bool
	dualMode int
}

type lag struct {
	name     string
	dynamic  bool
	id       int
	ports    []model.PortID
	primary  model.PortID
	deployed bool
}

type portState struct {
	port    model.Port
	up      bool
	rateIn  uint64 // bytes per Collect
	rateOut uint64
}

type device struct {
	mu      sync.Mutex
	started time.Time
	rng     *rand.Rand
	ports   []*portState
	byID    map[model.PortID]*portState
	vlans   map[int]*vlan
	ifaces  map[model.PortID]*iface
	lags    map[int]*lag
	lldp    []model.LLDPNeighbor
	macs    []model.MACEntry
}

type Collector struct{ d *device }

type CLI struct{ d *device }

// New returns a collector and CLI backed by the same simulated switch.
func New() (*Collector, *CLI) {
	d := newDevice()
	return &Collector{d}, &CLI{d}
}

// ReadConfig parses the simulated running-config; it matches store.ConfigReader.
func (c *CLI) ReadConfig(ctx context.Context) (*model.SwitchConfig, error) {
	return runcfg.Fetch(ctx, c)
}

func pid(u, m, p int) model.PortID { return model.PortID{Unit: u, Module: m, Port: p} }

func newDevice() *device {
	d := &device{
		started: time.Now().Add(-41*24*time.Hour - 3*time.Hour),
		rng:     rand.New(rand.NewSource(1)),
		byID:    map[model.PortID]*portState{},
		vlans:   map[int]*vlan{},
		ifaces:  map[model.PortID]*iface{},
		lags:    map[int]*lag{},
	}
	add := func(id model.PortID, ifIndex int, name string, speed int) {
		ps := &portState{port: model.Port{ID: id, IfIndex: ifIndex, Name: name + id.String(), SpeedMbps: speed}}
		d.ports = append(d.ports, ps)
		d.byID[id] = ps
	}
	for p := 1; p <= 48; p++ {
		add(pid(1, 1, p), p, "GigabitEthernet", 1000)
	}
	for p := 1; p <= 4; p++ {
		add(pid(1, 2, p), 64+p, "10GigabitEthernet", 10000)
	}
	for id, rate := range map[model.PortID]uint64{
		pid(1, 1, 1): 6_000_000, pid(1, 1, 2): 40_000, pid(1, 1, 5): 300_000, pid(1, 1, 10): 2_500_000,
		pid(1, 1, 11): 700_000, pid(1, 1, 12): 90_000, pid(1, 1, 15): 20_000, pid(1, 1, 16): 15_000, pid(1, 1, 17): 8_000, pid(1, 1, 30): 120_000, pid(1, 1, 24): 4_000_000, pid(1, 2, 1): 9_000_000,
	} {
		ps := d.byID[id]
		ps.up, ps.rateIn, ps.rateOut = true, rate, rate/3+10_000
		ps.port.InOctets = rate * 90_000
		ps.port.OutOctets = ps.rateOut * 90_000
		ps.port.InUcast, ps.port.OutUcast = ps.port.InOctets/900, ps.port.OutOctets/900
	}
	d.byID[pid(1, 1, 5)].port.InErrors = 2

	set := func(id int, name string, tagged, untagged []model.PortID) {
		v := &vlan{name: name, tagged: map[model.PortID]bool{}, untagged: map[model.PortID]bool{}}
		for _, p := range tagged {
			v.tagged[p] = true
		}
		for _, p := range untagged {
			v.untagged[p] = true
		}
		d.vlans[id] = v
	}
	set(1, "DEFAULT-VLAN", nil, nil)
	set(10, "Lab", []model.PortID{pid(1, 1, 1), pid(1, 2, 1), pid(1, 1, 31), pid(1, 1, 32)}, []model.PortID{pid(1, 1, 10), pid(1, 1, 11), pid(1, 1, 12)})
	set(50, "IoT", []model.PortID{pid(1, 1, 1), pid(1, 1, 24), pid(1, 2, 1), pid(1, 1, 31), pid(1, 1, 32)}, []model.PortID{pid(1, 1, 15), pid(1, 1, 16), pid(1, 1, 17)})
	set(99, "Mgmt", []model.PortID{pid(1, 1, 1)}, []model.PortID{pid(1, 1, 2)})
	for id, name := range map[model.PortID]string{
		pid(1, 1, 1): "Uplink to UCG", pid(1, 1, 2): "Mgmt jump", pid(1, 1, 5): "Office desk", pid(1, 1, 10): "Lab server",
		pid(1, 1, 15): "Hue Bridge", pid(1, 1, 24): "SW-Cameras", pid(1, 2, 1): "SW-Lab",
	} {
		d.ifaces[id] = &iface{name: name}
	}
	d.ifaces[pid(1, 1, 48)] = &iface{name: "Spare", disabled: true}
	d.ifaces[pid(1, 1, 31)] = &iface{name: "Proxmox", dualMode: 10}
	d.ifaces[pid(1, 1, 32)] = &iface{name: "Proxmox", dualMode: 10}
	d.lags[1] = &lag{name: "Proxmox", dynamic: true, id: 1, ports: []model.PortID{pid(1, 1, 31), pid(1, 1, 32)}, primary: pid(1, 1, 31), deployed: true}

	d.lldp = []model.LLDPNeighbor{
		{LocalPort: pid(1, 1, 1), ChassisID: "74:ac:b9:00:00:01", PortID: "74:ac:b9:00:00:11", PortDescr: "Port 5", SysName: "UCG-Max", MgmtIP: "192.168.1.1"},
		{LocalPort: pid(1, 1, 24), ChassisID: "74:ac:b9:00:00:03", PortID: "74:ac:b9:00:00:33", PortDescr: "Port 1", SysName: "SW-Cameras", MgmtIP: "192.168.1.23"},
		{LocalPort: pid(1, 2, 1), ChassisID: "74:ac:b9:00:00:02", PortID: "74:ac:b9:00:00:22", PortDescr: "Port 9", SysName: "SW-Lab", MgmtIP: "192.168.1.22"},
	}
	mac := func(vlan int, port model.PortID, mac string) {
		d.macs = append(d.macs, model.MACEntry{MAC: mac, VLAN: vlan, Port: port})
	}
	mac(1, pid(1, 1, 1), "74:ac:b9:00:00:01")
	mac(1, pid(1, 1, 5), "f0:2f:74:1a:2b:3c")
	mac(1, pid(1, 1, 5), "3c:22:fb:90:11:0a")
	mac(1, pid(1, 1, 30), "a4:83:e7:55:66:77")
	mac(10, pid(1, 1, 10), "d8:bb:c1:00:10:01")
	mac(10, pid(1, 1, 11), "d8:bb:c1:00:10:02")
	mac(10, pid(1, 1, 12), "b8:27:eb:12:34:56")
	mac(10, pid(1, 2, 1), "74:ac:b9:00:00:22")
	mac(10, pid(1, 2, 1), "02:42:ac:11:00:02")
	mac(10, pid(1, 2, 1), "dc:a6:32:ab:cd:ef")
	mac(50, pid(1, 1, 15), "00:17:88:aa:bb:01")
	mac(50, pid(1, 1, 16), "18:b4:30:00:00:07")
	mac(50, pid(1, 1, 17), "ec:fa:bc:11:22:33")
	mac(50, pid(1, 1, 24), "74:ac:b9:00:00:33")
	mac(50, pid(1, 1, 24), "e4:38:83:00:aa:01")
	mac(50, pid(1, 1, 24), "e4:38:83:00:aa:02")
	mac(50, pid(1, 1, 24), "e4:38:83:00:aa:03")
	mac(50, pid(1, 2, 1), "5c:aa:fd:00:de:ad")
	mac(99, pid(1, 1, 2), "00:e0:4c:68:01:02")
	mac(99, pid(1, 1, 1), "74:ac:b9:00:00:01")
	return d
}

// Collect advances the traffic counters and returns a copy of the current state.
func (c *Collector) Collect(ctx context.Context) (*model.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d := c.d
	d.mu.Lock()
	defer d.mu.Unlock()

	snap := &model.Snapshot{
		CollectedAt: time.Now(),
		System: model.System{
			Name: "ICX6450-48P", Descr: sysDescr, Version: "08.0.30u", Location: "Rack 1",
			Uptime: time.Since(d.started).Truncate(10 * time.Millisecond), ChassisMAC: chassisMAC,
		},
		LLDP: append([]model.LLDPNeighbor(nil), d.lldp...),
		MACs: append([]model.MACEntry(nil), d.macs...),
	}
	for _, ps := range d.ports {
		cfg := d.ifaces[ps.port.ID]
		if ps.up {
			in := ps.rateIn/2 + uint64(d.rng.Int63n(int64(ps.rateIn)+1))
			out := ps.rateOut/2 + uint64(d.rng.Int63n(int64(ps.rateOut)+1))
			ps.port.InOctets += in
			ps.port.OutOctets += out
			ps.port.InUcast += in / 900
			ps.port.OutUcast += out / 900
			ps.port.InMcast += in / 30_000
			ps.port.OutMcast += out / 30_000
			ps.port.InBcast += in / 90_000
			ps.port.OutBcast += out / 90_000
		}
		p := ps.port
		p.AdminUp = cfg == nil || !cfg.disabled
		p.OperUp = ps.up && p.AdminUp
		if cfg != nil {
			p.Description = cfg.name
		}
		snap.Ports = append(snap.Ports, p)
	}
	var live []model.MACEntry
	up := map[model.PortID]bool{}
	for _, p := range snap.Ports {
		up[p.ID] = p.OperUp
	}
	for _, m := range snap.MACs {
		if up[m.Port] {
			live = append(live, m)
		}
	}
	snap.MACs = live
	slices.SortFunc(snap.Ports, func(a, b model.Port) int { return a.ID.Compare(b.ID) })
	return snap, nil
}
