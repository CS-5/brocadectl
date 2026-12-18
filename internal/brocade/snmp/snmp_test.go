package snmp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"

	"github.com/CS-5/brocadectl/internal/config"
	"github.com/CS-5/brocadectl/internal/model"
)

func pdu(oid string, v any) gosnmp.SnmpPDU { return gosnmp.SnmpPDU{Name: oid, Value: v} }

func TestParseVersion(t *testing.T) {
	for in, want := range map[string]string{
		"Brocade Communications Systems, Inc. Stacking System ICX6450-48P, IronWare Version 08.0.30uT313 Compiled on Jan 1 2020 labeled as ICX64R08030u": "08.0.30u",
		"Brocade Communications Systems, Inc. ICX6450-24, IronWare Version 08.0.20aT313 Compiled on":                                                     "08.0.20a",
		"Foundry Networks, Inc. FESX424, IronWare Version 07.4.00T7f1":                                                                                   "07.4.00",
		"ICX6450-48 SW: Version 08.0.30pT311 Copyright (c) Ruckus":                                                                                       "08.0.30p",
		"Stacking System ICX6450-48P 08.0.30uT313 compiled":                                                                                              "08.0.30u",
		"something else": "",
	} {
		if got := ParseVersion(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestParseSystem(t *testing.T) {
	mk := func(sub int, id []byte) model.System {
		return ParseSystem([]gosnmp.SnmpPDU{
			pdu(oidSysName, []byte("ICX6450")), pdu(oidSysDescr, []byte("X, IronWare Version 08.0.30uT313 Compiled")),
			pdu(oidSysLocation, []byte("rack")), pdu(oidSysUpTime, uint32(360000)),
			pdu(oidLocChassID, id), pdu(oidLocChassSub, sub),
		})
	}
	s := mk(4, []byte{0xCC, 0x4E, 0x24, 0xA2, 0xCC, 0x40})
	if s.Name != "ICX6450" || s.Version != "08.0.30u" || s.Location != "rack" || s.Uptime.Hours() != 1 || s.ChassisMAC != "cc:4e:24:a2:cc:40" {
		t.Errorf("%+v", s)
	}
	if s := mk(7, []byte("CC-4E-24-A2-CC-40")); s.ChassisMAC != "cc:4e:24:a2:cc:40" {
		t.Errorf("text mac: %q", s.ChassisMAC)
	}
	if s := mk(7, []byte("switch-1")); s.ChassisMAC != "" {
		t.Errorf("non-mac: %q", s.ChassisMAC)
	}
}

type tbl struct {
	base string
	pdus []gosnmp.SnmpPDU
}

func (t *tbl) add(col int, idx string, v any) {
	t.pdus = append(t.pdus, pdu(fmt.Sprintf("%s.%d.%s", t.base, col, idx), v))
}

func ifPDUs() (ift, ifx []gosnmp.SnmpPDU) {
	a, b := &tbl{base: oidIfTable}, &tbl{base: oidIfXTable}
	port := func(idx string, descr, name, alias string, typ int, admin, oper int) {
		a.add(ifDescr, idx, []byte(descr))
		a.add(ifType, idx, typ)
		a.add(ifAdmin, idx, admin)
		a.add(ifOper, idx, oper)
		a.add(ifInErr, idx, uint(3))
		a.add(ifOutDisc, idx, uint(4))
		b.add(xName, idx, []byte(name))
		b.add(xAlias, idx, []byte(alias))
		b.add(xHighSpeed, idx, uint(1000))
		b.add(xHCInOct, idx, uint64(1)<<40)
		b.add(xHCOutOct, idx, uint64(2000))
		b.add(xHCInMc, idx, uint64(7))
	}
	port("2", "GigabitEthernet1/1/2", "1/1/2", "", 6, 1, 2)
	port("1", "GigabitEthernet1/1/1", "1/1/1", "Uplink", 6, 1, 1)
	port("65", "10GigabitEthernet1/2/1", "ethernet1/2/1", "", 6, 2, 2)
	port("129", "Management", "mgmt1", "", 6, 1, 1)
	port("130", "Ve 10", "ve10", "", 135, 1, 1)
	port("131", "LAG lag1", "lg1", "", 161, 1, 1)
	return a.pdus, b.pdus
}

func TestParsePorts(t *testing.T) {
	ports := ParsePorts(ifPDUs())
	if len(ports) != 3 {
		t.Fatalf("%+v", ports)
	}
	want := []model.PortID{pid(1, 1, 1), pid(1, 1, 2), pid(1, 2, 1)}
	for i, p := range ports {
		if p.ID != want[i] {
			t.Errorf("order %d: %v", i, p.ID)
		}
	}
	p := ports[0]
	if p.IfIndex != 1 || p.Name != "GigabitEthernet1/1/1" || p.Description != "Uplink" || !p.AdminUp || !p.OperUp || p.SpeedMbps != 1000 ||
		p.InOctets != 1<<40 || p.OutOctets != 2000 || p.InMcast != 7 || p.InErrors != 3 || p.OutDiscards != 4 {
		t.Errorf("%+v", p)
	}
	if ports[1].OperUp || !ports[1].AdminUp || ports[2].AdminUp {
		t.Errorf("status: %+v %+v", ports[1], ports[2])
	}
}

func TestParseLLDP(t *testing.T) {
	ports := ParsePorts(ifPDUs())
	ifIdx := ifIndexMap(ports)

	loc := &tbl{base: oidLLDPLocPort}
	loc.add(lldpLocPortID, "1", []byte("1/1/1"))
	loc.add(lldpLocPortDesc, "1", []byte("GigabitEthernet1/1/1"))
	loc.add(lldpLocPortDesc, "9", []byte("GigabitEthernet1/1/2"))
	locPorts := ParseLLDPLocalPorts(loc.pdus)
	if locPorts[1] != (pid(1, 1, 1)) || locPorts[9] != (pid(1, 1, 2)) {
		t.Fatalf("%v", locPorts)
	}

	rem := &tbl{base: oidLLDPRem}
	rem.add(remChassisSub, "0.1.1", 4)
	rem.add(remChassisID, "0.1.1", []byte{0x74, 0xAC, 0xB9, 0, 0, 1})
	rem.add(remPortSub, "0.1.1", 3)
	rem.add(remPortID, "0.1.1", []byte{0x74, 0xAC, 0xB9, 0, 0, 0x10})
	rem.add(remPortDesc, "0.1.1", []byte("Port 5"))
	rem.add(remSysName, "0.1.1", []byte("UCG"))
	// local port 65 is not in lldpLocPortTable, so it falls back to ifIndex.
	rem.add(remChassisSub, "5.65.2", 7)
	rem.add(remChassisID, "5.65.2", []byte("SW-Lab"))
	rem.add(remPortSub, "5.65.2", 5)
	rem.add(remPortID, "5.65.2", []byte("eth0"))
	rem.add(remChassisID, "5.999.1", []byte("ghost"))

	man := &tbl{base: oidLLDPRemMan}
	man.add(3, "0.1.1.1.4.192.168.1.1", 2)
	man.add(3, "0.1.1.2.16.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1", 2)
	man.add(3, "5.65.2.1.4.10.0.0.2", 2)
	mgmt := ParseLLDPMgmtIPs(man.pdus)
	if mgmt["0.1.1"] != "192.168.1.1" || mgmt["5.65.2"] != "10.0.0.2" {
		t.Fatalf("%v", mgmt)
	}

	n := ParseLLDP(rem.pdus, locPorts, ifIdx, mgmt)
	if len(n) != 2 {
		t.Fatalf("%+v", n)
	}
	a, b := n[0], n[1]
	if a.LocalPort != (pid(1, 1, 1)) || a.ChassisID != "74:ac:b9:00:00:01" || a.PortID != "74:ac:b9:00:00:10" || a.SysName != "UCG" || a.PortDescr != "Port 5" || a.MgmtIP != "192.168.1.1" {
		t.Errorf("%+v", a)
	}
	if b.LocalPort != (pid(1, 2, 1)) || b.ChassisID != "SW-Lab" || b.PortID != "eth0" || b.MgmtIP != "10.0.0.2" {
		t.Errorf("%+v", b)
	}
}

func TestParseMACs(t *testing.T) {
	ifIdx := ifIndexMap(ParsePorts(ifPDUs()))
	bp := []gosnmp.SnmpPDU{pdu(oidBasePortIf+".1", 1), pdu(oidBasePortIf+".2", 2), pdu(oidBasePortIf+".3", 65), pdu(oidBasePortIf+".4", 130)}
	q := []gosnmp.SnmpPDU{
		pdu(oidQFdbPort+".10.0.17.34.51.68.85", 2),
		pdu(oidQFdbPort+".1.170.187.204.221.238.255", 1),
		pdu(oidQFdbPort+".50.0.0.0.0.0.1", 3),
		pdu(oidQFdbPort+".50.0.0.0.0.0.2", 4),
		pdu(oidQFdbPort+".50.0.0.0.0.0.3", 0),
		pdu(oidQFdbPort+".50.0.0.0.0.0", 1),
	}
	got := ParseMACs(q, nil, bp, ifIdx)
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	want := []model.MACEntry{
		{MAC: "aa:bb:cc:dd:ee:ff", VLAN: 1, Port: pid(1, 1, 1)},
		{MAC: "00:11:22:33:44:55", VLAN: 10, Port: pid(1, 1, 2)},
		{MAC: "00:00:00:00:00:01", VLAN: 50, Port: pid(1, 2, 1)},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %+v want %+v", i, got[i], want[i])
		}
	}

	d := []gosnmp.SnmpPDU{pdu(oidDot1dFdb+".170.187.204.221.238.255", 1)}
	got = ParseMACs(nil, d, bp, ifIdx)
	if len(got) != 1 || got[0].VLAN != 0 || got[0].Port != (pid(1, 1, 1)) {
		t.Errorf("fallback: %+v", got)
	}
	got = ParseMACs(nil, d, nil, ifIdx)
	if len(got) != 1 {
		t.Errorf("no bridge map: %+v", got)
	}
}

type canned struct {
	scalars []gosnmp.SnmpPDU
	walks   map[string][]gosnmp.SnmpPDU
}

func (c canned) Get([]string) (*gosnmp.SnmpPacket, error) {
	return &gosnmp.SnmpPacket{Variables: c.scalars}, nil
}

func (c canned) BulkWalkAll(root string) ([]gosnmp.SnmpPDU, error) { return c.walks[root], nil }

func TestCollect(t *testing.T) {
	ift, ifx := ifPDUs()
	rem := &tbl{base: oidLLDPRem}
	rem.add(remChassisSub, "0.1.1", 4)
	rem.add(remChassisID, "0.1.1", []byte{0x74, 0xAC, 0xB9, 0, 0, 1})
	c := New(configStub())
	c.connect = func(context.Context) (session, func(), error) {
		return canned{
			scalars: []gosnmp.SnmpPDU{pdu(oidSysDescr, []byte("IronWare Version 08.0.30uT313"))},
			walks: map[string][]gosnmp.SnmpPDU{
				oidIfTable: ift, oidIfXTable: ifx, oidLLDPRem: rem.pdus,
				oidQFdbPort: {pdu(oidQFdbPort+".1.0.0.0.0.0.9", 1)},
			},
		}, func() {}, nil
	}
	snap, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.System.Version != "08.0.30u" || len(snap.Ports) != 3 || len(snap.LLDP) != 1 || len(snap.MACs) != 1 {
		t.Errorf("%+v", snap)
	}
}

func TestV3Config(t *testing.T) {
	cfg := configStub()
	cfg.SNMPv3User, cfg.SNMPv3Auth, cfg.SNMPv3Priv = "u", "MD5", "DES"
	g, err := New(cfg).newGoSNMP(context.Background())
	if err != nil || g.Version != gosnmp.Version3 || g.MsgFlags != gosnmp.AuthPriv {
		t.Fatalf("%v %+v", err, g)
	}
	usm := g.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if usm.AuthenticationProtocol != gosnmp.MD5 || usm.PrivacyProtocol != gosnmp.DES {
		t.Errorf("%+v", usm)
	}
	cfg.SNMPv3Priv = "ROT13"
	if _, err := New(cfg).newGoSNMP(context.Background()); err == nil || !strings.Contains(err.Error(), "ROT13") {
		t.Errorf("%v", err)
	}
	g, _ = New(configStub()).newGoSNMP(context.Background())
	if g.Version != gosnmp.Version2c || g.Community != "public" {
		t.Errorf("%+v", g)
	}
}

func configStub() config.Brocade {
	return config.Brocade{Host: "192.0.2.1", SNMPCommunity: "public"}
}

func pid(u, m, p int) model.PortID { return model.PortID{Unit: u, Module: m, Port: p} }

type recording struct {
	canned
	walked *[]string
	fail   *bool
}

func (r recording) BulkWalkAll(root string) ([]gosnmp.SnmpPDU, error) {
	*r.walked = append(*r.walked, root)
	if *r.fail {
		return nil, errors.New("timeout")
	}
	return r.canned.BulkWalkAll(root)
}

func TestCollectKeepsSessionAndFallsBackToBridgeFdb(t *testing.T) {
	ift, ifx := ifPDUs()
	var walked []string
	var fail bool
	var dials, closes int
	c := New(configStub())
	c.connect = func(context.Context) (session, func(), error) {
		dials++
		return recording{
			canned: canned{
				scalars: []gosnmp.SnmpPDU{pdu(oidSysDescr, []byte("IronWare Version 08.0.30uT313"))},
				walks:   map[string][]gosnmp.SnmpPDU{oidIfTable: ift, oidIfXTable: ifx},
			},
			walked: &walked, fail: &fail,
		}, func() { closes++ }, nil
	}
	for range 2 {
		if _, err := c.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if dials != 1 || closes != 0 {
		t.Errorf("dials=%d closes=%d, want one open session", dials, closes)
	}
	if n := countOf(walked, oidDot1dFdb); n != 2 {
		t.Errorf("dot1d FDB walked %d times with an empty Q-BRIDGE FDB, want 2", n)
	}

	fail = true
	if _, err := c.Collect(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	fail = false
	if closes != 1 {
		t.Errorf("failed poll closed %d sessions", closes)
	}
	if _, err := c.Collect(context.Background()); err != nil || dials != 2 {
		t.Errorf("reconnect: err=%v dials=%d", err, dials)
	}
}

func TestCollectSkipsBridgeFdbWhenQBridgeHasEntries(t *testing.T) {
	ift, ifx := ifPDUs()
	var walked []string
	fail := false
	c := New(configStub())
	c.connect = func(context.Context) (session, func(), error) {
		return recording{
			canned: canned{walks: map[string][]gosnmp.SnmpPDU{
				oidIfTable: ift, oidIfXTable: ifx, oidQFdbPort: {pdu(oidQFdbPort+".1.0.0.0.0.0.9", 1)},
			}},
			walked: &walked, fail: &fail,
		}, func() {}, nil
	}
	if _, err := c.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if countOf(walked, oidDot1dFdb) != 0 {
		t.Errorf("walked %v", walked)
	}
}

func countOf(s []string, v string) (n int) {
	for _, x := range s {
		if x == v {
			n++
		}
	}
	return n
}
