package snmp

import (
	"cmp"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/CS-5/brocadectl/internal/model"
)

const (
	oidSysDescr    = ".1.3.6.1.2.1.1.1.0"
	oidSysUpTime   = ".1.3.6.1.2.1.1.3.0"
	oidSysName     = ".1.3.6.1.2.1.1.5.0"
	oidSysLocation = ".1.3.6.1.2.1.1.6.0"
	oidLocChassID  = ".1.0.8802.1.1.2.1.3.2.0"
	oidLocChassSub = ".1.0.8802.1.1.2.1.3.1.0"

	oidIfTable     = ".1.3.6.1.2.1.2.2.1"
	oidIfXTable    = ".1.3.6.1.2.1.31.1.1.1"
	oidLLDPLocPort = ".1.0.8802.1.1.2.1.3.7.1"
	oidLLDPRem     = ".1.0.8802.1.1.2.1.4.1.1"
	oidLLDPRemMan  = ".1.0.8802.1.1.2.1.4.2.1"
	oidBasePortIf  = ".1.3.6.1.2.1.17.1.4.1.2"
	oidQFdbPort    = ".1.3.6.1.2.1.17.7.1.2.2.1.2"
	oidDot1dFdb    = ".1.3.6.1.2.1.17.4.3.1.2"
)

// IF-MIB / IF-MIB ifXTable columns.
const (
	ifDescr, ifType, ifSpeed, ifAdmin, ifOper = 2, 3, 5, 7, 8
	ifInDisc, ifInErr, ifOutDisc, ifOutErr    = 13, 14, 19, 20

	xName, xHCInOct, xHCInUc, xHCInMc, xHCInBc = 1, 6, 7, 8, 9
	xHCOutOct, xHCOutUc, xHCOutMc, xHCOutBc    = 10, 11, 12, 13
	xHighSpeed, xAlias                         = 15, 18
	ifTypeEthernetCSMACD                       = 6
	lldpChassisMAC, lldpPortMAC                = 4, 3
	lldpLocPortID, lldpLocPortDesc             = 3, 4
	remChassisSub, remChassisID, remPortSub    = 4, 5, 6
	remPortID, remPortDesc, remSysName         = 7, 8, 9
)

var (
	versionRe     = regexp.MustCompile(`Version\s+(\d+\.\d+\.\d+[a-z]{0,2})`)
	bareVersionRe = regexp.MustCompile(`\b(\d{2}\.\d+\.\d+[a-z]{0,2})`)
)

// ParseVersion extracts the FastIron release from sysDescr, dropping the build suffix:
// "... IronWare Version 08.0.30uT313 Compiled on ..." gives "08.0.30u".
func ParseVersion(sysDescr string) string {
	if m := versionRe.FindStringSubmatch(sysDescr); m != nil {
		return m[1]
	}
	if m := bareVersionRe.FindStringSubmatch(sysDescr); m != nil {
		return m[1]
	}
	return ""
}

// table indexes walked PDUs by column then by the remaining index suffix.
type table map[int]map[string]gosnmp.SnmpPDU

func newTable(pdus []gosnmp.SnmpPDU, base string) table {
	t := table{}
	for _, p := range pdus {
		rest, ok := suffix(p.Name, base)
		if !ok {
			continue
		}
		colStr, idx, ok := strings.Cut(rest, ".")
		col, err := strconv.Atoi(colStr)
		if !ok || err != nil {
			continue
		}
		if t[col] == nil {
			t[col] = map[string]gosnmp.SnmpPDU{}
		}
		t[col][idx] = p
	}
	return t
}

func (t table) str(col int, idx string) string { return pduString(t[col][idx]) }
func (t table) num(col int, idx string) uint64 { return pduUint(t[col][idx]) }

// suffix returns the part of oid after base and a dot.
func suffix(oid, base string) (string, bool) {
	oid = "." + strings.TrimPrefix(oid, ".")
	if !strings.HasPrefix(oid, base+".") {
		return "", false
	}
	return oid[len(base)+1:], true
}

func pduUint(p gosnmp.SnmpPDU) uint64 {
	switch v := p.Value.(type) {
	case uint:
		return uint64(v)
	case uint8:
		return uint64(v)
	case uint16:
		return uint64(v)
	case uint32:
		return uint64(v)
	case uint64:
		return v
	case int:
		return uint64(max(v, 0))
	case int32:
		return uint64(max(v, 0))
	case int64:
		return uint64(max(v, 0))
	}
	return 0
}

func pduBytes(p gosnmp.SnmpPDU) []byte {
	switch v := p.Value.(type) {
	case []byte:
		return v
	case string:
		return []byte(v)
	}
	return nil
}

func pduString(p gosnmp.SnmpPDU) string { return strings.TrimRight(string(pduBytes(p)), "\x00") }

func fmtMAC(b []byte) string { return net.HardwareAddr(b).String() }

func printable(b []byte) string {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return fmtMAC(b)
		}
	}
	return string(b)
}

// lldpID renders a chassis or port id: macSubtype ids become lowercase colon MACs,
// everything else is shown as text, or hex when it is not printable.
func lldpID(subtype, macSubtype int, b []byte) string {
	if subtype == macSubtype && len(b) == 6 {
		return fmtMAC(b)
	}
	return printable(b)
}

// ParseSystem builds model.System from the scalar Get results.
func ParseSystem(pdus []gosnmp.SnmpPDU) model.System {
	by := map[string]gosnmp.SnmpPDU{}
	for _, p := range pdus {
		by["."+strings.TrimPrefix(p.Name, ".")] = p
	}
	s := model.System{
		Name:     pduString(by[oidSysName]),
		Descr:    pduString(by[oidSysDescr]),
		Location: pduString(by[oidSysLocation]),
		Uptime:   time.Duration(pduUint(by[oidSysUpTime])) * 10 * time.Millisecond,
	}
	s.Version = ParseVersion(s.Descr)
	if id := pduBytes(by[oidLocChassID]); len(id) > 0 {
		sub := int(pduUint(by[oidLocChassSub]))
		if len(id) == 6 && (sub == lldpChassisMAC || sub == 0) {
			s.ChassisMAC = fmtMAC(id)
		} else if mac, ok := model.NormalizeMAC(string(id)); ok {
			s.ChassisMAC = mac
		}
	}
	return s
}

// ParsePorts builds the physical port list from an ifTable and ifXTable walk. Only
// ethernetCsmacd interfaces whose ifName or ifDescr holds a unit/module/port triple
// are kept; this drops ve, lag, loopback and management interfaces.
func ParsePorts(ifPDUs, ifxPDUs []gosnmp.SnmpPDU) []model.Port {
	ift, ifx := newTable(ifPDUs, oidIfTable), newTable(ifxPDUs, oidIfXTable)
	seen := map[model.PortID]bool{}
	var out []model.Port
	for idx := range ift[ifDescr] {
		if ift.num(ifType, idx) != ifTypeEthernetCSMACD {
			continue
		}
		descr := ift.str(ifDescr, idx)
		id, ok := model.ParsePortID(ifx.str(xName, idx))
		if !ok {
			if id, ok = model.ParsePortID(descr); !ok {
				continue
			}
		}
		ifIndex, err := strconv.Atoi(idx)
		if err != nil || seen[id] {
			continue
		}
		seen[id] = true
		speed := int(ifx.num(xHighSpeed, idx))
		if speed == 0 {
			speed = int(ift.num(ifSpeed, idx) / 1_000_000)
		}
		out = append(out, model.Port{
			ID: id, IfIndex: ifIndex, Name: descr, Description: ifx.str(xAlias, idx),
			AdminUp: ift.num(ifAdmin, idx) == 1, OperUp: ift.num(ifOper, idx) == 1, SpeedMbps: speed,
			InOctets: ifx.num(xHCInOct, idx), OutOctets: ifx.num(xHCOutOct, idx),
			InUcast: ifx.num(xHCInUc, idx), OutUcast: ifx.num(xHCOutUc, idx),
			InMcast: ifx.num(xHCInMc, idx), OutMcast: ifx.num(xHCOutMc, idx),
			InBcast: ifx.num(xHCInBc, idx), OutBcast: ifx.num(xHCOutBc, idx),
			InErrors: ift.num(ifInErr, idx), OutErrors: ift.num(ifOutErr, idx),
			InDiscards: ift.num(ifInDisc, idx), OutDiscards: ift.num(ifOutDisc, idx),
		})
	}
	slices.SortFunc(out, func(a, b model.Port) int { return a.ID.Compare(b.ID) })
	return out
}

func ifIndexMap(ports []model.Port) map[int]model.PortID {
	m := make(map[int]model.PortID, len(ports))
	for _, p := range ports {
		m[p.IfIndex] = p.ID
	}
	return m
}

// ParseLLDPLocalPorts maps lldpLocPortNum to a port using lldpLocPortDesc or lldpLocPortId.
func ParseLLDPLocalPorts(pdus []gosnmp.SnmpPDU) map[int]model.PortID {
	t := newTable(pdus, oidLLDPLocPort)
	out := map[int]model.PortID{}
	for _, col := range []int{lldpLocPortDesc, lldpLocPortID} {
		for idx := range t[col] {
			n, err := strconv.Atoi(idx)
			if _, have := out[n]; err != nil || have {
				continue
			}
			if id, ok := model.ParsePortID(t.str(col, idx)); ok {
				out[n] = id
			}
		}
	}
	return out
}

// ParseLLDPMgmtIPs reads management addresses out of lldpRemManAddrTable row indexes
// (timeMark.localPort.remIndex.addrSubtype.addrLen.addr...), keyed by "timeMark.localPort.remIndex".
// IPv4 is preferred over IPv6.
func ParseLLDPMgmtIPs(pdus []gosnmp.SnmpPDU) map[string]string {
	out := map[string]string{}
	for _, p := range pdus {
		rest, ok := suffix(p.Name, oidLLDPRemMan)
		if !ok {
			continue
		}
		parts := strings.Split(rest, ".")
		// col, timeMark, localPort, remIndex, subtype, len, addr...
		if len(parts) < 7 {
			continue
		}
		sub, _ := strconv.Atoi(parts[4])
		n, _ := strconv.Atoi(parts[5])
		isV4, isV6 := sub == 1 && n == 4, sub == 2 && n == 16
		if len(parts) != 6+n || (!isV4 && !isV6) {
			continue
		}
		ip := make(net.IP, n)
		for i, s := range parts[6:] {
			v, err := strconv.Atoi(s)
			if err != nil || v > 255 {
				ip = nil
				break
			}
			ip[i] = byte(v)
		}
		if ip == nil {
			continue
		}
		key := strings.Join(parts[1:4], ".")
		if _, have := out[key]; !have || sub == 1 {
			out[key] = ip.String()
		}
	}
	return out
}

// ParseLLDP builds neighbors from lldpRemTable. The local port number is looked up in
// locPorts (lldpLocPortTable) and falls back to ifIndex, which is what FastIron uses.
func ParseLLDP(remPDUs []gosnmp.SnmpPDU, locPorts map[int]model.PortID, ifIndexes map[int]model.PortID, mgmt map[string]string) []model.LLDPNeighbor {
	t := newTable(remPDUs, oidLLDPRem)
	var out []model.LLDPNeighbor
	for idx := range t[remChassisID] {
		parts := strings.Split(idx, ".")
		if len(parts) != 3 {
			continue
		}
		lp, err := strconv.Atoi(parts[1])
		if err != nil {
			continue
		}
		port, ok := locPorts[lp]
		if !ok {
			if port, ok = ifIndexes[lp]; !ok {
				continue
			}
		}
		out = append(out, model.LLDPNeighbor{
			LocalPort: port,
			ChassisID: lldpID(int(t.num(remChassisSub, idx)), lldpChassisMAC, pduBytes(t[remChassisID][idx])),
			PortID:    lldpID(int(t.num(remPortSub, idx)), lldpPortMAC, pduBytes(t[remPortID][idx])),
			PortDescr: t.str(remPortDesc, idx),
			SysName:   t.str(remSysName, idx),
			MgmtIP:    mgmt[idx],
		})
	}
	slices.SortFunc(out, func(a, b model.LLDPNeighbor) int {
		return cmp.Or(a.LocalPort.Compare(b.LocalPort), cmp.Compare(a.ChassisID, b.ChassisID))
	})
	return out
}

func parseBridgePortMap(pdus []gosnmp.SnmpPDU) map[int]int {
	out := map[int]int{}
	for _, p := range pdus {
		if rest, ok := suffix(p.Name, oidBasePortIf); ok {
			if bp, err := strconv.Atoi(rest); err == nil {
				out[bp] = int(pduUint(p))
			}
		}
	}
	return out
}

// ParseMACs builds the forwarding table. qPDUs is dot1qTpFdbPort (index fdbId.mac x6, fdbId
// taken as the VLAN id); when it is empty dot1dPDUs (dot1dTpFdbPort, index mac x6) is used
// with VLAN 0. bridgePortPDUs is dot1dBasePortIfIndex; without it bridge ports are assumed
// equal to ifIndex. Entries on non-physical ports and the CPU (port 0) are skipped.
func ParseMACs(qPDUs, dot1dPDUs, bridgePortPDUs []gosnmp.SnmpPDU, ifIndexes map[int]model.PortID) []model.MACEntry {
	bridge := parseBridgePortMap(bridgePortPDUs)
	resolve := func(bp uint64) (model.PortID, bool) {
		if bp == 0 {
			return model.PortID{}, false
		}
		ifIdx := int(bp)
		if m, ok := bridge[ifIdx]; ok {
			ifIdx = m
		}
		id, ok := ifIndexes[ifIdx]
		return id, ok
	}
	var out []model.MACEntry
	add := func(pdus []gosnmp.SnmpPDU, base string, withVLAN bool) {
		for _, p := range pdus {
			rest, ok := suffix(p.Name, base)
			if !ok {
				continue
			}
			parts := strings.Split(rest, ".")
			vlan := 0
			if withVLAN {
				if len(parts) != 7 {
					continue
				}
				vlan, _ = strconv.Atoi(parts[0])
				parts = parts[1:]
			}
			if len(parts) != 6 {
				continue
			}
			mac := make([]byte, 6)
			for i, s := range parts {
				v, err := strconv.Atoi(s)
				if err != nil || v > 255 {
					mac = nil
					break
				}
				mac[i] = byte(v)
			}
			port, ok := resolve(pduUint(p))
			if mac == nil || !ok {
				continue
			}
			out = append(out, model.MACEntry{MAC: fmtMAC(mac), VLAN: vlan, Port: port})
		}
	}
	add(qPDUs, oidQFdbPort, true)
	if len(out) == 0 {
		add(dot1dPDUs, oidDot1dFdb, false)
	}
	slices.SortFunc(out, func(a, b model.MACEntry) int {
		return cmp.Or(cmp.Compare(a.VLAN, b.VLAN), cmp.Compare(a.MAC, b.MAC))
	})
	return out
}
