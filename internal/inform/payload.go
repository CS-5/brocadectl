package inform

import (
	"strconv"
	"strings"
	"time"

	"github.com/CS-5/brocadectl/internal/model"
)

// Identity is the device identity reported to the controller.
type Identity struct {
	MAC        string
	IP         string
	InformURL  string
	Model      string
	UplinkPort *model.PortID
}

// PickModel chooses a UniFi switch model large enough for the port count.
func PickModel(nPorts int) (model, display string) {
	if nPorts <= 26 {
		return "US24", "USW-24"
	}
	return "US48", "USW-48"
}

// BuildPayload maps a snapshot onto the inform JSON a UniFi switch sends.
//
// Ports are numbered 1..N in FastIron order (1/1/x first, then module 2 SFP+ ports).
// The controller only resolves an uplink when the device names "eth0" as its uplink,
// has an if_table row for it, and flags the uplink port with is_uplink. A downstream
// UniFi switch is placed under this device from this device's lldp_table local_port_idx.
//
// Transit MACs are suppressed: ports facing an LLDP neighbor report only that neighbor's
// chassis MAC, and the uplink port reports nothing, so clients of downstream switches are
// not attributed to the Brocade.
func BuildPayload(s *model.Snapshot, id Identity, st *State, started time.Time) map[string]any {
	now := time.Now()
	idx := make(map[model.PortID]int, len(s.Ports))
	numRJ45 := 0
	for i, p := range s.Ports {
		idx[p.ID] = i + 1
		if p.ID.Module == 1 {
			numRJ45++
		}
	}

	neighbors := map[model.PortID][]string{}
	var lldp []map[string]any
	for _, n := range s.LLDP {
		i, ok := idx[n.LocalPort]
		if !ok {
			continue
		}
		e := map[string]any{
			"chassis_id":      n.ChassisID,
			"is_wired":        true,
			"local_port_idx":  i,
			"local_port_name": n.LocalPort.String(),
			"port_id":         n.PortID,
			"port_descr":      n.PortDescr,
		}
		if n.MgmtIP != "" {
			e["mgmt_ips"] = []string{n.MgmtIP}
		}
		lldp = append(lldp, e)
		if mac, ok := model.NormalizeMAC(n.ChassisID); ok {
			neighbors[n.LocalPort] = append(neighbors[n.LocalPort], mac)
		}
	}

	macs := map[model.PortID][]model.MACEntry{}
	for _, m := range s.MACs {
		macs[m.Port] = append(macs[m.Port], m)
	}

	ports := make([]map[string]any, 0, len(s.Ports))
	for i, p := range s.Ports {
		uplink := id.UplinkPort != nil && *id.UplinkPort == p.ID
		var table []map[string]any
		switch {
		case uplink:
		case len(neighbors[p.ID]) > 0:
			for _, mac := range neighbors[p.ID] {
				table = append(table, macEntry(mac, vlanFor(macs[p.ID], mac)))
			}
		default:
			for _, m := range macs[p.ID] {
				table = append(table, macEntry(m.MAC, m.VLAN))
			}
		}
		if table == nil {
			table = []map[string]any{}
		}
		up := p.AdminUp && p.OperUp
		ports = append(ports, map[string]any{
			"port_idx":        i + 1,
			"name":            portName(p),
			"ifname":          "eth" + strconv.Itoa(i+1),
			"media":           map[bool]string{true: "SFP+", false: "GE"}[p.ID.Module > 1],
			"enable":          p.AdminUp,
			"up":              up,
			"is_uplink":       uplink,
			"speed":           speedIf(up, p.SpeedMbps),
			"full_duplex":     up,
			"autoneg":         true,
			"rx_bytes":        p.InOctets,
			"tx_bytes":        p.OutOctets,
			"rx_packets":      p.InUcast + p.InMcast + p.InBcast,
			"tx_packets":      p.OutUcast + p.OutMcast + p.OutBcast,
			"rx_multicast":    p.InMcast,
			"tx_multicast":    p.OutMcast,
			"rx_broadcast":    p.InBcast,
			"tx_broadcast":    p.OutBcast,
			"rx_errors":       p.InErrors,
			"tx_errors":       p.OutErrors,
			"rx_dropped":      p.InDiscards,
			"tx_dropped":      p.OutDiscards,
			"stp_state":       map[bool]string{true: "forwarding", false: "disabled"}[up],
			"mac_table_count": len(table),
			"mac_table":       table,
			"poe_enable":      false,
			"poe_good":        false,
		})
	}
	if lldp == nil {
		lldp = []map[string]any{}
	}

	uptime := int64(s.System.Uptime.Seconds())
	if uptime <= 0 {
		uptime = int64(now.Sub(started).Seconds())
	}
	modelCode, display := PickModel(len(s.Ports))
	if id.Model != "" {
		modelCode, display = id.Model, id.Model
	}
	hostname := "UBNT"
	if st.Adopted && s.System.Name != "" {
		hostname = s.System.Name
	}
	return map[string]any{
		"mac":                id.MAC,
		"serial":             strings.ReplaceAll(id.MAC, ":", ""),
		"model":              modelCode,
		"model_display":      display,
		"version":            "7.6.11.17272",
		"required_version":   "4.0.0",
		"bootrom_version":    "unknown",
		"hostname":           hostname,
		"ip":                 id.IP,
		"netmask":            "255.255.255.0",
		"inform_url":         id.InformURL,
		"default":            !st.Adopted,
		"discovery_response": false,
		"isolated":           false,
		"locating":           false,
		"fw_caps":            0,
		"has_eth1":           false,
		"time":               now.Unix(),
		"uptime":             uptime,
		"cfgversion":         st.cfgVersion(),
		"type":               "usw",
		"uplink":             "eth0",
		"ethernet_table":     []map[string]any{{"mac": id.MAC, "num_port": len(s.Ports), "name": "eth0"}},
		"if_table": []map[string]any{{
			"name": "eth0", "mac": id.MAC, "ip": id.IP, "netmask": "255.255.255.0",
			"up": true, "enable": true, "full_duplex": true, "speed": 1000, "num_port": 1,
		}},
		"port_table":             ports,
		"lldp_table":             lldp,
		"sys_stats":              map[string]any{"loadavg_1": "0.10", "loadavg_5": "0.10", "loadavg_15": "0.10", "mem_total": 262144000, "mem_used": 100000000, "mem_buffer": 0},
		"system-stats":           map[string]any{"cpu": "1.0", "mem": "30.0", "uptime": strconv.Itoa(int(uptime))},
		"general_temperature":    40,
		"overheating":            false,
		"satisfaction":           100,
		"stp_priority":           "32768",
		"stp_version":            "rstp",
		"jumboframe_enabled":     false,
		"flowctrl_enabled":       false,
		"dot1x_portctrl_enabled": false,
		"num_rj45":               numRJ45,
	}
}

func macEntry(mac string, vlan int) map[string]any {
	if vlan == 0 {
		vlan = 1
	}
	return map[string]any{"mac": mac, "vlan": vlan, "age": 5, "static": false, "uptime": 100}
}

func vlanFor(entries []model.MACEntry, mac string) int {
	for _, e := range entries {
		if e.MAC == mac {
			return e.VLAN
		}
	}
	return 0
}

func portName(p model.Port) string {
	if p.Description != "" {
		return p.Description
	}
	return p.ID.String()
}

func speedIf(up bool, mbps int) int {
	if !up {
		return 0
	}
	return mbps
}
