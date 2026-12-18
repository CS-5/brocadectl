package web

import (
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CS-5/brocadectl/internal/inform"
	"github.com/CS-5/brocadectl/internal/model"
	"github.com/CS-5/brocadectl/internal/store"
	"github.com/CS-5/brocadectl/internal/update"
)

var funcs = template.FuncMap{
	"bytes":       humanBytes,
	"dur":         humanDuration,
	"ts":          humanTime,
	"speed":       humanSpeed,
	"ints":        joinInts,
	"join":        strings.Join,
	"portslug":    portSlug,
	"ports":       compressPorts,
	"lagtype":     lagType,
	"bulklabel":   func(k model.BulkKind) string { return bulkKindLabels[k] },
	"informclass": informPhaseClass,
}

func informPhaseClass(p inform.Phase) string {
	switch p {
	case inform.PhaseAdopted:
		return "up"
	case inform.PhaseError:
		return "down"
	default:
		return "muted"
	}
}

func humanBytes(n uint64) string {
	if n < 1024 {
		return strconv.FormatUint(n, 10) + " B"
	}
	f := float64(n)
	for _, u := range []string{"KB", "MB", "GB", "TB"} {
		f /= 1024
		if f < 1024 || u == "TB" {
			return fmt.Sprintf("%.1f %s", f, u)
		}
	}
	return ""
}

func humanDuration(d time.Duration) string {
	d = d.Round(time.Second)
	days, h, m := int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh %dm", days, h, m)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	}
	return fmt.Sprintf("%dm %ds", m, int(d.Seconds())%60)
}

func humanTime(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Format("2006-01-02 15:04:05")
}

func humanSpeed(mbps int) string {
	switch {
	case mbps <= 0:
		return "-"
	case mbps >= 1000 && mbps%1000 == 0:
		return fmt.Sprintf("%dG", mbps/1000)
	}
	return fmt.Sprintf("%dM", mbps)
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ", ")
}

// compressPorts renders ports as ranges such as "1/1/1-4, 1/1/9".
func compressPorts(ps []model.PortID) string {
	runs := model.PortRuns(ps)
	parts := make([]string, len(runs))
	for i, run := range runs {
		parts[i] = run[0].String()
		if run[1] != run[0] {
			parts[i] += "-" + strconv.Itoa(run[1].Port)
		}
	}
	return strings.Join(parts, ", ")
}

type dash struct {
	Snap                *model.Snapshot
	Store               store.Status
	PortsUp, PortsTotal int
	VLANs, LAGs         int
	Neighbors, MACs     int
	Inform              *inform.Status
	Version             string
	Update              *update.Status
}

func (s *server) dashData() dash {
	snap, cfg := s.state()
	d := dash{Snap: snap, Store: s.Store.Status(), Version: s.Version, Update: s.updateStatus()}
	if snap != nil {
		d.PortsTotal, d.Neighbors, d.MACs = len(snap.Ports), len(snap.LLDP), len(snap.MACs)
		for _, p := range snap.Ports {
			if p.OperUp {
				d.PortsUp++
			}
		}
	}
	if cfg != nil {
		d.VLANs, d.LAGs = len(cfg.VLANs), len(cfg.LAGs)
	}
	if s.Inform != nil {
		st := s.Inform()
		d.Inform = &st
	}
	return d
}

type portRow struct {
	P        model.Port
	Slug     string
	Mode     model.PortMode
	Native   int
	Tagged   []int
	Neighbor string
	MACs     int

	LAG         string // label of the LAG this port belongs to
	LAGPrimary  bool
	LAGDeployed bool
	LAGLocked   bool   // true when a deployed LAG's primary port owns this port's config
	LAGOwner    string // slug of the primary port, set on secondary members with a primary
	LAGOwnerID  string
}

type portsPage struct {
	Rows  []portRow
	VLANs []vlanOpt
}

func (s *server) portsPage() portsPage {
	pg := portsPage{Rows: s.portRows()}
	if _, cfg := s.state(); cfg != nil {
		for _, v := range cfg.VLANs {
			pg.VLANs = append(pg.VLANs, vlanOpt{ID: v.ID, Name: v.Name})
		}
	}
	return pg
}

func (s *server) portRows() []portRow {
	snap, cfg := s.state()
	if snap == nil {
		return nil
	}
	macs := map[model.PortID]int{}
	for _, m := range snap.MACs {
		macs[m.Port]++
	}
	nbrs := map[model.PortID][]string{}
	for _, n := range snap.LLDP {
		desc := n.PortDescr
		if desc == "" {
			desc = n.PortID
		}
		nbrs[n.LocalPort] = append(nbrs[n.LocalPort], strings.TrimSpace(n.SysName+" "+desc))
	}
	rows := make([]portRow, len(snap.Ports))
	for i, p := range snap.Ports {
		if cfg != nil {
			// The running-config is re-read right after a write; SNMP catches up on the next poll.
			ic := cfg.Interfaces[p.ID]
			p.Description, p.AdminUp = ic.Name, !ic.Disabled
		}
		native, tagged := cfg.PortMembership(p.ID, s.DefaultVLAN)
		rows[i] = portRow{
			P: p, Slug: portSlug(p.ID), Mode: model.PortModeFor(native, tagged),
			Native: native, Tagged: tagged,
			Neighbor: strings.Join(nbrs[p.ID], "; "), MACs: macs[p.ID],
		}
		if m := cfg.PortLAG(p.ID); m.LAG != nil {
			rows[i].LAG, rows[i].LAGDeployed = lagLabel(m.LAG), m.LAG.Deployed
			rows[i].LAGPrimary = m.Role == model.LAGRolePrimary
			rows[i].LAGLocked = m.ManagedByPrimary()
			if m.Role == model.LAGRoleSecondary && m.LAG.Primary != (model.PortID{}) {
				rows[i].LAGOwner, rows[i].LAGOwnerID = portSlug(m.LAG.Primary), m.LAG.Primary.String()
			}
		}
	}
	return rows
}

type vlanOpt struct {
	ID     int
	Name   string
	Tagged bool
}

type editView struct {
	Slug, Name  string
	Enabled     bool
	Description string
	Native      int
	VLANs       []vlanOpt
}

func (s *server) editData(id model.PortID) editView {
	snap, cfg := s.state()
	v := editView{Slug: portSlug(id), Name: id.String()}
	native, tagged := cfg.PortMembership(id, s.DefaultVLAN)
	v.Native = native
	if snap != nil {
		for _, p := range snap.Ports {
			if p.ID == id {
				v.Enabled, v.Description = p.AdminUp, p.Description
			}
		}
	}
	if cfg != nil {
		if ic, ok := cfg.Interfaces[id]; ok {
			v.Enabled, v.Description = !ic.Disabled, ic.Name
		}
		for _, vl := range cfg.VLANs {
			v.VLANs = append(v.VLANs, vlanOpt{ID: vl.ID, Name: vl.Name, Tagged: slices.Contains(tagged, vl.ID)})
		}
	}
	return v
}

type vlanRow struct {
	ID               int
	Name             string
	Untagged, Tagged string
}

func (s *server) vlanRows() []vlanRow {
	_, cfg := s.state()
	if cfg == nil {
		return nil
	}
	rows := make([]vlanRow, len(cfg.VLANs))
	for i, v := range cfg.VLANs {
		rows[i] = vlanRow{v.ID, v.Name, compressPorts(v.Untagged), compressPorts(v.Tagged)}
	}
	return rows
}

type macFilter struct {
	MAC, VLAN, Port string
}

type macView struct {
	Filter  macFilter
	Rows    []model.MACEntry
	Total   int
	Clipped bool
}

const macRowLimit = 1000

var macSeparators = strings.NewReplacer(":", "", "-", "", ".", "", " ", "")

func (s *server) macData(r *http.Request) macView {
	f := macFilter{MAC: r.Form.Get("mac"), VLAN: r.Form.Get("vlan"), Port: r.Form.Get("port")}
	v := macView{Filter: f}
	snap, _ := s.state()
	if snap == nil {
		return v
	}
	q := macSeparators.Replace(strings.ToLower(f.MAC))
	vlan, vlanSet, err := formInt(r, "vlan")
	vlanSet = vlanSet && err == nil
	port, portSet := model.ParsePortID(strings.ReplaceAll(f.Port, "-", "/"))
	for _, m := range snap.MACs {
		if (q != "" && !strings.Contains(macSeparators.Replace(m.MAC), q)) ||
			(vlanSet && m.VLAN != vlan) || (portSet && m.Port != port) {
			continue
		}
		v.Total++
		if len(v.Rows) < macRowLimit {
			v.Rows = append(v.Rows, m)
		}
	}
	v.Clipped = v.Total > len(v.Rows)
	return v
}
