package web

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/CS-5/brocadectl/internal/brocade/plan"
	"github.com/CS-5/brocadectl/internal/model"
)

var bulkKindLabels = map[model.BulkKind]string{
	model.BulkAddTagged: "Add tagged VLAN(s)",
	model.BulkRemove:    "Remove VLAN(s)",
	model.BulkSetNative: "Set native VLAN",
	model.BulkReplace:   "Replace membership",
}

type bulkView struct {
	result
	Kind    model.BulkKind
	Targets []model.PortID
	VLANs   []int
	Native  int
}

func (s *server) planBulk(r *http.Request) (planned, error) {
	v := &bulkView{Kind: model.BulkKind(r.Form.Get("kind"))}
	e, err := s.env()
	if err != nil {
		return v, err
	}
	if v.Targets, err = formPorts(r, "port", e.Snap); err != nil {
		return v, err
	}
	if v.VLANs, err = formInts(r, "vlan"); err != nil {
		return v, err
	}
	if v.Native, _, err = formInt(r, "native"); err != nil {
		return v, err
	}
	return v, v.finish(plan.Bulk(e.Cfg, model.BulkOp{Kind: v.Kind, Targets: v.Targets, VLANs: v.VLANs, Native: v.Native}, e.Opts))
}

type lagMember struct {
	ID     model.PortID
	Known  bool
	OperUp bool
}

type portChoice struct {
	Slug, Label string
	Checked     bool
	Locked      bool
}

func choice(p model.PortID, checked, locked bool) portChoice {
	return portChoice{Slug: portSlug(p), Label: p.String(), Checked: checked, Locked: locked}
}

type lagRow struct {
	model.LAG
	Members []lagMember
	Native  int
	Tagged  []int
	Choices []portChoice
}

type lagsView struct {
	Rows    []lagRow
	Choices []portChoice
}

func lagLabel(l *model.LAG) string {
	if l.Name != "" {
		return l.Name
	}
	return fmt.Sprintf("#%d", l.ID)
}

func (s *server) lagsData() lagsView {
	snap, cfg := s.state()
	var v lagsView
	if snap == nil || cfg == nil {
		return v
	}
	oper := make(map[model.PortID]bool, len(snap.Ports))
	for _, p := range snap.Ports {
		oper[p.ID] = p.OperUp
	}
	owner := map[model.PortID]int{}
	for _, l := range cfg.LAGs {
		for _, p := range l.Ports {
			owner[p] = l.ID
		}
	}
	for _, p := range snap.Ports {
		if _, taken := owner[p.ID]; !taken {
			v.Choices = append(v.Choices, choice(p.ID, false, false))
		}
	}
	for _, l := range cfg.LAGs {
		row := lagRow{LAG: l}
		row.Native, row.Tagged = cfg.PortMembership(l.Primary, s.DefaultVLAN)
		for _, p := range slices.SortedFunc(slices.Values(l.Ports), model.PortID.Compare) {
			up, known := oper[p]
			row.Members = append(row.Members, lagMember{ID: p, Known: known, OperUp: up})
		}
		for _, p := range snap.Ports {
			switch id, taken := owner[p.ID]; {
			case taken && id == l.ID:
				row.Choices = append(row.Choices, choice(p.ID, true, p.ID == l.Primary))
			case !taken:
				row.Choices = append(row.Choices, choice(p.ID, false, false))
			}
		}
		v.Rows = append(v.Rows, row)
	}
	return v
}

type lagView struct {
	result
	Action string
	Want   model.LAGIntent
}

func lagType(dynamic bool) string {
	if dynamic {
		return "lacp"
	}
	return "static"
}

func (s *server) planLAG(r *http.Request) (planned, error) {
	v := &lagView{Action: r.Form.Get("action")}
	e, err := s.env()
	if err != nil {
		return v, err
	}
	id, _, err := formInt(r, "id")
	if err != nil {
		return v, err
	}
	v.Want.ID = id
	if v.Action == "delete" {
		v.Want.Name = r.Form.Get("name")
		return v, v.finish(plan.LAGDelete(e.Cfg, id))
	}
	if v.Action != "create" && v.Action != "update" {
		return v, fmt.Errorf("unknown action %q", v.Action)
	}

	v.Want.Name = strings.TrimSpace(r.Form.Get("name"))
	switch t := r.Form.Get("type"); t {
	case "lacp":
		v.Want.Dynamic = true
	case "static":
	default:
		return v, fmt.Errorf("LAG type must be static or LACP, not %q", t)
	}
	if v.Want.Ports, err = formPorts(r, "port", e.Snap); err != nil {
		return v, err
	}
	if slug := r.Form.Get("primary"); slug != "" {
		if v.Want.Primary, err = parseSlug(e.Snap, slug); err != nil {
			return v, err
		}
	}
	if v.Action == "create" {
		return v, v.finish(plan.LAGCreate(e.Cfg, v.Want, e.Opts))
	}
	return v, v.finish(plan.LAGUpdate(e.Cfg, v.Want, e.Opts))
}
