package inform

import (
	"bytes"
	"compress/zlib"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang/snappy"

	"github.com/CS-5/brocadectl/internal/model"
)

const testKey = "00112233445566778899aabbccddeeff"

func TestCodecRoundTrip(t *testing.T) {
	for _, gcm := range []bool{true, false} {
		pkt, err := Encode("02:ab:cd:ef:12:34", testKey, map[string]any{"_type": "noop", "interval": 10}, gcm)
		if err != nil {
			t.Fatal(err)
		}
		if string(pkt[:4]) != "TNBU" || pkt[9] != 0xab {
			t.Fatalf("bad header % x", pkt[:16])
		}
		got, err := Decode(pkt, testKey)
		if err != nil {
			t.Fatalf("gcm=%v: %v", gcm, err)
		}
		if got["_type"] != "noop" || got["interval"] != float64(10) {
			t.Fatalf("gcm=%v: got %v", gcm, got)
		}
		if _, err := Decode(pkt, DefaultKey); err == nil {
			t.Fatalf("gcm=%v: decode with wrong key succeeded", gcm)
		}
	}
}

func testSnapshot() *model.Snapshot {
	p := func(u, m, n int) model.PortID { return model.PortID{Unit: u, Module: m, Port: n} }
	s := &model.Snapshot{System: model.System{Name: "SW-Core", ChassisMAC: "02:ab:cd:ef:12:34", Uptime: time.Hour}}
	for i := 1; i <= 48; i++ {
		s.Ports = append(s.Ports, model.Port{ID: p(1, 1, i), AdminUp: true, OperUp: i <= 3, SpeedMbps: 1000})
	}
	for i := 1; i <= 4; i++ {
		s.Ports = append(s.Ports, model.Port{ID: p(1, 2, i), AdminUp: true, OperUp: i == 1, SpeedMbps: 10000})
	}
	s.LLDP = []model.LLDPNeighbor{
		{LocalPort: p(1, 1, 1), ChassisID: "02:00:00:01:00:01", PortID: "Port 6"},
		{LocalPort: p(1, 2, 1), ChassisID: "02:00:00:01:00:02", PortID: "SFP 1"},
	}
	s.MACs = []model.MACEntry{
		{MAC: "02:00:00:01:00:01", VLAN: 1, Port: p(1, 1, 1)},
		{MAC: "aa:00:00:00:00:01", VLAN: 1, Port: p(1, 1, 1)},
		{MAC: "02:00:00:01:00:02", VLAN: 1, Port: p(1, 2, 1)},
		{MAC: "aa:00:00:00:00:02", VLAN: 50, Port: p(1, 2, 1)},
		{MAC: "aa:00:00:00:00:03", VLAN: 50, Port: p(1, 1, 2)},
	}
	return s
}

func TestBuildPayload(t *testing.T) {
	up := model.PortID{Unit: 1, Module: 1, Port: 1}
	pl := BuildPayload(testSnapshot(), Identity{MAC: "02:ab:cd:ef:12:34", IP: "10.0.0.2", UplinkPort: &up}, &State{}, time.Now())
	if pl["model"] != "US48" || pl["default"] != true || pl["hostname"] != "UBNT" || pl["uplink"] != "eth0" {
		t.Fatalf("identity fields: model=%v default=%v hostname=%v", pl["model"], pl["default"], pl["hostname"])
	}
	ports := pl["port_table"].([]map[string]any)
	if len(ports) != 52 {
		t.Fatalf("got %d ports", len(ports))
	}
	if ports[0]["is_uplink"] != true || len(ports[0]["mac_table"].([]map[string]any)) != 0 {
		t.Fatalf("uplink port: %v", ports[0])
	}
	sfp := ports[48]
	if sfp["port_idx"] != 49 || sfp["media"] != "SFP+" {
		t.Fatalf("first SFP+ port: %v", sfp)
	}
	if mt := sfp["mac_table"].([]map[string]any); len(mt) != 1 || mt[0]["mac"] != "02:00:00:01:00:02" {
		t.Fatalf("LLDP-facing port should report only its neighbor: %v", mt)
	}
	if mt := ports[1]["mac_table"].([]map[string]any); len(mt) != 1 || mt[0]["vlan"] != 50 {
		t.Fatalf("access port mac_table: %v", mt)
	}
	lldp := pl["lldp_table"].([]map[string]any)
	if lldp[1]["local_port_idx"] != 49 {
		t.Fatalf("lldp local_port_idx: %v", lldp[1])
	}
}

func TestReporterAdoptionFlow(t *testing.T) {
	const issued = "ffeeddccbbaa99887766554433221100"
	step := 0
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		key := DefaultKey
		if step > 0 {
			key = issued
		}
		in, err := Decode(body, key)
		if err != nil {
			t.Errorf("step %d: controller could not decode: %v", step, err)
			return
		}
		var reply map[string]any
		switch step {
		case 0:
			if in["default"] != true || in["inform_url"] != srv.URL {
				t.Errorf("unadopted device should report default=true and its inform_url, got %v %v", in["default"], in["inform_url"])
			}
			reply = map[string]any{"_type": "setparam", "mgmt_cfg": "authkey=" + issued + "\ncfgversion=abc\nuse_aes_gcm=true\n"}
			// The adoption reply is encrypted with the key the device used for the request.
		case 1:
			if in["cfgversion"] != "abc" || in["hostname"] != "SW-Core" {
				t.Errorf("after adoption: cfgversion=%v hostname=%v", in["cfgversion"], in["hostname"])
			}
			reply = map[string]any{"_type": "noop", "interval": 20}
		}
		pkt, _ := Encode("02:ab:cd:ef:12:34", key, reply, true)
		step++
		_, _ = w.Write(pkt)
	}))
	defer srv.Close()

	dir := t.TempDir()
	snap := testSnapshot()
	r := NewReporter(Options{URL: srv.URL, StateDir: dir, IP: "10.0.0.2"}, func() *model.Snapshot { return snap })
	r.once(t.Context())
	r.once(t.Context())
	st := r.Status()
	if !st.Adopted || st.Phase != PhaseAdopted || st.CfgVersion != "abc" || st.Interval != 20*time.Second || st.LastError != "" {
		t.Fatalf("status after adoption: %+v", st)
	}

	r2 := NewReporter(Options{URL: srv.URL, StateDir: dir}, func() *model.Snapshot { return snap })
	if err := r2.loadState("02:ab:cd:ef:12:34"); err != nil || r2.state.AuthKey != issued {
		t.Fatalf("state not persisted: %v %+v", err, r2.state)
	}
}

func TestAdoptionStateMachineTransitions(t *testing.T) {
	var st State
	if st.Adoption() != AdoptionPending || !st.UseGCMForEncode() {
		t.Fatalf("zero state should be pending with GCM: %+v", st)
	}

	// setparam adopts device and stores authkey + cipher preference.
	st, ev, changed := st.Apply(map[string]any{
		"_type":    "setparam",
		"mgmt_cfg": "authkey=" + testKey + "\ncfgversion=v1\nuse_aes_gcm=false\n",
	})
	if ev != EventSetParam || !changed || st.Adoption() != AdoptionAdopted || st.AuthKey != testKey || st.UseGCMForEncode() {
		t.Fatalf("after adopt: ev=%q changed=%v st=%+v", ev, changed, st)
	}

	// cfgversion-only setparam updates version without losing adoption.
	st, ev, changed = st.Apply(map[string]any{"_type": "setparam", "cfgversion": "v2"})
	if ev != EventSetParam || !changed || st.Adoption() != AdoptionAdopted || st.CfgVersion != "v2" {
		t.Fatalf("after cfgversion update: ev=%q changed=%v st=%+v", ev, changed, st)
	}

	// noop leaves persisted state untouched.
	st, ev, changed = st.Apply(map[string]any{"_type": "noop", "interval": 15.0})
	if ev != EventNoop || changed || st.Adoption() != AdoptionAdopted {
		t.Fatalf("after noop: ev=%q changed=%v st=%+v", ev, changed, st)
	}

	// setdefault forgets device and returns to pending.
	st, ev, changed = st.Apply(map[string]any{"_type": "setdefault"})
	if ev != EventSetDefault || !changed || st.Adoption() != AdoptionPending || st.AuthKey != "" {
		t.Fatalf("after setdefault: ev=%q changed=%v st=%+v", ev, changed, st)
	}

	// Reporter waiting phase when snapshot is not yet available.
	rep := NewReporter(Options{URL: "http://ctl/inform", StateDir: t.TempDir()}, func() *model.Snapshot { return nil })
	rep.once(t.Context())
	if got := rep.Status(); got.Phase != PhaseWaiting || got.EffectivePhase().Label() != "Waiting for switch" {
		t.Fatalf("waiting status = %+v", got)
	}
}

func plainPacket(flags uint16, body []byte) []byte {
	mac := []byte{0x02, 0xab, 0xcd, 0xef, 0x12, 0x34}
	return append(header(mac, flags, make([]byte, 16), len(body)), body...)
}

func TestDecodeRejectsDecompressionBombs(t *testing.T) {
	zeros := bytes.Repeat([]byte{0}, 20<<20)
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	_, _ = zw.Write(zeros)
	_ = zw.Close()
	if _, err := Decode(plainPacket(flagZlib, zb.Bytes()), testKey); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("zlib bomb: %v", err)
	}
	if _, err := Decode(plainPacket(flagSnappy, snappy.Encode(nil, zeros)), testKey); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("snappy bomb: %v", err)
	}

	ok := []byte(`{"_type":"noop"}`)
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	_, _ = w.Write(ok)
	_ = w.Close()
	for name, pkt := range map[string][]byte{
		"zlib":   plainPacket(flagZlib, b.Bytes()),
		"snappy": plainPacket(flagSnappy, snappy.Encode(nil, ok)),
	} {
		if got, err := Decode(pkt, testKey); err != nil || got["_type"] != "noop" {
			t.Errorf("%s small payload: %v %v", name, got, err)
		}
	}
}
