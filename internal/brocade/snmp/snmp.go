// Package snmp collects operational state from the ICX6450 over SNMP (v2c or v3).
package snmp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/CS-5/brocadectl/internal/config"
	"github.com/CS-5/brocadectl/internal/model"
)

// session is the part of gosnmp.GoSNMP the collector uses, so tests can serve canned PDUs.
type session interface {
	Get(oids []string) (*gosnmp.SnmpPacket, error)
	BulkWalkAll(rootOid string) ([]gosnmp.SnmpPDU, error)
}

type Collector struct {
	cfg config.Brocade

	// connect opens a session; the returned func closes it.
	connect func(ctx context.Context) (session, func(), error)

	mu      sync.Mutex // serializes polls and guards the open session
	sess    session
	closeFn func()
}

func New(cfg config.Brocade) *Collector {
	c := &Collector{cfg: cfg}
	c.connect = c.dial
	return c
}

func (c *Collector) dial(ctx context.Context) (session, func(), error) {
	g, err := c.newGoSNMP(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err := g.Connect(); err != nil {
		return nil, nil, fmt.Errorf("snmp connect: %w", err)
	}
	return g, func() { _ = g.Conn.Close() }, nil
}

func (c *Collector) newGoSNMP(ctx context.Context) (*gosnmp.GoSNMP, error) {
	port := c.cfg.SNMPPort
	if port == 0 {
		port = 161
	}
	g := &gosnmp.GoSNMP{
		Context:        ctx,
		Target:         c.cfg.Host,
		Port:           uint16(port),
		Transport:      "udp",
		Timeout:        5 * time.Second,
		Retries:        1,
		MaxRepetitions: 50,
	}
	if c.cfg.SNMPv3User == "" {
		g.Version = gosnmp.Version2c
		g.Community = c.cfg.SNMPCommunity
		return g, nil
	}
	auth, ok := authProtocols[strings.ToUpper(c.cfg.SNMPv3Auth)]
	if !ok {
		return nil, fmt.Errorf("unsupported SNMPv3 auth protocol %q", c.cfg.SNMPv3Auth)
	}
	priv, ok := privProtocols[strings.ToUpper(c.cfg.SNMPv3Priv)]
	if !ok {
		return nil, fmt.Errorf("unsupported SNMPv3 privacy protocol %q", c.cfg.SNMPv3Priv)
	}
	g.Version = gosnmp.Version3
	g.SecurityModel = gosnmp.UserSecurityModel
	g.MsgFlags = gosnmp.AuthPriv
	g.SecurityParameters = &gosnmp.UsmSecurityParameters{
		UserName:                 c.cfg.SNMPv3User,
		AuthenticationProtocol:   auth,
		AuthenticationPassphrase: c.cfg.SNMPv3AuthKey,
		PrivacyProtocol:          priv,
		PrivacyPassphrase:        c.cfg.SNMPv3PrivKey,
	}
	return g, nil
}

var authProtocols = map[string]gosnmp.SnmpV3AuthProtocol{
	"": gosnmp.SHA, "SHA": gosnmp.SHA, "MD5": gosnmp.MD5,
	"SHA224": gosnmp.SHA224, "SHA256": gosnmp.SHA256, "SHA384": gosnmp.SHA384, "SHA512": gosnmp.SHA512,
}

var privProtocols = map[string]gosnmp.SnmpV3PrivProtocol{
	"": gosnmp.AES, "AES": gosnmp.AES, "DES": gosnmp.DES, "AES192": gosnmp.AES192, "AES256": gosnmp.AES256,
}

// Collect polls the switch over a session that stays open between polls. The session is
// dropped after any error so the next poll reconnects.
func (c *Collector) Collect(ctx context.Context) (*model.Snapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess == nil {
		// The session outlives this poll, so it must not be bound to this poll's context.
		s, closeFn, err := c.connect(context.WithoutCancel(ctx))
		if err != nil {
			return nil, err
		}
		c.sess, c.closeFn = s, closeFn
	}
	snap, err := collect(ctx, c.sess)
	if err != nil {
		c.closeFn()
		c.sess, c.closeFn = nil, nil
	}
	return snap, err
}

func collect(ctx context.Context, s session) (*model.Snapshot, error) {
	pkt, err := s.Get([]string{oidSysDescr, oidSysUpTime, oidSysName, oidSysLocation, oidLocChassID, oidLocChassSub})
	if err != nil {
		return nil, fmt.Errorf("snmp get system: %w", err)
	}
	snap := &model.Snapshot{CollectedAt: time.Now(), System: ParseSystem(pkt.Variables)}

	walks := []struct {
		name string
		oid  string
	}{
		{"ifTable", oidIfTable},
		{"ifXTable", oidIfXTable},
		{"lldpLocPortTable", oidLLDPLocPort},
		{"lldpRemTable", oidLLDPRem},
		{"lldpRemManAddrTable", oidLLDPRemMan},
		{"dot1dBasePortIfIndex", oidBasePortIf},
		{"dot1qTpFdbPort", oidQFdbPort},
	}
	walk := func(name, oid string) ([]gosnmp.SnmpPDU, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pdus, err := s.BulkWalkAll(oid)
		if err != nil {
			return nil, fmt.Errorf("snmp walk %s: %w", name, err)
		}
		return pdus, nil
	}
	res := make([][]gosnmp.SnmpPDU, len(walks))
	for i, w := range walks {
		if res[i], err = walk(w.name, w.oid); err != nil {
			return nil, err
		}
	}
	// The legacy bridge FDB is only a fallback for agents without Q-BRIDGE entries.
	var dot1dFdb []gosnmp.SnmpPDU
	if len(res[6]) == 0 {
		if dot1dFdb, err = walk("dot1dTpFdbPort", oidDot1dFdb); err != nil {
			return nil, err
		}
	}

	snap.Ports = ParsePorts(res[0], res[1])
	if len(snap.Ports) == 0 {
		return nil, errors.New("snmp: no physical ports found in ifTable")
	}
	ifIdx := ifIndexMap(snap.Ports)
	snap.LLDP = ParseLLDP(res[3], ParseLLDPLocalPorts(res[2]), ifIdx, ParseLLDPMgmtIPs(res[4]))
	snap.MACs = ParseMACs(res[6], dot1dFdb, res[5], ifIdx)
	return snap, nil
}
