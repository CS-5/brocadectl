// Package config reads all settings from environment variables.
package config

import (
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr   string
	AuthUser     string
	AuthPassword string
	AuthDisabled bool

	Fake                bool // use built-in fixtures instead of a real switch
	UpdateCheckDisabled bool // disable passive GitHub release update checks in the web UI
	PollInterval        time.Duration
	ConfigRefresh       time.Duration // how often the running-config is re-read over SSH
	DefaultVLAN         int

	Brocade Brocade
	Inform  Inform
}

type Brocade struct {
	Host string

	SNMPPort      int
	SNMPCommunity string // v2c; ignored when SNMPv3User is set
	SNMPv3User    string
	SNMPv3Auth    string // SHA (default) or MD5
	SNMPv3AuthKey string
	SNMPv3Priv    string // AES (default) or DES
	SNMPv3PrivKey string

	SSHPort        int
	SSHUser        string
	SSHPassword    string
	EnablePassword string
	SSHHostKey     string // optional "ssh-rsa AAAA..." pin; empty accepts any key
}

type Inform struct {
	Enabled    bool
	URL        string
	StateDir   string
	Model      string // UniFi model code; empty picks one from the port count
	UplinkPort string // FastIron port facing the gateway, e.g. 1/1/1; empty reports no uplink port
	MAC        string // overrides the chassis MAC read over SNMP
	IP         string // overrides the management IP reported to the controller
}

func Load() (*Config, error) {
	c := &Config{
		ListenAddr:          env("LISTEN_ADDR", ":8080"),
		AuthUser:            env("AUTH_USER", "admin"),
		AuthPassword:        os.Getenv("AUTH_PASSWORD"),
		AuthDisabled:        envBool("AUTH_DISABLED"),
		Fake:                envBool("BROCADE_FAKE"),
		UpdateCheckDisabled: envBool("UPDATE_CHECK_DISABLED"),
		PollInterval:        envDuration("POLL_INTERVAL", 30*time.Second),
		ConfigRefresh:       envDuration("CONFIG_REFRESH", 5*time.Minute),
		DefaultVLAN:         envInt("BROCADE_DEFAULT_VLAN", 1),
		Brocade: Brocade{
			Host:           os.Getenv("BROCADE_HOST"),
			SNMPPort:       envInt("BROCADE_SNMP_PORT", 161),
			SNMPCommunity:  os.Getenv("BROCADE_SNMP_COMMUNITY"),
			SNMPv3User:     os.Getenv("BROCADE_SNMPV3_USER"),
			SNMPv3Auth:     strings.ToUpper(env("BROCADE_SNMPV3_AUTH", "SHA")),
			SNMPv3AuthKey:  os.Getenv("BROCADE_SNMPV3_AUTH_KEY"),
			SNMPv3Priv:     strings.ToUpper(env("BROCADE_SNMPV3_PRIV", "AES")),
			SNMPv3PrivKey:  os.Getenv("BROCADE_SNMPV3_PRIV_KEY"),
			SSHPort:        envInt("BROCADE_SSH_PORT", 22),
			SSHUser:        os.Getenv("BROCADE_SSH_USER"),
			SSHPassword:    os.Getenv("BROCADE_SSH_PASSWORD"),
			EnablePassword: os.Getenv("BROCADE_ENABLE_PASSWORD"),
			SSHHostKey:     os.Getenv("BROCADE_SSH_HOST_KEY"),
		},
		Inform: Inform{
			Enabled:    envBool("INFORM_ENABLED"),
			URL:        os.Getenv("INFORM_URL"),
			StateDir:   env("INFORM_STATE_DIR", "./data"),
			Model:      os.Getenv("INFORM_MODEL"),
			UplinkPort: os.Getenv("INFORM_UPLINK_PORT"),
			MAC:        strings.ToLower(os.Getenv("INFORM_MAC")),
			IP:         os.Getenv("INFORM_IP"),
		},
	}
	return c, c.validate()
}

func (c *Config) validate() error {
	var errs []error
	if !c.AuthDisabled && c.AuthPassword == "" {
		errs = append(errs, errors.New("AUTH_PASSWORD is required (or set AUTH_DISABLED=true)"))
	}
	if !c.Fake {
		if c.Brocade.Host == "" {
			errs = append(errs, errors.New("BROCADE_HOST is required unless BROCADE_FAKE=true"))
		}
		if c.Brocade.SNMPCommunity == "" && c.Brocade.SNMPv3User == "" {
			errs = append(errs, errors.New("set BROCADE_SNMP_COMMUNITY or BROCADE_SNMPV3_USER"))
		}
	}
	if c.Inform.Enabled {
		u, err := url.Parse(c.Inform.URL)
		if c.Inform.URL == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, errors.New("INFORM_URL must be an http(s) URL such as http://192.168.1.1:8080/inform when INFORM_ENABLED=true"))
		}
	}
	return errors.Join(errs...)
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

func envBool(k string) bool {
	b, _ := strconv.ParseBool(os.Getenv(k))
	return b
}

func envInt(k string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return n
	}
	return def
}

func envDuration(k string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(os.Getenv(k)); err == nil && d > 0 {
		return d
	}
	return def
}
