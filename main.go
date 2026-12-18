// Command brocadectl is a web UI for a Brocade ICX switch that can also report the switch
// to a UniFi Network controller over the inform protocol.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/CS-5/brocadectl/internal/brocade"
	"github.com/CS-5/brocadectl/internal/brocade/fake"
	"github.com/CS-5/brocadectl/internal/brocade/runcfg"
	"github.com/CS-5/brocadectl/internal/brocade/snmp"
	"github.com/CS-5/brocadectl/internal/brocade/ssh"
	"github.com/CS-5/brocadectl/internal/config"
	"github.com/CS-5/brocadectl/internal/inform"
	"github.com/CS-5/brocadectl/internal/model"
	"github.com/CS-5/brocadectl/internal/store"
	"github.com/CS-5/brocadectl/internal/web"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var (
		collector brocade.Collector
		cli       brocade.CLI
		terminal  brocade.Terminal
		readCfg   store.ConfigReader
	)
	if cfg.Fake {
		fc, fcli := fake.New()
		collector, cli, terminal, readCfg = fc, fcli, fcli, fcli.ReadConfig
		slog.Warn("BROCADE_FAKE=true: serving fixture data, no switch is contacted")
	} else {
		sc := ssh.New(cfg.Brocade)
		collector, cli, terminal = snmp.New(cfg.Brocade), sc, sc
		readCfg = func(ctx context.Context) (*model.SwitchConfig, error) { return runcfg.Fetch(ctx, sc) }
	}

	st := store.New(collector, readCfg)
	go st.Run(ctx, cfg.PollInterval, cfg.ConfigRefresh)

	var informStatus func() inform.Status
	if cfg.Inform.Enabled {
		rep, err := newReporter(ctx, cfg, st)
		if err != nil {
			return err
		}
		informStatus = rep.Status
		go rep.Run(ctx)
		slog.Info("inform enabled", "url", cfg.Inform.URL)
	} else {
		slog.Info("inform disabled (set INFORM_ENABLED=true to report to a UniFi controller)")
	}

	handler := web.New(web.Deps{
		Store:        st,
		CLI:          cli,
		Terminal:     terminal,
		Inform:       informStatus,
		DefaultVLAN:  cfg.DefaultVLAN,
		AuthUser:     cfg.AuthUser,
		AuthPassword: cfg.AuthPassword,
		AuthDisabled: cfg.AuthDisabled,
		Fake:         cfg.Fake,
	})
	srv := &http.Server{Addr: cfg.ListenAddr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			slog.Warn("http server shutdown", "err", err)
		}
	}()
	slog.Info("listening", "addr", cfg.ListenAddr, "auth", !cfg.AuthDisabled)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func newReporter(ctx context.Context, cfg *config.Config, st *store.Store) (*inform.Reporter, error) {
	opts := inform.Options{
		URL:      cfg.Inform.URL,
		StateDir: cfg.Inform.StateDir,
		MAC:      cfg.Inform.MAC,
		IP:       cfg.Inform.IP,
		Model:    cfg.Inform.Model,
	}
	if cfg.Inform.UplinkPort != "" {
		p, ok := model.ParsePortID(cfg.Inform.UplinkPort)
		if !ok {
			return nil, fmt.Errorf("INFORM_UPLINK_PORT %q is not a unit/module/port such as 1/1/1", cfg.Inform.UplinkPort)
		}
		opts.UplinkPort = &p
	} else {
		slog.Warn("INFORM_UPLINK_PORT not set: the controller will not know which port faces the gateway")
	}
	if opts.IP == "" {
		opts.IP = resolveIP(ctx, cfg.Brocade.Host)
	}
	if opts.IP == "" {
		return nil, errors.New("set INFORM_IP: could not determine the switch management IP from BROCADE_HOST")
	}
	return inform.NewReporter(opts, func() *model.Snapshot {
		s, _ := st.Snapshot()
		return s
	}), nil
}

func resolveIP(ctx context.Context, host string) string {
	if host == "" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if a.IP.To4() != nil {
			return a.IP.String()
		}
	}
	return ""
}

func healthcheck() int {
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/healthz", nil)
	if err != nil {
		return 1
	}
	res, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return 1
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
