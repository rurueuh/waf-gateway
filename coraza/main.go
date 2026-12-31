package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"
)

const drain = 5 * time.Second

func main() {
	listen := flag.String("listen", "0.0.0.0:8080", "address for the proxy")
	tools := flag.String("tools", "", "address for /rules, /validate and /scan, off when empty")
	dir := flag.String("tenants-dir", "", "folder with the settings of the projects")
	file := flag.String("tenant-file", "{tenant}-waf-tenant", "name of the ConfigMap of a project")
	every := flag.Duration("reload-every", 2*time.Second, "how often the folder is read")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	if err := run(*listen, *tools, *dir, *file, *every); err != nil {
		slog.Error("stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(listen, tools, dir, file string, every time.Duration) error {
	if dir == "" {
		return errors.New("--tenants-dir is missing")
	}
	engine, err := newEngine()
	if err != nil {
		return fmt.Errorf("load the rules: %w", err)
	}
	tenants := newTenants(engine, dir, file)
	tenants.reload()
	service := newService(tenants, newGate())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go func() {
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				tenants.reload()
			}
		}
	}()

	var closing atomic.Bool
	servers := []*http.Server{newServer(listen, closeWhen(&closing, service.routes()))}
	if tools != "" {
		servers = append(servers, newServer(tools, service.toolRoutes()))
	}
	failed := make(chan error, len(servers))
	for _, s := range servers {
		go func() { failed <- s.ListenAndServe() }()
	}
	slog.Info("coraza listening", "listen", listen, "rules", len(engine.rules), "crs", engine.version, "tenants", tenants.count())
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	closing.Store(true)
	time.Sleep(drain)
	end, cancel := context.WithTimeout(context.Background(), drain)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(end)
	}
	return nil
}

func newServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 20}
}

func closeWhen(closing *atomic.Bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if closing.Load() {
			w.Header().Set("Connection", "close")
		}
		next.ServeHTTP(w, r)
	})
}
