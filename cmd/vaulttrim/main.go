package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"vaulttrim/internal/server"
)

func main() {
	socketPath := flag.String("socket", "", "Unix domain socket path for TOS 7 reverse proxy")
	listenAddr := flag.String("listen", "", "Loopback TCP address for local desktop mode (e.g. 127.0.0.1:8787)")
	rootsFile := flag.String("roots-file", "", "Path to JSON list of administrator-authorized read-only directories")
	webDir := flag.String("web-dir", "", "Path to static WebUI directory")
	flag.Parse()

	if (*socketPath == "" && *listenAddr == "") || (*socketPath != "" && *listenAddr != "") {
		log.Fatal("specify exactly one of --socket or --listen")
	}

	// Default web-dir next to binary if not supplied
	uiDir := *webDir
	if uiDir == "" {
		if exe, err := os.Executable(); err == nil {
			cand := filepath.Join(filepath.Dir(filepath.Dir(exe)), "webui")
			if fi, err := os.Stat(cand); err == nil && fi.IsDir() {
				uiDir = cand
			}
		}
	}

	requireProxyAuth := *socketPath != ""
	srv := server.New(*rootsFile, uiDir, requireProxyAuth)
	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	var ln net.Listener
	var err error
	if *socketPath != "" {
		if err := os.MkdirAll(filepath.Dir(*socketPath), 0o755); err != nil {
			log.Fatalf("socket dir error: %v", err)
		}
		_ = os.Remove(*socketPath)
		ln, err = net.Listen("unix", *socketPath)
		if err != nil {
			log.Fatalf("unix listen error: %v", err)
		}
		if err := os.Chmod(*socketPath, 0o660); err != nil {
			log.Printf("chmod socket warning: %v", err)
		}
		defer os.Remove(*socketPath)
		fmt.Printf("VaultTrim listening on unix://%s (read-only)\n", *socketPath)
	} else {
		ln, err = net.Listen("tcp", *listenAddr)
		if err != nil {
			log.Fatalf("tcp listen error: %v", err)
		}
		fmt.Printf("VaultTrim listening on http://%s (read-only)\n", *listenAddr)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve error: %v", err)
	}
}
