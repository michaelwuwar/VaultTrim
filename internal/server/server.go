// Package server exposes a strictly read-only HTTP API and WebUI for VaultTrim.
package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"vaulttrim/internal/engine"
)

type RootConfig struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Path  string `json:"path"`
}

type PublicRoot struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

type Server struct {
	rootsFile string
	webDir    string
	requireID bool

	mu      sync.Mutex
	reports map[string]engine.Report // keyed by session+rootID
}

func New(rootsFile, webDir string, requireProxyAuth bool) *Server {
	return &Server{
		rootsFile: rootsFile,
		webDir:    webDir,
		requireID: requireProxyAuth,
		reports:   make(map[string]engine.Report),
	}
}

func (s *Server) loadRoots() ([]RootConfig, error) {
	if s.rootsFile == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(s.rootsFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var roots []RootConfig
	if err := json.Unmarshal(raw, &roots); err != nil {
		return nil, err
	}
	var valid []RootConfig
	seen := make(map[string]bool)
	for _, r := range roots {
		r.ID = strings.TrimSpace(r.ID)
		r.Label = strings.TrimSpace(r.Label)
		r.Path = strings.TrimSpace(r.Path)
		if r.ID == "" || r.Path == "" || seen[r.ID] || !filepath.IsAbs(r.Path) {
			continue
		}
		if r.Label == "" {
			r.Label = r.ID
		}
		seen[r.ID] = true
		valid = append(valid, r)
	}
	return valid, nil
}

func (s *Server) sessionKey(r *http.Request) (string, bool) {
	if !s.requireID {
		return "local", true
	}
	// TOS reverse proxy passes user/session markers; require non-empty auth marker
	for _, hdr := range []string{"X-Forwarded-User", "X-TOS-User", "X-Auth-User", "Cookie"} {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			if len(v) > 64 {
				v = v[:64]
			}
			return hdr + ":" + v, true
		}
	}
	return "", false
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":      true,
			"app":     "VaultTrim",
			"version": "1.0.0",
			"mode":    "read-only",
		})
	})

	mux.HandleFunc("/api/roots", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
			return
		}
		if _, ok := s.sessionKey(r); !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing TOS session"})
			return
		}
		roots, err := s.loadRoots()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load roots.json"})
			return
		}
		pub := make([]PublicRoot, 0, len(roots))
		for _, rt := range roots {
			pub = append(pub, PublicRoot{ID: rt.ID, Label: rt.Label})
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"roots": pub})
	})

	mux.HandleFunc("/api/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
			return
		}
		sess, ok := s.sessionKey(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing TOS session"})
			return
		}
		if s.requireID && r.Header.Get("X-VaultTrim-Request") != "1" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing CSRF header"})
			return
		}
		var req struct {
			RootID      string `json:"root_id"`
			MinDupBytes int64  `json:"min_dup_bytes"`
			StaleDays   int    `json:"stale_days"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
			return
		}
		roots, err := s.loadRoots()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read roots config"})
			return
		}
		var target *RootConfig
		for i := range roots {
			if roots[i].ID == req.RootID {
				target = &roots[i]
				break
			}
		}
		if target == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "root not authorized"})
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		rep, err := engine.ScanDirectory(ctx, target.ID, target.Label, target.Path, engine.ScanOptions{
			MinDupBytes: req.MinDupBytes,
			StaleDays:   req.StaleDays,
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.mu.Lock()
		s.reports[sess+"::"+target.ID] = rep
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, rep)
	})

	mux.HandleFunc("/api/export.csv", func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.sessionKey(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing TOS session"})
			return
		}
		rootID := strings.TrimSpace(r.URL.Query().Get("root_id"))
		s.mu.Lock()
		rep, found := s.reports[sess+"::"+rootID]
		s.mu.Unlock()
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "run a scan first"})
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="vaulttrim-duplicates.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"group_sha256", "file_size_bytes", "copies_in_group", "reclaimable_bytes", "rel_path", "mod_time"})
		for _, g := range rep.DuplicateGroups {
			for _, f := range g.Files {
				_ = cw.Write([]string{
					g.SHA256[:16],
					strconv.FormatInt(g.Size, 10),
					strconv.Itoa(g.Count),
					strconv.FormatInt(g.ReclaimableBytes, 10),
					f.RelPath,
					f.ModTime,
				})
			}
		}
		cw.Flush()
	})

	if s.webDir != "" {
		fs := http.FileServer(http.Dir(s.webDir))
		mux.Handle("/", fs)
	}
	return mux
}
