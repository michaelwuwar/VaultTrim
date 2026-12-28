package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaulttrim/internal/engine"
)

func TestServerAllowlistAuthScanAndCSVExport(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "nas_media")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("TOS7-DATA"), 400)
	_ = os.WriteFile(filepath.Join(dataDir, "a.bin"), payload, 0o644)
	_ = os.WriteFile(filepath.Join(dataDir, "b.bin"), payload, 0o644)

	rootsFile := filepath.Join(tmp, "roots.json")
	cfg, _ := json.Marshal([]RootConfig{{ID: "media", Label: "Media Share", Path: dataDir}})
	_ = os.WriteFile(rootsFile, cfg, 0o600)

	srv := New(rootsFile, "", true)
	h := srv.Handler()

	// Unauthenticated request rejected
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/roots", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session, got %d", rr.Code)
	}

	// Authenticated roots list
	req := httptest.NewRequest(http.MethodGet, "/api/roots", nil)
	req.Header.Set("X-TOS-User", "admin")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Media Share") {
		t.Fatalf("unexpected /api/roots response: %d %s", rr.Code, rr.Body.String())
	}

	// Scan missing CSRF header rejected
	scanReq := httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(`{"root_id":"media"}`))
	scanReq.Header.Set("X-TOS-User", "admin")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, scanReq)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", rr.Code)
	}

	// Valid scan
	scanReq = httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(`{"root_id":"media","min_dup_bytes":100}`))
	scanReq.Header.Set("X-TOS-User", "admin")
	scanReq.Header.Set("X-VaultTrim-Request", "1")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, scanReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 scan, got %d %s", rr.Code, rr.Body.String())
	}
	var rep engine.Report
	if err := json.Unmarshal(rr.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.DuplicateFiles != 1 || rep.ReclaimableBytes != int64(len(payload)) {
		t.Fatalf("unexpected scan report: %+v", rep)
	}

	// CSV export for same session succeeds; another session gets 404
	csvReq := httptest.NewRequest(http.MethodGet, "/api/export.csv?root_id=media", nil)
	csvReq.Header.Set("X-TOS-User", "other-user")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, csvReq)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected session isolation 404, got %d", rr.Code)
	}

	csvReq = httptest.NewRequest(http.MethodGet, "/api/export.csv?root_id=media", nil)
	csvReq.Header.Set("X-TOS-User", "admin")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, csvReq)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "a.bin") {
		t.Fatalf("expected CSV rows, got %d %s", rr.Code, rr.Body.String())
	}
}
