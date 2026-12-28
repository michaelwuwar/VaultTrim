package engine

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeBytes(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestScanDirectoryDuplicatesAndHotspots(t *testing.T) {
	dir := t.TempDir()

	// Exact duplicate pair (12 KiB each, tests > 4KiB head+tail + full SHA-256)
	dupPayload := bytes.Repeat([]byte("VAULTTRIM-DUP-BLOCK-"), 640)
	writeBytes(t, filepath.Join(dir, "movies", "clip_a.mp4"), dupPayload)
	writeBytes(t, filepath.Join(dir, "backup", "clip_a_copy.mp4"), dupPayload)

	// Same size AND same head/tail as dupPayload, but modified in the middle!
	// Must NOT be falsely grouped as duplicate (verifies Stage 3 full SHA-256).
	midDiff := append([]byte(nil), dupPayload...)
	midDiff[len(midDiff)/2] ^= 0xFF
	writeBytes(t, filepath.Join(dir, "movies", "clip_modified.mp4"), midDiff)

	// Stale large file (200 days old)
	stalePath := filepath.Join(dir, "archives", "old_backup.tar")
	writeBytes(t, stalePath, bytes.Repeat([]byte("Z"), 20000))
	oldTime := time.Now().AddDate(0, 0, -210)
	if err := os.Chtimes(stalePath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	// Tiny file below MinDupBytes
	writeBytes(t, filepath.Join(dir, "notes.txt"), []byte("hi"))

	rep, err := ScanDirectory(context.Background(), "media", "Media", dir, ScanOptions{
		MinDupBytes: 1024,
		StaleDays:   180,
	})
	if err != nil {
		t.Fatalf("ScanDirectory failed: %v", err)
	}
	if !rep.Complete {
		t.Fatalf("expected Complete=true, warnings=%v", rep.Warnings)
	}
	if rep.TotalFiles != 5 {
		t.Fatalf("expected 5 files, got %d", rep.TotalFiles)
	}
	if len(rep.DuplicateGroups) != 1 {
		t.Fatalf("expected exactly 1 duplicate group (middle-diff rejected), got %d", len(rep.DuplicateGroups))
	}
	if rep.DuplicateGroups[0].Count != 2 || rep.ReclaimableBytes != int64(len(dupPayload)) {
		t.Fatalf("unexpected dup metrics: %+v", rep.DuplicateGroups[0])
	}
	if len(rep.StaleLargeFiles) != 1 || rep.StaleLargeFiles[0].RelPath != "archives/old_backup.tar" {
		t.Fatalf("expected stale archive file, got %+v", rep.StaleLargeFiles)
	}
	if len(rep.TopFolders) < 3 || len(rep.Extensions) < 3 {
		t.Fatalf("expected populated hotspots: folders=%d exts=%d", len(rep.TopFolders), len(rep.Extensions))
	}
}

func TestScanDirectoryMaxFilesPartial(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 6; i++ {
		writeBytes(t, filepath.Join(dir, "f"+string(rune('a'+i))+".bin"), bytes.Repeat([]byte{byte(i)}, 2048))
	}
	rep, err := ScanDirectory(context.Background(), "r1", "R1", dir, ScanOptions{MaxFiles: 3})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if rep.Complete {
		t.Fatal("expected Complete=false when hitting MaxFiles")
	}
	if rep.TotalFiles != 3 {
		t.Fatalf("expected 3 scanned files, got %d", rep.TotalFiles)
	}
}
