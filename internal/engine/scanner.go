// Package engine implements a strictly read-only three-stage duplicate finder
// and storage hotspot analyzer designed for NAS volumes.
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	DefaultMaxFiles    = 150000
	DefaultMinDupBytes = 1024 // Skip tiny files under 1 KiB for duplicate hashing by default
	DefaultStaleDays   = 180
	quickSampleBytes   = 4096
)

type ScanOptions struct {
	MaxFiles     int
	MinDupBytes  int64
	StaleDays    int
	TopLarge     int
	TopFolders   int
	TopDupGroups int
}

type FileEntry struct {
	RelPath  string `json:"rel_path"`
	Size     int64  `json:"size"`
	ModTime  string `json:"mod_time"`
	Ext      string `json:"ext"`
	AgeDays  int    `json:"age_days"`
	fullPath string
}

type DuplicateGroup struct {
	SHA256           string      `json:"sha256"`
	Size             int64       `json:"size"`
	Count            int         `json:"count"`
	ReclaimableBytes int64       `json:"reclaimable_bytes"`
	Files            []FileEntry `json:"files"`
}

type FolderStat struct {
	RelPath   string `json:"rel_path"`
	FileCount int    `json:"file_count"`
	TotalSize int64  `json:"total_size"`
}

type ExtStat struct {
	Ext       string `json:"ext"`
	FileCount int    `json:"file_count"`
	TotalSize int64  `json:"total_size"`
}

type Report struct {
	RootID           string           `json:"root_id"`
	RootLabel        string           `json:"root_label"`
	ScannedAt        string           `json:"scanned_at"`
	DurationMS       int64            `json:"duration_ms"`
	Complete         bool             `json:"complete"`
	Warnings         []string         `json:"warnings"`
	TotalFiles       int              `json:"total_files"`
	TotalDirs        int              `json:"total_dirs"`
	TotalBytes       int64            `json:"total_bytes"`
	SkippedSymlinks  int              `json:"skipped_symlinks"`
	SkippedErrors    int              `json:"skipped_errors"`
	DuplicateGroups  []DuplicateGroup `json:"duplicate_groups"`
	DuplicateFiles   int              `json:"duplicate_files"`
	ReclaimableBytes int64            `json:"reclaimable_bytes"`
	TopFolders       []FolderStat     `json:"top_folders"`
	Extensions       []ExtStat        `json:"extensions"`
	LargestFiles     []FileEntry      `json:"largest_files"`
	StaleLargeFiles  []FileEntry      `json:"stale_large_files"`
}

var errMaxFiles = errors.New("reached maximum file scan limit")

func normalizeOptions(opts ScanOptions) ScanOptions {
	if opts.MaxFiles <= 0 || opts.MaxFiles > 500000 {
		opts.MaxFiles = DefaultMaxFiles
	}
	if opts.MinDupBytes < 0 {
		opts.MinDupBytes = DefaultMinDupBytes
	}
	if opts.StaleDays <= 0 {
		opts.StaleDays = DefaultStaleDays
	}
	if opts.TopLarge <= 0 {
		opts.TopLarge = 25
	}
	if opts.TopFolders <= 0 {
		opts.TopFolders = 20
	}
	if opts.TopDupGroups <= 0 {
		opts.TopDupGroups = 100
	}
	return opts
}

func quickFingerprint(path string, size int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	buf := make([]byte, quickSampleBytes)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", err
	}
	h.Write(buf[:n])

	if size > quickSampleBytes {
		off := size - quickSampleBytes
		if off < int64(n) {
			off = int64(n)
		}
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			return "", err
		}
		n2, err := io.ReadFull(f, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return "", err
		}
		h.Write(buf[:n2])
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func fullSHA256(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	buf := make([]byte, 64*1024)
	for {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		n, err := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ScanDirectory performs a strictly read-only audit of rootPath.
func ScanDirectory(ctx context.Context, rootID, rootLabel, rootPath string, opts ScanOptions) (Report, error) {
	start := time.Now()
	opts = normalizeOptions(opts)

	cleanRoot, err := filepath.Abs(rootPath)
	if err != nil {
		return Report{}, err
	}
	info, err := os.Lstat(cleanRoot)
	if err != nil {
		return Report{}, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return Report{}, errors.New("root must be a plain directory")
	}

	rep := Report{
		RootID:          rootID,
		RootLabel:       rootLabel,
		ScannedAt:       start.UTC().Format(time.RFC3339),
		Complete:        true,
		Warnings:        []string{},
		DuplicateGroups: []DuplicateGroup{},
		TopFolders:      []FolderStat{},
		Extensions:      []ExtStat{},
		LargestFiles:    []FileEntry{},
		StaleLargeFiles: []FileEntry{},
	}

	var allFiles []FileEntry
	sizeBuckets := make(map[int64][]FileEntry)
	folderTotals := make(map[string]*FolderStat)
	extTotals := make(map[string]*ExtStat)
	now := time.Now()

	walkErr := filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			rep.Complete = false
			return ctx.Err()
		}
		if err != nil {
			rep.SkippedErrors++
			rep.Complete = false
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			rep.SkippedSymlinks++
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path != cleanRoot {
				rep.TotalDirs++
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if len(allFiles) >= opts.MaxFiles {
			rep.Complete = false
			rep.Warnings = append(rep.Warnings, "Reached maximum file scan limit; results are partial.")
			return errMaxFiles
		}

		fi, err := d.Info()
		if err != nil {
			rep.SkippedErrors++
			rep.Complete = false
			return nil
		}
		rel, err := filepath.Rel(cleanRoot, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		ext := strings.ToLower(filepath.Ext(rel))
		if ext == "" {
			ext = "(no ext)"
		}
		ageDays := int(now.Sub(fi.ModTime()).Hours() / 24)
		if ageDays < 0 {
			ageDays = 0
		}

		entry := FileEntry{
			RelPath:  rel,
			Size:     fi.Size(),
			ModTime:  fi.ModTime().UTC().Format("2006-01-02"),
			Ext:      ext,
			AgeDays:  ageDays,
			fullPath: path,
		}
		allFiles = append(allFiles, entry)
		rep.TotalFiles++
		rep.TotalBytes += entry.Size

		// Aggregate top-level & second-level folder buckets
		dirKey := filepath.ToSlash(filepath.Dir(rel))
		if dirKey == "." {
			dirKey = "/"
		} else {
			segs := strings.Split(dirKey, "/")
			if len(segs) > 2 {
				dirKey = segs[0] + "/" + segs[1]
			}
		}
		fsStat, ok := folderTotals[dirKey]
		if !ok {
			fsStat = &FolderStat{RelPath: dirKey}
			folderTotals[dirKey] = fsStat
		}
		fsStat.FileCount++
		fsStat.TotalSize += entry.Size

		exStat, ok := extTotals[ext]
		if !ok {
			exStat = &ExtStat{Ext: ext}
			extTotals[ext] = exStat
		}
		exStat.FileCount++
		exStat.TotalSize += entry.Size

		if entry.Size >= opts.MinDupBytes {
			sizeBuckets[entry.Size] = append(sizeBuckets[entry.Size], entry)
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, context.Canceled) && !errors.Is(walkErr, errMaxFiles) {
		rep.Complete = false
		rep.Warnings = append(rep.Warnings, walkErr.Error())
	}

	// Stage 2 & 3: Quick 4KB head+tail fingerprint -> Full SHA-256 verification
	for size, bucket := range sizeBuckets {
		if len(bucket) < 2 {
			continue
		}
		quickMap := make(map[string][]FileEntry)
		for _, f := range bucket {
			if ctx.Err() != nil {
				rep.Complete = false
				break
			}
			fp, err := quickFingerprint(f.fullPath, size)
			if err != nil {
				rep.SkippedErrors++
				rep.Complete = false
				continue
			}
			quickMap[fp] = append(quickMap[fp], f)
		}

		for _, qBucket := range quickMap {
			if len(qBucket) < 2 {
				continue
			}
			fullMap := make(map[string][]FileEntry)
			for _, f := range qBucket {
				if ctx.Err() != nil {
					rep.Complete = false
					break
				}
				digest, err := fullSHA256(ctx, f.fullPath)
				if err != nil {
					rep.SkippedErrors++
					rep.Complete = false
					continue
				}
				fullMap[digest] = append(fullMap[digest], f)
			}
			for digest, dupFiles := range fullMap {
				if len(dupFiles) < 2 {
					continue
				}
				sort.Slice(dupFiles, func(i, j int) bool { return dupFiles[i].RelPath < dupFiles[j].RelPath })
				reclaim := size * int64(len(dupFiles)-1)
				rep.DuplicateFiles += len(dupFiles) - 1
				rep.ReclaimableBytes += reclaim
				rep.DuplicateGroups = append(rep.DuplicateGroups, DuplicateGroup{
					SHA256:           digest,
					Size:             size,
					Count:            len(dupFiles),
					ReclaimableBytes: reclaim,
					Files:            dupFiles,
				})
			}
		}
	}

	// Sort duplicate groups by reclaimable bytes descending
	sort.Slice(rep.DuplicateGroups, func(i, j int) bool {
		if rep.DuplicateGroups[i].ReclaimableBytes != rep.DuplicateGroups[j].ReclaimableBytes {
			return rep.DuplicateGroups[i].ReclaimableBytes > rep.DuplicateGroups[j].ReclaimableBytes
		}
		return rep.DuplicateGroups[i].SHA256 < rep.DuplicateGroups[j].SHA256
	})
	if len(rep.DuplicateGroups) > opts.TopDupGroups {
		rep.DuplicateGroups = rep.DuplicateGroups[:opts.TopDupGroups]
	}

	// Top folders
	for _, st := range folderTotals {
		rep.TopFolders = append(rep.TopFolders, *st)
	}
	sort.Slice(rep.TopFolders, func(i, j int) bool { return rep.TopFolders[i].TotalSize > rep.TopFolders[j].TotalSize })
	if len(rep.TopFolders) > opts.TopFolders {
		rep.TopFolders = rep.TopFolders[:opts.TopFolders]
	}

	// Extension breakdown
	for _, st := range extTotals {
		rep.Extensions = append(rep.Extensions, *st)
	}
	sort.Slice(rep.Extensions, func(i, j int) bool { return rep.Extensions[i].TotalSize > rep.Extensions[j].TotalSize })
	if len(rep.Extensions) > 15 {
		rep.Extensions = rep.Extensions[:15]
	}

	// Largest & stale large files
	sorted := make([]FileEntry, len(allFiles))
	copy(sorted, allFiles)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Size != sorted[j].Size {
			return sorted[i].Size > sorted[j].Size
		}
		return sorted[i].RelPath < sorted[j].RelPath
	})
	if len(sorted) > opts.TopLarge {
		rep.LargestFiles = sorted[:opts.TopLarge]
	} else {
		rep.LargestFiles = sorted
	}
	for _, f := range sorted {
		if f.AgeDays >= opts.StaleDays && f.Size >= opts.MinDupBytes {
			rep.StaleLargeFiles = append(rep.StaleLargeFiles, f)
			if len(rep.StaleLargeFiles) >= opts.TopLarge {
				break
			}
		}
	}

	if rep.SkippedErrors > 0 {
		rep.Warnings = append(rep.Warnings, "Some entries could not be read due to permissions or I/O errors.")
	}
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep, nil
}
