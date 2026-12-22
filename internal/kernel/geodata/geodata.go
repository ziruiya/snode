package geodata

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/ziruiya/xboard-node/internal/httpua"
	"github.com/ziruiya/xboard-node/internal/nlog"
)

// F-N-13-09: downloads are pinned to a specific upstream release and
// verified against the SHA-256 digest published for that release's
// asset (GitHub release asset digest). The previous releases/latest
// floating URLs let a replaced release or transport silently swap in
// an arbitrary geo database. To move to a newer release, update the
// tag and the digest together.
const (
	singboxGeoIPURL   = "https://github.com/SagerNet/sing-geoip/releases/download/20261212/geoip.db"
	singboxGeoSiteURL = "https://github.com/SagerNet/sing-geosite/releases/download/20261220104844/geosite.db"
	xrayGeoIPURL      = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612212203/geoip.dat"
	xrayGeoSiteURL    = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612212203/geosite.dat"
)

// expectedSHA256 maps a geo database file name to the SHA-256 of the
// pinned release asset above. Files without an entry are downloaded
// without digest verification (and a warning is logged).
var expectedSHA256 = map[string]string{
	"geoip.db":    "093703c41bc539eefa0d6f70c20219166739608001716cc3ce746396e2ac63ed",
	"geosite.db":  "c7a251fd351e6cdfb3a328f6a07ca9a8e200ba5361b0f318a0117dbdcbe8dbfe",
	"geoip.dat":   "ccffaf79d3d76e0474ebdf5c9abc33cd6912f68a22898abddf32c8c063f0eeef",
	"geosite.dat": "a5cb3b92ad037a8dd2c7e92e6e73ee108113df53a31ef40dd1fbe4dacb84c376",
}

// maxGeoFileAge bounds how long a downloaded geo database is trusted
// before Ensure refreshes it (F-N-13-10).
const maxGeoFileAge = 7 * 24 * time.Hour

// maxGeoDownloadSize caps a single geo database download so a broken
// or hijacked endpoint cannot fill the disk (F-N-13-12). The largest
// current asset is ~17 MiB; the cap leaves generous headroom.
const maxGeoDownloadSize = 256 << 20

var httpClient = &http.Client{Timeout: 10 * time.Minute}

func Ensure(dir string, needGeoIP, needGeoSite bool, kernelType string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create geo_data_dir %q: %w", dir, err)
	}

	type entry struct {
		name string
		url  string
	}

	var files []entry
	if kernelType == "singbox" {
		if needGeoIP {
			files = append(files, entry{"geoip.db", singboxGeoIPURL})
		}
		if needGeoSite {
			files = append(files, entry{"geosite.db", singboxGeoSiteURL})
		}
	} else {
		if needGeoIP {
			files = append(files, entry{"geoip.dat", xrayGeoIPURL})
		}
		if needGeoSite {
			files = append(files, entry{"geosite.dat", xrayGeoSiteURL})
		}
	}

	var firstErr error
	for _, f := range files {
		if err := ensureFile(dir, f.name, f.url); err != nil {
			nlog.Core().Warn("geo database auto-download failed", "file", f.name, "error", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func ensureFile(dir, name, url string) error {
	dst := filepath.Join(dir, name)
	expected := expectedSHA256[name]
	if fi, err := os.Stat(dst); err == nil && fi.Size() > 0 {
		// F-N-13-10: existence alone no longer proves readiness.
		// A file whose digest does not match the pinned release is
		// corrupt or tampered with and must be re-downloaded; a
		// stale file is refreshed. A failed refresh of a stale but
		// intact file keeps the old copy rather than breaking the
		// node.
		if expected != "" {
			sum, herr := hashFile(dst)
			if herr == nil && sum != expected {
				nlog.Core().Warn("geo database checksum mismatch, re-downloading", "file", name)
				return atomicDownload(dst, url, expected)
			}
		}
		if time.Since(fi.ModTime()) < maxGeoFileAge {
			return nil
		}
		nlog.Core().Info("geo database stale, refreshing", "file", name)
		if err := atomicDownload(dst, url, expected); err != nil {
			nlog.Core().Warn("geo database refresh failed, keeping existing file", "file", name, "error", err)
			return nil
		}
		return nil
	}
	nlog.Core().Info("geo database missing, downloading automatically", "file", name, "url", url)
	if err := atomicDownload(dst, url, expected); err != nil {
		return err
	}
	if fi, err := os.Stat(dst); err == nil {
		nlog.Core().Info("geo database ready", "file", name, "size_kb", fi.Size()/1024)
	}
	return nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func atomicDownload(dst, url string, expected string) error {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("http get %s: %w", url, err)
	}
	httpua.Apply(req)
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("http get %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP status from %s: %s", url, resp.Status)
	}

	// F-N-13-11: a unique temp file per download — concurrent Ensure
	// calls for the same destination no longer share dst+".tmp" and
	// truncate each other's downloads.
	tmpFile, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmp := tmpFile.Name()
	defer os.Remove(tmp)

	h := sha256.New()
	// F-N-13-12: cap the response body size.
	written, err := io.Copy(io.MultiWriter(tmpFile, h), io.LimitReader(resp.Body, maxGeoDownloadSize+1))
	if err != nil {
		tmpFile.Close()
		return fmt.Errorf("write geo database: %w", err)
	}
	if written > maxGeoDownloadSize {
		tmpFile.Close()
		return fmt.Errorf("geo database from %s exceeds %d bytes", url, maxGeoDownloadSize)
	}
	if written == 0 {
		tmpFile.Close()
		return fmt.Errorf("geo database from %s is empty", url)
	}
	// F-N-13-09: verify the digest before the file becomes the
	// database the kernel loads.
	if expected != "" {
		if sum := hex.EncodeToString(h.Sum(nil)); sum != expected {
			tmpFile.Close()
			return fmt.Errorf("geo database checksum mismatch from %s: got sha256 %s", url, sum)
		}
	} else {
		nlog.Core().Warn("geo database downloaded without checksum verification", "url", url)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		return fmt.Errorf("rename to destination: %w", err)
	}
	return nil
}
