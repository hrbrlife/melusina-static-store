package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/hrbrlife/melusina-store-sidecar/catalogselection"
)

const catalogSelectionCredential = "store-catalog-selection-seed"

// CatalogSelectionConfig pins the commissioned Store decision key without
// placing its private material in the signed Store component or its JSON.
type CatalogSelectionConfig struct {
	InstallID        string `json:"install_id"`
	StoreDecisionKey string `json:"store_decision_key"`
}

func loadCatalogSelectionSigner(cfg Config, credentialsDir string) (*catalogselection.EstateSigner, error) {
	if cfg.CatalogSelection == nil {
		return nil, nil
	}
	if cfg.StoreAuthority == "" || cfg.BootIdentity.ShardsDir == "" || cfg.CatalogGenerationRoot == "" || cfg.RPCURL == "" {
		return nil, errors.New("estate catalog selection requires the governed Store identity, immutable generations and chain reader")
	}
	origin, err := url.Parse(cfg.PublicBaseURL)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.Hostname() != cfg.Domain ||
		origin.User != nil || (origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" ||
		origin.ForceQuery || origin.Fragment != "" {
		return nil, errors.New("estate catalog origin must match the governed Store domain")
	}
	if !filepath.IsAbs(credentialsDir) || filepath.Clean(credentialsDir) != credentialsDir || credentialsDir == "/" {
		return nil, errors.New("catalog signing credential directory is unavailable")
	}
	dirFD, err := syscall.Open(credentialsDir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("catalog signing credential directory is unavailable")
	}
	defer syscall.Close(dirFD)
	fd, err := syscall.Openat(dirFD, catalogSelectionCredential, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("catalog signing credential is unavailable")
	}
	f := os.NewFile(uintptr(fd), catalogSelectionCredential)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || (info.Mode().Perm() != 0400 && info.Mode().Perm() != 0600) ||
		(info.Size() != catalogselection.EstateSeedSize && info.Size() != int64(decisionSeedFileSize())) ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("catalog signing credential is not a private seed file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(decisionSeedFileSize()+1)))
	defer clear(raw)
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, errors.New("catalog signing credential is invalid")
	}
	var seed [catalogselection.EstateSeedSize]byte
	defer clear(seed[:])
	if len(raw) == len(seed) {
		copy(seed[:], raw)
	} else if err := decodeDecisionSeed(raw, &seed); err != nil {
		return nil, errors.New("catalog signing credential is invalid")
	}
	return catalogselection.NewEstateSigner(cfg.CatalogSelection.InstallID, cfg.CatalogSelection.StoreDecisionKey, &seed)
}

// matchEstateCatalogRow binds the verified internal pointer to the one
// selected package from the exact signed index and its chain-gated release.
func matchEstateCatalogRow(index []byte, rel ReleaseJSON, p AppCatalogPointer) error {
	if rel.AppHash != p.AppHash || rel.ReleaseHash != p.ReleaseHash || rel.Version != p.Version {
		return errors.New("estate selection differs from the verified release")
	}
	if err := catalogselection.ValidateJSON(index, nil, 0); err != nil {
		return err
	}
	var document struct {
		Apps []struct {
			AppID            string `json:"appId"`
			PackageID        string `json:"packageId"`
			Version          string `json:"version"`
			MarketingVersion string `json:"marketingVersion"`
			NativeVersion    int    `json:"versionNumber"`
			SHA256           string `json:"sha256"`
			Attest           struct {
				AppHash     string `json:"appHash"`
				ReleaseHash string `json:"releaseHash"`
			} `json:"attest"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(index, &document); err != nil {
		return err
	}
	matches := 0
	for _, row := range document.Apps {
		if row.AppID != p.AppID {
			continue
		}
		matches++
		if row.PackageID != p.PackageID || row.Version != p.Version || row.MarketingVersion != p.Version ||
			row.NativeVersion <= 0 || !isLowerHex(row.SHA256, 64) || !strings.HasPrefix(row.SHA256, row.PackageID) ||
			row.Attest.AppHash != p.AppHash || row.Attest.ReleaseHash != p.ReleaseHash {
			return errors.New("estate selection differs from its catalog row")
		}
	}
	if matches != 1 {
		return errors.New("estate selection requires a unique catalog row")
	}
	return nil
}
