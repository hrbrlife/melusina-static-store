package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/hrbrlife/melusina-store-sidecar/catalogselection"
)

func TestEstateCatalogPointerSignsTheCurrentAuthorizedProjection(t *testing.T) {
	cfg, _ := testConfig(t)
	operator := newTestIdentity(t, "estate-catalog-store", cfg.LicenseNFTMint, cfg.Domain)
	cfg.StoreAuthority = operator.Public().SignPubkeyB58
	cfg.ServeVerifyTTLSeconds = -1
	cfg.CatalogGenerationRoot = t.TempDir()
	cfg.PublicBaseURL = "https://" + cfg.Domain
	cfg.BootIdentity.ShardsDir = "/fixture/shards"
	cfg.RPCURL = "https://rpc.example.org"

	seed, public := estateCatalogTestKey(t)
	cfg.CatalogSelection = &CatalogSelectionConfig{
		InstallID: "estate-catalog-test", StoreDecisionKey: "ml-dsa-65:" + base64.RawURLEncoding.EncodeToString(public.Bytes()),
	}
	credentials := t.TempDir()
	if err := os.WriteFile(filepath.Join(credentials, catalogSelectionCredential), seed[:], 0400); err != nil {
		t.Fatal(err)
	}
	signer, err := loadCatalogSelectionSigner(cfg, credentials)
	if err != nil {
		t.Fatal(err)
	}

	activeID, retiredID := strings.Repeat("a", 52), strings.Repeat("c", 52)
	active := variantFixture(t, cfg, randPubkeyB58(t), "production")
	retired := variantFixture(t, cfg, randPubkeyB58(t), "retired")
	rows := []map[string]any{
		writeEstateCatalogFixture(t, cfg.DistDir, activeID, active),
		writeEstateCatalogFixture(t, cfg.DistDir, retiredID, retired),
	}
	source := mustJSON(t, map[string]any{"apps": rows})
	if err := os.MkdirAll(filepath.Join(cfg.DistDir, "apps"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.DistDir, "apps", "index.json"), source, 0644); err != nil {
		t.Fatal(err)
	}
	sourcePointer := writeProjectionPointer(t, cfg.DistDir, cfg, operator, activeID, pkgBase(active), active, source)
	writeProjectionPointer(t, cfg.DistDir, cfg, operator, retiredID, pkgBase(retired), retired, source)

	generations := AppCatalogGenerationStore{Root: cfg.CatalogGenerationRoot}
	snapshot, err := generations.BootstrapFromFlat(cfg.DistDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		err := filepath.WalkDir(snapshot.Root, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && entry.IsDir() {
				return os.Chmod(path, 0700)
			}
			return err
		})
		if err != nil {
			t.Error(err)
		}
	})
	mock := newMockChainReader()
	pinReleaseActive(mock, active)
	pinReleaseActive(mock, retired)
	gate := newServeGate(cfg, mock, requestScopedStatic{flat: http.NotFoundHandler()}, operator)
	gate.estateCatalogSigner = signer
	handler := newGenerationHTTP(generations, gate)

	pointerRoute := "/apps/pointers/" + activeID + ".json"
	check := func(wantApps int) AppCatalogPointer {
		t.Helper()
		index := serveGet(t, handler, http.MethodGet, "/apps/index.json")
		res := serveGet(t, handler, http.MethodGet, pointerRoute)
		if index.Code != http.StatusOK || res.Code != http.StatusOK || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("index %d, pointer %d: %s", index.Code, res.Code, res.Body)
		}
		if len(catalogAppIDs(t, index.Body.Bytes())) != wantApps {
			t.Fatalf("unexpected catalog after chain projection: %s", index.Body)
		}
		var got AppCatalogPointer
		if err := catalogselection.DecodeExact(res.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(index.Body.Bytes())
		if got.Schema != catalogselection.EstateSchema || got.CatalogSHA256 != hex.EncodeToString(hash[:]) ||
			got.AppID != sourcePointer.AppID || got.PackageID != sourcePointer.PackageID ||
			got.AppHash != sourcePointer.AppHash || got.ReleaseHash != sourcePointer.ReleaseHash {
			t.Fatalf("estate pointer differs from the served selection: %+v", got)
		}
		checkEstateCatalogProof(t, got, cfg.CatalogSelection.InstallID, public)
		return got
	}
	original := check(2)
	listing := mock.storeListing[retired.listingPDA]
	listing.status = storeListingStatusDelisted
	mock.storeListing[retired.listingPDA] = listing
	projected := check(1)
	if original.CatalogSHA256 == projected.CatalogSHA256 {
		t.Fatal("delisting kept the unfiltered catalog digest")
	}
	if got := serveGet(t, handler, http.MethodGet, "/apps/pointers/"+retiredID+".json"); got.Code != http.StatusNotFound {
		t.Fatalf("delisted app pointer returned %d", got.Code)
	}
	if got := serveGet(t, handler, http.MethodHead, pointerRoute); got.Code != http.StatusOK || got.Body.Len() != 0 {
		t.Fatalf("HEAD returned %d and %d body bytes", got.Code, got.Body.Len())
	}
	originalBytes, err := readSnapshotFileBounded(snapshot, "apps/pointers/"+activeID+".json", maxAppCatalogJSONBytes)
	if err != nil || !bytes.Equal(originalBytes, mustJSON(t, sourcePointer)) {
		t.Fatal("estate serving changed the signed internal pointer")
	}
	gate.estateCatalogSigner = nil
	if got := serveGet(t, handler, http.MethodGet, pointerRoute); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing estate signer returned %d", got.Code)
	}
}

func TestEstateCatalogSelectionRejectsAnUnenrolledCredential(t *testing.T) {
	seed, public := estateCatalogTestKey(t)
	foreign, _ := estateCatalogTestKey(t)
	key := "ml-dsa-65:" + base64.RawURLEncoding.EncodeToString(public.Bytes())
	if _, err := catalogselection.NewEstateSigner("some-install", key, &foreign); err == nil {
		t.Fatal("foreign credential matched the enrolled Store decision key")
	}
	if _, err := catalogselection.NewEstateSigner("deploy id with spaces", key, &seed); err == nil {
		t.Fatal("accepted a noncanonical estate scope")
	}
}

func TestEstateCatalogCredentialMustBePrivate(t *testing.T) {
	cfg, _ := testConfig(t)
	cfg.CatalogGenerationRoot = t.TempDir()
	cfg.PublicBaseURL = "https://" + cfg.Domain
	cfg.BootIdentity.ShardsDir = "/fixture/shards"
	cfg.RPCURL = "https://rpc.example.org"
	seed, public := estateCatalogTestKey(t)
	cfg.CatalogSelection = &CatalogSelectionConfig{
		InstallID: "estate-catalog-test", StoreDecisionKey: "ml-dsa-65:" + base64.RawURLEncoding.EncodeToString(public.Bytes()),
	}
	dir := t.TempDir()
	if _, err := loadCatalogSelectionSigner(cfg, dir); err == nil {
		t.Fatal("configured estate accepted a missing credential")
	}
	credential := filepath.Join(dir, catalogSelectionCredential)
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, seed[:], 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, credential); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCatalogSelectionSigner(cfg, dir); err == nil {
		t.Fatal("configured estate followed a credential symlink")
	}
	if err := os.Rename(other, credential); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(credential, 0444); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCatalogSelectionSigner(cfg, dir); err == nil {
		t.Fatal("configured estate accepted world-readable signing material")
	}
}

func estateCatalogTestKey(t *testing.T) ([mldsa65.SeedSize]byte, *mldsa65.PublicKey) {
	t.Helper()
	var seed [mldsa65.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	key, _ := mldsa65.NewKeyFromSeed(&seed)
	return seed, key
}

func writeEstateCatalogFixture(t *testing.T, root, appID string, f publishFixture) map[string]any {
	t.Helper()
	for file, data := range map[string][]byte{
		"packages/" + pkgBase(f):                     f.spk,
		"signatures/" + appID + "/metadata.json":     f.metadata,
		"attest/" + appID + "/RELEASE.json":          mustJSON(t, f.rel),
		"attest/" + appID + "/RUNTIME-CONTRACT.json": f.runtimeContract,
	} {
		target := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	digest := sha256.Sum256(f.spk)
	return map[string]any{
		"appId": appID, "packageId": pkgBase(f), "sha256": hex.EncodeToString(digest[:]),
		"version": f.rel.Version, "marketingVersion": f.rel.Version, "versionNumber": 1,
		"attest": map[string]string{"appHash": f.rel.AppHash, "releaseHash": f.rel.ReleaseHash},
	}
}

func checkEstateCatalogProof(t *testing.T, p AppCatalogPointer, installID string, key *mldsa65.PublicKey) {
	t.Helper()
	parts := strings.Split(p.OperatorSignature, ".")
	encode := base64.RawURLEncoding.EncodeToString
	fingerprint := sha256.Sum256(key.Bytes())
	if len(parts) != 7 || parts[0] != "ml-dsa-65-v1" || parts[1] != encode([]byte(installID)) ||
		parts[2] != encode([]byte("store.catalog-selection")) || parts[3] != encode([]byte(p.AppID)) ||
		parts[4] != hex.EncodeToString(fingerprint[:]) {
		t.Fatal("estate proof scope differs")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[6])
	message := []byte(strings.Join(parts[:6], "."))
	if err != nil || !mldsa65.Verify(key, message, []byte("melusina.estate.proof.v1"), sig) {
		t.Fatal("invalid ML-DSA-65 catalog selection signature")
	}
	parts[1] = encode([]byte("foreign-install"))
	if mldsa65.Verify(key, []byte(strings.Join(parts[:6], ".")), []byte("melusina.estate.proof.v1"), sig) {
		t.Fatal("estate proof was valid for a foreign installation")
	}
}
