package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreDecisionKeyCreationIsExclusiveAndReadable(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "decision.seed")
	const store = "alpha-lab"
	if _, err := prepareStoreDecisionKey(path, store, false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("readback of a missing key returned %v", err)
	}
	type result struct {
		report storeDecisionKeyReport
		err    error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			report, err := prepareStoreDecisionKey(path, store, true)
			results <- result{report: report, err: err}
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	if first.err != nil || !errors.Is(second.err, os.ErrExist) {
		t.Fatalf("expected one successful creation and one conflict, got %v and %v", first.err, second.err)
	}
	readback, err := prepareStoreDecisionKey(path, store, false)
	if err != nil || readback != first.report {
		t.Fatalf("created key changed on readback: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "decision.seed" {
		t.Fatalf("unexpected files after concurrent preparation: %v", err)
	}
	linked := filepath.Join(t.TempDir(), "linked-directory")
	if err := os.Symlink(dir, linked); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareStoreDecisionKey(filepath.Join(linked, "decision.seed"), store, false); err == nil {
		t.Fatal("readback followed a decision directory symlink")
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareStoreDecisionKey(path, store, false); err == nil {
		t.Fatal("readback accepted a group-readable seed")
	}
}

func TestEstateCatalogUsesThePreparedDecisionKey(t *testing.T) {
	credentials := t.TempDir()
	if err := os.Chmod(credentials, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(credentials, catalogSelectionCredential)
	report, err := prepareStoreDecisionKey(path, "alpha-lab", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := testConfig(t)
	cfg.StoreAuthority = "fixture-authority"
	cfg.BootIdentity.ShardsDir = "/fixture/shards"
	cfg.CatalogGenerationRoot = t.TempDir()
	cfg.PublicBaseURL = "https://" + cfg.Domain
	cfg.RPCURL = "https://rpc.example.org"
	cfg.CatalogSelection = &CatalogSelectionConfig{InstallID: "estate-catalog-test", StoreDecisionKey: report.DecisionKey}
	if _, err := loadCatalogSelectionSigner(cfg, credentials); err != nil {
		t.Fatal(err)
	}
	cfg.CatalogSelection.StoreDecisionKey = "ml-dsa-65:unrelated"
	if _, err := loadCatalogSelectionSigner(cfg, credentials); err == nil {
		t.Fatal("accepted the prepared key for a different enrolled key")
	}
	cfg.CatalogSelection.StoreDecisionKey = report.DecisionKey
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.WriteAt([]byte("g"), int64(decisionSeedFileSize()-2))
	if err := errors.Join(err, file.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCatalogSelectionSigner(cfg, credentials); err == nil {
		t.Fatal("accepted a seed with a tampered public fingerprint")
	}
}
