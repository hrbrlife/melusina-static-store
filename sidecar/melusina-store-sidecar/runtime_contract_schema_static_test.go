package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hrbrlife/melusina-store-sidecar/internal/runtimecontract"
)

func TestEmbeddedRuntimeContractSchemaMatchesCanonicalSource(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	canonicalPath := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "schemas", "melusina-app-runtime-contract-v1.schema.json"))
	canonical, err := os.ReadFile(canonicalPath)
	if err != nil {
		t.Fatalf("read canonical runtime-contract schema: %v", err)
	}
	const legacyID = "https://bazaar.melusina-os.org/schemas/melusina-app-runtime-contract-v1.schema.json"
	if strings.ReplaceAll(string(canonical), legacyID, runtimecontract.SchemaURL) != embeddedRuntimeContractSchema {
		t.Fatalf("embedded runtime-contract schema drifted from %s", canonicalPath)
	}
	var schema struct {
		ID         string `json:"$id"`
		Properties map[string]struct {
			Const string `json:"const"`
		} `json:"properties"`
	}
	if err := json.Unmarshal([]byte(embeddedRuntimeContractSchema), &schema); err != nil {
		t.Fatalf("decode embedded runtime-contract schema: %v", err)
	}
	if schema.ID != runtimecontract.SchemaURL || schema.Properties["$schema"].Const != runtimecontract.SchemaURL {
		t.Fatalf("embedded identifiers = %q and %q, want %q", schema.ID, schema.Properties["$schema"].Const, runtimecontract.SchemaURL)
	}
}
