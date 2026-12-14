package main

import (
	_ "embed"
	"net/http"
	"strconv"
	"strings"

	"github.com/hrbrlife/melusina-store-sidecar/internal/runtimecontract"
)

const runtimeContractSchemaPath = "/schemas/melusina-app-runtime-contract-v1.schema.json"

// Keep the schema shape in the governed ELF and bind its identifier to the
// same build-time constant the release validator uses.
//
//go:embed runtime-contract-schema/melusina-app-runtime-contract-v1.schema.json
var runtimeContractSchemaTemplate string

var embeddedRuntimeContractSchema = strings.ReplaceAll(runtimeContractSchemaTemplate, "RUNTIME_CONTRACT_SCHEMA_ID", runtimecontract.SchemaURL)

func isEmbeddedRuntimeContractSchemaPath(urlPath string) bool {
	return urlPath == runtimeContractSchemaPath
}

func serveEmbeddedRuntimeContractSchema(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/schema+json")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("Content-Length", strconv.Itoa(len(embeddedRuntimeContractSchema)))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(embeddedRuntimeContractSchema))
}
