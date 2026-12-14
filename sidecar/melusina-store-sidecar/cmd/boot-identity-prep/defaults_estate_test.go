//go:build estatebootstrap || estate_bootstrap

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEstateIdentityPreparationRefusesMissingRegistryOrChainBeforeWriting(t *testing.T) {
	for _, missing := range []string{"-program-id", "-chain-id"} {
		t.Run(missing, func(t *testing.T) {
			shards := filepath.Join(t.TempDir(), "shards")
			args := []string{
				"-shards-dir", shards, "-license-mint", randPubkeyB58(t),
				"-domain", "store.example.org", "-sidecar-id", "store",
				"-binary", "/installer/sidecar", "-tls-cert", "/installer/cert.pem",
			}
			if missing == "-chain-id" {
				args = append(args, "-program-id", randPubkeyB58(t))
			} else {
				args = append(args, "-chain-id", "solana:fixture")
			}
			var report bytes.Buffer
			if err := run(args, &report); err == nil || !strings.Contains(err.Error(), "missing required flags: "+missing) {
				t.Fatalf("expected refusal for %s, got %v", missing, err)
			}
			if _, err := os.Lstat(shards); !os.IsNotExist(err) || report.Len() != 0 {
				t.Fatalf("preparation produced shard state or a report after refusing %s: %v", missing, err)
			}
		})
	}
}
