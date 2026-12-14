//go:build estatebootstrap || estate_bootstrap

package main

import (
	"encoding/json"
	"strings"
	"testing"

	primitives "github.com/melusina-os/melusina-solana-primitives"
)

func TestEstateLoadConfigRequiresExplicitLicenseRegistry(t *testing.T) {
	registry := testRegistryProgram
	for _, test := range []struct {
		name    string
		program any
		error   string
	}{
		{name: "omitted", error: "program_id is required"},
		{name: "empty", program: "", error: "program_id is required"},
		{name: "whitespace", program: "  ", error: "program_id is required"},
		{name: "invalid", program: "bad program", error: "program_id is invalid"},
		{name: "system program", program: (primitives.Pubkey{}).Base58(), error: "program_id must identify a license registry"},
		{name: "configured registry", program: registry},
	} {
		t.Run(test.name, func(t *testing.T) {
			doc := map[string]any{
				"domain":           "store.example.org",
				"license_nft_mint": registry,
				"release_squads_authority": ReleaseSquadsAuthority{
					Multisig: registry, Vault: registry, ProgramID: registry,
				},
			}
			if test.program != nil {
				doc["program_id"] = test.program
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfig(writeRawTmpConfig(t, string(raw)))
			if test.error != "" {
				if err == nil || !strings.Contains(err.Error(), test.error) {
					t.Fatalf("LoadConfig error = %v, want %q", err, test.error)
				}
				return
			}
			if err != nil || cfg.ProgramID != registry {
				t.Fatalf("configured registry = %q, err = %v", cfg.ProgramID, err)
			}
		})
	}
}
