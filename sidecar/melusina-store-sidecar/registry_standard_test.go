//go:build !estatebootstrap && !estate_bootstrap

package main

import "testing"

func TestStandardStoreDefaultsLicenseRegistry(t *testing.T) {
	doc := `{"domain":"store.example.org","license_nft_mint":"LIC","release_squads_authority":{"multisig":"` + testStoreAuthority + `","vault":"` + testStoreAuthority + `","program_id":"` + testStoreAuthority + `"}}`
	cfg, err := LoadConfig(writeRawTmpConfig(t, doc))
	if err != nil || cfg.ProgramID != defaultLicenseProgramID {
		t.Fatalf("default registry = %q, err = %v", cfg.ProgramID, err)
	}
}
