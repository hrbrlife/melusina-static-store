//go:build estatebootstrap || estate_bootstrap

package main

import "testing"

func TestEstateCatalogRehydrationUsesConfiguredPublicOrigin(t *testing.T) {
	const origin = "https://store.recovery.example"
	cfg := Config{PublicBaseURL: origin}
	if got, err := cfg.catalogRehydrationOrigin(); err != nil || got != origin {
		t.Fatalf("rehydration origin = %q, err = %v", got, err)
	}
	for _, invalid := range []string{"", "http://store.recovery.example", origin + "/", origin + "?", origin + "#", origin + ":0", origin + ":65536", "https://user@store.recovery.example", "https:///"} {
		cfg.PublicBaseURL = invalid
		if _, err := cfg.catalogRehydrationOrigin(); err == nil {
			t.Errorf("accepted invalid rehydration origin %q", invalid)
		}
	}
}
