//go:build estatebootstrap || estate_bootstrap

package main

// First-install identity preparation gets both fields from the installer's
// authorized Store-host facts before it derives keys or creates shards.
const (
	defaultProgramID = ""
	defaultChainID   = ""
)
