//go:build estatebootstrap || estate_bootstrap

package main

import "github.com/hrbrlife/melusina-attest/pda"

const defaultLicenseProgramID = ""

// Every chain-facing entry point loads the configured registry before deriving
// addresses or starting an RPC reader.
var programID pda.Pubkey
