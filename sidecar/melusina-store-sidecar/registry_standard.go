//go:build !estatebootstrap && !estate_bootstrap

package main

const defaultLicenseProgramID = "7anRCW8UAFwdSAAxkrK7TmptukNKY74nZrNPfRKzzWLb"

var programID = mustPubkey(defaultLicenseProgramID)
