//go:build !estatebootstrap && !estate_bootstrap

package main

import "embed"

const omitLegacyInstaller = false

//go:embed ui
var governedUI embed.FS
