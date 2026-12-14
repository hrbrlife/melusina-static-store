//go:build estatebootstrap || estate_bootstrap

package main

import "embed"

const omitLegacyInstaller = true

// Estate first installation uses the signed installer component. The
// historical bootstrap script is excluded from the compiled file system.
//
//go:embed ui/UI-MANIFEST.json ui/assets ui/icons ui/index.html ui/installation-policy.json ui/manifest.json ui/sw.js
var governedUI embed.FS
