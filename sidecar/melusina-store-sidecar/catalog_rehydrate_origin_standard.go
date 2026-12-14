//go:build !estatebootstrap && !estate_bootstrap

package main

func (Config) catalogRehydrationOrigin() (string, error) {
	return "https://bazaar.melusina-os.org", nil
}
