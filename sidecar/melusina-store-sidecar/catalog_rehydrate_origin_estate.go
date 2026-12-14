//go:build estatebootstrap || estate_bootstrap

package main

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

func (cfg Config) catalogRehydrationOrigin() (string, error) {
	base, err := url.Parse(cfg.PublicBaseURL)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || strings.HasSuffix(base.Host, ":") ||
		(&url.URL{Scheme: "https", Host: base.Host}).String() != cfg.PublicBaseURL {
		return "", errors.New("rehydration requires public_base_url to be an HTTPS origin")
	}
	if text := base.Port(); text != "" {
		port, err := strconv.ParseUint(text, 10, 16)
		if err != nil || port == 0 {
			return "", errors.New("rehydration public_base_url has an invalid port")
		}
	}
	return cfg.PublicBaseURL, nil
}
