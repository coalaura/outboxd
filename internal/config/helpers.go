package config

import (
	"crypto/tls"
	"strings"
	"time"
)

// MinimumTLSVersion returns the validated TLS floor for submission, delivery or wkd.
func (cfg *Config) MinimumTLSVersion(path string) uint16 {
	version, ok := cfg.TLS.MinimumVersionOverride[path]
	if !ok {
		version = cfg.TLS.MinimumVersion
	}

	return tlsVersion(version)
}

// Allows reports whether the user may send as the given address. Exact entries
// compare local-parts byte-for-byte and domains case-insensitively. Wildcards
// authorize every local-part in their domain.
func (u User) Allows(address string) bool {
	address = strings.TrimSpace(address)

	at := strings.LastIndexByte(address, '@')
	if at <= 0 || at == len(address)-1 {
		return false
	}

	local := address[:at]
	domain := address[at+1:]

	for _, sender := range u.AllowedSenders {
		if strings.HasPrefix(sender, "*@") && strings.EqualFold(sender[2:], domain) {
			return true
		}

		senderAt := strings.LastIndexByte(sender, '@')
		if senderAt > 0 && sender[:senderAt] == local && strings.EqualFold(sender[senderAt+1:], domain) {
			return true
		}
	}

	return false
}

// Duration parses a duration that Validate already accepted.
func Duration(value string) time.Duration {
	duration, _ := time.ParseDuration(value)

	return duration
}

func tlsVersion(version string) uint16 {
	switch version {
	case "1.2":
		return tls.VersionTLS12
	case "1.3":
		return tls.VersionTLS13
	default:
		return 0
	}
}
