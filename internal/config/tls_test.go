package config

import (
	"crypto/tls"
	"maps"
	"path/filepath"
	"strings"
	"testing"
)

type tlsVersionCase struct {
	version string
	want    uint16
}

type tlsInvalidOverrideCase struct {
	name    string
	path    string
	version string
}

func TestMinimumTLSVersion(t *testing.T) {
	versions := []tlsVersionCase{
		{version: "1.2", want: tls.VersionTLS12},
		{version: "1.3", want: tls.VersionTLS13},
	}

	paths := []string{"submission", "delivery", "wkd"}

	for _, global := range versions {
		for _, path := range paths {
			for _, override := range versions {
				t.Run(global.version+"/"+path+"/"+override.version, func(t *testing.T) {
					cfg := Default()
					cfg.TLS.MinimumVersion = global.version
					cfg.TLS.MinimumVersionOverride = map[string]string{path: override.version}

					err := cfg.Validate()
					if err != nil {
						t.Fatal(err)
					}

					for _, candidate := range paths {
						want := global.want

						if candidate == path {
							want = override.want
						}

						got := cfg.MinimumTLSVersion(candidate)
						if got != want {
							t.Fatalf("%s minimum = %#x, want %#x", candidate, got, want)
						}
					}
				})
			}
		}
	}
}

func TestTLSVersionValidation(t *testing.T) {
	invalidVersions := []string{"", "1.0", "1.1", "1.4", "TLS1.3"}

	for _, version := range invalidVersions {
		cfg := Default()
		cfg.TLS.MinimumVersion = version

		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "tls.minimum_version must be") {
			t.Fatalf("global version %q: %v", version, err)
		}
	}

	tests := []tlsInvalidOverrideCase{
		{name: "unknown path", path: "smtp", version: "1.2"},
		{name: "case sensitive path", path: "WKD", version: "1.3"},
		{name: "empty version", path: "submission", version: ""},
		{name: "obsolete version", path: "delivery", version: "1.1"},
		{name: "unsupported version", path: "wkd", version: "1.4"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := Default()
			cfg.TLS.MinimumVersionOverride = map[string]string{test.path: test.version}

			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "tls.minimum_version_override") {
				t.Fatalf("override accepted or unexpected error: %v", err)
			}
		})
	}
}

func TestTLSVersionOverrideRoundTrip(t *testing.T) {
	cfg, _, err := EnsurePath(filepath.Join(t.TempDir(), "outboxd.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	paths := []string{"submission", "delivery", "wkd"}

	for _, path := range paths {
		if cfg.MinimumTLSVersion(path) != tls.VersionTLS12 {
			t.Fatalf("unexpected default for %s", path)
		}
	}

	cfg.TLS.MinimumVersion = "1.3"
	cfg.TLS.MinimumVersionOverride = map[string]string{"delivery": "1.2", "submission": "1.3"}

	err = cfg.Save()
	if err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadFile(cfg.Path())
	if err != nil {
		t.Fatal(err)
	}

	if loaded.TLS.MinimumVersion != cfg.TLS.MinimumVersion || !maps.Equal(loaded.TLS.MinimumVersionOverride, cfg.TLS.MinimumVersionOverride) {
		t.Fatalf("TLS policy changed during save/load: %+v", loaded.TLS)
	}

	if loaded.MinimumTLSVersion("wkd") != tls.VersionTLS13 {
		t.Fatal("omitted WKD override did not inherit the global minimum")
	}
}
