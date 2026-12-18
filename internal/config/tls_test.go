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

type existingTLSCase struct {
	name       string
	policy     string
	submission uint16
	delivery   uint16
	wkd        uint16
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

	loaded, err := LoadFile(cfg.Path())
	if err != nil {
		t.Fatal(err)
	}

	configs := []*Config{cfg, loaded}

	for _, generated := range configs {
		if generated.MinimumTLSVersion("submission") != tls.VersionTLS13 || generated.MinimumTLSVersion("delivery") != tls.VersionTLS12 || generated.MinimumTLSVersion("wkd") != tls.VersionTLS12 {
			t.Fatalf("unexpected generated policy: %+v", generated.TLS)
		}
	}

	cfg.TLS.MinimumVersion = "1.3"
	cfg.TLS.MinimumVersionOverride = map[string]string{"delivery": "1.2", "submission": "1.3"}

	err = cfg.Save()
	if err != nil {
		t.Fatal(err)
	}

	loaded, err = LoadFile(cfg.Path())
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

func TestExistingTLSMinimumsSurviveUpdate(t *testing.T) {
	tests := []existingTLSCase{
		{"omitted", "", tls.VersionTLS12, tls.VersionTLS12, tls.VersionTLS12},
		{"global", `minimum_version: "1.2"`, tls.VersionTLS12, tls.VersionTLS12, tls.VersionTLS12},
		{"partial", `minimum_version_override: {delivery: "1.3"}`, tls.VersionTLS12, tls.VersionTLS13, tls.VersionTLS12},
		{"explicit", `minimum_version: "1.3", minimum_version_override: {submission: "1.2", wkd: "1.2"}`, tls.VersionTLS12, tls.VersionTLS13, tls.VersionTLS12},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			body := "domains:\n  - name: example.com\n    dkim:\n      selector: mail\n      private_key_file: dkim/mail.key\n"

			if test.policy != "" {
				body += "tls: {" + test.policy + "}\n"
			}

			path := writeYAML(t, t.TempDir(), "config.yml", body)

			before, err := UpdateFile(path)
			if err != nil {
				t.Fatal(err)
			}

			after, err := LoadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			configs := []*Config{before, after}

			for _, cfg := range configs {
				if cfg.MinimumTLSVersion("submission") != test.submission || cfg.MinimumTLSVersion("delivery") != test.delivery || cfg.MinimumTLSVersion("wkd") != test.wkd {
					t.Fatalf("existing TLS policy changed: %+v", cfg.TLS)
				}
			}
		})
	}
}

func TestDeliveryTLSWarnings(t *testing.T) {
	modes := []string{"required", "opportunistic", "opportunistic_insecure"}
	plaintext := []*bool{nil, new(false), new(true)}
	verification := []bool{false, true}

	for _, mode := range modes {
		for _, allow := range plaintext {
			for _, verify := range verification {
				cfg := Default()
				cfg.Delivery.TLSMode = mode
				cfg.Delivery.AllowPlaintext = allow
				cfg.Delivery.RequireValidMXTLSCert = verify

				warnings := strings.Join(cfg.Warnings(), "\n")

				plain := strings.Contains(warnings, "plaintext")
				insecure := strings.Contains(warnings, "certificate verification is disabled")

				if plain != cfg.Delivery.PlaintextAllowed() || insecure != cfg.Delivery.InsecureTLSAllowed() {
					t.Errorf("%s (plaintext allowed=%t, verify=%t): %s", mode, cfg.Delivery.PlaintextAllowed(), verify, warnings)
				}
			}
		}
	}
}
