package certs

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/coalaura/outboxd/internal/config"
)

type submissionTLSMinimumCase struct {
	name      string
	global    string
	override  string
	peerMax   uint16
	wantError bool
}

func TestSubmissionTLSMinimumVersion(t *testing.T) {
	fixture, _, err := ensureWithDir(t, t.TempDir(), "self_signed")
	if err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(fixture.certificate.Leaf)

	tests := []submissionTLSMinimumCase{
		{name: "default rejects 1.2", peerMax: tls.VersionTLS12, wantError: true},
		{name: "default accepts 1.3", peerMax: tls.VersionTLS13},
		{name: "inherit 1.2", global: "1.2", peerMax: tls.VersionTLS12},
		{name: "inherit 1.3 rejects 1.2", global: "1.3", peerMax: tls.VersionTLS12, wantError: true},
		{name: "lower submission minimum", global: "1.3", override: "1.2", peerMax: tls.VersionTLS12},
		{name: "raise submission minimum", global: "1.2", override: "1.3", peerMax: tls.VersionTLS12, wantError: true},
		{name: "inherit 1.3 accepts 1.3", global: "1.3", peerMax: tls.VersionTLS13},
		{name: "override 1.3 accepts 1.3", global: "1.2", override: "1.3", peerMax: tls.VersionTLS13},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Server.Hostname = "mail.test.example"
			cfg.TLS.Mode = "files"
			cfg.TLS.CertificateFile = fixture.certificateFile
			cfg.TLS.PrivateKeyFile = fixture.privateKeyFile

			if test.global != "" {
				cfg.TLS.MinimumVersion = test.global
				cfg.TLS.MinimumVersionOverride = map[string]string{"delivery": "1.2", "wkd": "1.2"}
			}

			if test.override != "" {
				cfg.TLS.MinimumVersionOverride["submission"] = test.override
			}

			keeper, err := Load(cfg)
			if err != nil {
				t.Fatal(err)
			}

			serverConfig := keeper.Config()
			if serverConfig.CipherSuites != nil || serverConfig.CurvePreferences != nil {
				t.Fatal("expected Go's default cipher suites and key exchanges")
			}

			serverConn, clientConn := net.Pipe()
			defer serverConn.Close()
			defer clientConn.Close()

			deadline := time.Now().Add(5 * time.Second)

			_ = serverConn.SetDeadline(deadline)
			_ = clientConn.SetDeadline(deadline)

			serverResult := make(chan error, 1)

			go func() {
				server := tls.Server(serverConn, serverConfig)
				serverResult <- server.Handshake()
			}()

			client := tls.Client(clientConn, &tls.Config{
				ServerName: "mail.test.example",
				RootCAs:    roots,
				MinVersion: tls.VersionTLS12,
				MaxVersion: test.peerMax,
			})

			err = client.Handshake()
			serverErr := <-serverResult

			if (err != nil) != test.wantError || (serverErr != nil) != test.wantError {
				t.Fatalf("client error = %v, server error = %v, want error %v", err, serverErr, test.wantError)
			}
		})
	}
}
