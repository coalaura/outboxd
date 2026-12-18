package tlsinfo

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestSummary(t *testing.T) {
	state := tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, CurveID: tls.X25519}
	want := `version="TLS 1.2" cipher=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 key_exchange=X25519 post_quantum=false`

	got := Summary(&state)
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	state.Version = tls.VersionTLS13
	state.CipherSuite = tls.TLS_AES_128_GCM_SHA256

	exchanges := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}

	for _, exchange := range exchanges {
		state.CurveID = exchange

		got = Summary(&state)
		if !strings.Contains(got, "key_exchange="+exchange.String()+" post_quantum=true") {
			t.Errorf("unexpected post-quantum summary: %s", got)
		}
	}
}
