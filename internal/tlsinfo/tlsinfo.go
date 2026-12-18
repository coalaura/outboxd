// Package tlsinfo formats negotiated TLS parameters for SMTP debug logs.
package tlsinfo

import (
	"crypto/tls"
	"fmt"
)

// Summary reports the negotiated key exchange independently of the certificate key.
func Summary(state *tls.ConnectionState) string {
	exchange := state.CurveID.String()

	if state.CurveID == 0 {
		exchange = "unknown"
	}

	var postQuantum bool

	switch state.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		postQuantum = true
	}

	return fmt.Sprintf("version=%q cipher=%s key_exchange=%s post_quantum=%t", tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), exchange, postQuantum)
}
