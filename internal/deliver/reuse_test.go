package deliver_test

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/coalaura/outboxd/internal/deliver"
	"github.com/coalaura/outboxd/internal/queue"
)

func TestReuseTLSConnectionAcrossRecipientDomains(t *testing.T) {
	cert, roots, _ := mintCert(t, "mx.ex.com")
	mx := &fakeMX{startTLS: true, cert: cert, ext8bit: true, extUTF8: true}
	addr := startFakeMX(t, mx)
	spool := openQueue(t)

	cfg := deliverCfg()
	cfg.Delivery.TLSMode = "required"

	d := deliver.New(cfg, spool, memLog{})
	d.SetTLSRootCAs(roots)

	wireMX(t, d, "ex.com", "mx.ex.com", addr)

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}

	d.SetResolver(&fakeResolver{
		mx: map[string][]*net.MX{
			"ex.com":    {{Host: "mx.ex.com.", Pref: 10}},
			"other.com": {{Host: "mx.ex.com.", Pref: 10}},
		},
		ips: map[string][]net.IP{"mx.ex.com": {net.ParseIP(host)}},
	})

	cancel, done := runDeliverer(t, d)

	t.Cleanup(func() {
		cancel()
		<-done
	})

	addEnvelope(t, spool, "reuse1", "first@ex.com", "one@ex.com", "ex.com", false, false, nil)
	awaitQueueEmpty(t, spool)

	addEnvelope(t, spool, "reuse2", "second@ex.com", "two@other.com", "other.com", true, true, nil)
	awaitQueueEmpty(t, spool)

	if mx.conns.Load() != 1 {
		t.Fatalf("connections = %d, want one shared TLS connection", mx.conns.Load())
	}

	mx.mu.Lock()
	session := mx.sessions[0].snapshot()
	mx.mu.Unlock()

	if !session.TLS || session.SNI != "mx.ex.com" {
		t.Fatalf("TLS = %v, SNI = %q", session.TLS, session.SNI)
	}

	var (
		handshakes int
		probes     int
		messages   int
	)

	for _, command := range session.Commands {
		switch {
		case command == "STARTTLS":
			handshakes++
		case command == "NOOP":
			probes++
		case strings.HasPrefix(command, "MAIL FROM:"):
			messages++
		}
	}

	if handshakes != 1 || probes != 1 || messages != 2 {
		t.Fatalf("commands = %v", session.Commands)
	}

	if !strings.Contains(session.MailLine, "second@ex.com") || !strings.Contains(session.MailLine, "SMTPUTF8") || !strings.Contains(session.MailLine, "BODY=8BITMIME") {
		t.Fatalf("second MAIL = %q", session.MailLine)
	}
}

func awaitQueueEmpty(t *testing.T, spool *queue.Queue) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for {
		messages, _ := spool.Stats()
		if messages == 0 {
			return
		}

		if time.Now().After(deadline) {
			t.Fatal("queue did not finish")
		}

		time.Sleep(time.Millisecond)
	}
}
