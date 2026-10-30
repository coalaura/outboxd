package deliver

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coalaura/outboxd/internal/queue"
)

const sessionTestBody = "Subject: reuse\r\n\r\nhello\r\n"

type sessionFailureCase struct {
	name      string
	reply     string
	wantError bool
	wantState queue.Status
}

type sessionTestPeer struct {
	connections atomic.Int64
	messages    atomic.Int64
	probes      atomic.Int64
	finalReply  string
	stale       bool
	silent      bool
	wg          sync.WaitGroup
}

type delayedCloseConn struct {
	net.Conn
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *delayedCloseConn) Close() error {
	c.once.Do(func() {
		close(c.started)
	})

	<-c.release

	return c.Conn.Close()
}

func (p *sessionTestPeer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	client, server := net.Pipe()

	p.connections.Add(1)

	p.wg.Go(func() {
		p.serve(server)
	})

	return client, nil
}

func (p *sessionTestPeer) serve(conn net.Conn) {
	defer conn.Close()

	text := textproto.NewConn(conn)

	err := text.PrintfLine("220 ready")
	if err != nil {
		return
	}

	for {
		line, err := text.ReadLine()
		if err != nil {
			return
		}

		reply := "250 ok"

		switch {
		case strings.HasPrefix(line, "EHLO"):
			reply = "250-test\r\n250-8BITMIME\r\n250 SMTPUTF8"
		case line == "NOOP":
			p.probes.Add(1)

			if p.stale {
				return
			}

			if p.silent {
				_, _ = io.Copy(io.Discard, conn)

				return
			}
		case strings.Contains(line, "temporary@"):
			reply = "450 retry later"
		case strings.Contains(line, "permanent@"):
			reply = "550 unknown recipient"
		case line == "DATA":
			err = text.PrintfLine("354 send body")
			if err != nil {
				return
			}

			_, err = io.Copy(io.Discard, text.DotReader())
			if err != nil {
				return
			}

			p.messages.Add(1)

			if p.finalReply == "drop" {
				return
			}

			if p.finalReply != "" {
				reply = p.finalReply
			}
		case line == "QUIT":
			return
		}

		err = text.PrintfLine("%s", reply)
		if err != nil {
			return
		}
	}
}

func TestSessionReuseAfterAttemptCancellation(t *testing.T) {
	peer := &sessionTestPeer{}
	d := newSessionTestDeliverer(t, peer)

	for range 3 {
		ctx, cancel := context.WithCancel(context.Background())

		envelope := sessionTestEnvelope("dest@example.com")
		done, err := d.send(ctx, envelope, mxCandidate{host: "mx.example.com"}, 0, []int{0})

		cancel()

		if err != nil || !done || envelope.Recipients[0].Status != queue.StatusSent {
			t.Fatalf("send = %v, %v, recipients = %+v", done, err, envelope.Recipients)
		}
	}

	if peer.connections.Load() != 1 || peer.messages.Load() != 3 || peer.probes.Load() != 2 {
		t.Fatalf("connections = %d, messages = %d, probes = %d", peer.connections.Load(), peer.messages.Load(), peer.probes.Load())
	}
}

func TestSessionStaleProbeReconnectsBeforeMail(t *testing.T) {
	peer := &sessionTestPeer{stale: true}
	d := newSessionTestDeliverer(t, peer)

	for range 2 {
		envelope := sessionTestEnvelope("dest@example.com")

		done, err := d.send(context.Background(), envelope, mxCandidate{host: "mx.example.com"}, 0, []int{0})
		if !done || err != nil {
			t.Fatalf("send = %v, %v", done, err)
		}
	}

	if peer.connections.Load() != 2 || peer.messages.Load() != 2 || peer.probes.Load() != 1 {
		t.Fatalf("connections = %d, messages = %d, probes = %d", peer.connections.Load(), peer.messages.Load(), peer.probes.Load())
	}
}

func TestSessionSilentProbeReconnectsBeforeMail(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peer := &sessionTestPeer{silent: true}

		d := newSessionTestDeliverer(t, peer)
		d.command = 5 * time.Minute

		envelope := sessionTestEnvelope("dest@example.com")

		done, err := d.send(context.Background(), envelope, mxCandidate{host: "mx.example.com"}, 0, []int{0})
		if !done || err != nil {
			t.Fatalf("first send = %v, %v", done, err)
		}

		envelope = sessionTestEnvelope("next@example.com")

		started := time.Now()

		done, err = d.send(context.Background(), envelope, mxCandidate{host: "mx.example.com"}, 0, []int{0})

		if !done || err != nil || envelope.Recipients[0].Status != queue.StatusSent {
			t.Fatalf("fallback send = %v, %v, recipients = %+v", done, err, envelope.Recipients)
		}

		elapsed := time.Since(started)
		if elapsed != 2*time.Second {
			t.Fatalf("silent probe delayed fallback by %v, want 2s", elapsed)
		}

		if peer.connections.Load() != 2 || peer.messages.Load() != 2 || peer.probes.Load() != 1 {
			t.Fatalf("connections = %d, messages = %d, probes = %d", peer.connections.Load(), peer.messages.Load(), peer.probes.Load())
		}
	})
}

func TestClientReuseProbeRespectsAttemptDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer peer.Close()

		go func() {
			_, _ = io.Copy(io.Discard, peer)
		}()

		client := NewClient(conn, 5*time.Minute, 5*time.Minute)
		defer client.Close()

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()

		client.bindContext(ctx)

		started := time.Now()

		err := client.noop()
		if err == nil {
			t.Fatal("silent peer probe succeeded")
		}

		elapsed := time.Since(started)
		if elapsed != time.Second {
			t.Fatalf("probe took %v, want attempt deadline of 1s", elapsed)
		}
	})
}

func TestSessionDataFailureIsNotReusedOrReplayed(t *testing.T) {
	cases := []sessionFailureCase{
		{name: "temporary", reply: "450 retry", wantError: true, wantState: queue.StatusPending},
		{name: "permanent", reply: "550 rejected", wantState: queue.StatusFailed},
		{name: "lost acknowledgment", reply: "drop", wantError: true, wantState: queue.StatusPending},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			peer := &sessionTestPeer{finalReply: test.reply}
			d := newSessionTestDeliverer(t, peer)

			for range 2 {
				envelope := sessionTestEnvelope("dest@example.com")
				_, err := d.send(context.Background(), envelope, mxCandidate{host: "mx.example.com"}, 0, []int{0})

				if (err != nil) != test.wantError || envelope.Recipients[0].Status != test.wantState {
					t.Fatalf("error = %v, recipients = %+v", err, envelope.Recipients)
				}
			}

			if peer.connections.Load() != 2 || peer.messages.Load() != 2 || peer.probes.Load() != 0 {
				t.Fatalf("connections = %d, messages = %d, probes = %d", peer.connections.Load(), peer.messages.Load(), peer.probes.Load())
			}
		})
	}
}

func TestSessionPartialRecipientsRemainIndependent(t *testing.T) {
	peer := &sessionTestPeer{}
	d := newSessionTestDeliverer(t, peer)

	envelope := sessionTestEnvelope("accepted@example.com", "temporary@example.com", "permanent@example.com")

	done, err := d.send(context.Background(), envelope, mxCandidate{host: "mx.example.com"}, 0, []int{0, 1, 2})
	if done || err == nil {
		t.Fatalf("send = %v, %v", done, err)
	}

	want := []queue.Status{queue.StatusSent, queue.StatusPending, queue.StatusFailed}

	for index, status := range want {
		if envelope.Recipients[index].Status != status {
			t.Fatalf("recipients = %+v", envelope.Recipients)
		}
	}

	envelope = sessionTestEnvelope("next@example.com")

	done, err = d.send(context.Background(), envelope, mxCandidate{host: "mx.example.com"}, 0, []int{0})
	if !done || err != nil || peer.connections.Load() != 1 || peer.messages.Load() != 2 {
		t.Fatalf("send = %v, %v, connections = %d, messages = %d", done, err, peer.connections.Load(), peer.messages.Load())
	}
}

func TestSessionReuseRequiresCurrentFilteredIP(t *testing.T) {
	peer := &sessionTestPeer{}

	d := newSessionTestDeliverer(t, peer)
	d.cfg.Delivery.AllowPrivateDestinations = false

	envelope := sessionTestEnvelope("dest@example.com")

	_, err := d.send(context.Background(), envelope, mxCandidate{host: "mx.example.com"}, 0, []int{0})
	if err != nil {
		t.Fatal(err)
	}

	d.SetResolver(&fixedResolver{ips: map[string][]net.IP{"mx.example.com": {net.ParseIP("127.0.0.1")}}})

	envelope = sessionTestEnvelope("dest@example.com")

	_, err = d.send(context.Background(), envelope, mxCandidate{host: "mx.example.com"}, 0, []int{0})
	if err == nil || peer.connections.Load() != 1 || peer.messages.Load() != 1 || peer.probes.Load() != 0 {
		t.Fatalf("filtered destination: error = %v, connections = %d, messages = %d, probes = %d", err, peer.connections.Load(), peer.messages.Load(), peer.probes.Load())
	}

	d.SetResolver(&fixedResolver{ips: map[string][]net.IP{"mx.example.com": {net.ParseIP("8.8.4.4")}}})

	_, err = d.send(context.Background(), envelope, mxCandidate{host: "mx.example.com"}, 0, []int{0})
	if err != nil || peer.connections.Load() != 2 || peer.messages.Load() != 2 || peer.probes.Load() != 0 {
		t.Fatalf("changed destination: error = %v, connections = %d, messages = %d, probes = %d", err, peer.connections.Load(), peer.messages.Load(), peer.probes.Load())
	}
}

func TestClientUnbindWaitsForCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport, peer := net.Pipe()
		defer peer.Close()

		conn := &delayedCloseConn{Conn: transport, started: make(chan struct{}), release: make(chan struct{})}
		client := NewClient(conn, time.Second, time.Second)

		ctx, cancel := context.WithCancel(context.Background())

		client.bindContext(ctx)
		cancel()

		<-conn.started

		unbound := make(chan bool, 1)

		go func() {
			unbound <- client.unbindContext()
		}()

		synctest.Wait()

		select {
		case <-unbound:
			close(conn.release)

			t.Fatal("context detached before cancellation finished closing transport")
		default:
		}

		close(conn.release)

		if <-unbound {
			t.Fatal("cancelled session was eligible for reuse")
		}
	})
}

func TestSessionPoolEligibilityAndExclusiveCheckout(t *testing.T) {
	var pool sessionPool

	t.Cleanup(pool.close)

	session := newPoolTestSession(t, "mx.example.com")
	pool.put(session)

	ips := []net.IP{session.ip}
	otherIPs := []net.IP{net.ParseIP("8.8.4.4")}

	if pool.take("other.example.com", ips, MailOpts{}) != nil || pool.take(session.host, otherIPs, MailOpts{}) != nil || pool.take(session.host, ips, MailOpts{UTF8: true}) != nil || pool.take(session.host, ips, MailOpts{EightBit: true}) != nil {
		t.Fatal("borrowed an ineligible session")
	}

	var (
		borrowers sync.WaitGroup
		borrowed  atomic.Int64
	)

	for range 16 {
		borrowers.Go(func() {
			if pool.take(session.host, ips, MailOpts{}) != nil {
				borrowed.Add(1)
			}
		})
	}

	borrowers.Wait()

	if borrowed.Load() != 1 {
		t.Fatalf("exclusive borrowers = %d", borrowed.Load())
	}
}

func TestSessionPoolBoundsAndShutdown(t *testing.T) {
	var pool sessionPool

	t.Cleanup(pool.close)

	for range maxIdleSessionsPerHost + 1 {
		pool.put(newPoolTestSession(t, "same.example.com"))
	}

	idle := sessionPoolIdleCount(&pool)
	if idle != maxIdleSessionsPerHost {
		t.Fatalf("per-host idle = %d", idle)
	}

	for index := range maxIdleSessions {
		pool.put(newPoolTestSession(t, fmt.Sprintf("mx%d.example.com", index)))
	}

	idle = sessionPoolIdleCount(&pool)
	if idle != maxIdleSessions {
		t.Fatalf("global idle = %d", idle)
	}

	pool.close()
	pool.put(newPoolTestSession(t, "late.example.com"))

	if sessionPoolIdleCount(&pool) != 0 {
		t.Fatal("shutdown retained idle connections")
	}
}

func TestSessionPoolExpiration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var pool sessionPool

		t.Cleanup(pool.close)

		session := newPoolTestSession(t, "idle.example.com")
		pool.put(session)

		time.Sleep(sessionIdleTimeout)

		synctest.Wait()

		if sessionPoolIdleCount(&pool) != 0 {
			t.Fatal("idle timeout did not retire session")
		}

		session = newPoolTestSession(t, "old.example.com")
		session.created = time.Now().Add(-sessionMaxAge + time.Second)

		pool.put(session)

		time.Sleep(time.Second)

		synctest.Wait()

		if sessionPoolIdleCount(&pool) != 0 {
			t.Fatal("maximum age did not retire session")
		}

		session = newPoolTestSession(t, "busy.example.com")
		session.messages = sessionMaxMessages - 1
		pool.put(session)

		if sessionPoolIdleCount(&pool) != 0 {
			t.Fatal("message limit did not retire session")
		}
	})
}

func TestSessionPoolOldTimerCannotCloseNewOwner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var pool sessionPool

		t.Cleanup(pool.close)

		session := newPoolTestSession(t, "mx.example.com")
		pool.put(session)

		time.Sleep(sessionIdleTimeout / 2)

		borrowed := pool.take(session.host, []net.IP{session.ip}, MailOpts{})
		if borrowed != session {
			t.Fatal("session was not available")
		}

		// Simulate a timer callback delayed until after checkout.
		pool.expire(session)

		err := session.client.conn.SetDeadline(time.Time{})
		if err != nil {
			t.Fatalf("borrowed session closed: %v", err)
		}

		pool.put(session)

		time.Sleep(sessionIdleTimeout / 2)

		pool.expire(session)

		if sessionPoolIdleCount(&pool) != 1 {
			t.Fatal("old timer expired a renewed idle lease")
		}

		time.Sleep(sessionIdleTimeout / 2)

		synctest.Wait()

		if sessionPoolIdleCount(&pool) != 0 {
			t.Fatal("renewed idle lease did not expire")
		}
	})
}

func newSessionTestDeliverer(t *testing.T, peer *sessionTestPeer) *Deliverer {
	t.Helper()

	d := New(testDeliverCfg(), nil, nopLogger{})
	d.SetResolver(&fixedResolver{ips: map[string][]net.IP{"mx.example.com": {net.ParseIP("8.8.8.8")}}})
	d.SetDialer(dialFn(peer.dial))

	d.reader = func(id string, body int) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(sessionTestBody)), nil
	}

	t.Cleanup(func() {
		d.sessions.close()
		peer.wg.Wait()
	})

	return d
}

func sessionTestEnvelope(addresses ...string) *queue.Envelope {
	envelope := &queue.Envelope{
		ID:         "reuse",
		Sender:     "sender@example.com",
		Size:       int64(len(sessionTestBody)),
		Recipients: make([]queue.Recipient, len(addresses)),
	}

	for index, address := range addresses {
		envelope.Recipients[index] = queue.Recipient{Address: address, Domain: "example.com", Status: queue.StatusPending}
	}

	return envelope
}

func sessionPoolIdleCount(pool *sessionPool) int {
	pool.mu.Lock()
	defer pool.mu.Unlock()

	return len(pool.idle)
}

func newPoolTestSession(t *testing.T, host string) *smtpSession {
	t.Helper()

	conn, peer := net.Pipe()
	client := NewClient(conn, time.Second, time.Second)

	t.Cleanup(func() {
		client.Close()
		peer.Close()
	})

	return &smtpSession{client: client, host: host, ip: net.ParseIP("8.8.8.8"), created: time.Now()}
}
