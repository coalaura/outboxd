package deliver

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"github.com/coalaura/outboxd/internal/tlsinfo"
)

func (d *Deliverer) effectiveTLS() outboundTLS {
	mode := d.cfg.Delivery.TLSMode

	insecure := d.cfg.Delivery.InsecureTLSAllowed()
	allowPlain := d.cfg.Delivery.PlaintextAllowed()

	return outboundTLS{
		requireSTARTTLS:    mode == "required" || !allowPlain,
		insecureSkipVerify: insecure,
		allowPlaintext:     allowPlain && mode != "required",
	}
}

func (d *Deliverer) connect(ctx context.Context, candidate mxCandidate, opts MailOpts) (*smtpSession, error) {
	trace := d.newDebugTrace()

	host := candidate.host
	ips := candidate.ips

	var err error

	if ips == nil {
		ips, err = d.lookupHostIPs(ctx, host)

		trace.mark("ip_lookup")

		if err != nil {
			d.debugf("delivery IP lookup for %s failed: %s\n", host, trace)

			return nil, err
		}

		d.debugf("delivery IP lookup for %s returned %d address(es): %s\n", host, len(ips), trace)
	} else {
		d.debugf("delivery implicit MX %s reused %d address(es)\n", host, len(ips))
	}

	if len(ips) == 0 {
		return nil, errNoUsableIP
	}

	session := d.sessions.take(host, ips, opts)
	if session != nil {
		session.client.bindContext(ctx)

		err = session.client.noop()
		if err == nil {
			d.debugf("reusing delivery SMTP session with %s (%s): messages=%d\n", host, session.ip, session.messages)

			return session, nil
		}

		session.client.Close()

		d.debugf("discarding stale delivery SMTP session with %s (%s): %s\n", host, session.ip, err)
	}

	var last error

	for _, ip := range ips {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		client, err := d.dialAndSession(ctx, host, ip, !opts.UTF8 && !opts.EightBit)
		if err == nil {
			return &smtpSession{
				client:  client,
				host:    host,
				ip:      ip,
				created: time.Now(),
			}, nil
		}

		last = err
	}

	if last == nil {
		last = errNoUsableIP
	}

	return nil, last
}

func (d *Deliverer) dialAndSession(ctx context.Context, mxHost string, ip net.IP, noExtensions bool) (*Client, error) {
	trace := d.newDebugTrace()

	// Policy is fixed before dialing. Never reconnect with a weaker verification policy.
	policy := d.effectiveTLS()

	network, local := d.bindFor(ip)

	addr := net.JoinHostPort(ip.String(), "25")

	dialer := d.dialer

	nd, ok := dialer.(*net.Dialer)
	if ok {
		cp := *nd

		cp.Timeout = d.connTO

		if local != nil {
			cp.LocalAddr = local
		}

		dialer = &cp
	}

	dialCtx, cancel := context.WithTimeout(ctx, d.connTO)

	conn, err := dialer.DialContext(dialCtx, network, addr)

	trace.mark("dial")

	cancel()

	if err != nil {
		d.debugf("delivery TCP dial to %s (%s) failed: %s\n", mxHost, ip, trace)

		return nil, err
	}

	client := NewClient(conn, d.command, d.submission)

	client.bindContext(ctx)

	err = client.Greet()

	trace.mark("greeting")

	if err != nil {
		client.Close()

		d.debugf("delivery SMTP greeting from %s (%s) failed: %s\n", mxHost, ip, trace)

		return nil, err
	}

	err = client.EHLO(d.cfg.Server.Hostname)
	if err != nil {
		code := smtpCode(err)
		if !policy.allowPlaintext || !noExtensions || (code != 500 && code != 502 && code != 504) {
			trace.mark("hello")

			client.Close()

			d.debugf("delivery SMTP hello with %s (%s) failed: %s\n", mxHost, ip, trace)

			return nil, err
		}

		err = client.HELO(d.cfg.Server.Hostname)
		if err != nil {
			trace.mark("hello")

			client.Close()

			d.debugf("delivery SMTP hello with %s (%s) failed: %s\n", mxHost, ip, trace)

			return nil, err
		}

		trace.mark("hello")

		d.debugf("delivery SMTP session with %s (%s) ready: tls=false %s\n", mxHost, ip, trace)

		return client, nil
	}

	trace.mark("hello")

	hasTLS, _ := client.Extension("STARTTLS")
	if !hasTLS {
		if policy.requireSTARTTLS || !policy.allowPlaintext {
			client.Close()

			return nil, errTLSRequired
		}

		d.debugf("delivery SMTP session with %s (%s) ready: tls=false %s\n", mxHost, ip, trace)

		return client, nil
	}

	// STARTTLS is advertised: attempt once with the pre-chosen verification policy.
	// Failure must not downgrade to plaintext or reconnect insecurely.
	err = d.upgradeTLS(client, mxHost, policy)

	trace.mark("starttls")

	if err != nil {
		client.Close()

		d.debugf("delivery STARTTLS with %s (%s) failed: %s\n", mxHost, ip, trace)

		return nil, fmt.Errorf("%w: %v", errTLSFailed, err)
	}

	err = client.EHLO(d.cfg.Server.Hostname)

	trace.mark("post_ehlo")

	if err != nil {
		client.Close()

		d.debugf("delivery post-TLS EHLO with %s (%s) failed: %s\n", mxHost, ip, trace)

		return nil, err
	}

	if d.debugLog != nil {
		state := client.tlsConn.ConnectionState()

		d.debugf("delivery SMTP session with %s (%s) ready: tls=true %s %s\n", mxHost, ip, tlsinfo.Summary(&state), trace)
	}

	return client, nil
}

func (d *Deliverer) upgradeTLS(client *Client, mxHost string, policy outboundTLS) error {
	cfg := &tls.Config{
		ServerName:         mxHost, // SNI is the MX hostname even when dialing an explicit IP
		MinVersion:         d.cfg.MinimumTLSVersion("delivery"),
		ClientSessionCache: d.tlsSessions,
	}

	// InsecureSkipVerify is set only when the configured policy is explicitly insecure
	// (tls_mode=opportunistic_insecure, or legacy require_valid_mx_tls_certificate=false).
	// It is never used as a second-chance fallback after verified STARTTLS fails.
	if policy.insecureSkipVerify {
		cfg.InsecureSkipVerify = true
	}

	if d.tlsRootCAs != nil {
		cfg.RootCAs = d.tlsRootCAs
	}

	return client.StartTLS(cfg)
}

func (d *Deliverer) bindFor(ip net.IP) (network string, local net.Addr) {
	ip4 := ip.To4()
	if ip4 != nil {
		network = "tcp4"

		b := d.cfg.Delivery.BindIPv4
		if b != "" {
			lip := net.ParseIP(b)
			if lip != nil {
				local = &net.TCPAddr{IP: lip}
			}
		}

		return network, local
	}

	network = "tcp6"

	b := d.cfg.Delivery.BindIPv6
	if b != "" {
		lip := net.ParseIP(b)
		if lip != nil {
			local = &net.TCPAddr{IP: lip}
		}
	}

	return network, local
}
