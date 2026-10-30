package deliver

import (
	"net"
	"slices"
	"sync"
	"time"
)

const (
	maxIdleSessions        = 32
	maxIdleSessionsPerHost = 2
	sessionIdleTimeout     = 30 * time.Second
	sessionMaxAge          = 5 * time.Minute
	sessionMaxMessages     = 100
)

type smtpSession struct {
	client   *Client
	host     string
	ip       net.IP
	created  time.Time
	messages int
	expires  time.Time
	timer    *time.Timer
}

type sessionPool struct {
	mu     sync.Mutex
	idle   []*smtpSession
	closed bool
}

func (p *sessionPool) take(host string, ips []net.IP, opts MailOpts) *smtpSession {
	p.mu.Lock()
	defer p.mu.Unlock()

	for index, session := range slices.Backward(p.idle) {

		if session.host != host || !time.Now().Before(session.expires) {
			continue
		}

		utf8, _ := session.client.Extension("SMTPUTF8")
		eightBit, _ := session.client.Extension("8BITMIME")

		if (opts.UTF8 && !utf8) || (opts.EightBit && !eightBit) {
			continue
		}

		for _, ip := range ips {
			if !session.ip.Equal(ip) {
				continue
			}

			p.remove(index)

			return session
		}
	}

	return nil
}

func (p *sessionPool) put(session *smtpSession) {
	session.messages++
	if !session.client.unbindContext() || session.messages >= sessionMaxMessages {
		session.client.Close()

		return
	}

	now := time.Now()

	session.expires = now.Add(sessionIdleTimeout)
	ageLimit := session.created.Add(sessionMaxAge)

	if ageLimit.Before(session.expires) {
		session.expires = ageLimit
	}

	if !now.Before(session.expires) {
		session.client.Close()

		return
	}

	p.mu.Lock()

	count := 0

	for _, idle := range p.idle {
		if idle.host == session.host {
			count++
		}
	}

	if p.closed || len(p.idle) >= maxIdleSessions || count >= maxIdleSessionsPerHost {
		p.mu.Unlock()

		session.client.Close()

		return
	}

	p.idle = append(p.idle, session)

	// Expiration checks the current idle deadline under the lock, so an old
	// callback cannot close a borrowed session or expire a renewed idle lease.
	timer := time.AfterFunc(time.Until(session.expires), func() {
		p.expire(session)
	})

	session.timer = timer

	p.mu.Unlock()
}

func (p *sessionPool) expire(session *smtpSession) {
	p.mu.Lock()

	index := slices.Index(p.idle, session)
	if index < 0 || time.Now().Before(session.expires) {
		p.mu.Unlock()

		return
	}

	p.remove(index)
	p.mu.Unlock()

	session.client.Close()
}

func (p *sessionPool) close() {
	p.mu.Lock()
	p.closed = true

	idle := p.idle
	p.idle = nil

	for _, session := range idle {
		session.timer.Stop()
	}

	p.mu.Unlock()

	for _, session := range idle {
		session.client.Close()
	}
}

// remove requires the pool lock. A timer that has already fired will find
// no idle session and cannot close a connection in use by a worker.
func (p *sessionPool) remove(index int) {
	session := p.idle[index]
	session.timer.Stop()

	last := len(p.idle) - 1

	p.idle[index] = p.idle[last]
	p.idle[last] = nil
	p.idle = p.idle[:last]
}
