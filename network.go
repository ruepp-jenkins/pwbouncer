package main

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

func parseTrustedProxies(value string) ([]netip.Prefix, error) {
	var proxies []netip.Prefix
	if strings.TrimSpace(value) == "" {
		return proxies, nil
	}
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if addr, err := netip.ParseAddr(entry); err == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			proxies = append(proxies, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		network, err := netip.ParsePrefix(entry)
		if err != nil || network.Addr().Is4In6() || network.Bits() == 0 {
			return nil, fmt.Errorf("invalid TRUSTED_PROXIES entry %q", entry)
		}
		proxies = append(proxies, network.Masked())
	}
	return proxies, nil
}

func (c config) isTrustedProxy(ip netip.Addr) bool {
	for _, proxy := range c.trustedProxies {
		if proxy.Contains(ip) {
			return true
		}
	}
	return false
}

func (c config) clientIP(r *http.Request) netip.Addr {
	addr, _ := netip.ParseAddrPort(r.RemoteAddr)
	peer := addr.Addr().WithZone("").Unmap()
	if !c.isTrustedProxy(peer) {
		return peer
	}
	// Each trusted proxy must append the address of its immediate peer. Traverse
	// from the right and stop before reading anything that peer supplied.
	values := r.Header.Values("X-Forwarded-For")
	for i := len(values) - 1; i >= 0; i-- {
		hops := strings.Split(values[i], ",")
		for j := len(hops) - 1; j >= 0; j-- {
			ip, err := netip.ParseAddr(strings.TrimSpace(hops[j]))
			if err != nil || ip.Zone() != "" {
				return peer
			}
			ip = ip.Unmap()
			if !c.isTrustedProxy(ip) {
				return ip
			}
		}
	}
	return peer
}

func (c config) setProxyHeaders(out http.Header, in *http.Request) {
	for name := range out {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-original-") {
			delete(out, name)
			continue
		}
		switch lower {
		case "forwarded", "x-real-ip", "x-client-ip", "true-client-ip", "cf-connecting-ip", "cf-connecting-ipv6", "x-cluster-client-ip", "x-envoy-external-address", "x-rewrite-url", "x-url-scheme":
			delete(out, name)
		}
	}
	if ip := c.clientIP(in); ip.IsValid() {
		out.Set("X-Forwarded-For", ip.String())
		out.Set("X-Real-IP", ip.String())
	}
	out.Set("X-Forwarded-Host", c.public.Host)
	out.Set("X-Forwarded-Proto", c.public.Scheme)
	port := c.public.Port()
	if port == "" {
		port = "80"
		if c.public.Scheme == "https" {
			port = "443"
		}
	}
	out.Set("X-Forwarded-Port", port)
}

const (
	clientBurst      = 10
	clientRefill     = 6 * time.Second
	globalBurst      = 60
	globalRefill     = time.Second
	maxClientBuckets = 4096
	clientBucketTTL  = 10 * time.Minute
)

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func (b *tokenBucket) refill(now time.Time, capacity int, interval time.Duration) {
	if b.last.IsZero() {
		b.tokens = float64(capacity)
	} else {
		b.tokens = min(float64(capacity), b.tokens+float64(now.Sub(b.last))/float64(interval))
	}
	b.last = now
}

type loginLimiter struct {
	mu        sync.Mutex
	clients   map[netip.Addr]tokenBucket
	global    tokenBucket
	nextSweep time.Time
}

func (l *loginLimiter) allow(ip netip.Addr, now time.Time) bool {
	// Group IPv6 privacy addresses on the same subnet into one bucket.
	if ip.Is6() {
		ip = netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.nextSweep) {
		for client, bucket := range l.clients {
			if now.Sub(bucket.last) >= clientBucketTTL {
				delete(l.clients, client)
			}
		}
		l.nextSweep = now.Add(time.Minute)
	}
	bucket, exists := l.clients[ip]
	if !exists && len(l.clients) >= maxClientBuckets {
		return false
	}
	bucket.refill(now, clientBurst, clientRefill)
	if bucket.tokens < 1 {
		l.clients[ip] = bucket
		return false
	}
	l.global.refill(now, globalBurst, globalRefill)
	if l.global.tokens < 1 {
		return false
	}
	bucket.tokens--
	l.global.tokens--
	l.clients[ip] = bucket
	return true
}

type sessionWriter struct {
	http.ResponseWriter
	expiry time.Time
}

func (w sessionWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w sessionWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	// Hijacking clears the HTTP connection deadlines.
	if err := conn.SetDeadline(w.expiry); err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, rw, nil
}
