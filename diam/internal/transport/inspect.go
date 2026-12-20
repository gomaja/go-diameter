package transport

import (
	"crypto/tls"
	"errors"
	"net"
	"reflect"
	"strings"
	"time"
)

func IsSCTPNetwork(network string) bool {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "sctp", "sctp4", "sctp6":
		return true
	}
	return false
}

var ErrNilConn = errors.New("diam: nil net.Conn")

// InspectConn follows at most 16 wrapper links. Only pointers are compared:
// a net.Conn implementation can contain slices or other uncomparable fields.
func InspectConn(c net.Conn) (base net.Conn, secure bool, err error) {
	return inspectConn(c, 0)
}

// InspectTLSBase reserves one link for the TLS client about to be added.
func InspectTLSBase(c net.Conn) (net.Conn, error) {
	base, _, err := inspectConn(c, 1)
	return base, err
}

func inspectConn(c net.Conn, depth int) (base net.Conn, secure bool, err error) {
	const maxDepth = 16
	var seen [maxDepth]net.Conn
	for ; ; depth++ {
		v := reflect.ValueOf(c)
		switch v.Kind() {
		case reflect.Invalid:
			return nil, false, ErrNilConn
		case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
			if v.IsNil() {
				return nil, false, ErrNilConn
			}
		}
		if v.Kind() == reflect.Pointer {
			for _, prev := range seen[:depth] {
				if prev == c {
					return nil, false, errors.New("diam: connection wrapper cycle")
				}
			}
		}
		var next func() net.Conn
		switch w := c.(type) {
		case interface{ NetConn() net.Conn }:
			if _, ambiguous := c.(interface{ Unwrap() net.Conn }); ambiguous {
				return nil, false, errors.New("diam: ambiguous connection wrapper")
			}
			next = w.NetConn
		case interface{ Unwrap() net.Conn }:
			next = w.Unwrap
		default:
			return c, secure, nil
		}
		if depth == maxDepth {
			return nil, false, errors.New("diam: too many connection wrappers")
		}
		if _, ok := c.(*tls.Conn); ok {
			if secure {
				return nil, false, errors.New("diam: nested TLS connections")
			}
			secure = true
		}
		if v.Kind() == reflect.Pointer {
			seen[depth] = c
		}
		c = next()
	}
}

// TLSClient takes a private configuration and a validated stream transport.
// Use the dial target for certificate verification unless explicitly overridden.
func TLSClient(raw net.Conn, addr string, config *tls.Config) *tls.Conn {
	if config.ServerName == "" && !config.InsecureSkipVerify {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		config.ServerName = strings.Trim(host, "[]")
	}
	return tls.Client(raw, config)
}

// EstablishLegacyTLS completes a caller-supplied TLS client before Diameter
// adoption. Preserve the write budget formerly applied to the first CER.
func EstablishLegacyTLS(raw net.Conn, timeout time.Duration) error {
	c, ok := raw.(*tls.Conn)
	if !ok || c.ConnectionState().HandshakeComplete {
		return nil
	}
	if timeout > 0 {
		if err := c.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
	}
	if err := c.Handshake(); err != nil {
		return err
	}
	if timeout > 0 {
		return c.SetWriteDeadline(time.Time{})
	}
	return nil
}
