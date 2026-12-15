//go:build !go1.27

package dnsdiam

import "crypto/tls"

const hasTLSLocalCertificate = false

func tlsLocalCertificate(tls.ConnectionState) [][]byte {
	return nil
}
