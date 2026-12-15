//go:build go1.27

package dnsdiam

import "crypto/tls"

const hasTLSLocalCertificate = true

func tlsLocalCertificate(state tls.ConnectionState) [][]byte {
	return state.LocalCertificate
}
