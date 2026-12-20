//go:build go1.27

package diam

import "crypto/tls"

func presentedChain(cs tls.ConnectionState, _ [][]byte) [][]byte { return cs.LocalCertificate }
