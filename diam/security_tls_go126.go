//go:build !go1.27

package diam

import "crypto/tls"

func presentedChain(_ tls.ConnectionState, selected [][]byte) [][]byte { return selected }
