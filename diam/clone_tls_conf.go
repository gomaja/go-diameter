// Copyright 2013-2015 go-diameter authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package diam

import "crypto/tls"

// TLSConfigClone returns a shallow clone of cfg via (*tls.Config).Clone, or nil
// if cfg is nil. Referenced values such as certificate pools, callback
// functions, and certificate byte slices remain shared with cfg.
func TLSConfigClone(cfg *tls.Config) *tls.Config {
	if cfg != nil {
		return cfg.Clone()
	}
	return nil
}
