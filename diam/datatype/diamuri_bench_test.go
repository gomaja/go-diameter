package datatype

import "testing"

func BenchmarkDiameterURIParse(b *testing.B) {
	uri := DiameterURI("aaas://peer.example.net.:5868;transport=sctp;protocol=diameter")
	for b.Loop() {
		if _, err := uri.Parse(); err != nil {
			b.Fatal(err)
		}
	}
}
