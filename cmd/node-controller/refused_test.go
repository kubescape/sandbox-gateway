package main

import (
	"strings"
	"testing"
)

func TestRefusedNamesAreTheOnesTheMinterRefuses(t *testing.T) {
	// The intermediate's constraints exclude cluster.local, as the operator's do.
	r := refusedNames{signable: func(n string) bool { return !strings.HasSuffix(n, ".cluster.local") }}
	for name, want := range map[string]bool{
		"api.example.com": false, "my-svc.ns": false,
		"api.default.svc.cluster.local": true, "no-sni.refused.invalid": true, "172.30.0.30": true,
		// A client may send a no-SNI chain's made-up name itself; on the SNI chain it is refused.
		"ip-172-30-0-30-p443.nosni.invalid": true,
	} {
		if got := r.Refuses(name); got != want {
			t.Errorf("%s: refused %v, want %v", name, got, want)
		}
	}
}
