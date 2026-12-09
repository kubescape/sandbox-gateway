package main

import "testing"

func TestRefusedNamesAreTheOnesTheMinterNeverMints(t *testing.T) {
	for name, want := range map[string]bool{
		"api.example.com": false, "my-svc.ns": false, "ip-172-30-0-30-p443.nosni.invalid": false,
		"api.default.svc.cluster.local": true, "no-sni.refused.invalid": true, "172.30.0.30": true,
	} {
		if got := (refusedNames{}).Refuses(name); got != want {
			t.Errorf("%s: refused %v, want %v", name, got, want)
		}
	}
}
