//go:build integration

package integration

import "testing"

func TestGrantedScopeContract(t *testing.T) {
	for _, tt := range []struct {
		name, requested, granted string
		want                     bool
	}{
		{"not-requested", "", "", true},
		{"expanded-all", "urn:test|.all", "read write", true},
		{"empty-all", "urn:test|.all", "", false},
		{"explicit", "urn:test|read", "write read", true},
		{"qualified", "urn:test|read", "urn:test|read", true},
		{"other-audience", "urn:test|read", "urn:other|read", false},
		{"wrong-permission", "urn:test|read", "read_all", false},
		{"partial-set", "urn:test|read urn:test|write", "read", false},
		{"equivalent-set", " urn:test|read urn:test|write urn:test|read ", "write read", true},
		{"bare-permission", "read", "read write", true},
		{"custom-api", "api.example.com|read:file", "api.example.com|read:file", true},
		{"missing-custom-permission", "api.example.com|read:file", "api.example.com|write:file", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := grantedScopeMatches(tt.requested, tt.granted); got != tt.want {
				t.Fatalf("grantedScopeMatches(%q, %q) = %v, want %v", tt.requested, tt.granted, got, tt.want)
			}
		})
	}
}
