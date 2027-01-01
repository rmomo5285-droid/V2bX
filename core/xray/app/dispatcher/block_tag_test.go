package dispatcher

import "testing"

func TestIsBlockedOutboundTagVariants(t *testing.T) {
	for _, tc := range []struct {
		tag  string
		want bool
	}{
		{"block", true},
		{"BLOCK", true},
		{"reject", true},
		{"block-cn", true},
		{"block_ads", true},
		{"reject-quic", true},
		{"reject_smtp", true},
		{"IPv4_out", false},
		{"direct", false},
		{"blocked-list", false},
	} {
		if got := isBlockedOutbound(tc.tag, nil); got != tc.want {
			t.Fatalf("isBlockedOutbound(%q) = %v, want %v", tc.tag, got, tc.want)
		}
	}
}
