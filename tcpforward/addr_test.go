package tcpforward

import "testing"

func TestFormatLocalAddr(t *testing.T) {
	for _, tt := range []struct {
		addr, want string
	}{
		// Every interface.
		{"", ""},
		{"*", ""},
		{"0.0.0.0", "0.0.0.0"},
		{"::", "::"},
		// The loopback.
		{"localhost", "127.0.0.1"},
		{"127.0.0.1", "127.0.0.1"},
		{"127.0.0.2", "127.0.0.2"},
		{"::1", "::1"},
		// The address asked for, and no other.
		{"192.0.2.1", "192.0.2.1"},
		{"2001:db8::1", "2001:db8::1"},
		// A name is not resolved.
		{"example.com", "127.0.0.1"},
	} {
		if got := formatLocalAddr(tt.addr); got != tt.want {
			t.Errorf("formatLocalAddr(%q) = %q, want %q", tt.addr, got, tt.want)
		}
	}
}

func TestParseAddr(t *testing.T) {
	host, port, err := ParseAddr("[::1]:8080")
	if err != nil || host != "::1" || port != 8080 {
		t.Errorf("ParseAddr = %q, %d, %v", host, port, err)
	}
	if _, _, err := ParseAddr("no port"); err == nil {
		t.Error("ParseAddr took an address without a port")
	}
}
