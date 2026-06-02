package collector

import (
	"context"
	"testing"

	"github.com/addy/whocansee/internal/model"
)

func TestNetworkCollector_Collect(t *testing.T) {
	fakeOutput := `State  Recv-Q Send-Q               Local Address:Port  Peer Address:Port Process
LISTEN 0      4096                       0.0.0.0:22         0.0.0.0:*
LISTEN 0      4096                     127.0.0.53:53        0.0.0.0:*
LISTEN 0      511                      127.0.0.1:11434      0.0.0.0:*      users:(("ollama",pid=5000,fd=3))
LISTEN 0      128                            [::]:22            [::]:*
LISTEN 0      511                      127.0.0.1:33343      0.0.0.0:*      users:(("antigravity-ide",pid=7884,fd=86))
`

	c := NewNetworkCollectorWithRunner(func(ctx context.Context, args ...string) ([]byte, error) {
		return []byte(fakeOutput), nil
	})

	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(artifacts) != 5 {
		t.Fatalf("expected 5 artifacts, got %d", len(artifacts))
	}

	tests := []struct {
		name      string
		port      string
		host      string
		state     string
		process   string
		pid       string
		hasProc   bool
		hasPID    bool
	}{
		{"0.0.0.0:22", "22", "0.0.0.0", "LISTEN", "", "", false, false},
		{"127.0.0.53:53", "53", "127.0.0.53", "LISTEN", "", "", false, false},
		{"127.0.0.1:11434", "11434", "127.0.0.1", "LISTEN", "ollama", "5000", true, true},
		{"[::]:22", "22", "::", "LISTEN", "", "", false, false},
		{"127.0.0.1:33343", "33343", "127.0.0.1", "LISTEN", "antigravity-ide", "7884", true, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var found *model.Artifact
			for _, a := range artifacts {
				if a.Name == tc.name {
					found = &a
					break
				}
			}
			if found == nil {
				t.Fatalf("artifact for %q not found", tc.name)
			}
			if found.Type != model.ArtifactNetwork {
				t.Errorf("expected type network, got %v", found.Type)
			}
			if found.Data["port"] != tc.port {
				t.Errorf("expected port %q, got %q", tc.port, found.Data["port"])
			}
			if found.Data["host"] != tc.host {
				t.Errorf("expected host %q, got %q", tc.host, found.Data["host"])
			}
			if found.Data["state"] != tc.state {
				t.Errorf("expected state %q, got %q", tc.state, found.Data["state"])
			}
			if tc.hasProc && found.Data["process"] != tc.process {
				t.Errorf("expected process %q, got %q", tc.process, found.Data["process"])
			}
			if !tc.hasProc {
				if _, exists := found.Data["process"]; exists {
					t.Errorf("expected no process field, got %q", found.Data["process"])
				}
			}
			if tc.hasPID && found.Data["pid"] != tc.pid {
				t.Errorf("expected pid %q, got %q", tc.pid, found.Data["pid"])
			}
		})
	}
}

func TestNetworkCollector_IPv6(t *testing.T) {
	// IPv6 addresses with brackets and multiple colons
	fakeOutput := `State  Recv-Q Send-Q               Local Address:Port  Peer Address:Port Process
LISTEN 0      4096                     [fd7a:115c:a1e0::1c01:ac96]:63153  [::]:*
LISTEN 0      4096                          [::1]:631         [::]:*       users:(("cupsd",pid=300,fd=9))
`

	c := NewNetworkCollectorWithRunner(func(ctx context.Context, args ...string) ([]byte, error) {
		return []byte(fakeOutput), nil
	})

	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(artifacts) != 2 {
		t.Fatalf("expected 2 artifacts, got %d", len(artifacts))
	}

	if artifacts[0].Data["host"] != "fd7a:115c:a1e0::1c01:ac96" {
		t.Errorf("expected IPv6 host %q, got %q", "fd7a:115c:a1e0::1c01:ac96", artifacts[0].Data["host"])
	}
	if artifacts[0].Data["port"] != "63153" {
		t.Errorf("expected port %q, got %q", "63153", artifacts[0].Data["port"])
	}

	if artifacts[1].Data["host"] != "::1" {
		t.Errorf("expected IPv6 host %q, got %q", "::1", artifacts[1].Data["host"])
	}
	if artifacts[1].Data["port"] != "631" {
		t.Errorf("expected port %q, got %q", "631", artifacts[1].Data["port"])
	}
	if artifacts[1].Data["process"] != "cupsd" {
		t.Errorf("expected process %q, got %q", "cupsd", artifacts[1].Data["process"])
	}
}

func TestNetworkCollector_Empty(t *testing.T) {
	c := NewNetworkCollectorWithRunner(func(ctx context.Context, args ...string) ([]byte, error) {
		return []byte(""), nil
	})
	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(artifacts) != 0 {
		t.Errorf("expected 0 artifacts, got %d", len(artifacts))
	}
}

func TestNetworkCollector_Name(t *testing.T) {
	c := NewNetworkCollector()
	if c.Name() != "network" {
		t.Errorf("expected name 'network', got %q", c.Name())
	}
}
