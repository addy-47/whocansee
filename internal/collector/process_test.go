package collector

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/addy/whocansee/internal/model"
)

func TestProcessCollector_Collect(t *testing.T) {
	tmpDir := t.TempDir()
	procDir := filepath.Join(tmpDir, "proc")

	// Create fake /proc entries
	pid1 := filepath.Join(procDir, "1")
	os.MkdirAll(pid1, 0755)
	os.WriteFile(filepath.Join(pid1, "comm"), []byte("systemd\n"), 0644)
	os.WriteFile(filepath.Join(pid1, "cmdline"), []byte("/usr/lib/systemd/systemd\x00--switched-root\x00--system\x00--deserialize\x0030\x00"), 0644)
	os.WriteFile(filepath.Join(pid1, "status"), []byte("Name:\tsystemd\nUid:\t0\t0\t0\t0\nState:\tS (sleeping)\n"), 0644)

	pid2 := filepath.Join(procDir, "42")
	os.MkdirAll(pid2, 0755)
	os.WriteFile(filepath.Join(pid2, "comm"), []byte("bash\n"), 0644)
	os.WriteFile(filepath.Join(pid2, "cmdline"), []byte("bash\x00-c\x00echo test\x00"), 0644)
	os.WriteFile(filepath.Join(pid2, "status"), []byte("Name:\tbash\nUid:\t1000\t1000\t1000\t1000\nState:\tS (sleeping)\n"), 0644)

	// Non-PID dir that should be skipped
	os.MkdirAll(filepath.Join(procDir, "cpu"), 0755)

	c := NewProcessCollectorWithPath(procDir)
	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(artifacts) != 2 {
		t.Fatalf("expected 2 artifacts, got %d", len(artifacts))
	}

	tests := []struct {
		name     string
		pid      string
		expected string
		uid      string
		state    string
	}{
		{"systemd", "1", "/usr/lib/systemd/systemd --switched-root --system --deserialize 30", "0", "S (sleeping)"},
		{"bash", "42", "bash -c echo test", "1000", "S (sleeping)"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var found *model.Artifact
			for _, a := range artifacts {
				if a.Data["pid"] == tc.pid {
					found = &a
					break
				}
			}
			if found == nil {
				t.Fatalf("artifact for pid %s not found", tc.pid)
			}
			if found.Name != tc.name {
				t.Errorf("expected name %q, got %q", tc.name, found.Name)
			}
			if found.Data["uid"] != tc.uid {
				t.Errorf("expected uid %q, got %q", tc.uid, found.Data["uid"])
			}
			if found.Data["cmdline"] != tc.expected {
				t.Errorf("expected cmdline %q, got %q", tc.expected, found.Data["cmdline"])
			}
			if found.Data["state"] != tc.state {
				t.Errorf("expected state %q, got %q", tc.state, found.Data["state"])
			}
			if found.Type != model.ArtifactProcess {
				t.Errorf("expected type process, got %v", found.Type)
			}
		})
	}
}

func TestProcessCollector_EmptyDir(t *testing.T) {
	tmpDir := t.TempDir()
	c := NewProcessCollectorWithPath(tmpDir)
	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(artifacts) != 0 {
		t.Errorf("expected 0 artifacts from empty dir, got %d", len(artifacts))
	}
}

func TestProcessCollector_BadPath(t *testing.T) {
	c := NewProcessCollectorWithPath("/nonexistent/proc")
	_, err := c.Collect(context.Background())
	if err == nil {
		t.Fatal("expected error for nonexistent path")
	}
}
