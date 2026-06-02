package collector

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/addy/whocansee/internal/model"
)

func TestKernelModuleCollector_Collect(t *testing.T) {
	tmpDir := t.TempDir()
	modulesFile := filepath.Join(tmpDir, "modules")

	content := `cpuid 12288 0 - Live 0x0000000000000000
falcon_lsm 16384 8 crypt,ip,sec Live 0x0000000000000000
veth 45056 0 - Live 0x0000000000000000
bridge 425984 3 stp,llc Live 0x0000000000000000
`
	os.WriteFile(modulesFile, []byte(content), 0644)

	c := NewKernelModuleCollectorWithPath(modulesFile)
	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(artifacts) != 4 {
		t.Fatalf("expected 4 artifacts, got %d", len(artifacts))
	}

	tests := []struct {
		name     string
		size     string
		refcount string
		usedBy   string
		status   string
	}{
		{"cpuid", "12288", "0", "", "Live"},
		{"falcon_lsm", "16384", "8", "crypt,ip,sec", "Live"},
		{"veth", "45056", "0", "", "Live"},
		{"bridge", "425984", "3", "stp,llc", "Live"},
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
				t.Fatalf("artifact for module %q not found", tc.name)
			}
			if found.Type != model.ArtifactKernelModule {
				t.Errorf("expected type kernel_module, got %v", found.Type)
			}
			if found.Data["size"] != tc.size {
				t.Errorf("expected size %q, got %q", tc.size, found.Data["size"])
			}
			if found.Data["refcount"] != tc.refcount {
				t.Errorf("expected refcount %q, got %q", tc.refcount, found.Data["refcount"])
			}
			if found.Data["used_by"] != tc.usedBy {
				t.Errorf("expected used_by %q, got %q", tc.usedBy, found.Data["used_by"])
			}
			if found.Data["status"] != tc.status {
				t.Errorf("expected status %q, got %q", tc.status, found.Data["status"])
			}
		})
	}
}

func TestKernelModuleCollector_NoFile(t *testing.T) {
	c := NewKernelModuleCollectorWithPath("/nonexistent/modules")
	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error for missing file: %v", err)
	}
	if artifacts != nil {
		t.Errorf("expected nil for missing file, got %d artifacts", len(artifacts))
	}
}

func TestKernelModuleCollector_Empty(t *testing.T) {
	tmpDir := t.TempDir()
	modulesFile := filepath.Join(tmpDir, "modules")
	os.WriteFile(modulesFile, []byte{}, 0644)

	c := NewKernelModuleCollectorWithPath(modulesFile)
	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(artifacts) != 0 {
		t.Errorf("expected 0 artifacts from empty file, got %d", len(artifacts))
	}
}

func TestKernelModuleCollector_Name(t *testing.T) {
	c := NewKernelModuleCollector()
	if c.Name() != "kernel_module" {
		t.Errorf("expected name 'kernel_module', got %q", c.Name())
	}
}
