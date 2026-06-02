package collector

import (
	"context"
	"testing"

	"github.com/addy/whocansee/internal/model"
)

func TestPackageCollector_Collect(t *testing.T) {
	fakeOutput := "7zip\t23.01+dfsg-11\tii \t7-Zip file archiver with a high compression ratio\n" +
		"openssh-server\t1:9.9p1-2ubuntu0.1\tii \tSecure shell server\n" +
		"falcon-sensor\t7.15.0-16306\tii \tCrowdStrike Falcon Sensor\n" +
		"old-package\t1.0\tii \tSome old package\n"

	c := NewPackageCollectorWithRunner(func(ctx context.Context) ([]byte, error) {
		return []byte(fakeOutput), nil
	})

	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(artifacts) != 4 {
		t.Fatalf("expected 4 artifacts, got %d", len(artifacts))
	}

	tests := []struct {
		name        string
		version     string
		status      string
		description string
		installed   string
	}{
		{"7zip", "23.01+dfsg-11", "ii", "7-Zip file archiver with a high compression ratio", "true"},
		{"openssh-server", "1:9.9p1-2ubuntu0.1", "ii", "Secure shell server", "true"},
		{"falcon-sensor", "7.15.0-16306", "ii", "CrowdStrike Falcon Sensor", "true"},
		{"old-package", "1.0", "ii", "Some old package", "true"},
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
				t.Fatalf("artifact for package %q not found", tc.name)
			}
			if found.Type != model.ArtifactPackage {
				t.Errorf("expected type package, got %v", found.Type)
			}
			if found.Data["version"] != tc.version {
				t.Errorf("expected version %q, got %q", tc.version, found.Data["version"])
			}
			if found.Data["status"] != tc.status {
				t.Errorf("expected status %q, got %q", tc.status, found.Data["status"])
			}
			if found.Data["description"] != tc.description {
				t.Errorf("expected description %q, got %q", tc.description, found.Data["description"])
			}
			if found.Data["installed"] != tc.installed {
				t.Errorf("expected installed %q, got %q", tc.installed, found.Data["installed"])
			}
		})
	}
}

func TestPackageCollector_NotInstalled(t *testing.T) {
	fakeOutput := "removed-pkg\t1.0\trc \tRemoved config files\n"

	c := NewPackageCollectorWithRunner(func(ctx context.Context) ([]byte, error) {
		return []byte(fakeOutput), nil
	})

	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(artifacts) != 1 {
		t.Fatalf("expected 1 artifact, got %d", len(artifacts))
	}

	if artifacts[0].Data["installed"] != "false" {
		t.Errorf("expected installed=false for rc package, got %q", artifacts[0].Data["installed"])
	}
}

func TestPackageCollector_Empty(t *testing.T) {
	c := NewPackageCollectorWithRunner(func(ctx context.Context) ([]byte, error) {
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

func TestPackageCollector_MalformedLine(t *testing.T) {
	fakeOutput := "bad-line\nok-pkg\t2.0\tii \tOK\n"

	c := NewPackageCollectorWithRunner(func(ctx context.Context) ([]byte, error) {
		return []byte(fakeOutput), nil
	})
	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(artifacts) != 1 {
		t.Fatalf("expected 1 artifact (malformed line skipped), got %d", len(artifacts))
	}
	if artifacts[0].Name != "ok-pkg" {
		t.Errorf("expected name 'ok-pkg', got %q", artifacts[0].Name)
	}
}

func TestPackageCollector_Name(t *testing.T) {
	c := NewPackageCollector()
	if c.Name() != "package" {
		t.Errorf("expected name 'package', got %q", c.Name())
	}
}
