package collector

import (
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/addy/whocansee/internal/model"
)

type PackageCollector struct {
	dpkgQuery func(ctx context.Context) ([]byte, error)
}

func NewPackageCollector() *PackageCollector {
	return &PackageCollector{
		dpkgQuery: func(ctx context.Context) ([]byte, error) {
			cmd := exec.CommandContext(ctx, "dpkg-query", "-W",
				"-f", "${Package}\t${Version}\t${db:Status-Abbrev}\t${binary:Summary}\n")
			return cmd.Output()
		},
	}
}

func NewPackageCollectorWithRunner(runner func(ctx context.Context) ([]byte, error)) *PackageCollector {
	return &PackageCollector{dpkgQuery: runner}
}

func (c *PackageCollector) Name() string {
	return "package"
}

func (c *PackageCollector) Collect(ctx context.Context) ([]model.Artifact, error) {
	output, err := c.dpkgQuery(ctx)
	if err != nil {
		return nil, fmt.Errorf("querying packages: %w", err)
	}

	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	artifacts := make([]model.Artifact, 0, len(lines))

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		parts := strings.SplitN(line, "\t", 4)
		if len(parts) < 3 {
			continue
		}

		name := parts[0]
		version := parts[1]
		status := strings.TrimSpace(parts[2])

		description := ""
		if len(parts) >= 4 {
			description = parts[3]
		}

		// Skip packages not fully installed (not "ii" = install ok installed)
		installed := status == "ii"

		data := map[string]string{
			"version":     version,
			"status":      status,
			"description": description,
			"installed":   fmt.Sprintf("%t", installed),
		}

		artifacts = append(artifacts, model.Artifact{
			Type:   model.ArtifactPackage,
			Name:   name,
			Data:   data,
			Source: "dpkg",
		})
	}

	return artifacts, nil
}
