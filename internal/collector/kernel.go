package collector

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/addy/whocansee/internal/model"
)

const defaultModulesPath = "/proc/modules"

type KernelModuleCollector struct {
	modulesPath string
}

func NewKernelModuleCollector() *KernelModuleCollector {
	return &KernelModuleCollector{modulesPath: defaultModulesPath}
}

func NewKernelModuleCollectorWithPath(path string) *KernelModuleCollector {
	return &KernelModuleCollector{modulesPath: path}
}

func (c *KernelModuleCollector) Name() string {
	return "kernel_module"
}

func (c *KernelModuleCollector) Collect(ctx context.Context) ([]model.Artifact, error) {
	data, err := os.ReadFile(c.modulesPath)
	if err != nil {
		if os.IsNotExist(err) || os.IsPermission(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading %s: %w", c.modulesPath, err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	artifacts := make([]model.Artifact, 0, len(lines))

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}

		name := fields[0]
		size := fields[1]
		refcount := fields[2]
		usedBy := fields[3]
		status := fields[4]

		if usedBy == "-" {
			usedBy = ""
		}

		data := map[string]string{
			"name":      name,
			"size":      size,
			"refcount":  refcount,
			"used_by":   usedBy,
			"status":    status,
		}

		artifacts = append(artifacts, model.Artifact{
			Type:   model.ArtifactKernelModule,
			Name:   name,
			Data:   data,
			Source: c.modulesPath,
		})
	}

	return artifacts, nil
}
