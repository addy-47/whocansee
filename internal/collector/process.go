package collector

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/addy/whocansee/internal/model"
)

const defaultProcPath = "/proc"

type ProcessCollector struct {
	procPath string
}

func NewProcessCollector() *ProcessCollector {
	return &ProcessCollector{procPath: defaultProcPath}
}

func NewProcessCollectorWithPath(path string) *ProcessCollector {
	return &ProcessCollector{procPath: path}
}

func (c *ProcessCollector) Name() string {
	return "process"
}

func (c *ProcessCollector) Collect(ctx context.Context) ([]model.Artifact, error) {
	entries, err := os.ReadDir(c.procPath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", c.procPath, err)
	}

	var artifacts []model.Artifact
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}

		commBytes, err := os.ReadFile(filepath.Join(c.procPath, entry.Name(), "comm"))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(commBytes))

		cmdlineBytes, _ := os.ReadFile(filepath.Join(c.procPath, entry.Name(), "cmdline"))
		cmdline := strings.TrimRight(string(cmdlineBytes), "\x00")
		cmdline = strings.ReplaceAll(cmdline, "\x00", " ")

		data := map[string]string{
			"pid":     strconv.Itoa(pid),
			"name":    name,
			"cmdline": cmdline,
		}

		statusBytes, err := os.ReadFile(filepath.Join(c.procPath, entry.Name(), "status"))
		if err == nil {
			for _, line := range strings.Split(string(statusBytes), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				fields := strings.Fields(line)
				if len(fields) > 1 {
					data["uid"] = fields[1]
				}
			}
				if strings.HasPrefix(line, "State:") {
					parts := strings.SplitN(line, ":", 2)
					if len(parts) > 1 {
						data["state"] = strings.TrimSpace(parts[1])
					}
				}
			}
		}

		artifacts = append(artifacts, model.Artifact{
			Type:   model.ArtifactProcess,
			Name:   name,
			Data:   data,
			Source: c.procPath,
		})
	}

	return artifacts, nil
}
