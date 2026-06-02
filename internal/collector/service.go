package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"

	"github.com/addy/whocansee/internal/model"
)

type systemdUnit struct {
	Unit        string `json:"unit"`
	Load        string `json:"load"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Description string `json:"description"`
}

type ServiceCollector struct {
	systemctlOutput func(ctx context.Context) ([]byte, error)
}

func NewServiceCollector() *ServiceCollector {
	return &ServiceCollector{
		systemctlOutput: func(ctx context.Context) ([]byte, error) {
			cmd := exec.CommandContext(ctx, "systemctl",
				"list-units", "--type=service", "--all",
				"--no-legend", "--no-pager", "--output=json")
			return cmd.Output()
		},
	}
}

func NewServiceCollectorWithRunner(runner func(ctx context.Context) ([]byte, error)) *ServiceCollector {
	return &ServiceCollector{systemctlOutput: runner}
}

func (c *ServiceCollector) Name() string {
	return "service"
}

func (c *ServiceCollector) Collect(ctx context.Context) ([]model.Artifact, error) {
	output, err := c.systemctlOutput(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing services: %w", err)
	}

	var units []systemdUnit
	if err := json.Unmarshal(output, &units); err != nil {
		return nil, fmt.Errorf("parsing systemctl output: %w", err)
	}

	artifacts := make([]model.Artifact, 0, len(units))
	for _, u := range units {
		data := map[string]string{
			"load_state":   u.Load,
			"active_state": u.Active,
			"sub_state":    u.Sub,
			"description":  u.Description,
		}

		artifacts = append(artifacts, model.Artifact{
			Type:   model.ArtifactService,
			Name:   u.Unit,
			Data:   data,
			Source: "systemctl",
		})
	}

	return artifacts, nil
}
