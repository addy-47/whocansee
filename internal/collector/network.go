package collector

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/addy/whocansee/internal/model"
)

type NetworkCollector struct {
	ssOutput func(ctx context.Context, args ...string) ([]byte, error)
}

func NewNetworkCollector() *NetworkCollector {
	return &NetworkCollector{
		ssOutput: func(ctx context.Context, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, "ss", args...)
			return cmd.Output()
		},
	}
}

func NewNetworkCollectorWithRunner(runner func(ctx context.Context, args ...string) ([]byte, error)) *NetworkCollector {
	return &NetworkCollector{ssOutput: runner}
}

func (c *NetworkCollector) Name() string {
	return "network"
}

var (
	processNameRe = regexp.MustCompile(`"([^"]+)"`)
	pidRe         = regexp.MustCompile(`pid=(\d+)`)
)

func parseHostPort(addr string) (host, port string) {
	if strings.HasPrefix(addr, "[") {
		idx := strings.LastIndex(addr, "]:")
		if idx != -1 {
			host = addr[1:idx]
			port = addr[idx+2:]
			return
		}
	}
	host, port, _ = strings.Cut(addr, ":")
	return
}

func (c *NetworkCollector) Collect(ctx context.Context) ([]model.Artifact, error) {
	output, err := c.ssOutput(ctx, "-tlnp")
	if err != nil {
		return nil, fmt.Errorf("listing TCP listeners: %w", err)
	}

	var artifacts []model.Artifact
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "State") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}

		state := fields[0]
		localAddr := fields[3]

		processName := ""
		if len(fields) >= 6 {
			procField := strings.Join(fields[5:], " ")
			if matches := processNameRe.FindStringSubmatch(procField); len(matches) > 1 {
				processName = matches[1]
			}
		}

		pid := ""
		if len(fields) >= 6 {
			procField := strings.Join(fields[5:], " ")
			if matches := pidRe.FindStringSubmatch(procField); len(matches) > 1 {
				pid = matches[1]
			}
		}

		host, port := parseHostPort(localAddr)

		data := map[string]string{
			"protocol": "tcp",
			"state":    state,
			"address":  localAddr,
			"host":     host,
			"port":     port,
		}
		if processName != "" {
			data["process"] = processName
		}
		if pid != "" {
			data["pid"] = pid
		}

		artifacts = append(artifacts, model.Artifact{
			Type:   model.ArtifactNetwork,
			Name:   localAddr,
			Data:   data,
			Source: "ss",
		})
	}

	return artifacts, nil
}
