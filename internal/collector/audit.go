package collector

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/addy/whocansee/internal/model"
)

type AuditRuleCollector struct {
	auditRulesDirs []string
	auditctlPath   string
}

func NewAuditRuleCollector() *AuditRuleCollector {
	return &AuditRuleCollector{
		auditRulesDirs: []string{
			"/etc/audit/rules.d",
			"/etc/audit",
		},
		auditctlPath: "auditctl",
	}
}

func NewAuditRuleCollectorWithPaths(dirs []string, auditctlPath string) *AuditRuleCollector {
	return &AuditRuleCollector{
		auditRulesDirs: dirs,
		auditctlPath:   auditctlPath,
	}
}

func (c *AuditRuleCollector) Name() string {
	return "audit_rule"
}

func (c *AuditRuleCollector) Collect(ctx context.Context) ([]model.Artifact, error) {
	artifacts := c.collectFromAuditctl(ctx)
	if len(artifacts) > 0 {
		return artifacts, nil
	}

	return c.collectFromFiles(), nil
}

func (c *AuditRuleCollector) collectFromAuditctl(ctx context.Context) []model.Artifact {
	cmd := exec.CommandContext(ctx, c.auditctlPath, "-l")
	output, err := cmd.Output()
	if err != nil {
		return nil
	}

	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	var artifacts []model.Artifact

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		data := map[string]string{
			"rule":  line,
			"source": "auditctl",
		}

		artifacts = append(artifacts, model.Artifact{
			Type:   model.ArtifactAuditRule,
			Name:   truncate(line, 80),
			Data:   data,
			Source: "auditctl",
		})
	}

	return artifacts
}

func (c *AuditRuleCollector) collectFromFiles() []model.Artifact {
	var artifacts []model.Artifact

	for _, dir := range c.auditRulesDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}

		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			if filepath.Ext(entry.Name()) != ".rules" && entry.Name() != "audit.rules" {
				continue
			}

			path := filepath.Join(dir, entry.Name())
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}

			lines := strings.Split(string(data), "\n")
			for _, line := range lines {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}

				ruleData := map[string]string{
					"rule":      line,
					"rule_file": path,
					"source":    "file",
				}

				artifacts = append(artifacts, model.Artifact{
					Type:   model.ArtifactAuditRule,
					Name:   truncate(line, 80),
					Data:   ruleData,
					Source: path,
				})
			}
		}

		if len(artifacts) > 0 {
			break
		}
	}

	return artifacts
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
