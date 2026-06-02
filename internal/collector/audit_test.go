package collector

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/addy/whocansee/internal/model"
)

func TestAuditRuleCollector_CollectFiles(t *testing.T) {
	tmpDir := t.TempDir()
	rulesDir := filepath.Join(tmpDir, "audit", "rules.d")
	os.MkdirAll(rulesDir, 0755)

	rulesContent := `## System-wide rules
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-a exit,always -S execve -k command_execution
`
	os.WriteFile(filepath.Join(rulesDir, "identity.rules"), []byte(rulesContent), 0644)

	c := NewAuditRuleCollectorWithPaths(
		[]string{rulesDir},
		"auditctl-not-found",
	)

	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(artifacts) != 3 {
		t.Fatalf("expected 3 rules from files, got %d", len(artifacts))
	}

	for _, a := range artifacts {
		if a.Type != model.ArtifactAuditRule {
			t.Errorf("expected type audit_rule, got %v", a.Type)
		}
		if a.Data["source"] != "file" {
			t.Errorf("expected source 'file', got %q", a.Data["source"])
		}
	}
}

func TestAuditRuleCollector_CollectAuditctlFallback(t *testing.T) {
	// When auditctl isn't available, should fall back to file reading
	tmpDir := t.TempDir()
	os.MkdirAll(tmpDir, 0755)
	os.WriteFile(filepath.Join(tmpDir, "audit.rules"), []byte("-w /etc/hosts -p wa -k hosts\n"), 0644)

	c := NewAuditRuleCollectorWithPaths(
		[]string{tmpDir},
		"auditctl-not-found",
	)

	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(artifacts) != 1 {
		t.Fatalf("expected 1 rule from audit.rules, got %d", len(artifacts))
	}
	if artifacts[0].Data["rule"] != "-w /etc/hosts -p wa -k hosts" {
		t.Errorf("unexpected rule: %q", artifacts[0].Data["rule"])
	}
}

func TestAuditRuleCollector_SkipsComments(t *testing.T) {
	tmpDir := t.TempDir()
	os.MkdirAll(tmpDir, 0755)
	content := "# This is a comment\n-w /etc/passwd -p wa -k identity\n\n# Another comment\n-w /etc/shadow -p wa -k identity\n"
	os.WriteFile(filepath.Join(tmpDir, "test.rules"), []byte(content), 0644)

	c := NewAuditRuleCollectorWithPaths(
		[]string{tmpDir},
		"auditctl-not-found",
	)

	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(artifacts) != 2 {
		t.Fatalf("expected 2 rules (comments skipped), got %d", len(artifacts))
	}
}

func TestAuditRuleCollector_NoRules(t *testing.T) {
	tmpDir := t.TempDir()
	c := NewAuditRuleCollectorWithPaths(
		[]string{tmpDir},
		"auditctl-not-found",
	)

	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(artifacts) != 0 {
		t.Errorf("expected 0 artifacts, got %d", len(artifacts))
	}
}

func TestAuditRuleCollector_Name(t *testing.T) {
	c := NewAuditRuleCollector()
	if c.Name() != "audit_rule" {
		t.Errorf("expected name 'audit_rule', got %q", c.Name())
	}
}

func TestAuditRuleCollector_Truncation(t *testing.T) {
	tmpDir := t.TempDir()
	os.MkdirAll(tmpDir, 0755)
	longRule := "-w /some/very/long/path/that/exceeds/eighty/characters/easily/and/should/be/truncated/properly -p wa -k test"
	os.WriteFile(filepath.Join(tmpDir, "test.rules"), []byte(longRule+"\n"), 0644)

	c := NewAuditRuleCollectorWithPaths(
		[]string{tmpDir},
		"auditctl-not-found",
	)

	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(artifacts) != 1 {
		t.Fatalf("expected 1 artifact, got %d", len(artifacts))
	}

	if len(artifacts[0].Name) > 80 {
		t.Errorf("expected truncated name (<=80 chars), got %d: %q", len(artifacts[0].Name), artifacts[0].Name)
	}
	if len(artifacts[0].Data["rule"]) != len(longRule) {
		t.Errorf("expected full rule in Data, got truncated: %d vs %d", len(artifacts[0].Data["rule"]), len(longRule))
	}
}
