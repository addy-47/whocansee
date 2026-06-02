package fingerprint

import (
	"testing"

	"github.com/addy/whocansee/internal/model"
)

func defaultMatchers() []Matcher {
	return []Matcher{
		&ProductMatcher{
			Name:      "CrowdStrike Falcon",
			Vendor:    "CrowdStrike",
			Services:  []string{"falcon-sensor"},
			Processes: []string{"falcon-sensor"},
			Packages:  []string{"falcon-sensor"},
		},
		&ProductMatcher{
			Name:      "Osquery",
			Vendor:    "osquery",
			Services:  []string{"osqueryd"},
			Processes: []string{"osqueryd"},
			Packages:  []string{"osquery"},
		},
		&ProductMatcher{
			Name:      "Zabbix Agent",
			Vendor:    "Zabbix",
			Services:  []string{"zabbix-agent", "zabbix-agent2"},
			Processes: []string{"zabbix_agentd"},
			Packages:  []string{"zabbix-agent"},
		},
	}
}

func testFp() *Fingerprinter {
	return New(defaultMatchers()...)
}

func TestFingerprint_ServiceMatch(t *testing.T) {
	f := testFp()

	artifacts := []model.Artifact{
		{Type: model.ArtifactService, Name: "falcon-sensor.service", Data: map[string]string{"active_state": "active"}},
	}

	products, _ := f.Fingerprint(artifacts)
	if len(products) != 1 {
		t.Fatalf("expected 1 product, got %d", len(products))
	}
	if products[0].Name != "CrowdStrike Falcon" {
		t.Errorf("expected 'CrowdStrike Falcon', got %q", products[0].Name)
	}
	if products[0].Confidence != 0.9 {
		t.Errorf("expected confidence 0.9, got %f", products[0].Confidence)
	}
}

func TestFingerprint_ProcessMatch(t *testing.T) {
	f := testFp()

	artifacts := []model.Artifact{
		{Type: model.ArtifactProcess, Name: "osqueryd", Data: map[string]string{"pid": "1234"}},
	}

	products, _ := f.Fingerprint(artifacts)
	if len(products) != 1 {
		t.Fatalf("expected 1 product, got %d", len(products))
	}
	if products[0].Name != "Osquery" {
		t.Errorf("expected 'Osquery', got %q", products[0].Name)
	}
	if products[0].Confidence != 0.85 {
		t.Errorf("expected confidence 0.85, got %f", products[0].Confidence)
	}
}

func TestFingerprint_PackageMatch(t *testing.T) {
	f := testFp()

	artifacts := []model.Artifact{
		{Type: model.ArtifactPackage, Name: "zabbix-agent", Data: map[string]string{"version": "6.0.0"}},
	}

	products, _ := f.Fingerprint(artifacts)
	if len(products) != 1 {
		t.Fatalf("expected 1 product, got %d", len(products))
	}
	if products[0].Name != "Zabbix Agent" {
		t.Errorf("expected 'Zabbix Agent', got %q", products[0].Name)
	}
	if products[0].Confidence != 0.7 {
		t.Errorf("expected confidence 0.7, got %f", products[0].Confidence)
	}
}

func TestFingerprint_NoMatch(t *testing.T) {
	f := testFp()

	artifacts := []model.Artifact{
		{Type: model.ArtifactProcess, Name: "bash", Data: map[string]string{"pid": "1"}},
		{Type: model.ArtifactService, Name: "ssh.service", Data: map[string]string{"active_state": "active"}},
		{Type: model.ArtifactPackage, Name: "vim", Data: map[string]string{"version": "8.2"}},
	}

	products, _ := f.Fingerprint(artifacts)
	if len(products) != 0 {
		t.Errorf("expected 0 products for unknown artifacts, got %d", len(products))
	}
}

func TestFingerprint_MergeMatches(t *testing.T) {
	f := testFp()

	artifacts := []model.Artifact{
		{Type: model.ArtifactService, Name: "falcon-sensor.service", Data: map[string]string{"active_state": "active"}},
		{Type: model.ArtifactProcess, Name: "falcon-sensor", Data: map[string]string{"pid": "999"}},
		{Type: model.ArtifactPackage, Name: "falcon-sensor", Data: map[string]string{"version": "7.15"}},
	}

	products, _ := f.Fingerprint(artifacts)
	if len(products) != 1 {
		t.Fatalf("expected 1 product after merge, got %d", len(products))
	}
	if len(products[0].Artifacts) != 3 {
		t.Errorf("expected 3 merged artifacts, got %d", len(products[0].Artifacts))
	}
	if products[0].Confidence != 0.9 {
		t.Errorf("expected confidence 0.9 (highest), got %f", products[0].Confidence)
	}
}

func TestFingerprint_ZabbixAgent2Service(t *testing.T) {
	f := testFp()

	artifacts := []model.Artifact{
		{Type: model.ArtifactService, Name: "zabbix-agent2.service", Data: map[string]string{"active_state": "active"}},
	}

	products, _ := f.Fingerprint(artifacts)
	if len(products) != 1 {
		t.Fatalf("expected 1 product, got %d", len(products))
	}
	if products[0].Name != "Zabbix Agent" {
		t.Errorf("expected 'Zabbix Agent', got %q", products[0].Name)
	}
}

func TestFingerprint_EmptyInput(t *testing.T) {
	f := testFp()
	products, unmatched := f.Fingerprint(nil)
	if len(products) != 0 {
		t.Errorf("expected 0 products for nil input, got %d", len(products))
	}
	if len(unmatched) != 0 {
		t.Errorf("expected 0 unmatched for nil input, got %d", len(unmatched))
	}
}

func TestFingerprint_MultipleProducts(t *testing.T) {
	f := testFp()

	artifacts := []model.Artifact{
		{Type: model.ArtifactService, Name: "falcon-sensor.service"},
		{Type: model.ArtifactService, Name: "osqueryd.service"},
	}

	products, unmatched := f.Fingerprint(artifacts)
	if len(products) != 2 {
		t.Fatalf("expected 2 products, got %d", len(products))
	}
	if len(unmatched) != 0 {
		t.Errorf("expected 0 unmatched, got %d", len(unmatched))
	}
}

func TestFingerprint_UnmatchedArtifacts(t *testing.T) {
	f := testFp()

	artifacts := []model.Artifact{
		{Type: model.ArtifactService, Name: "falcon-sensor.service", Data: map[string]string{"active_state": "active"}},
		{Type: model.ArtifactProcess, Name: "bash", Data: map[string]string{"pid": "1"}},
		{Type: model.ArtifactPackage, Name: "unknown-pkg", Data: map[string]string{"version": "1.0"}},
	}

	products, unmatched := f.Fingerprint(artifacts)
	if len(products) != 1 {
		t.Fatalf("expected 1 product, got %d", len(products))
	}
	if len(unmatched) != 2 {
		t.Fatalf("expected 2 unmatched artifacts, got %d", len(unmatched))
	}
}
