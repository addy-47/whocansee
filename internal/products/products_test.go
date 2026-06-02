package products

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseYAML_Valid(t *testing.T) {
	data := []byte(`
schema_version: 1
products:
  - name: "TestProduct"
    vendor: "TestVendor"
    product_type: "Test"
    services: ["test-service"]
    processes: ["test-process"]
    packages: ["test-package"]
    capabilities: ["process_execution", "file_access"]
    evidence_url: "https://example.com"
`)
	pf, err := parseYAML(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pf.SchemaVersion != 1 {
		t.Errorf("expected schema_version 1, got %d", pf.SchemaVersion)
	}
	if len(pf.Products) != 1 {
		t.Fatalf("expected 1 product, got %d", len(pf.Products))
	}
	p := pf.Products[0]
	if p.Name != "TestProduct" {
		t.Errorf("expected 'TestProduct', got %q", p.Name)
	}
	if p.Vendor != "TestVendor" {
		t.Errorf("expected 'TestVendor', got %q", p.Vendor)
	}
	if len(p.Services) != 1 || p.Services[0] != "test-service" {
		t.Errorf("unexpected services: %v", p.Services)
	}
	if len(p.Capabilities) != 2 {
		t.Errorf("expected 2 capabilities, got %d", len(p.Capabilities))
	}
}

func TestParseYAML_EmptyProducts(t *testing.T) {
	data := []byte(`schema_version: 1
products: []`)
	pf, err := parseYAML(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(pf.Products) != 0 {
		t.Errorf("expected 0 products, got %d", len(pf.Products))
	}
}

func TestParseYAML_Invalid(t *testing.T) {
	_, err := parseYAML([]byte(`invalid yaml: [`))
	if err == nil {
		t.Fatal("expected error for invalid YAML")
	}
}

func TestLoadAll_Embedded(t *testing.T) {
	defs, err := LoadAll()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(defs) < 20 {
		t.Errorf("expected at least 20 embedded products, got %d", len(defs))
	}

	names := make(map[string]bool)
	for _, d := range defs {
		names[d.Name] = true
	}
	for _, n := range []string{
		"CrowdStrike Falcon", "Osquery", "Zabbix Agent",
		"Datadog Agent", "Falco", "Wazuh Agent",
		"Elastic Agent", "Auditd", "Telegraf",
		"SentinelOne Agent",
	} {
		if !names[n] {
			t.Errorf("missing embedded product: %s", n)
		}
	}
}

func TestLoadAll_CustomOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wcs-products.yaml")
	content := []byte(`
schema_version: 1
products:
  - name: "CrowdStrike Falcon"
    vendor: "OverrideVendor"
    product_type: "Override"
    services: ["custom-sensor"]
    processes: ["custom-sensor"]
    packages: ["custom-package"]
    capabilities: ["key_logging"]
    evidence_url: "https://override.example.com"
`)
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatal(err)
	}

	orig := searchPaths
	searchPaths = []string{path}
	defer func() { searchPaths = orig }()

	defs, err := LoadAll()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var found *ProductDef
	for _, d := range defs {
		if d.Name == "CrowdStrike Falcon" {
			found = &d
			break
		}
	}
	if found == nil {
		t.Fatal("CrowdStrike Falcon not found")
	}
	if found.Vendor != "OverrideVendor" {
		t.Errorf("expected vendor 'OverrideVendor', got %q", found.Vendor)
	}
	if len(found.Services) != 1 || found.Services[0] != "custom-sensor" {
		t.Errorf("expected services [custom-sensor], got %v", found.Services)
	}
	if len(found.Capabilities) != 1 || found.Capabilities[0] != "key_logging" {
		t.Errorf("expected capabilities [key_logging], got %v", found.Capabilities)
	}
}

func TestLoadAll_MalformedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wcs-products.yaml")
	if err := os.WriteFile(path, []byte("not: valid: yaml: ["), 0644); err != nil {
		t.Fatal(err)
	}

	orig := searchPaths
	searchPaths = []string{path}
	defer func() { searchPaths = orig }()

	defs, err := LoadAll()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(defs) < 20 {
		t.Errorf("expected embedded products despite malformed custom file, got %d", len(defs))
	}
}

func TestToMatchers(t *testing.T) {
	defs := []ProductDef{
		{
			Name:      "Test",
			Vendor:    "TestVendor",
			Services:  []string{"test-svc"},
			Processes: []string{"test-proc"},
			Packages:  []string{"test-pkg"},
		},
	}
	matchers := ToMatchers(defs)
	if len(matchers) != 1 {
		t.Fatalf("expected 1 matcher, got %d", len(matchers))
	}
}

func TestToProductInfos_ValidCaps(t *testing.T) {
	defs := []ProductDef{
		{
			Name:         "Test",
			Vendor:       "TestVendor",
			ProductType:  "TestType",
			Capabilities: []string{"process_execution", "network_monitoring"},
			EvidenceURL:  "https://example.com",
		},
	}
	infos := ToProductInfos(defs)
	if len(infos) != 1 {
		t.Fatalf("expected 1 info, got %d", len(infos))
	}
	if len(infos[0].Capabilities) != 2 {
		t.Errorf("expected 2 capabilities, got %d", len(infos[0].Capabilities))
	}
	if infos[0].ProductType != "TestType" {
		t.Errorf("expected product type 'TestType', got %q", infos[0].ProductType)
	}
}

func TestToProductInfos_InvalidCap(t *testing.T) {
	defs := []ProductDef{
		{
			Name:         "BadCaps",
			Vendor:       "Test",
			Capabilities: []string{"process_execution", "fake_capability"},
		},
	}
	infos := ToProductInfos(defs)
	if len(infos) != 1 {
		t.Fatalf("expected 1 info, got %d", len(infos))
	}
	if len(infos[0].Capabilities) != 1 {
		t.Errorf("expected 1 valid capability only, got %d", len(infos[0].Capabilities))
	}
	if infos[0].Capabilities[0] != "process_execution" {
		t.Errorf("expected 'process_execution', got %q", infos[0].Capabilities[0])
	}
}

func TestLoadFile_NonExistent(t *testing.T) {
	_, err := loadFile("/nonexistent/path.yaml")
	if err == nil {
		t.Fatal("expected error for non-existent file")
	}
}

func TestLoadFile_Valid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.yaml")
	content := []byte(`
schema_version: 1
products:
  - name: "Test"
    vendor: "V"
    product_type: "T"
    capabilities: ["screen_capture"]
`)
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatal(err)
	}

	defs, err := loadFile(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(defs) != 1 {
		t.Errorf("expected 1 product, got %d", len(defs))
	}
}
