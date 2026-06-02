package knowledge

import (
	"testing"

	"github.com/addy/whocansee/internal/model"
)

func defaultProducts() []ProductInfo {
	return []ProductInfo{
		{
			Name:   "CrowdStrike Falcon",
			Vendor: "CrowdStrike",
			Capabilities: []model.Capability{
				model.CapProcessExecution,
				model.CapFileAccess,
				model.CapNetworkMonitor,
				model.CapUSBMonitor,
			},
			EvidenceURL: "https://www.crowdstrike.com/products/security-solutions/falcon-endpoint-protection/",
			CheckConfig: ServiceConfigState,
		},
		{
			Name:   "Osquery",
			Vendor: "osquery",
			Capabilities: []model.Capability{
				model.CapProcessExecution,
				model.CapFileAccess,
				model.CapNetworkMonitor,
				model.CapUSBMonitor,
			},
			EvidenceURL: "https://osquery.io/",
			CheckConfig: ServiceConfigState,
		},
		{
			Name:   "Zabbix Agent",
			Vendor: "Zabbix",
			Capabilities: []model.Capability{
				model.CapProcessExecution,
				model.CapFileAccess,
				model.CapNetworkMonitor,
			},
			EvidenceURL: "https://www.zabbix.com/documentation/current/en/manual/concepts/agent",
			CheckConfig: ServiceConfigState,
		},
	}
}

func TestLookup_KnownProduct(t *testing.T) {
	kb := New(defaultProducts())

	product := model.Product{
		Name:   "CrowdStrike Falcon",
		Vendor: "CrowdStrike",
		Artifacts: []model.Artifact{
			{
				Type: model.ArtifactService,
				Data: map[string]string{"active_state": "active", "sub_state": "running"},
			},
		},
	}

	caps, state := kb.Lookup(product)
	if len(caps) == 0 {
		t.Fatal("expected capabilities, got none")
	}
	if state != model.ConfigEnabled {
		t.Errorf("expected enabled, got %v", state)
	}
}

func TestLookup_UnknownProduct(t *testing.T) {
	kb := New(defaultProducts())

	product := model.Product{
		Name:   "Some Unknown Tool",
		Vendor: "Unknown",
	}

	caps, state := kb.Lookup(product)
	if caps != nil {
		t.Errorf("expected nil capabilities for unknown product, got %v", caps)
	}
	if state != model.ConfigUnknown {
		t.Errorf("expected unknown state, got %v", state)
	}
}

func TestLookup_ConfigDisabled(t *testing.T) {
	kb := New(defaultProducts())

	product := model.Product{
		Name:   "CrowdStrike Falcon",
		Vendor: "CrowdStrike",
		Artifacts: []model.Artifact{
			{
				Type: model.ArtifactService,
				Data: map[string]string{"active_state": "inactive", "sub_state": "dead"},
			},
		},
	}

	_, state := kb.Lookup(product)
	if state != model.ConfigDisabled {
		t.Errorf("expected disabled, got %v", state)
	}
}

func TestLookup_ConfigUnknownPackageOnly(t *testing.T) {
	kb := New(defaultProducts())

	product := model.Product{
		Name:   "CrowdStrike Falcon",
		Vendor: "CrowdStrike",
		Artifacts: []model.Artifact{
			{
				Type: model.ArtifactPackage,
				Data: map[string]string{"version": "7.15"},
			},
		},
	}

	_, state := kb.Lookup(product)
	if state != model.ConfigUnknown {
		t.Errorf("expected unknown for package-only, got %v", state)
	}
}

func TestLookup_ProductCapabilities(t *testing.T) {
	product := model.Product{Name: "TestTool", Vendor: "TestVendor"}
	singleProductKB := New([]ProductInfo{
		{
			Name:   "TestTool",
			Vendor: "TestVendor",
			Capabilities: []model.Capability{
				model.CapKeyLogging,
				model.CapScreenCapture,
			},
			CheckConfig: func(artifacts []model.Artifact) model.ConfigState {
				return model.ConfigEnabled
			},
		},
	})

	caps, state := singleProductKB.Lookup(product)
	if len(caps) != 2 {
		t.Fatalf("expected 2 capabilities, got %d", len(caps))
	}
	if caps[0] != model.CapKeyLogging || caps[1] != model.CapScreenCapture {
		t.Errorf("unexpected capabilities: %v", caps)
	}
	if state != model.ConfigEnabled {
		t.Errorf("expected enabled, got %v", state)
	}
}

func TestServiceConfigState(t *testing.T) {
	tests := []struct {
		name     string
		active   string
		sub      string
		expected model.ConfigState
	}{
		{"active running", "active", "running", model.ConfigEnabled},
		{"active exited", "active", "exited", model.ConfigDisabled},
		{"inactive dead", "inactive", "dead", model.ConfigDisabled},
		{"failed failed", "failed", "failed", model.ConfigDisabled},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			artifacts := []model.Artifact{
				{
					Type: model.ArtifactService,
					Data: map[string]string{"active_state": tc.active, "sub_state": tc.sub},
				},
			}
			result := ServiceConfigState(artifacts)
			if result != tc.expected {
				t.Errorf("expected %v, got %v", tc.expected, result)
			}
		})
	}
}
