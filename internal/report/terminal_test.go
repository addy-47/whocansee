package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/addy/whocansee/internal/model"
)

func TestReport_EmptyFindings(t *testing.T) {
	var buf bytes.Buffer
	r := NewTerminalReporter(&buf, true)
	r.Report(nil, nil, false)

	output := buf.String()
	if !strings.Contains(output, "No known monitoring products detected") {
		t.Errorf("expected empty message, got: %s", output)
	}
}

func TestReport_WithFindings(t *testing.T) {
	var buf bytes.Buffer
	r := NewTerminalReporter(&buf, true)

	findings := []model.Finding{
		{
			Product: model.Product{
				Name:       "CrowdStrike Falcon",
				Vendor:     "CrowdStrike",
				Confidence: 0.9,
			},
			Capabilities: []model.Capability{
				model.CapProcessExecution,
				model.CapFileAccess,
			},
			ConfigState:    model.ConfigEnabled,
			PrivilegeLevel: model.PrivilegeNonRoot,
		},
	}

	r.Report(findings, nil, false)
	output := buf.String()

	checks := []string{
		"CrowdStrike Falcon",
		"90%",
		"1 products found",
		"1 enabled",
	}

	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("expected output to contain %q", check)
		}
	}
}

func TestReport_MultipleFindings(t *testing.T) {
	var buf bytes.Buffer
	r := NewTerminalReporter(&buf, true)

	findings := []model.Finding{
		{
			Product:        model.Product{Name: "CrowdStrike Falcon", Vendor: "CrowdStrike", Confidence: 0.9},
			ConfigState:    model.ConfigEnabled,
			PrivilegeLevel: model.PrivilegeRoot,
		},
		{
			Product:        model.Product{Name: "Osquery", Vendor: "osquery", Confidence: 0.85},
			ConfigState:    model.ConfigDisabled,
			PrivilegeLevel: model.PrivilegeNonRoot,
		},
		{
			Product:        model.Product{Name: "Zabbix Agent", Vendor: "Zabbix", Confidence: 0.7},
			ConfigState:    model.ConfigUnknown,
			PrivilegeLevel: model.PrivilegeNonRoot,
		},
	}

	r.Report(findings, nil, false)
	output := buf.String()

	checks := []string{
		"3 products found",
		"1 enabled",
		"1 disabled",
		"1 unknown",
		"2 findings extendable",
	}

	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("expected summary to contain %q", check)
		}
	}
}

func TestReport_DisclaimersOnEmpty(t *testing.T) {
	var buf bytes.Buffer
	r := NewTerminalReporter(&buf, true)
	r.Report(nil, nil, false)

	output := buf.String()
	checks := []string{
		"Not Detected ≠ Not Observable",
		"does not guarantee no monitoring",
	}
	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("expected disclaimers to contain %q", check)
		}
	}
}

func TestReport_DisclaimersOnFindings(t *testing.T) {
	var buf bytes.Buffer
	r := NewTerminalReporter(&buf, true)

	r.Report([]model.Finding{
		{
			Product:     model.Product{Name: "Test", Vendor: "Test"},
			ConfigState: model.ConfigEnabled,
		},
	}, nil, false)

	output := buf.String()
	if !strings.Contains(output, "Not Detected ≠ Not Observable") {
		t.Errorf("expected disclaimers even when findings exist")
	}
}

func TestReport_NoColor(t *testing.T) {
	var buf bytes.Buffer
	r := NewTerminalReporter(&buf, false)

	r.Report([]model.Finding{
		{
			Product:     model.Product{Name: "Test", Vendor: "Test"},
			ConfigState: model.ConfigEnabled,
		},
	}, nil, false)
	// no crash means success
}

func TestReport_VerboseMultiColumn(t *testing.T) {
	var buf bytes.Buffer
	r := NewTerminalReporter(&buf, true)

	findings := []model.Finding{
		{
			Product:     model.Product{Name: "ProdA", Vendor: "VA", Confidence: 0.9},
			ConfigState: model.ConfigEnabled,
			Capabilities: []model.Capability{model.CapProcessExecution},
		},
		{
			Product:     model.Product{Name: "ProdB", Vendor: "VB", Confidence: 0.85},
			ConfigState: model.ConfigDisabled,
			Capabilities: []model.Capability{model.CapFileAccess},
		},
	}

	r.Report(findings, nil, true)
	output := buf.String()

	checks := []string{"ProdA", "ProdB", "Confidence:", "Capabilities:"}
	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("expected verbose output to contain %q", check)
		}
	}
}

func TestReport_UnmatchedArtifacts(t *testing.T) {
	var buf bytes.Buffer
	r := NewTerminalReporter(&buf, true)

	unmatched := []model.Artifact{
		{Type: model.ArtifactService, Name: "mystery-agent.service", Data: map[string]string{"active_state": "active", "sub_state": "running"}},
		{Type: model.ArtifactNetwork, Name: "0.0.0.0:9999", Data: map[string]string{"address": "0.0.0.0:9999", "pid": "1234"}},
		{Type: model.ArtifactKernelModule, Name: "secret_monitor"},
	}

	r.Report(nil, unmatched, false)
	output := buf.String()

	checks := []string{
		"Unidentified Artifacts of Interest",
		"mystery-agent.service",
		"0.0.0.0:9999",
		"secret_monitor",
	}
	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("expected unmatched section to contain %q", check)
		}
	}
}

func TestCapDescription(t *testing.T) {
	tests := []struct {
		cap  model.Capability
		want string
	}{
		{model.CapProcessExecution, "Process execution"},
		{model.CapScreenCapture, "Screen capture"},
		{model.CapKeyLogging, "Keystroke logging"},
		{model.CapFileAccess, "File access"},
		{model.CapNetworkMonitor, "Network activity"},
		{model.CapUSBMonitor, "USB device monitoring"},
		{model.CapAudioCapture, "Audio capture"},
		{model.CapClipboardMonitor, "Clipboard monitoring"},
		{model.CapAITracking, "AI usage tracking"},
	}

	for _, tc := range tests {
		t.Run(string(tc.cap), func(t *testing.T) {
			got := capDescription(tc.cap)
			if got != tc.want {
				t.Errorf("expected %q, got %q", tc.want, got)
			}
		})
	}
}

func TestCapDescription_Fallback(t *testing.T) {
	got := capDescription("unknown_cap")
	if got != "unknown_cap" {
		t.Errorf("expected fallback to raw string, got %q", got)
	}
}
