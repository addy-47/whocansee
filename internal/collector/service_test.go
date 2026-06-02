package collector

import (
	"context"
	"testing"

	"github.com/addy/whocansee/internal/model"
)

func TestServiceCollector_Collect(t *testing.T) {
	fakeJSON := `[
		{"unit":"falcon-sensor.service","load":"loaded","active":"active","sub":"running","description":"CrowdStrike Falcon Sensor"},
		{"unit":"osqueryd.service","load":"loaded","active":"active","sub":"running","description":"Osquery Daemon"},
		{"unit":"zabbix-agent.service","load":"loaded","active":"inactive","sub":"dead","description":"Zabbix Agent"},
		{"unit":"ssh.service","load":"loaded","active":"active","sub":"running","description":"OpenSSH Daemon"},
		{"unit":"cron.service","load":"loaded","active":"active","sub":"running","description":"Regular background program processing daemon"},
		{"unit":"coturn.service","load":"loaded","active":"failed","sub":"failed","description":"coTURN STUN/TURN Server"}
	]`

	c := NewServiceCollectorWithRunner(func(ctx context.Context) ([]byte, error) {
		return []byte(fakeJSON), nil
	})

	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(artifacts) != 6 {
		t.Fatalf("expected 6 artifacts, got %d", len(artifacts))
	}

	tests := []struct {
		name        string
		activeState string
		subState    string
		loadState   string
		description string
	}{
		{"falcon-sensor.service", "active", "running", "loaded", "CrowdStrike Falcon Sensor"},
		{"osqueryd.service", "active", "running", "loaded", "Osquery Daemon"},
		{"zabbix-agent.service", "inactive", "dead", "loaded", "Zabbix Agent"},
		{"ssh.service", "active", "running", "loaded", "OpenSSH Daemon"},
		{"cron.service", "active", "running", "loaded", "Regular background program processing daemon"},
		{"coturn.service", "failed", "failed", "loaded", "coTURN STUN/TURN Server"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var found *model.Artifact
			for _, a := range artifacts {
				if a.Name == tc.name {
					found = &a
					break
				}
			}
			if found == nil {
				t.Fatalf("artifact for service %q not found", tc.name)
			}
			if found.Type != model.ArtifactService {
				t.Errorf("expected type service, got %v", found.Type)
			}
			if found.Data["active_state"] != tc.activeState {
				t.Errorf("expected active_state %q, got %q", tc.activeState, found.Data["active_state"])
			}
			if found.Data["sub_state"] != tc.subState {
				t.Errorf("expected sub_state %q, got %q", tc.subState, found.Data["sub_state"])
			}
			if found.Data["load_state"] != tc.loadState {
				t.Errorf("expected load_state %q, got %q", tc.loadState, found.Data["load_state"])
			}
			if found.Data["description"] != tc.description {
				t.Errorf("expected description %q, got %q", tc.description, found.Data["description"])
			}
		})
	}
}

func TestServiceCollector_Empty(t *testing.T) {
	c := NewServiceCollectorWithRunner(func(ctx context.Context) ([]byte, error) {
		return []byte("[]"), nil
	})
	artifacts, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(artifacts) != 0 {
		t.Errorf("expected 0 artifacts, got %d", len(artifacts))
	}
}

func TestServiceCollector_InvalidJSON(t *testing.T) {
	c := NewServiceCollectorWithRunner(func(ctx context.Context) ([]byte, error) {
		return []byte("not json"), nil
	})
	_, err := c.Collect(context.Background())
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestServiceCollector_Name(t *testing.T) {
	c := NewServiceCollector()
	if c.Name() != "service" {
		t.Errorf("expected name 'service', got %q", c.Name())
	}
}
