package fingerprint

import (
	"strings"

	"github.com/addy/whocansee/internal/model"
)

type ProductMatcher struct {
	Name      string
	Vendor    string
	Services  []string
	Processes []string
	Packages  []string
}

func (m *ProductMatcher) Match(artifact model.Artifact) (model.Product, bool) {
	switch artifact.Type {
	case model.ArtifactService:
		baseName := artifact.Name
		if idx := strings.Index(baseName, "."); idx != -1 {
			baseName = baseName[:idx]
		}
		for _, name := range m.Services {
			if baseName == name {
				return model.Product{
					Name:       m.Name,
					Vendor:     m.Vendor,
					Confidence: 0.9,
				}, true
			}
		}
	case model.ArtifactProcess:
		for _, name := range m.Processes {
			if artifact.Name == name {
				return model.Product{
					Name:       m.Name,
					Vendor:     m.Vendor,
					Confidence: 0.85,
				}, true
			}
		}
	case model.ArtifactPackage:
		for _, name := range m.Packages {
			if artifact.Name == name {
				return model.Product{
					Name:       m.Name,
					Vendor:     m.Vendor,
					Confidence: 0.7,
				}, true
			}
		}
	}
	return model.Product{}, false
}


