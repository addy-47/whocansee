package fingerprint

import (
	"github.com/addy/whocansee/internal/model"
)

type Matcher interface {
	Match(artifact model.Artifact) (model.Product, bool)
}

type Fingerprinter struct {
	matchers []Matcher
}

func New(matchers ...Matcher) *Fingerprinter {
	return &Fingerprinter{matchers: matchers}
}

func (f *Fingerprinter) Fingerprint(artifacts []model.Artifact) ([]model.Product, []model.Artifact) {
	matches := make(map[string]*model.Product)
	matched := make(map[int]bool)

	for i, artifact := range artifacts {
		for _, m := range f.matchers {
			product, ok := m.Match(artifact)
			if !ok {
				continue
			}
			matched[i] = true
			existing, exists := matches[product.Name]
			if exists {
				existing.Artifacts = append(existing.Artifacts, artifact)
				if product.Confidence > existing.Confidence {
					existing.Confidence = product.Confidence
				}
			} else {
				p := product
				p.Artifacts = append(p.Artifacts, artifact)
				matches[product.Name] = &p
			}
		}
	}

	result := make([]model.Product, 0, len(matches))
	for _, p := range matches {
		result = append(result, *p)
	}

	var unmatched []model.Artifact
	for i, a := range artifacts {
		if !matched[i] {
			unmatched = append(unmatched, a)
		}
	}
	return result, unmatched
}
