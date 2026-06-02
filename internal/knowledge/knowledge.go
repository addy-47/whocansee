package knowledge

import (
	"github.com/addy/whocansee/internal/model"
)

type ConfigEvaluator func(artifacts []model.Artifact) model.ConfigState

type ProductInfo struct {
	Name        string
	Vendor      string
	ProductType string
	Capabilities []model.Capability
	EvidenceURL string
	CheckConfig ConfigEvaluator
}

type KnowledgeBase struct {
	products map[string]ProductInfo
}

func New(products []ProductInfo) *KnowledgeBase {
	kb := &KnowledgeBase{products: make(map[string]ProductInfo, len(products))}
	for _, p := range products {
		kb.products[p.Name] = p
	}
	return kb
}

func (kb *KnowledgeBase) Lookup(product model.Product) ([]model.Capability, model.ConfigState) {
	info, ok := kb.products[product.Name]
	if !ok {
		return nil, model.ConfigUnknown
	}
	return info.Capabilities, info.CheckConfig(product.Artifacts)
}

func (kb *KnowledgeBase) ProductType(name string) string {
	info, ok := kb.products[name]
	if !ok {
		return "Unknown"
	}
	return info.ProductType
}
