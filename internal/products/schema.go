package products

import "gopkg.in/yaml.v3"

type ProductDef struct {
	Name         string   `yaml:"name"`
	Vendor       string   `yaml:"vendor"`
	ProductType  string   `yaml:"product_type"`
	Services     []string `yaml:"services"`
	Processes    []string `yaml:"processes"`
	Packages     []string `yaml:"packages"`
	Capabilities []string `yaml:"capabilities"`
	EvidenceURL  string   `yaml:"evidence_url"`
}

type ProductsFile struct {
	SchemaVersion int          `yaml:"schema_version"`
	Products      []ProductDef `yaml:"products"`
}

func parseYAML(data []byte) (*ProductsFile, error) {
	var pf ProductsFile
	if err := yaml.Unmarshal(data, &pf); err != nil {
		return nil, err
	}
	return &pf, nil
}
