package products

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
)

//go:embed products.yaml
var embeddedYAML []byte

var searchPaths = []string{
	"wcs-products.yaml",
	"wcs-products.yml",
}

func configDirPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "wcs", "products.yaml")
}

func loadFile(path string) ([]ProductDef, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pf, err := parseYAML(data)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	return pf.Products, nil
}

func LoadAll(customPaths ...string) ([]ProductDef, error) {
	merged := make(map[string]ProductDef)

	embedded, err := loadEmbedded()
	if err != nil {
		return nil, fmt.Errorf("loading embedded products: %w", err)
	}
	for _, p := range embedded {
		merged[p.Name] = p
	}

	paths := append([]string{}, searchPaths...)
	if p := configDirPath(); p != "" {
		paths = append(paths, p)
	}
	paths = append(paths, "/etc/wcs/products.yaml", "/etc/wcs/products.yml")
	paths = append(paths, customPaths...)

	for _, path := range paths {
		defs, err := loadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			fmt.Fprintf(os.Stderr, "wcs: warning: %v\n", err)
			continue
		}
		for _, p := range defs {
			merged[p.Name] = p
		}
	}

	result := make([]ProductDef, 0, len(merged))
	for _, p := range merged {
		result = append(result, p)
	}
	return result, nil
}

func loadEmbedded() ([]ProductDef, error) {
	pf, err := parseYAML(embeddedYAML)
	if err != nil {
		return nil, err
	}
	return pf.Products, nil
}


