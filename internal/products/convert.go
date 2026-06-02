package products

import (
	"fmt"
	"os"

	"github.com/addy/whocansee/internal/fingerprint"
	"github.com/addy/whocansee/internal/knowledge"
	"github.com/addy/whocansee/internal/model"
)

func ToMatchers(defs []ProductDef) []fingerprint.Matcher {
	matchers := make([]fingerprint.Matcher, 0, len(defs))
	for _, d := range defs {
		matchers = append(matchers, &fingerprint.ProductMatcher{
			Name:      d.Name,
			Vendor:    d.Vendor,
			Services:  d.Services,
			Processes: d.Processes,
			Packages:  d.Packages,
		})
	}
	return matchers
}

func ToProductInfos(defs []ProductDef) []knowledge.ProductInfo {
	infos := make([]knowledge.ProductInfo, 0, len(defs))
	for _, d := range defs {
		caps := resolveCapabilities(d.Capabilities, d.Name)
		infos = append(infos, knowledge.ProductInfo{
			Name:         d.Name,
			Vendor:       d.Vendor,
			ProductType:  d.ProductType,
			Capabilities: caps,
			EvidenceURL:  d.EvidenceURL,
			CheckConfig:  knowledge.ServiceConfigState,
		})
	}
	return infos
}

func resolveCapabilities(names []string, productName string) []model.Capability {
	caps := make([]model.Capability, 0, len(names))
	for _, n := range names {
		c := model.Capability(n)
		if !isValidCapability(c) {
			fmt.Fprintf(os.Stderr, "wcs: warning: unknown capability %q in product %q\n", n, productName)
			continue
		}
		caps = append(caps, c)
	}
	return caps
}

func isValidCapability(c model.Capability) bool {
	switch c {
	case model.CapProcessExecution,
		model.CapScreenCapture,
		model.CapScreenRecording,
		model.CapKeyLogging,
		model.CapFileAccess,
		model.CapNetworkMonitor,
		model.CapUSBMonitor,
		model.CapAudioCapture,
		model.CapClipboardMonitor,
		model.CapAITracking:
		return true
	}
	return false
}
