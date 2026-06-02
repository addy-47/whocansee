package main

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"sort"

	"github.com/addy/whocansee/internal/collector"
	"github.com/addy/whocansee/internal/fingerprint"
	"github.com/addy/whocansee/internal/knowledge"
	"github.com/addy/whocansee/internal/model"
	"github.com/addy/whocansee/internal/products"
	"github.com/addy/whocansee/internal/report"
	"github.com/spf13/cobra"
)

//go:embed init_template.yaml
var initTemplate []byte

const banner = `
 ██╗    ██╗ ██████╗ ███████╗
 ██║    ██║██╔════╝ ██╔════╝
 ██║ █╗ ██║██║      ███████╗
 ██║███╗██║██║      ╚════██║
 ╚███╔███╔╝╚██████╗ ███████║
  ╚══╝╚══╝  ╚═════╝ ╚══════╝

      (👀)  WhoCanSee?
   system visibility auditor
`

func main() {
	var (
		jsonOutput   bool
		verbose      bool
		noColor      bool
		filter       []string
		productsPath string
		initOutput   string
		initForce    bool
	)

	rootCmd := &cobra.Command{
		Use:   "wcs",
		Short: "WhoCanSee - system visibility auditor",
		Long: `WhoCanSee (wcs) answers: "What software on this machine can observe,
monitor, record, audit, inspect, or transmit information about user activity?"`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRoot(jsonOutput, verbose, noColor, filter, productsPath)
		},
	}

	rootCmd.Flags().BoolVar(&jsonOutput, "json", false, "output as JSON")
	rootCmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "show detailed findings with multi-column layout")
	rootCmd.Flags().BoolVar(&noColor, "no-color", false, "disable colored output")
	rootCmd.Flags().StringSliceVar(&filter, "products", nil, "filter to specific products")
	rootCmd.Flags().StringVar(&productsPath, "products-path", "", "path to custom products.yaml file")

	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Create a custom products template",
		Long: `Creates a wcs-products.yaml template file with documentation on all fields
and valid capability values. Edit this file to define custom monitoring products
for wcs to detect.

The file is auto-discovered when placed in the current directory, or
can be passed explicitly with --products-path on the run command.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runInit(initOutput, initForce)
		},
	}
	initCmd.Flags().StringVarP(&initOutput, "output", "o", "wcs-products.yaml", "output path")
	initCmd.Flags().BoolVarP(&initForce, "force", "f", false, "overwrite existing file")

	rootCmd.AddCommand(initCmd)

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runInit(path string, force bool) error {
	if _, err := os.Stat(path); err == nil && !force {
		return fmt.Errorf("%s already exists (use --force to overwrite)", path)
	}
	if err := os.WriteFile(path, initTemplate, 0644); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	fmt.Printf("Created %s — edit it to define your custom monitoring products.\n", path)
	return nil
}

func runRoot(jsonOutput, verbose, noColor bool, filter []string, productsPath string) error {
	fmt.Print(banner)
	fmt.Println()

	ctx := context.Background()

	collectors := []collector.Collector{
		collector.NewProcessCollector(),
		collector.NewServiceCollector(),
		collector.NewPackageCollector(),
		collector.NewNetworkCollector(),
		collector.NewKernelModuleCollector(),
		collector.NewAuditRuleCollector(),
	}

	results := collector.RunAll(ctx, collectors...)

	var allArtifacts []model.Artifact
	for _, r := range results {
		if r.Err != nil {
			fmt.Fprintf(os.Stderr, "  [%s] error: %v\n", r.CollectorName, r.Err)
			continue
		}

		fmt.Printf("  %s: %d artifacts\n", r.CollectorName, len(r.Artifacts))

		if verbose {
			names := make([]string, 0, len(r.Artifacts))
			for _, a := range r.Artifacts {
				names = append(names, a.Name)
			}
			sort.Strings(names)
			for _, n := range names {
				fmt.Printf("    - %s\n", n)
			}
		}

		for _, a := range r.Artifacts {
			allArtifacts = append(allArtifacts, a)
		}
	}

	var customPaths []string
	if productsPath != "" {
		customPaths = []string{productsPath}
	}
	defs, err := products.LoadAll(customPaths...)
	if err != nil {
		return fmt.Errorf("loading product definitions: %w", err)
	}

	fp := fingerprint.New(products.ToMatchers(defs)...)
	kb := knowledge.New(products.ToProductInfos(defs))
	detected, unmatched := fp.Fingerprint(allArtifacts)

	privilege := model.PrivilegeNonRoot
	if os.Geteuid() == 0 {
		privilege = model.PrivilegeRoot
	}

	var findings []model.Finding
	for _, p := range detected {
		if len(filter) > 0 && !contains(filter, p.Name) {
			continue
		}

		caps, state := kb.Lookup(p)
		findings = append(findings, model.Finding{
			Product:        p,
			Capabilities:   caps,
			ConfigState:    state,
			PrivilegeLevel: privilege,
		})
	}

	fmt.Println()
	reporter := report.NewTerminalReporter(os.Stdout, noColor)
	reporter.Report(findings, unmatched, verbose)

	return nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
