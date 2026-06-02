package report

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/addy/whocansee/internal/model"
	"golang.org/x/term"
)

var ansiPattern = regexp.MustCompile(`\033\[[\d;]*m`)

const (
	colorReset  = "\033[0m"
	colorGreen  = "\033[32m"
	colorRed    = "\033[31m"
	colorYellow = "\033[33m"
	colorBold   = "\033[1m"
	colorDim    = "\033[2m"
	colorCyan   = "\033[36m"
)

type TerminalReporter struct {
	w        io.Writer
	noColor  bool
	termWidth int
}

func NewTerminalReporter(w io.Writer, noColor bool) *TerminalReporter {
	if !noColor {
		_, noColor = os.LookupEnv("NO_COLOR")
	}
	tw := 80
	if f, ok := w.(*os.File); ok {
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 0 {
			tw = w
		}
	}
	return &TerminalReporter{w: w, noColor: noColor, termWidth: tw}
}

func (r *TerminalReporter) ansi(code string) string {
	if r.noColor {
		return ""
	}
	return code
}

func capDescription(c model.Capability) string {
	switch c {
	case model.CapProcessExecution:
		return "Process execution"
	case model.CapScreenCapture:
		return "Screen capture"
	case model.CapScreenRecording:
		return "Screen recording"
	case model.CapKeyLogging:
		return "Keystroke logging"
	case model.CapFileAccess:
		return "File access"
	case model.CapNetworkMonitor:
		return "Network activity"
	case model.CapUSBMonitor:
		return "USB device monitoring"
	case model.CapAudioCapture:
		return "Audio capture"
	case model.CapClipboardMonitor:
		return "Clipboard monitoring"
	case model.CapAITracking:
		return "AI usage tracking"
	default:
		return string(c)
	}
}

func (r *TerminalReporter) configColor(s model.ConfigState) string {
	switch s {
	case model.ConfigEnabled:
		return colorGreen
	case model.ConfigDisabled:
		return colorRed
	case model.ConfigUnknown:
		return colorYellow
	default:
		return ""
	}
}

func (r *TerminalReporter) Report(findings []model.Finding, unmatched []model.Artifact, verbose bool) {
	if len(findings) == 0 {
		fmt.Fprintln(r.w, "  No known monitoring products detected")
		r.printUnmatched(unmatched)
		r.printDisclaimers()
		return
	}

	if verbose {
		fmt.Fprintln(r.w, "  Findings:")
		r.renderVerboseMultiColumn(findings)
	} else {
		fmt.Fprintln(r.w, "  Findings:")
		r.renderCompactMultiColumn(findings)
	}
	r.printSummary(findings)
	r.printUnmatched(unmatched)
	r.printDisclaimers()
}

func (r *TerminalReporter) renderCompactMultiColumn(findings []model.Finding) {
	if len(findings) == 0 {
		return
	}

	const minColWidth = 36
	const gap = 3
	numCols := r.termWidth / (minColWidth + gap)
	if numCols < 1 {
		numCols = 1
	}
	if numCols > len(findings) {
		numCols = len(findings)
	}
	colWidth := (r.termWidth - (numCols-1)*gap) / numCols
	if colWidth < minColWidth {
		colWidth = minColWidth
	}

	rows := (len(findings) + numCols - 1) / numCols
	for row := 0; row < rows; row++ {
		for col := 0; col < numCols; col++ {
			idx := row*numCols + col
			if idx >= len(findings) {
				break
			}
			cell := r.formatCompactLine(findings[idx], colWidth)
			if numCols > 1 {
				cell = r.padRight(cell, colWidth)
			}
			r.fprint(cell)
			if col < numCols-1 {
				r.fprint(strings.Repeat(" ", gap))
			}
		}
		r.fprint("\n")
	}
}

func (r *TerminalReporter) formatCompactLine(f model.Finding, width int) string {
	var cfgShort string
	switch f.ConfigState {
	case model.ConfigEnabled:
		cfgShort = "en"
	case model.ConfigDisabled:
		cfgShort = "dis"
	default:
		cfgShort = "?"
	}

	priv := string(f.PrivilegeLevel)
	if priv == "non-root" {
		priv = "usr"
	} else if priv == "root" {
		priv = "root"
	}

	caps := ""
	if len(f.Capabilities) > 0 {
		caps = fmt.Sprintf(" %dc", len(f.Capabilities))
	}

	return fmt.Sprintf("%s•%s %s  %.0f%%  %s%s%s  %s%s",
		r.ansi(colorBold), r.ansi(colorReset), f.Product.Name,
		f.Product.Confidence*100,
		r.ansi(r.configColor(f.ConfigState)), cfgShort, r.ansi(colorReset),
		priv, caps)
}

func (r *TerminalReporter) renderVerboseMultiColumn(findings []model.Finding) {
	if len(findings) == 0 {
		return
	}

	const minColWidth = 38
	const gap = 3
	numCols := r.termWidth / (minColWidth + gap)
	if numCols < 1 {
		numCols = 1
	}
	if numCols > len(findings) {
		numCols = len(findings)
	}
	colWidth := (r.termWidth - (numCols-1)*gap) / numCols
	if colWidth < minColWidth {
		colWidth = minColWidth
	}

	rows := (len(findings) + numCols - 1) / numCols
	for row := 0; row < rows; row++ {
		var cells [][]string
		maxLines := 0
		for col := 0; col < numCols; col++ {
			idx := row*numCols + col
			if idx >= len(findings) {
				break
			}
			lines := r.formatDetailBlock(findings[idx], colWidth)
			cells = append(cells, lines)
			if len(lines) > maxLines {
				maxLines = len(lines)
			}
		}
		for lineIdx := 0; lineIdx < maxLines; lineIdx++ {
			for col := 0; col < len(cells); col++ {
				if lineIdx < len(cells[col]) {
					line := cells[col][lineIdx]
					if numCols > 1 {
						line = r.padRight(line, colWidth)
					}
					r.fprint(line)
				} else if numCols > 1 {
					r.fprint(strings.Repeat(" ", colWidth))
				}
				if col < len(cells)-1 {
					r.fprint(strings.Repeat(" ", gap))
				}
			}
			r.fprint("\n")
		}
	}
}

func (r *TerminalReporter) formatDetailBlock(f model.Finding, width int) []string {
	var lines []string

	header := fmt.Sprintf("%s•%s %s  (%s)",
		r.ansi(colorBold), r.ansi(colorReset), f.Product.Name, f.Product.Vendor)
	lines = append(lines, r.truncate(header, width))

	conf := fmt.Sprintf("  Confidence: %.0f%%", f.Product.Confidence*100)
	lines = append(lines, r.truncate(conf, width))

	cfg := fmt.Sprintf("  Config: %s%s%s",
		r.ansi(r.configColor(f.ConfigState)), f.ConfigState, r.ansi(colorReset))
	lines = append(lines, r.truncate(cfg, width))

	priv := fmt.Sprintf("  Privilege: %s", f.PrivilegeLevel)
	lines = append(lines, r.truncate(priv, width))

	if len(f.Capabilities) > 0 {
		lines = append(lines, r.truncate("  Capabilities:", width))
		for _, c := range f.Capabilities {
			capLine := fmt.Sprintf("    %s✓%s %s",
				r.ansi(colorGreen), r.ansi(colorReset), capDescription(c))
			lines = append(lines, r.truncate(capLine, width))
		}
	}
	return lines
}

func (r *TerminalReporter) printSummary(findings []model.Finding) {
	var enabled, disabled, unknown, root, nonRoot int
	for _, f := range findings {
		switch f.ConfigState {
		case model.ConfigEnabled:
			enabled++
		case model.ConfigDisabled:
			disabled++
		case model.ConfigUnknown:
			unknown++
		}
		if f.PrivilegeLevel == model.PrivilegeRoot {
			root++
		} else {
			nonRoot++
		}
	}

	fmt.Fprintln(r.w)
	fmt.Fprintln(r.w, "  ─────────────────────────────────────────")
	fmt.Fprintf(r.w, "  Summary: %d products found\n", len(findings))
	fmt.Fprintf(r.w, "    %s✓%s %d enabled", r.ansi(colorGreen), r.ansi(colorReset), enabled)
	if enabled > 0 {
		fmt.Fprintf(r.w, " %s(active monitoring)%s", r.ansi(colorBold), r.ansi(colorReset))
	}
	fmt.Fprintln(r.w)
	fmt.Fprintf(r.w, "    %s✗%s %d disabled\n", r.ansi(colorRed), r.ansi(colorReset), disabled)
	fmt.Fprintf(r.w, "    %s?%s %d unknown\n", r.ansi(colorYellow), r.ansi(colorReset), unknown)
	if nonRoot > 0 {
		fmt.Fprintf(r.w, "    Run as root for deeper visibility (%d findings extendable)\n", nonRoot)
	}
}

func (r *TerminalReporter) printUnmatched(unmatched []model.Artifact) {
	const maxInteresting = 15

	var services []model.Artifact
	var listeners []model.Artifact
	var modules []model.Artifact

	for _, a := range unmatched {
		switch a.Type {
		case model.ArtifactService:
			if a.Data["active_state"] == "active" && a.Data["sub_state"] == "running" {
				services = append(services, a)
			}
		case model.ArtifactNetwork:
			listeners = append(listeners, a)
		case model.ArtifactKernelModule:
			modules = append(modules, a)
		}
	}

	total := len(services) + len(listeners) + len(modules)
	if total == 0 {
		return
	}

	fmt.Fprintln(r.w)
	fmt.Fprintln(r.w, "  Unidentified Artifacts of Interest:")

	if len(services) > 0 {
		n := len(services)
		if n > maxInteresting {
			n = maxInteresting
		}
		fmt.Fprintf(r.w, "    Running services (%d):\n", len(services))
		for _, a := range services[:n] {
			fmt.Fprintf(r.w, "      %s•%s %s\n", r.ansi(colorDim), r.ansi(colorReset), a.Name)
		}
		if len(services) > maxInteresting {
			fmt.Fprintf(r.w, "      ... and %d more\n", len(services)-maxInteresting)
		}
	}

	if len(listeners) > 0 {
		n := len(listeners)
		if n > maxInteresting {
			n = maxInteresting
		}
		fmt.Fprintf(r.w, "    Processes listening on ports (%d):\n", len(listeners))
		for _, a := range listeners[:n] {
			addr := a.Data["address"]
			pid := a.Data["pid"]
			if addr == "" {
				addr = a.Name
			}
			fmt.Fprintf(r.w, "      %s•%s %s  (pid:%s)\n", r.ansi(colorDim), r.ansi(colorReset), addr, pid)
		}
		if len(listeners) > maxInteresting {
			fmt.Fprintf(r.w, "      ... and %d more\n", len(listeners)-maxInteresting)
		}
	}

	if len(modules) > 0 {
		n := len(modules)
		if n > maxInteresting {
			n = maxInteresting
		}
		fmt.Fprintf(r.w, "    Kernel modules (%d):\n", len(modules))
		for _, a := range modules[:n] {
			fmt.Fprintf(r.w, "      %s•%s %s\n", r.ansi(colorDim), r.ansi(colorReset), a.Name)
		}
		if len(modules) > maxInteresting {
			fmt.Fprintf(r.w, "      ... and %d more\n", len(modules)-maxInteresting)
		}
	}

	fmt.Fprintf(r.w, "  %s(%sTip:%s If any of these are monitoring tools, define them in a custom YAML and run again. See %swcs init%s for a template.)%s\n",
		r.ansi(colorDim), r.ansi(colorCyan), r.ansi(colorDim), r.ansi(colorCyan), r.ansi(colorDim), r.ansi(colorReset))
}

func (r *TerminalReporter) printDisclaimers() {
	fmt.Fprintln(r.w)
	fmt.Fprintln(r.w, "  Not Detected ≠ Not Observable.")
	fmt.Fprintln(r.w, "  This tool only identifies known products.")
	fmt.Fprintln(r.w, "  Absence does not guarantee no monitoring is present.")
}

func visibleLen(s string) int {
	return utf8.RuneCountInString(ansiPattern.ReplaceAllString(s, ""))
}

func (r *TerminalReporter) fprint(s string) {
	fmt.Fprint(r.w, s)
}

func (r *TerminalReporter) padRight(s string, width int) string {
	vlen := visibleLen(s)
	if vlen >= width {
		return s
	}
	return s + strings.Repeat(" ", width-vlen)
}

func (r *TerminalReporter) truncate(s string, width int) string {
	for visibleLen(s) > width {
		s = s[:len(s)-1]
	}
	return s
}
