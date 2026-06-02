package model

type PrivilegeLevel string

const (
	PrivilegeRoot    PrivilegeLevel = "root"
	PrivilegeNonRoot PrivilegeLevel = "non-root"
)

type ArtifactType string

const (
	ArtifactProcess      ArtifactType = "process"
	ArtifactService      ArtifactType = "service"
	ArtifactPackage      ArtifactType = "package"
	ArtifactNetwork      ArtifactType = "network"
	ArtifactKernelModule ArtifactType = "kernel_module"
	ArtifactAuditRule    ArtifactType = "audit_rule"
)

type Artifact struct {
	Type   ArtifactType
	Name   string
	Data   map[string]string
	Source string
}

type Product struct {
	Name       string
	Vendor     string
	Confidence float64
	Artifacts  []Artifact
}

type Capability string

const (
	CapProcessExecution  Capability = "process_execution"
	CapScreenCapture     Capability = "screen_capture"
	CapScreenRecording   Capability = "screen_recording"
	CapKeyLogging        Capability = "key_logging"
	CapFileAccess        Capability = "file_access"
	CapNetworkMonitor    Capability = "network_monitoring"
	CapUSBMonitor        Capability = "usb_monitoring"
	CapAudioCapture      Capability = "audio_capture"
	CapClipboardMonitor  Capability = "clipboard_monitoring"
	CapAITracking        Capability = "ai_tracking"
)

type ConfigState string

const (
	ConfigEnabled  ConfigState = "enabled"
	ConfigDisabled ConfigState = "disabled"
	ConfigUnknown  ConfigState = "unknown"
)

type Finding struct {
	Product        Product
	Capabilities   []Capability
	ConfigState    ConfigState
	PrivilegeLevel PrivilegeLevel
	Evidence       []string
}
