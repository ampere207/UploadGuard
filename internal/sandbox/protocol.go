package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// File descriptor layout inside the worker (spec §8.6).
const (
	FDInput       = 3 // input file, O_RDONLY
	FDFirstOutput = 4 // first output file; variants follow on 5, 6, …
	MaxOutputs    = 8
	WorkerNoFile  = 16 // RLIMIT_NOFILE inside the worker
)

// OutputSlot maps an output fd to a variant name.
type OutputSlot struct {
	FD      int    `json:"fd"`
	Variant string `json:"variant"`
}

// WorkerSpec is the job description passed to ug-worker via --spec. It is written by
// the orchestrator (trusted) and parsed by the worker before confinement.
type WorkerSpec struct {
	JobID          string          `json:"job_id"`
	Handler        string          `json:"handler"`
	InputType      string          `json:"input_type"`
	InputSize      int64           `json:"input_size"`
	CPUSeconds     int             `json:"cpu_seconds"`
	OutputMaxBytes int64           `json:"output_max_bytes"`
	Outputs        []OutputSlot    `json:"outputs"`
	Config         json.RawMessage `json:"config,omitempty"`
	Tool           string          `json:"tool,omitempty"`  // absolute path of a native tool (exec handlers)
	Probe          string          `json:"probe,omitempty"` // canary build only
}

var (
	idRe      = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	variantRe = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	handlerRe = regexp.MustCompile(`^[a-z_]{1,32}$`)
)

// Validate checks the spec's shape. Both sides call it.
func (s *WorkerSpec) Validate() error {
	if !idRe.MatchString(s.JobID) {
		return errors.New("spec: bad job_id")
	}
	if !handlerRe.MatchString(s.Handler) {
		return errors.New("spec: bad handler")
	}
	if s.InputSize <= 0 || s.CPUSeconds <= 0 || s.OutputMaxBytes <= 0 {
		return errors.New("spec: sizes and limits must be positive")
	}
	// Verify handlers have no outputs; every other handler needs at least one.
	if len(s.Outputs) > MaxOutputs || (len(s.Outputs) == 0) != strings.HasSuffix(s.Handler, "_verify") {
		return fmt.Errorf("spec: bad output count for handler (max %d)", MaxOutputs)
	}
	if s.Tool != "" && (!filepath.IsAbs(s.Tool) || filepath.Clean(s.Tool) != s.Tool) {
		return errors.New("spec: tool must be a clean absolute path")
	}
	seen := map[string]bool{}
	for i, o := range s.Outputs {
		if o.FD != FDFirstOutput+i {
			return errors.New("spec: output fds must be contiguous from 4")
		}
		if !variantRe.MatchString(o.Variant) || seen[o.Variant] {
			return errors.New("spec: bad or duplicate variant")
		}
		seen[o.Variant] = true
	}
	return nil
}

// CanaryHandler is the self-test handler name, present only in ug-worker-canary.
const CanaryHandler = "canary"

// Handler names known to ug-worker.
const (
	HandlerImage       = "image"
	HandlerSVGSanitize = "svg_sanitize"
	HandlerSVGVerify   = "svg_verify"
	HandlerSVGRender   = "svg_render" // execs resvg; no result JSON
	HandlerZIP         = "zip"
	HandlerZIPVerify   = "zip_verify"
)

// Phase 3 handlers.
const (
	HandlerPDFValidate      = "pdf_validate" // pdfcpu strict validation + rewrite (Go)
	HandlerPDFVerify        = "pdf_verify"   // re-validate our own PDF output
	HandlerPDFRender        = "pdf_render"   // execs pdftoppm (one page); no result JSON
	HandlerPDFText          = "pdf_text"     // execs pdftotext; no result JSON
	HandlerPDFBuild         = "pdf_build"    // image-only PDF from canonical page images
	HandlerPDFIngest        = "pdf_ingest"   // envelope candidate from pdftotext output
	HandlerText             = "text"
	HandlerOOXML            = "ooxml"
	HandlerEnvelopeFinalize = "envelope_finalize"
)

// ExecHandlers write tool output directly to fd 4 and produce no result JSON.
var ExecHandlers = map[string]bool{HandlerSVGRender: true, HandlerPDFRender: true, HandlerPDFText: true}
