// Package verdict defines verdicts, the stable reason codes from spec §8.9, and the
// handler Result type from spec §8.7.
//
// Handles untrusted input: no (it only describes outcomes). Result validation at TB3
// arrives in Phase 1.
package verdict

import "fmt"

// Verdict is the terminal decision for a file.
type Verdict string

// Verdict values. Any error path must produce Rejected (fail closed).
const (
	Clean     Verdict = "CLEAN"
	Sanitized Verdict = "SANITIZED"
	Rejected  Verdict = "REJECTED"
	Review    Verdict = "REVIEW"
)

// Valid reports whether v is one of the four defined verdicts.
func (v Verdict) Valid() bool {
	switch v {
	case Clean, Sanitized, Rejected, Review:
		return true
	}
	return false
}

// ReasonCode is a stable identifier of the form UG-<AREA>-<NNN>. Codes are never
// renamed or reused; new ones are only added (and documented in spec §8.9).
type ReasonCode string

// Reason codes from spec §8.9.
const (
	SizeExceeded         ReasonCode = "UG-SIZE-001"
	TypeDeclaredMismatch ReasonCode = "UG-TYPE-001"
	TypeAmbiguous        ReasonCode = "UG-TYPE-002"
	TypeNotAllowed       ReasonCode = "UG-TYPE-003"
	TypeUnrecognized     ReasonCode = "UG-TYPE-004"
	TypeNoHandler        ReasonCode = "UG-TYPE-005"
	ImgDimensions        ReasonCode = "UG-IMG-001"
	ImgFrames            ReasonCode = "UG-IMG-002"
	ImgCorrupt           ReasonCode = "UG-IMG-003"
	SVGDTD               ReasonCode = "UG-SVG-001"
	SVGLimits            ReasonCode = "UG-SVG-002"
	SVGContentRemoved    ReasonCode = "UG-SVG-003"
	SVGMalformed         ReasonCode = "UG-SVG-004"
	PDFActiveContent     ReasonCode = "UG-PDF-001"
	PDFEncrypted         ReasonCode = "UG-PDF-002"
	PDFEmbedded          ReasonCode = "UG-PDF-003"
	PDFStreamBudget      ReasonCode = "UG-PDF-004"
	PDFMalformed         ReasonCode = "UG-PDF-010"
	PDFLimits            ReasonCode = "UG-PDF-005"
	ZipUnsafeName        ReasonCode = "UG-ZIP-001"
	ZipSpecialEntry      ReasonCode = "UG-ZIP-002"
	ZipEncrypted         ReasonCode = "UG-ZIP-003"
	ZipBomb              ReasonCode = "UG-ZIP-004"
	ZipHeaderMismatch    ReasonCode = "UG-ZIP-005"
	ZipDepth             ReasonCode = "UG-ZIP-006"
	OOXMLMacros          ReasonCode = "UG-OOXML-001"
	OOXMLActiveX         ReasonCode = "UG-OOXML-002"
	OOXMLExternalRel     ReasonCode = "UG-OOXML-003"
	OOXMLDDE             ReasonCode = "UG-OOXML-004"
	OOXMLDTD             ReasonCode = "UG-OOXML-005"
	OOXMLLimits          ReasonCode = "UG-OOXML-006"
	OOXMLMalformed       ReasonCode = "UG-OOXML-007"
	TxtEncoding          ReasonCode = "UG-TXT-001"
	TxtLimits            ReasonCode = "UG-TXT-002"
	AIInvisibleUnicode   ReasonCode = "UG-AI-001"
	AIHiddenContent      ReasonCode = "UG-AI-002"
	AIInjectionRisk      ReasonCode = "UG-AI-003"
	SbxTimeout           ReasonCode = "UG-SBX-001"
	SbxOOM               ReasonCode = "UG-SBX-002"
	SbxViolation         ReasonCode = "UG-SBX-003"
	SbxInvalidResult     ReasonCode = "UG-SBX-004"
	SbxPidsLimit         ReasonCode = "UG-SBX-005"
	SysInfra             ReasonCode = "UG-SYS-001"
)

var descriptions = map[ReasonCode]string{
	SizeExceeded:         "Input exceeds max size",
	TypeDeclaredMismatch: "Declared type mismatch",
	TypeAmbiguous:        "Ambiguous / polyglot structure",
	TypeNotAllowed:       "Type not allowed by profile",
	TypeUnrecognized:     "Unrecognized type",
	TypeNoHandler:        "No handler available for detected type",
	ImgDimensions:        "Dimensions / pixel count exceed limit",
	ImgFrames:            "Frame count exceeds limit",
	ImgCorrupt:           "Decode failure / corrupt image",
	SVGDTD:               "DTD / entity declaration present",
	SVGLimits:            "Structural limits exceeded (depth/tokens)",
	SVGContentRemoved:    "Disallowed content removed (informational, with SANITIZED)",
	SVGMalformed:         "Malformed XML, non-SVG root, or disallowed processing instruction",
	PDFActiveContent:     "Active content present (JS/actions)",
	PDFEncrypted:         "Encrypted PDF",
	PDFEmbedded:          "Embedded files / rich media / XFA",
	PDFStreamBudget:      "Decompressed stream budget exceeded",
	PDFMalformed:         "Malformed PDF",
	PDFLimits:            "Page, object or incremental-update limit exceeded",
	ZipUnsafeName:        "Unsafe entry name / path traversal",
	ZipSpecialEntry:      "Symlink or special entry",
	ZipEncrypted:         "Encrypted entry / unsupported method",
	ZipBomb:              "Decompression ratio / size / count exceeded",
	ZipHeaderMismatch:    "Local header / central directory mismatch",
	ZipDepth:             "Nested archive depth exceeded",
	OOXMLMacros:          "Macros present",
	OOXMLActiveX:         "ActiveX / OLE embedding",
	OOXMLExternalRel:     "Dangerous external relationship",
	OOXMLDDE:             "DDE-style field code",
	OOXMLDTD:             "DTD / entity declaration in an OOXML part",
	OOXMLLimits:          "Spreadsheet or document limits exceeded",
	OOXMLMalformed:       "Malformed OOXML part or package",
	TxtEncoding:          "Invalid encoding / NUL bytes",
	TxtLimits:            "Text line, row or cell limits exceeded",
	AIInvisibleUnicode:   "Invisible Unicode removed (informational)",
	AIHiddenContent:      "Hidden content detected",
	AIInjectionRisk:      "High injection-risk score (REVIEW or REJECT per policy)",
	SbxTimeout:           "Sandbox wall-clock timeout",
	SbxOOM:               "Sandbox OOM",
	SbxViolation:         "Sandbox seccomp/landlock violation",
	SbxInvalidResult:     "Invalid worker result (schema/type/hash)",
	SbxPidsLimit:         "Sandbox process/thread limit exceeded",
	SysInfra:             "Infrastructure failure after retries",
}

// Description returns the human-readable meaning of a code, or "" if unknown.
func (c ReasonCode) Description() string { return descriptions[c] }

// Known reports whether c is a defined reason code.
func (c ReasonCode) Known() bool { _, ok := descriptions[c]; return ok }

// AllCodes returns every defined reason code (unordered).
func AllCodes() []ReasonCode {
	out := make([]ReasonCode, 0, len(descriptions))
	for c := range descriptions {
		out = append(out, c)
	}
	return out
}

// RemovedItem describes one category of content stripped during CDR.
type RemovedItem struct {
	Category string `json:"category"`
	Count    int    `json:"count,omitempty"`
}

// Stats holds decoded properties of the input.
type Stats struct {
	Width   int   `json:"width,omitempty"`
	Height  int   `json:"height,omitempty"`
	Frames  int   `json:"frames,omitempty"`
	Pages   int   `json:"pages,omitempty"`
	Entries int   `json:"entries,omitempty"`
	Bytes   int64 `json:"bytes,omitempty"`
}

// Result is what a handler returns (spec §8.7). It is untrusted at TB3 until validated.
type Result struct {
	Verdict    Verdict        `json:"verdict"`
	Reasons    []ReasonCode   `json:"reasons"`
	OutputType string         `json:"output_type,omitempty"`
	Removed    []RemovedItem  `json:"removed,omitempty"`
	Signals    map[string]any `json:"signals,omitempty"`
	Stats      Stats          `json:"stats"`
}

// OutputMeta describes one output file a worker claims to have written. Every
// field is untrusted until checked at TB3 (internal/verdict/tb3).
type OutputMeta struct {
	Variant string `json:"variant"`
	Type    string `json:"type"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	Width   int    `json:"width"`
	Height  int    `json:"height"`
}

// WorkerResult is the JSON document a worker writes to stdout (fd 1), capped at
// MaxWorkerResultBytes. It is untrusted until validated at TB3.
type WorkerResult struct {
	JobID          string       `json:"job_id"`
	Handler        string       `json:"handler"`
	HandlerVersion string       `json:"handler_version"`
	Result         Result       `json:"result"`
	Outputs        []OutputMeta `json:"outputs"`
}

// MaxWorkerResultBytes caps the worker result document (spec §8.3 step 7).
const MaxWorkerResultBytes = 64 << 10

// Reject builds a REJECTED result. At least one known code is required; otherwise
// the result carries UG-SYS-001 so no rejection is ever reasonless.
func Reject(codes ...ReasonCode) Result {
	var rs []ReasonCode
	for _, c := range codes {
		if c.Known() {
			rs = append(rs, c)
		}
	}
	if len(rs) == 0 {
		rs = []ReasonCode{SysInfra}
	}
	return Result{Verdict: Rejected, Reasons: rs}
}

// Error is an error carrying a reason code, used to map failures to REJECTED.
type Error struct {
	Code ReasonCode
	Msg  string
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Msg) }

// Errorf returns an *Error with code c.
func Errorf(c ReasonCode, format string, a ...any) error {
	return &Error{Code: c, Msg: fmt.Sprintf(format, a...)}
}
