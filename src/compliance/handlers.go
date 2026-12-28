package compliance

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/webappsgo/tachyonci/src/apiresponse"
)

type Handlers struct {
	service *Service
}

func (h *Handlers) GetStandards(w http.ResponseWriter, r *http.Request) {
	apiresponse.Success(w, h.service.StandardStates())
}

func (h *Handlers) SetStandard(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		Standard Standard `json:"standard"`
		Enabled  *bool    `json:"enabled"`
	}
	if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF || request.Standard == "" || request.Enabled == nil {
		apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "standard and enabled are required")
		return
	}
	changed, err := h.service.SetStandardEnabled(request.Standard, *request.Enabled)
	if err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "unsupported compliance standard")
		return
	}
	apiresponse.Success(w, map[string]any{"standard": request.Standard, "enabled": *request.Enabled, "changed": changed})
}

func (h *Handlers) GetAssessments(w http.ResponseWriter, r *http.Request) {
	apiresponse.Success(w, h.service.Assessments())
}

func NewHandlers(service *Service) *Handlers {
	return &Handlers{service: service}
}

func (h *Handlers) GetConfig(w http.ResponseWriter, r *http.Request) {
	config := h.service.GetConfig()

	apiresponse.Success(w, config)
}

func (h *Handlers) UpdateConfig(w http.ResponseWriter, r *http.Request) {
	var config ComplianceConfig

	if err := json.NewDecoder(r.Body).Decode(&config); err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.request_body_invalid")
		return
	}

	if err := h.service.SetConfig(&config); err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		return
	}

	apiresponse.Success(w, map[string]string{"status": "updated"})
}

func (h *Handlers) SetMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode Mode `json:"mode"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.request_body_invalid")
		return
	}

	if err := h.service.SetMode(req.Mode); err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		return
	}

	config := h.service.GetConfig()

	apiresponse.Success(w, config)
}

func (h *Handlers) RunCompliance(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	report, err := h.service.RunCompliance(ctx)
	if err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusInternalServerError, "SERVER_ERROR", "compliance check failed")
		return
	}

	apiresponse.Success(w, report)
}

func (h *Handlers) ListModes(w http.ResponseWriter, r *http.Request) {
	modes := []struct {
		Mode        Mode   `json:"mode"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}{
		{
			Mode:        ModeNone,
			Name:        "None",
			Description: "No compliance mode enabled",
		},
		{
			Mode:        ModeHIPAA,
			Name:        "HIPAA",
			Description: "Health Insurance Portability and Accountability Act",
		},
		{
			Mode:        ModeSOX,
			Name:        "SOX",
			Description: "Sarbanes-Oxley Act",
		},
		{
			Mode:        ModePCIDSS,
			Name:        "PCI-DSS",
			Description: "Payment Card Industry Data Security Standard",
		},
		{
			Mode:        ModeGDPR,
			Name:        "GDPR",
			Description: "General Data Protection Regulation",
		},
		{
			Mode:        ModeFedRAMP,
			Name:        "FedRAMP",
			Description: "Federal Risk and Authorization Management Program",
		},
		{
			Mode:        ModeISO27001,
			Name:        "ISO 27001",
			Description: "Information Security Management System",
		},
	}

	apiresponse.Success(w, modes)
}

func (h *Handlers) GetPreset(w http.ResponseWriter, r *http.Request) {
	modeStr := r.URL.Query().Get("mode")
	if modeStr == "" {
		apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "BAD_REQUEST", "mode parameter required")
		return
	}

	mode := Mode(modeStr)
	config := GetPresetConfig(mode)

	apiresponse.Success(w, config)
}
