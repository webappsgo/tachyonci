package compliance

import (
	"strings"
	"unicode"
)

// Standard identifies one of the standards in the assessment inventory.
type Standard string

const (
	StandardGDPR     Standard = "gdpr"
	StandardCCPA     Standard = "ccpa"
	StandardHIPAA    Standard = "hipaa"
	StandardSOC2     Standard = "soc2"
	StandardPCIDSS   Standard = "pci_dss"
	StandardISO27001 Standard = "iso27001"
	StandardFedRAMP  Standard = "fedramp"
	StandardLGPD     Standard = "lgpd"
	StandardPIPEDA   Standard = "pipeda"
	StandardAPPI     Standard = "appi"
	StandardPDPA     Standard = "pdpa"
)

// ControlKind records whether a control is implemented by the server or is an
// operator responsibility. NotApplicable represents an explicitly N/A row.
type ControlKind string

const (
	ControlServer        ControlKind = "server"
	ControlOperator      ControlKind = "operator"
	ControlNotApplicable ControlKind = "not_applicable"
)

// Control is a verbatim control-map entry. Applicability is the matrix value
// for this control's requirement, when that requirement occurs in the matrix.
type Control struct {
	ID            string
	Standard      Standard
	Requirement   string
	Kind          ControlKind
	Detail        string
	Applicability []MatrixApplicability
}

// MatrixApplicability preserves the compact matrix cell for a standard.
type MatrixApplicability struct {
	Standard Standard
	Value    string
}

// StandardInfo describes a supported assessment inventory standard.
type StandardInfo struct {
	ID             Standard
	Description    string
	RegionIndustry string
}

type controlRow struct {
	standard    Standard
	requirement string
	kind        ControlKind
	detail      string
}

var standardCatalog = []StandardInfo{
	{StandardGDPR, "General Data Protection Regulation", "EU/EEA"},
	{StandardCCPA, "California Consumer Privacy Act", "California, USA"},
	{StandardHIPAA, "Health Insurance Portability and Accountability Act", "USA Healthcare"},
	{StandardSOC2, "Service Organization Control 2", "USA (Trust Services)"},
	{StandardPCIDSS, "Payment Card Industry Data Security Standard", "Global (Payments)"},
	{StandardISO27001, "Information Security Management", "Global"},
	{StandardFedRAMP, "Federal Risk and Authorization Management", "USA Government"},
	{StandardLGPD, "Lei Geral de Proteção de Dados", "Brazil"},
	{StandardPIPEDA, "Personal Information Protection and Electronic Documents Act", "Canada"},
	{StandardAPPI, "Act on Protection of Personal Information", "Japan"},
	{StandardPDPA, "Personal Data Protection Act", "Singapore"},
}

var controlRows = []controlRow{
	{StandardGDPR, "Cookie consent", ControlServer, "the consent banner; nothing non-essential runs before the visitor accepts"},
	{StandardGDPR, "Data export", ControlServer, "`/users/data/export` endpoint enabled"},
	{StandardGDPR, "Data deletion", ControlServer, "`/users/data/delete` endpoint enabled"},
	{StandardGDPR, "Consent tracking", ControlServer, "every consent change is logged as `compliance.consent_updated`; consent itself lives in the visitor's `cookie_consent` cookie"},
	{StandardGDPR, "Data residency", ControlOperator, "Configurable allowed regions (the server has no feature for it)"},
	{StandardGDPR, "Privacy policy", ControlServer, "the `/server/privacy` page"},
	{StandardGDPR, "DPO contact", ControlServer, "`server.contact.dpo.*`, shown on `/server/dpo` and in the privacy policy"},
	{StandardGDPR, "Breach notification", ControlOperator, "72-hour automated alert system; the server supplies the tamper-evident audit log and its `security.*` events as evidence (the server has no feature for it)"},
	{StandardHIPAA, "PHI encryption", ControlServer, "sensitive fields are encrypted at rest as an `enc:v1:` value (AES-256-GCM under `server.security.encryption_key`, PART 11 \"Encryption at rest\"); there are no per-record keys"},
	{StandardHIPAA, "Audit trail", ControlServer, "the tamper-evident audit log; the strictest enabled standard sets the minimum retention (6 years with HIPAA)"},
	{StandardHIPAA, "Access controls", ControlServer, "Role-based with minimum necessary access"},
	{StandardHIPAA, "Session timeout", ControlServer, "15 minutes maximum idle"},
	{StandardHIPAA, "MFA", ControlServer, "Required for all users"},
	{StandardHIPAA, "BAA tracking", ControlOperator, "Business Associate Agreements logged (the server has no feature for it)"},
	{StandardHIPAA, "Breach notification", ControlOperator, "60-day notification system; the server supplies the tamper-evident audit log and its `security.*` events as evidence (the server has no feature for it)"},
	{StandardSOC2, "Change management", ControlOperator, "All config changes require approval workflow (the server has no feature for it)"},
	{StandardSOC2, "Access reviews", ControlOperator, "Quarterly access review reminders (the server has no feature for it)"},
	{StandardSOC2, "Vulnerability management", ControlServer, "the `cve_update` task keeps the CVE and Trivy data current; acting on findings is the operator's"},
	{StandardSOC2, "Incident response", ControlOperator, "Defined escalation paths (the server has no feature for it)"},
	{StandardSOC2, "Vendor management", ControlOperator, "Third-party risk tracking (the server has no feature for it)"},
	{StandardSOC2, "Availability monitoring", ControlServer, "`/server/healthz` and `/server/metrics`; SLA targets and their tracking are the operator's"},
	{StandardPCIDSS, "Cardholder data", ControlServer, "never stored and never logged: the product handles no card data"},
	{StandardPCIDSS, "Network segmentation", ControlOperator, "Cardholder environment isolated (the server has no feature for it)"},
	{StandardPCIDSS, "Password policy", ControlServer, "12+ chars, complexity, 90-day rotation"},
	{StandardPCIDSS, "Session timeout", ControlServer, "15 minutes maximum"},
	{StandardPCIDSS, "Audit logging", ControlServer, "the tamper-evident audit log (retention from the matrix)"},
	{StandardPCIDSS, "Vulnerability scanning", ControlOperator, "Quarterly scans required (the server has no feature for it)"},
	{StandardPCIDSS, "Penetration testing", ControlOperator, "Annual requirement tracking (the server has no feature for it)"},
	{StandardCCPA, "Data disclosure", ControlServer, "`/users/data/export` - what data is collected (we do not sell data)"},
	{StandardCCPA, "Opt-out of sale", ControlServer, "Dynamic: if `data.sold=false` shows notice; if `data.sold=true` shows opt-out toggle"},
	{StandardCCPA, "Right to delete", ControlServer, "`/users/data/delete` endpoint enabled"},
	{StandardCCPA, "Non-discrimination", ControlOperator, "Cannot deny service for exercising rights (the server has no feature for it)"},
	{StandardCCPA, "Privacy notice", ControlServer, "Dynamic based on `server.privacy.data.sold` setting"},
	{StandardCCPA, "Verification", ControlServer, "Identity verification before data requests"},
	{StandardCCPA, "Response time", ControlOperator, "45 days to fulfill requests (90 with extension) (the server has no feature for it)"},
	{StandardISO27001, "Risk assessment", ControlOperator, "Documented risk register required (the server has no feature for it)"},
	{StandardISO27001, "Asset inventory", ControlOperator, "All data assets tracked (the server has no feature for it)"},
	{StandardISO27001, "Access control", ControlServer, "Role-based, principle of least privilege"},
	{StandardISO27001, "Cryptography", ControlServer, "AES-256-GCM at rest, TLS in transit, SHA-256 token hashes"},
	{StandardISO27001, "Physical security", ControlNotApplicable, "cloud-native, document controls"},
	{StandardISO27001, "Operations security", ControlOperator, "Change management, capacity planning (the server has no feature for it)"},
	{StandardISO27001, "Incident management", ControlOperator, "Defined response procedures (the server has no feature for it)"},
	{StandardISO27001, "Business continuity", ControlServer, "`--maintenance backup` and `restore`, plus the scheduled backups"},
	{StandardISO27001, "Audit logging", ControlServer, "the tamper-evident audit log; the strictest enabled standard sets the retention (3 years with ISO27001)"},
	{StandardFedRAMP, "Authorization level", ControlOperator, "Low/Moderate/High impact configurable (the server has no feature for it)"},
	{StandardFedRAMP, "Continuous monitoring", ControlOperator, "Automated security scanning (the server has no feature for it)"},
	{StandardFedRAMP, "FIPS 140-2", ControlOperator, "Cryptographic module compliance (the server has no feature for it)"},
	{StandardFedRAMP, "Data residency", ControlOperator, "US-only data centers required (the server has no feature for it)"},
	{StandardFedRAMP, "Personnel security", ControlOperator, "Background check tracking (the server has no feature for it)"},
	{StandardFedRAMP, "Incident response", ControlOperator, "US-CERT notification procedures (the server has no feature for it)"},
	{StandardFedRAMP, "Vulnerability scanning", ControlOperator, "Monthly automated scans (the server has no feature for it)"},
	{StandardFedRAMP, "Penetration testing", ControlOperator, "Annual third-party testing (the server has no feature for it)"},
	{StandardFedRAMP, "POA&M tracking", ControlOperator, "Plan of Action & Milestones dashboard (the server has no feature for it)"},
	{StandardLGPD, "Legal basis", ControlOperator, "Consent or legitimate interest tracking (the server has no feature for it)"},
	{StandardLGPD, "Data subject rights", ControlServer, "access and portability through `data export`, deletion through `data delete`; correction is the owner editing their own resources"},
	{StandardLGPD, "DPO requirement", ControlServer, "`server.contact.dpo.*`, shown on `/server/dpo`"},
	{StandardLGPD, "International transfer", ControlOperator, "Adequacy or safeguards required (the server has no feature for it)"},
	{StandardLGPD, "Breach notification", ControlOperator, "ANPD notification within reasonable time; the server supplies the tamper-evident audit log and its `security.*` events as evidence (the server has no feature for it)"},
	{StandardLGPD, "Privacy notice", ControlServer, "the `/server/privacy` page, localized by the i18n rules"},
	{StandardLGPD, "Consent", ControlServer, "granular categories in the consent banner"},
	{StandardLGPD, "Children's data", ControlOperator, "Parental consent for under 18 (the server has no feature for it)"},
	{StandardPIPEDA, "Consent", ControlServer, "the consent banner, opt-in for everything non-essential"},
	{StandardPIPEDA, "Purpose limitation", ControlOperator, "Data used only for stated purposes (the server has no feature for it)"},
	{StandardPIPEDA, "Access rights", ControlServer, "`data export`"},
	{StandardPIPEDA, "Accuracy", ControlServer, "owners edit or delete their own resources with their token"},
	{StandardPIPEDA, "Retention limits", ControlServer, "the retention periods in the privacy text and the cleanup tasks (`token_cleanup`, `security_cleanup`)"},
	{StandardPIPEDA, "Safeguards", ControlServer, "encryption at rest and in transit, hashed tokens, the audit log"},
	{StandardPIPEDA, "Openness", ControlServer, "the public `/server/privacy` page"},
	{StandardPIPEDA, "Accountability", ControlOperator, "Designated privacy officer (the server has no feature for it)"},
	{StandardPIPEDA, "Breach notification", ControlOperator, "OPC notification for significant breaches; the server supplies the tamper-evident audit log and its `security.*` events as evidence (the server has no feature for it)"},
	{StandardAPPI, "Purpose specification", ControlOperator, "Clear purpose before collection (the server has no feature for it)"},
	{StandardAPPI, "Use limitation", ControlOperator, "No use beyond specified purpose (the server has no feature for it)"},
	{StandardAPPI, "Proper acquisition", ControlOperator, "No deceptive collection practices (the server has no feature for it)"},
	{StandardAPPI, "Accuracy", ControlOperator, "Keep data accurate and up-to-date (the server has no feature for it)"},
	{StandardAPPI, "Security control", ControlServer, "encryption at rest and in transit, hashed tokens, the audit log"},
	{StandardAPPI, "Third-party oversight", ControlOperator, "Supervise data handling by processors (the server has no feature for it)"},
	{StandardAPPI, "Disclosure restrictions", ControlServer, "analytics and any third-party sharing only after the visitor accepts"},
	{StandardAPPI, "Cross-border transfer", ControlOperator, "Consent or equivalent protection required (the server has no feature for it)"},
	{StandardAPPI, "Breach notification", ControlOperator, "PPC and affected individuals notified; the server supplies the tamper-evident audit log and its `security.*` events as evidence (the server has no feature for it)"},
	{StandardPDPA, "Consent", ControlServer, "the consent banner, opt-in for everything non-essential"},
	{StandardPDPA, "Purpose limitation", ControlOperator, "Data used only for notified purposes (the server has no feature for it)"},
	{StandardPDPA, "Notification", ControlServer, "the consent banner and the privacy page state the purposes"},
	{StandardPDPA, "Access and correction", ControlServer, "`data export`; owners edit their own resources"},
	{StandardPDPA, "Accuracy", ControlOperator, "Reasonable efforts to ensure accuracy (the server has no feature for it)"},
	{StandardPDPA, "Protection", ControlServer, "encryption at rest and in transit, hashed tokens, the audit log"},
	{StandardPDPA, "Retention limitation", ControlServer, "the cleanup tasks and owner deletion"},
	{StandardPDPA, "Transfer limitation", ControlOperator, "Adequate protection for overseas transfers (the server has no feature for it)"},
	{StandardPDPA, "DPO requirement", ControlOperator, "Data Protection Officer for certain orgs (the server has no feature for it)"},
	{StandardPDPA, "Breach notification", ControlOperator, "PDPC notification within 3 days; the server supplies the tamper-evident audit log and its `security.*` events as evidence (the server has no feature for it)"},
}

var matrixRows = []struct {
	requirement string
	values      []string
}{
	{"Data encryption at rest", []string{"✓", "-", "✓", "✓", "✓", "✓"}},
	{"Data encryption in transit", []string{"✓", "-", "✓", "✓", "✓", "✓"}},
	{"Audit log retention (min)", []string{"1yr", "1yr", "6yr", "1yr", "1yr", "3yr"}},
	{"Right to erasure", []string{"✓", "✓", "-", "-", "-", "-"}},
	{"Data portability", []string{"✓", "✓", "-", "-", "-", "-"}},
	{"Consent tracking", []string{"✓", "✓", "✓", "-", "-", "-"}},
	{"Access logging", []string{"✓", "-", "✓", "✓", "✓", "✓"}},
	{"Breach notification", []string{"72hr", "-", "60days", "✓", "✓", "✓"}},
	{"Data residency", []string{"✓", "-", "-", "-", "-", "-"}},
	{"MFA requirement", []string{"-", "-", "✓", "✓", "✓", "-"}},
	{"Password policy", []string{"✓", "-", "✓", "✓", "✓", "✓"}},
	{"Session timeout", []string{"-", "-", "✓", "✓", "✓", "-"}},
	{"Vulnerability scanning", []string{"-", "-", "-", "✓", "✓", "✓"}},
}

var matrixStandards = []Standard{StandardGDPR, StandardCCPA, StandardHIPAA, StandardSOC2, StandardPCIDSS, StandardISO27001}

// Standards returns a defensive copy of the supported standard descriptions.
func Standards() []StandardInfo { return append([]StandardInfo(nil), standardCatalog...) }

// Controls returns the complete control inventory as independent values.
func Controls() []Control {
	result := make([]Control, 0, len(controlRows))
	for _, row := range controlRows {
		result = append(result, materialize(row))
	}
	return result
}

// ControlsForStandard returns the controls for standard, or an empty slice for
// an unknown standard. Returned controls and nested applicability are copies.
func ControlsForStandard(standard Standard) []Control {
	result := make([]Control, 0)
	for _, row := range controlRows {
		if row.standard == standard {
			result = append(result, materialize(row))
		}
	}
	return result
}

// RequirementsMatrix returns the compact cross-standard matrix by value.
func RequirementsMatrix() []MatrixRequirement {
	result := make([]MatrixRequirement, 0, len(matrixRows))
	for _, row := range matrixRows {
		cells := make([]MatrixApplicability, 0, len(matrixStandards))
		for i, standard := range matrixStandards {
			cells = append(cells, MatrixApplicability{standard, row.values[i]})
		}
		result = append(result, MatrixRequirement{row.requirement, cells})
	}
	return result
}

// MatrixRequirement is one exact requirement row and its applicable cells.
type MatrixRequirement struct {
	Requirement   string
	Applicability []MatrixApplicability
}

func materialize(row controlRow) Control {
	c := Control{ID: ControlID(row.standard, row.requirement), Standard: row.standard, Requirement: row.requirement, Kind: row.kind, Detail: row.detail}
	matrixLabel := map[string]string{
		"PHI encryption":           "Data encryption at rest",
		"Audit trail":              "Audit log retention (min)",
		"Session timeout":          "Session timeout",
		"MFA":                      "MFA requirement",
		"Breach notification":      "Breach notification",
		"Password policy":          "Password policy",
		"Audit logging":            "Audit log retention (min)",
		"Consent tracking":         "Consent tracking",
		"Data residency":           "Data residency",
		"Vulnerability management": "Vulnerability scanning",
		"Vulnerability scanning":   "Vulnerability scanning",
		"Safeguards":               "Data encryption at rest",
		"Security control":         "Data encryption at rest",
		"Cryptography":             "Data encryption at rest",
		"Protection":               "Data encryption at rest",
	}[row.requirement]
	for _, matrix := range matrixRows {
		if matrixLabel != matrix.requirement {
			continue
		}
		for i, standard := range matrixStandards {
			c.Applicability = append(c.Applicability, MatrixApplicability{standard, matrix.values[i]})
		}
		break
	}
	return c
}

// ControlID returns the stable ID standard/ plus the normalized label.
func ControlID(standard Standard, requirement string) string {
	return string(standard) + "/" + normalizeRequirement(requirement)
}

func normalizeRequirement(label string) string {
	var b strings.Builder
	separator := false
	for _, r := range strings.ToLower(label) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if separator && b.Len() > 0 {
				b.WriteByte('_')
			}
			b.WriteRune(r)
			separator = false
		} else {
			separator = true
		}
	}
	return b.String()
}
