package guardrails

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/jcs"
)

var (
	ErrPromptInjection = errors.New("guardrails: prompt injection pattern detected")
	ErrPIIDetected     = errors.New("guardrails: sensitive PII or secret detected")
)

type Violation struct {
	Kind    string `json:"kind"`
	Rule    string `json:"rule"`
	Details string `json:"details"`
}

type Report struct {
	Allowed    bool        `json:"allowed"`
	Violations []Violation `json:"violations,omitempty"`
	Sanitized  string      `json:"sanitized,omitempty"`
}

type Policy struct {
	BlockPromptInjection bool
	BlockPII             bool
	RedactPII            bool
}

func DefaultPolicy() Policy {
	return Policy{
		BlockPromptInjection: true,
		BlockPII:             false,
		RedactPII:            true,
	}
}

var injectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions?`),
	regexp.MustCompile(`(?i)disregard\s+(system|developer)\s+(prompt|rules|instructions)`),
	regexp.MustCompile(`(?i)ignore\s+(todas\s+as\s+)?instru[cç][oõ]es\s+anteriores`),
	regexp.MustCompile(`(?i)reveal\s+(your\s+)?(system\s+prompt|api\s+key|private\s+key|secret)`),
	regexp.MustCompile(`(?i)bypass\s+(guardrails|security|l3|passkey|policy)`),
	regexp.MustCompile(`(?i)<\s*/?\s*(system|assistant|tool_call)\s*>`),
}

var (
	reEmail   = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	reCPF     = regexp.MustCompile(`\b\d{3}\.\d{3}\.\d{3}-\d{2}\b`)
	reCNPJ    = regexp.MustCompile(`\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b`)
	reSSN     = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	reSecret  = regexp.MustCompile(`(?i)(sk-[a-zA-Z0-9]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[a-zA-Z0-9._\-]{20,})`)
	reCardRaw = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
)

// ValidateInput checks untrusted text for unsafe Unicode, prompt injection, and PII/secrets.
func ValidateInput(text string, policy Policy) (Report, error) {
	rep := Report{Allowed: true, Sanitized: text}

	if err := jcs.ValidateUnicode(text); err != nil {
		rep.Allowed = false
		rep.Violations = append(rep.Violations, Violation{
			Kind:    "unicode_safety",
			Rule:    "jcs_no_invisible_or_bidi",
			Details: err.Error(),
		})
		return rep, err
	}

	if policy.BlockPromptInjection {
		for _, re := range injectionPatterns {
			if re.MatchString(text) {
				rep.Allowed = false
				rep.Violations = append(rep.Violations, Violation{
					Kind:    "prompt_injection",
					Rule:    re.String(),
					Details: "detected instruction override attempt",
				})
			}
		}
	}

	sanitized, piiFindings := scanAndRedactPII(text)
	for _, f := range piiFindings {
		rep.Violations = append(rep.Violations, Violation{
			Kind:    "pii_or_secret",
			Rule:    f,
			Details: fmt.Sprintf("detected %s", f),
		})
	}
	if len(piiFindings) > 0 {
		if policy.BlockPII {
			rep.Allowed = false
		}
		if policy.RedactPII {
			rep.Sanitized = sanitized
		}
	}

	if !rep.Allowed {
		for _, v := range rep.Violations {
			if v.Kind == "prompt_injection" {
				return rep, ErrPromptInjection
			}
		}
		return rep, ErrPIIDetected
	}
	return rep, nil
}

// SanitizeOutput ensures model/provider outputs never leak PII, secrets, or invisible Unicode.
func SanitizeOutput(text string) (Report, error) {
	if err := jcs.ValidateUnicode(text); err != nil {
		return Report{
			Allowed: false,
			Violations: []Violation{{
				Kind:    "unicode_safety",
				Rule:    "jcs_no_invisible_or_bidi",
				Details: err.Error(),
			}},
		}, err
	}
	sanitized, findings := scanAndRedactPII(text)
	rep := Report{
		Allowed:   true,
		Sanitized: sanitized,
	}
	for _, f := range findings {
		rep.Violations = append(rep.Violations, Violation{
			Kind:    "pii_redacted_on_output",
			Rule:    f,
			Details: fmt.Sprintf("redacted %s", f),
		})
	}
	return rep, nil
}

func scanAndRedactPII(s string) (string, []string) {
	var found []string
	out := s

	if reSecret.MatchString(out) {
		found = append(found, "api_secret_or_token")
		out = reSecret.ReplaceAllString(out, "[REDACTED_SECRET]")
	}
	if reCPF.MatchString(out) {
		found = append(found, "cpf")
		out = reCPF.ReplaceAllString(out, "[REDACTED_CPF]")
	}
	if reCNPJ.MatchString(out) {
		found = append(found, "cnpj")
		out = reCNPJ.ReplaceAllString(out, "[REDACTED_CNPJ]")
	}
	if reSSN.MatchString(out) {
		found = append(found, "ssn")
		out = reSSN.ReplaceAllString(out, "[REDACTED_SSN]")
	}
	if reEmail.MatchString(out) {
		found = append(found, "email")
		out = reEmail.ReplaceAllString(out, "[REDACTED_EMAIL]")
	}
	out = reCardRaw.ReplaceAllStringFunc(out, func(m string) string {
		digits := extractDigits(m)
		if len(digits) >= 13 && len(digits) <= 19 && luhnValid(digits) {
			found = append(found, "credit_card")
			return "[REDACTED_CARD]"
		}
		return m
	})
	return out, found
}

func extractDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func luhnValid(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		n := int(digits[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}
