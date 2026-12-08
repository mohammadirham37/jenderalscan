package models

import (
	"strings"
	"testing"
)

func TestCalculateSecurityPosture(t *testing.T) {
	// Clean scan -> 100 / A+
	score, grade, owasp := CalculateSecurityPosture(nil)
	if score != 100 || grade != "A+" || len(owasp) != 0 {
		t.Fatalf("expected 100/A+/0 owasp, got %d/%s/%d", score, grade, len(owasp))
	}

	findings := []Finding{
		{RuleID: "PATH-ENV-FILE", Severity: SeverityHigh, OWASP: "OWASP A05:2021 - Security Misconfiguration"},
		{RuleID: "WEB-FORM-INSECURE-ACTION", Severity: SeverityHigh, OWASP: "OWASP A02:2021 - Cryptographic Failures"},
		{RuleID: "HDR-CSP-MISSING", Severity: SeverityMedium, OWASP: "OWASP A05:2021 - Security Misconfiguration"},
		{RuleID: "HDR-XCTO-MISSING", Severity: SeverityLow, OWASP: "OWASP A05:2021 - Security Misconfiguration"},
		{RuleID: "DISC-NO-SECURITY-TXT", Severity: SeverityInfo, OWASP: "OWASP A05:2021 - Security Misconfiguration"},
	}

	score, grade, owasp = CalculateSecurityPosture(findings)
	// 100 - 36 (2 High) - 7 (1 Med) - 2 (1 Low) = 55 -> Grade D
	if score != 55 {
		t.Fatalf("expected score 55, got %d", score)
	}
	if grade != "D" {
		t.Fatalf("expected grade D, got %s", grade)
	}
	if len(owasp) != 2 {
		t.Fatalf("expected 2 OWASP categories, got %d", len(owasp))
	}
	// A05 has 1 High + 1 Med + 1 Low = 3 (Info excluded)
	if owasp[0].Count != 3 {
		t.Fatalf("expected top OWASP category count 3, got %d (%s)", owasp[0].Count, owasp[0].Category)
	}
}

func TestEnrichScanResultAttachesCodeFixes(t *testing.T) {
	scan := &ScanResult{
		Findings: []Finding{
			{RuleID: "HDR-HSTS-MISSING", Severity: SeverityMedium, OWASP: "OWASP A05:2021 - Security Misconfiguration"},
			{RuleID: "WEB-SRI-MISSING", Severity: SeverityMedium, OWASP: "OWASP A08:2021 - Software and Data Integrity Failures"},
			{RuleID: "CVE-2021-41773", Severity: SeverityHigh, OWASP: "OWASP A06:2021 - Vulnerable and Outdated Components"},
		},
	}

	EnrichScanResult(scan)

	if scan.Summary.SecurityGrade == "" {
		t.Fatalf("expected SecurityGrade to be populated")
	}
	for _, f := range scan.Findings {
		if strings.TrimSpace(f.CodeFix) == "" {
			t.Fatalf("expected CodeFix for rule %s", f.RuleID)
		}
	}
}
