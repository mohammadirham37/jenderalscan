package modules

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"jenderalscan/internal/engine"
	"jenderalscan/internal/models"
)

func TestWebAppModuleDetectsHTMLAndMethodWeaknesses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, POST, PUT, DELETE, TRACE")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!DOCTYPE html>
<html>
<head>
  <script src="https://cdn.example.invalid/app.js"></script>
</head>
<body>
  <form method="GET" action="http://127.0.0.1/login">
    <input type="password" name="pwd" />
  </form>
  <form method="POST" action="/transfer">
    <input type="text" name="amount" />
  </form>
  <a href="https://external.example.invalid" target="_blank">External</a>
  <script>const awsKey = "AKIAIOSFODNN7EXAMPLE";</script>
</body>
</html>`))
	}))
	defer srv.Close()

	scope, err := engine.ParseAndValidateTarget(srv.URL, true)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}
	client, err := engine.NewScopedClient(scope, models.DefaultSettings())
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	base, err := client.FetchBaseline(context.Background())
	if err != nil {
		t.Fatalf("fetch baseline: %v", err)
	}

	scanCtx := &engine.ScanContext{
		ScanID:   "test-webapp",
		Target:   scope,
		Client:   client,
		Baseline: base,
		Settings: models.DefaultSettings(),
		Profile:  models.ProfileFull,
	}

	mod := NewWebAppModule()
	findings, err := mod.Run(context.Background(), scanCtx)
	if err != nil {
		t.Fatalf("webapp module run: %v", err)
	}

	expectedRules := map[string]bool{
		"WEB-FORM-INSECURE-ACTION": false,
		"WEB-FORM-PASSWORD-GET":    false,
		"WEB-FORM-NO-CSRF":         false,
		"WEB-SRI-MISSING":          false,
		"WEB-TABNABBING":           false,
		"WEB-CLIENT-SECRET-LEAK":   false,
		"WEB-RISKY-HTTP-METHODS":   false,
	}

	for _, f := range findings {
		if _, ok := expectedRules[f.RuleID]; ok {
			expectedRules[f.RuleID] = true
		}
		if f.RuleID == "WEB-CLIENT-SECRET-LEAK" && strings.Contains(f.Evidence, "AKIAIOSFODNN7EXAMPLE") {
			t.Fatalf("expected secret in evidence to be masked, got raw secret: %s", f.Evidence)
		}
	}

	for rule, found := range expectedRules {
		if !found {
			t.Errorf("expected rule %s to be detected by WebAppModule", rule)
		}
	}
}
