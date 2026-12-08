package models

import (
	"sort"
	"strings"
)

// CalculateSecurityPosture computes a deterministic 0-100 security posture score,
// letter grade (A+ to F), and OWASP Top 10 risk breakdown from scan findings.
func CalculateSecurityPosture(findings []Finding) (int, string, []OWASPCategoryCount) {
	score := 100
	highPenalty := 0
	medPenalty := 0
	lowPenalty := 0

	owaspMap := make(map[string]*OWASPCategoryCount)

	for _, f := range findings {
		switch f.Severity {
		case SeverityHigh:
			// High findings carry heavy weight; cap total high deduction at 65 so score remains informative
			if highPenalty < 65 {
				highPenalty += 18
			} else {
				highPenalty += 4
			}
		case SeverityMedium:
			if medPenalty < 30 {
				medPenalty += 7
			} else {
				medPenalty += 2
			}
		case SeverityLow:
			if lowPenalty < 15 {
				lowPenalty += 2
			} else {
				lowPenalty += 1
			}
		}

		cat := normalizeOWASPCategory(f.OWASP)
		if cat != "" && f.Severity != SeverityInfo {
			entry, ok := owaspMap[cat]
			if !ok {
				entry = &OWASPCategoryCount{Category: cat}
				owaspMap[cat] = entry
			}
			entry.Count++
			switch f.Severity {
			case SeverityHigh:
				entry.High++
			case SeverityMedium:
				entry.Medium++
			case SeverityLow:
				entry.Low++
			}
		}
	}

	score = score - highPenalty - medPenalty - lowPenalty
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	grade := ScoreToGrade(score)

	owaspSummary := make([]OWASPCategoryCount, 0, len(owaspMap))
	for _, v := range owaspMap {
		owaspSummary = append(owaspSummary, *v)
	}
	sort.Slice(owaspSummary, func(i, j int) bool {
		if owaspSummary[i].High != owaspSummary[j].High {
			return owaspSummary[i].High > owaspSummary[j].High
		}
		if owaspSummary[i].Count != owaspSummary[j].Count {
			return owaspSummary[i].Count > owaspSummary[j].Count
		}
		return owaspSummary[i].Category < owaspSummary[j].Category
	})

	return score, grade, owaspSummary
}

// ScoreToGrade converts a 0-100 posture score to a letter grade.
func ScoreToGrade(score int) string {
	switch {
	case score >= 95:
		return "A+"
	case score >= 85:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}

func normalizeOWASPCategory(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	return s
}

// EnrichScanResult computes the security posture score, grade, OWASP summary,
// and attaches copyable developer remediation snippets to every finding.
func EnrichScanResult(scan *ScanResult) {
	if scan == nil {
		return
	}
	score, grade, owasp := CalculateSecurityPosture(scan.Findings)
	scan.Summary.SecurityScore = score
	scan.Summary.SecurityGrade = grade
	scan.Summary.OWASPSummary = owasp

	for i := range scan.Findings {
		if scan.Findings[i].CodeFix == "" {
			scan.Findings[i].CodeFix = LookupRemediationSnippet(scan.Findings[i].RuleID)
		}
	}
}

// LookupRemediationSnippet returns a copy-pasteable configuration or code fix snippet
// tailored for developers based on the finding RuleID.
func LookupRemediationSnippet(ruleID string) string {
	switch ruleID {
	case "HDR-HSTS-MISSING", "HDR-HSTS-WEAK":
		return `# Nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;

# Apache (.htaccess / VirtualHost)
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"`

	case "HDR-CSP-MISSING", "HDR-CSP-UNSAFE":
		return `# Nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self';" always;

# Express (Helmet)
app.use(helmet.contentSecurityPolicy({
  directives: { defaultSrc: ["'self'"], objectSrc: ["'none'"], frameAncestors: ["'self'"] }
}));`

	case "HDR-XFO-MISSING", "HDR-XFO-INVALID":
		return `# Nginx
add_header X-Frame-Options "DENY" always;
add_header Content-Security-Policy "frame-ancestors 'none';" always;

# Apache
Header always set X-Frame-Options "DENY"`

	case "HDR-XCTO-MISSING":
		return `# Nginx
add_header X-Content-Type-Options "nosniff" always;

# Apache
Header always set X-Content-Type-Options "nosniff"`

	case "HDR-REFERRER-MISSING", "HDR-REFERRER-UNSAFE":
		return `# Nginx
add_header Referrer-Policy "strict-origin-when-cross-origin" always;

# Apache
Header always set Referrer-Policy "strict-origin-when-cross-origin"`

	case "HDR-PERMISSIONS-MISSING":
		return `# Nginx
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;`

	case "HDR-COOP-MISSING":
		return `# Nginx
add_header Cross-Origin-Opener-Policy "same-origin" always;`

	case "HDR-CACHE-CONTROL-SENSITIVE":
		return `# Nginx (authenticated / session routes)
add_header Cache-Control "no-store, private" always;

# Go (net/http)
w.Header().Set("Cache-Control", "no-store, private")`

	case "COOKIE-NO-SECURE", "COOKIE-NO-HTTPONLY", "COOKIE-NO-SAMESITE", "COOKIE-SAMESITE-NONE-INSECURE":
		return `// Go (net/http)
http.SetCookie(w, &http.Cookie{
    Name:     "session_id",
    Value:    token,
    Path:     "/",
    HttpOnly: true,
    Secure:   true,
    SameSite: http.SameSiteLaxMode,
})

// Express.js
res.cookie("session_id", token, { httpOnly: true, secure: true, sameSite: "lax" });

// Laravel (config/session.php)
'secure' => true, 'http_only' => true, 'same_site' => 'lax'`

	case "CORS-ARBITRARY-ORIGIN", "CORS-WILDCARD-CREDENTIALS", "CORS-NULL-ORIGIN", "CORS-PREFIX-BYPASS":
		return `// Express.js (Strict Origin Allowlist)
const allowedOrigins = new Set(["https://app.example.com"]);
app.use(cors({
  origin: (origin, cb) => cb(null, !origin || allowedOrigins.has(origin)),
  credentials: true,
}));`

	case "PATH-GIT-HEAD", "PATH-GIT-CONFIG", "PATH-ENV-FILE", "PATH-ENV-LOCAL", "PATH-DS-STORE":
		return `# Nginx — Block all hidden dotfiles (.git, .env, .DS_Store)
location ~ /\.(?!well-known) {
    deny all;
    return 404;
}

# Apache
<FilesMatch "^\.(?!well-known)">
    Require all denied
</FilesMatch>`

	case "PATH-GO-PPROF":
		return `// Go — Bind pprof strictly to localhost on a separate internal port
go func() {
    log.Println(http.ListenAndServe("127.0.0.1:6060", nil))
}()`

	case "PATH-PROMETHEUS-METRICS":
		return `# Nginx — Restrict /metrics to internal monitoring subnet
location = /metrics {
    allow 127.0.0.1;
    allow 10.0.0.0/8;
    deny all;
}`

	case "PATH-LARAVEL-LOG", "PATH-COMPOSER-JSON", "PATH-PACKAGE-JSON":
		return `# Nginx — Point document root strictly to /public
root /var/www/app/public;

location ~* /(composer\.(json|lock)|package(-lock)?\.json|storage/logs) {
    deny all;
    return 404;
}`

	case "PATH-ACTUATOR-ENV", "PATH-ACTUATOR-HEALTH":
		return `# Spring Boot (application.properties)
management.endpoints.web.exposure.include=health
management.endpoint.health.show-details=never`

	case "PATH-SERVER-STATUS":
		return `# Apache
<Location "/server-status">
    SetHandler server-status
    Require local
</Location>`

	case "DISC-VERBOSE-BANNER":
		return `# Nginx
server_tokens off;

# Apache
ServerTokens Prod
ServerSignature Off

// Express.js
app.disable("x-powered-by");`

	case "DISC-DIR-LISTING":
		return `# Nginx
autoindex off;

# Apache
Options -Indexes`

	case "DISC-VERBOSE-ERROR":
		return `# Laravel (.env)
APP_ENV=production
APP_DEBUG=false

# Django (settings.py)
DEBUG = False`

	case "WEB-FORM-INSECURE-ACTION", "WEB-FORM-PASSWORD-GET":
		return `<!-- Enforce POST over HTTPS for all credential/sensitive forms -->
<form method="POST" action="https://yourdomain.com/login" autocomplete="off">
  <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
  <input type="password" name="password" autocomplete="current-password" required>
</form>`

	case "WEB-FORM-NO-CSRF":
		return `<!-- Laravel Blade -->
<form method="POST" action="/profile">
  @csrf
  ...
</form>

<!-- Django Template -->
<form method="POST" action="/profile">{% csrf_token %}</form>`

	case "WEB-SRI-MISSING":
		return `<!-- Add Subresource Integrity (SRI) hash + crossorigin -->
<script src="https://cdn.example.com/lib.min.js"
        integrity="sha384-<BASE64_SHA384_HASH>"
        crossorigin="anonymous"></script>`

	case "WEB-MIXED-CONTENT":
		return `# Nginx — Auto-upgrade insecure HTTP subresources to HTTPS
add_header Content-Security-Policy "upgrade-insecure-requests;" always;`

	case "WEB-TABNABBING":
		return `<!-- Prevent Reverse Tabnabbing on external links -->
<a href="https://external-site.example" target="_blank" rel="noopener noreferrer">External Link</a>`

	case "WEB-CLIENT-SECRET-LEAK":
		return `// Move secret keys to server-side environment variables and proxy requests via backend
// BAD:  const apiKey = "sk_live_..."; // exposed in client HTML/JS
// GOOD: Call your own backend endpoint /api/payments which reads process.env.STRIPE_SECRET_KEY`

	case "WEB-RISKY-HTTP-METHODS":
		return `# Nginx — Allow only standard web methods
if ($request_method !~ ^(GET|HEAD|POST|OPTIONS)$) {
    return 405;
}

# Apache — Disable TRACE globally
TraceEnable Off`

	case "TLS-NO-HTTPS", "TLS-NO-HTTP-REDIRECT":
		return `# Nginx — Force HTTP -> HTTPS Permanent Redirect
server {
    listen 80;
    server_name example.com;
    return 301 https://$host$request_uri;
}`

	case "TLS-DEPRECATED-PROTO", "TLS-WEAK-CIPHER":
		return `# Nginx — Modern TLS 1.2 / 1.3 only
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;`

	case "DNS-NO-SPF":
		return `# DNS TXT Record (@)
v=spf1 include:_spf.yourmailprovider.com -all`

	case "DNS-NO-DMARC":
		return `# DNS TXT Record (_dmarc)
v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com; adkim=s; aspf=s`
	}

	if strings.HasPrefix(ruleID, "CVE-") {
		return `# Dependency Audit Commands
# Node.js:  npm audit && npm audit fix
# Go:       govulncheck ./... && go get -u ./...
# PHP:      composer audit && composer update
# Python:   pip-audit`
	}

	return ""
}
