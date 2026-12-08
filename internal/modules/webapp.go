package modules

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"jenderalscan/internal/engine"
	"jenderalscan/internal/models"

	"golang.org/x/net/html"
)

// WebAppModule performs non-intrusive security analysis of HTML DOM, forms, external assets,
// client-side inline scripts, and allowed HTTP methods.
type WebAppModule struct{}

func NewWebAppModule() *WebAppModule {
	return &WebAppModule{}
}

func (m *WebAppModule) ID() models.ModuleID {
	return models.ModuleWebApp
}

func (m *WebAppModule) Name() string {
	return "Keamanan Aplikasi & HTML"
}

type secretPattern struct {
	Name  string
	Regex *regexp.Regexp
}

var clientSecretPatterns = []secretPattern{
	{Name: "AWS Access Key ID", Regex: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{Name: "Google API Key", Regex: regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)},
	{Name: "GitHub Personal Access Token", Regex: regexp.MustCompile(`\b(?:ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,82})\b`)},
	{Name: "Stripe Live Secret Key", Regex: regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{24,}\b`)},
	{Name: "Slack Token", Regex: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,48}\b`)},
	{Name: "Private Key Block", Regex: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
}

var csrfFieldHints = []string{
	"csrf", "xsrf", "_token", "authenticity_token", "__requestverificationtoken", "antiforgery", "nonce", "gorilla.csrf",
}

func (m *WebAppModule) Run(ctx context.Context, scanCtx *engine.ScanContext) ([]models.Finding, error) {
	base := scanCtx.Baseline
	if base == nil {
		var err error
		base, err = scanCtx.Client.FetchBaseline(ctx)
		if err != nil {
			return nil, fmt.Errorf("gagal mengambil respons HTTP: %w", err)
		}
	}
	if base == nil {
		return nil, nil
	}

	host := scanCtx.Target.Hostname
	targetURL := base.FinalURL
	if targetURL == "" {
		targetURL = scanCtx.Target.NormalizedURL
	}
	isHTTPS := strings.HasPrefix(strings.ToLower(targetURL), "https://")
	parsedTarget, _ := url.Parse(targetURL)

	var findings []models.Finding

	// 1. Parse HTML DOM for form, SRI, mixed content, tabnabbing, and inline script analysis
	if len(base.Body) > 0 {
		doc, err := html.Parse(bytes.NewReader(base.Body))
		if err == nil {
			analysis := analyzeHTMLSecurity(doc, parsedTarget, isHTTPS)

			// 1a. Password or sensitive form submitted over plaintext HTTP
			if len(analysis.insecureForms) > 0 {
				findings = append(findings, engine.NewFinding(
					models.ModuleWebApp,
					"WEB-FORM-INSECURE-ACTION",
					host,
					"form-insecure-action",
					models.SeverityHigh,
					models.ConfidenceHigh,
					fmt.Sprintf("Form Sensitif Mengirim Data Melalui HTTP Tidak Terenkripsi (%d Form)", len(analysis.insecureForms)),
					fmt.Sprintf("Sensitive Form Submits Data Over Unencrypted HTTP (%d Forms)", len(analysis.insecureForms)),
					"Ditemukan elemen `<form>` (termasuk input password atau pada halaman HTTPS) yang mengirimkan data melalui protokol `http://` tidak terenkripsi.",
					"One or more `<form>` elements (containing password fields or hosted on an HTTPS page) submit credentials or user input over plaintext `http://`.",
					"Kredensial pengguna, kata sandi, dan data form dapat disadap secara langsung oleh penyerang di jaringan (Man-in-the-Middle).",
					"User credentials, passwords, and form payloads can be intercepted in plaintext by network attackers (Man-in-the-Middle).",
					"Pastikan seluruh halaman login dan atribut `action` pada `<form>` menggunakan URL `https://` atau path relatif di atas HTTPS.",
					"Serve all forms over HTTPS and ensure form `action` attributes use `https://` or relative paths on an HTTPS origin.",
					strings.Join(analysis.insecureForms, "\n"),
					targetURL,
					"CWE-319",
					"OWASP A02:2021 - Cryptographic Failures",
					[]string{
						"https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
						"https://cwe.mitre.org/data/definitions/319.html",
					},
				))
			}

			// 1b. Password input inside a GET form
			if len(analysis.passwordGetForms) > 0 {
				findings = append(findings, engine.NewFinding(
					models.ModuleWebApp,
					"WEB-FORM-PASSWORD-GET",
					host,
					"form-password-get",
					models.SeverityHigh,
					models.ConfidenceHigh,
					"Form dengan Input Password Menggunakan Metode HTTP GET",
					"Form Containing Password Input Uses HTTP GET Method",
					"Ditemukan `<form>` yang memuat `<input type=\"password\">` tetapi menggunakan metode `GET` (atau tidak menentukan `method=\"POST\"`).",
					"A `<form>` containing `<input type=\"password\">` submits using HTTP `GET` (default when `method=\"POST\"` is omitted).",
					"Kata sandi akan muncul dalam query string URL, terekam pada riwayat browser, log proxy, log web server, dan dapat bocor melalui header `Referer`.",
					"Passwords will be appended to the URL query string, logged in browser history, proxies, and server access logs, and may leak via the `Referer` header.",
					"Ubah atribut form menjadi `method=\"POST\"` dan pastikan dikirim melalui koneksi HTTPS.",
					"Change the form attribute to `method=\"POST\"` and transmit exclusively over HTTPS.",
					strings.Join(analysis.passwordGetForms, "\n"),
					targetURL,
					"CWE-598",
					"OWASP A07:2021 - Identification and Authentication Failures",
					[]string{"https://cwe.mitre.org/data/definitions/598.html"},
				))
			}

			// 1c. POST forms without apparent CSRF token
			if len(analysis.missingCSRFForms) > 0 && !analysis.hasCSRFMeta {
				findings = append(findings, engine.NewFinding(
					models.ModuleWebApp,
					"WEB-FORM-NO-CSRF",
					host,
					"form-no-csrf",
					models.SeverityMedium,
					models.ConfidenceMedium,
					fmt.Sprintf("Form POST Tanpa Indikator Token Anti-CSRF (%d Form)", len(analysis.missingCSRFForms)),
					fmt.Sprintf("POST Form Missing Anti-CSRF Token Indicator (%d Forms)", len(analysis.missingCSRFForms)),
					"Ditemukan `<form method=\"POST\">` yang tidak menyertakan input tersembunyi token CSRF (`csrf_token`, `_token`, dll.) maupun `<meta name=\"csrf-token\">`.",
					"One or more `<form method=\"POST\">` elements do not include a recognizable hidden anti-CSRF token field or a `<meta name=\"csrf-token\">` tag.",
					"Jika endpoint backend tidak memverifikasi token anti-CSRF atau `SameSite=Strict`, penyerang dapat memicu aksi tidak sah atas nama pengguna yang sedang login (Cross-Site Request Forgery).",
					"If the backend does not enforce an anti-CSRF token or strict origin/SameSite checks, attackers may forge state-changing requests on behalf of authenticated users.",
					"Tambahkan token anti-CSRF unik per sesi pada setiap form POST (mis. `@csrf` di Laravel, `{% csrf_token %}` di Django, atau middleware CSRF) dan kombinasikan dengan cookie `SameSite=Lax`/`Strict`.",
					"Include a per-session anti-CSRF token in every state-changing POST form (e.g., `@csrf` in Laravel, `{% csrf_token %}` in Django, or CSRF middleware) alongside `SameSite=Lax`/`Strict` cookies.",
					strings.Join(analysis.missingCSRFForms, "\n"),
					targetURL,
					"CWE-352",
					"OWASP A01:2021 - Broken Access Control",
					[]string{
						"https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
						"https://cwe.mitre.org/data/definitions/352.html",
					},
				))
			}

			// 1d. Missing Subresource Integrity (SRI) on third-party scripts/stylesheets
			if len(analysis.missingSRI) > 0 {
				findings = append(findings, engine.NewFinding(
					models.ModuleWebApp,
					"WEB-SRI-MISSING",
					host,
					"sri-missing",
					models.SeverityMedium,
					models.ConfidenceHigh,
					fmt.Sprintf("Aset Eksternal Tanpa Subresource Integrity / SRI (%d Aset)", len(analysis.missingSRI)),
					fmt.Sprintf("External Scripts/Stylesheets Missing Subresource Integrity / SRI (%d Assets)", len(analysis.missingSRI)),
					"Halaman memuat skrip JavaScript atau stylesheet CSS dari domain/CDN pihak ketiga tanpa atribut `integrity` (Subresource Integrity).",
					"The page loads JavaScript or CSS resources from third-party origins/CDNs without an `integrity` hash attribute.",
					"Apabila CDN pihak ketiga dikompromikan (supply-chain attack), browser akan mengeksekusi kode berbahaya langsung di konteks origin aplikasi Anda.",
					"If a third-party CDN is compromised (supply-chain attack), browsers will execute tampered scripts directly within your application's security origin.",
					"Tambahkan atribut `integrity=\"sha384-...\"` dan `crossorigin=\"anonymous\"` pada setiap tag `<script>` dan `<link rel=\"stylesheet\">` eksternal, atau hosting aset secara mandiri.",
					"Add `integrity=\"sha384-...\"` and `crossorigin=\"anonymous\"` attributes to all external `<script>` and `<link rel=\"stylesheet\">` tags, or self-host critical assets.",
					strings.Join(analysis.missingSRI, "\n"),
					targetURL,
					"CWE-353",
					"OWASP A08:2021 - Software and Data Integrity Failures",
					[]string{
						"https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity",
						"https://cwe.mitre.org/data/definitions/353.html",
					},
				))
			}

			// 1e. Mixed Content on HTTPS page
			if isHTTPS && (len(analysis.activeMixedContent) > 0 || len(analysis.passiveMixedContent) > 0) {
				sev := models.SeverityLow
				if len(analysis.activeMixedContent) > 0 {
					sev = models.SeverityMedium
				}
				var allMixed []string
				allMixed = append(allMixed, analysis.activeMixedContent...)
				allMixed = append(allMixed, analysis.passiveMixedContent...)
				findings = append(findings, engine.NewFinding(
					models.ModuleWebApp,
					"WEB-MIXED-CONTENT",
					host,
					"mixed-content",
					sev,
					models.ConfidenceHigh,
					fmt.Sprintf("Mixed Content: Halaman HTTPS Memuat Aset HTTP (%d Aset)", len(allMixed)),
					fmt.Sprintf("Mixed Content: HTTPS Page References Plaintext HTTP Assets (%d Assets)", len(allMixed)),
					"Halaman yang disajikan melalui HTTPS merujuk pada sumber daya eksternal/internal melalui protokol `http://` yang tidak terenkripsi.",
					"An HTTPS page references scripts, stylesheets, iframes, or media resources over plaintext `http://`.",
					"Aset HTTP (khususnya skrip/iframe aktif) dapat dimodifikasi di tengah jalan oleh penyerang jaringan, merusak jaminan keamanan HTTPS pada seluruh halaman.",
					"Plaintext HTTP assets (especially active scripts or iframes) can be tampered with in transit, compromising the security of the entire HTTPS page.",
					"Perbarui seluruh URL aset menjadi `https://` dan tambahkan direktif CSP `upgrade-insecure-requests;`.",
					"Update all resource URLs to `https://` and add the `upgrade-insecure-requests;` CSP directive.",
					strings.Join(allMixed, "\n"),
					targetURL,
					"CWE-319",
					"OWASP A02:2021 - Cryptographic Failures",
					[]string{"https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"},
				))
			}

			// 1f. Reverse Tabnabbing (target="_blank" without rel="noopener")
			if len(analysis.tabnabbingLinks) > 0 {
				findings = append(findings, engine.NewFinding(
					models.ModuleWebApp,
					"WEB-TABNABBING",
					host,
					"tabnabbing-links",
					models.SeverityLow,
					models.ConfidenceHigh,
					fmt.Sprintf("Tautan Eksternal target=\"_blank\" Tanpa rel=\"noopener\" (%d Tautan)", len(analysis.tabnabbingLinks)),
					fmt.Sprintf("External target=\"_blank\" Links Missing rel=\"noopener\" (%d Links)", len(analysis.tabnabbingLinks)),
					"Ditemukan tautan eksternal dengan `target=\"_blank\"` yang tidak mencantumkan `rel=\"noopener noreferrer\"`.",
					"External hyperlinks with `target=\"_blank\"` omit `rel=\"noopener\"` or `rel=\"noreferrer\"`.",
					"Pada browser lama atau konfigurasi tertentu, halaman tujuan dapat mengakses `window.opener` dan mengarahkan tab asal ke halaman phishing (Reverse Tabnabbing).",
					"In older browsers or specific contexts, the opened page can access `window.opener` and redirect the originating tab to a phishing page (Reverse Tabnabbing).",
					"Tambahkan `rel=\"noopener noreferrer\"` pada setiap elemen `<a target=\"_blank\">` yang mengarah ke domain eksternal.",
					"Add `rel=\"noopener noreferrer\"` to every external `<a target=\"_blank\">` link.",
					strings.Join(analysis.tabnabbingLinks, "\n"),
					targetURL,
					"CWE-1022",
					"OWASP A05:2021 - Security Misconfiguration",
					[]string{"https://owasp.org/www-community/attacks/Reverse_Tabnabbing"},
				))
			}
		}

		// 2. Client-Side Hardcoded Secret / API Key Exposure in HTML & Inline Scripts
		secretMatches := scanClientSecrets(string(base.Body))
		if len(secretMatches) > 0 {
			findings = append(findings, engine.NewFinding(
				models.ModuleWebApp,
				"WEB-CLIENT-SECRET-LEAK",
				host,
				"client-secret-leak",
				models.SeverityHigh,
				models.ConfidenceHigh,
				fmt.Sprintf("Potensi Kebocoran API Key / Secret di Kode Klien (%d Pola)", len(secretMatches)),
				fmt.Sprintf("Potential Hardcoded API Key / Secret Exposed in Client-Side Code (%d Matches)", len(secretMatches)),
				"Ditemukan pola kunci rahasia atau token API (seperti AWS Key, Stripe Live Key, GitHub Token, atau Private Key) yang tertanam langsung di respons HTML/JavaScript klien.",
				"Patterns matching high-privilege API keys, tokens, or private key blocks were detected embedded directly in the client-side HTML/JavaScript response.",
				"Siapa pun yang membuka source code halaman dapat mengekstrak kredensial tersebut untuk mengakses layanan cloud, payment gateway, atau repositori internal.",
				"Anyone inspecting page source can extract these credentials to abuse cloud infrastructure, payment APIs, or private repositories.",
				"Segera cabut (revoke) dan rotasi kunci yang terekspos. Pindahkan seluruh pemanggilan API ber-secret ke backend server menggunakan environment variable.",
				"Immediately revoke and rotate the exposed credentials. Move all authenticated API calls to your backend server using server-side environment variables.",
				strings.Join(secretMatches, "\n"),
				targetURL,
				"CWE-798",
				"OWASP A02:2021 - Cryptographic Failures",
				[]string{
					"https://cwe.mitre.org/data/definitions/798.html",
					"https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
				},
			))
		}
	}

	// 3. Non-Intrusive HTTP OPTIONS Check for Risky Methods (TRACE, PUT, DELETE, CONNECT)
	if ctx.Err() == nil {
		optReq, err := http.NewRequestWithContext(ctx, http.MethodOptions, targetURL, nil)
		if err == nil {
			resp, _, err := scanCtx.Client.Do(ctx, optReq, false)
			if err == nil && resp != nil {
				allowHeader := strings.TrimSpace(resp.Header.Get("Allow"))
				if allowHeader == "" {
					allowHeader = strings.TrimSpace(resp.Header.Get("Public"))
				}
				if allowHeader != "" {
					var risky []string
					for _, method := range strings.Split(allowHeader, ",") {
						mUpper := strings.ToUpper(strings.TrimSpace(method))
						switch mUpper {
						case "TRACE", "TRACK", "PUT", "DELETE", "CONNECT":
							risky = append(risky, mUpper)
						}
					}
					if len(risky) > 0 {
						findings = append(findings, engine.NewFinding(
							models.ModuleWebApp,
							"WEB-RISKY-HTTP-METHODS",
							host,
							"risky-http-methods",
							models.SeverityMedium,
							models.ConfidenceHigh,
							fmt.Sprintf("Metode HTTP Berisiko Diizinkan oleh Server (%s)", strings.Join(risky, ", ")),
							fmt.Sprintf("Risky HTTP Methods Advertised by Server (%s)", strings.Join(risky, ", ")),
							fmt.Sprintf("Respons `OPTIONS` mengiklankan metode HTTP berisiko tinggi pada header `Allow`: `%s`.", allowHeader),
							fmt.Sprintf("An HTTP `OPTIONS` probe advertised potentially dangerous HTTP methods in the `Allow` header: `%s`.", allowHeader),
							"Metode seperti `TRACE`/`TRACK` dapat dimanfaatkan untuk Cross-Site Tracing (XST), sedangkan `PUT`/`DELETE` yang tidak dibatasi dapat memungkinkan modifikasi atau penghapusan resource.",
							"Methods like `TRACE`/`TRACK` enable Cross-Site Tracing (XST) information leaks, while unrestricted `PUT`/`DELETE` methods may permit unauthorized file modification or deletion.",
							"Nonaktifkan metode HTTP yang tidak diperlukan pada web server/reverse proxy (izinkan hanya `GET`, `HEAD`, `POST`, dan `OPTIONS` untuk endpoint web standar).",
							"Disable unnecessary HTTP methods at your web server or reverse proxy (restrict standard web endpoints to `GET`, `HEAD`, `POST`, and `OPTIONS`).",
							fmt.Sprintf("OPTIONS %s → HTTP %d\nAllow: %s\nRisky Methods: %s", targetURL, resp.StatusCode, allowHeader, strings.Join(risky, ", ")),
							targetURL,
							"CWE-749",
							"OWASP A05:2021 - Security Misconfiguration",
							[]string{
								"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods",
								"https://cwe.mitre.org/data/definitions/749.html",
							},
						))
					}
				}
			}
		}
	}

	return findings, nil
}

type htmlSecurityAnalysis struct {
	hasCSRFMeta         bool
	insecureForms       []string
	passwordGetForms    []string
	missingCSRFForms    []string
	missingSRI          []string
	activeMixedContent  []string
	passiveMixedContent []string
	tabnabbingLinks     []string
}

func analyzeHTMLSecurity(doc *html.Node, target *url.URL, isHTTPS bool) htmlSecurityAnalysis {
	var res htmlSecurityAnalysis
	targetHost := ""
	if target != nil {
		targetHost = strings.ToLower(target.Hostname())
	}

	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			switch tag {
			case "meta":
				name := strings.ToLower(getAttr(n, "name"))
				if strings.Contains(name, "csrf") || strings.Contains(name, "xsrf") {
					res.hasCSRFMeta = true
				}

			case "form":
				action := strings.TrimSpace(getAttr(n, "action"))
				method := strings.ToUpper(strings.TrimSpace(getAttr(n, "method")))
				if method == "" {
					method = "GET"
				}
				hasPassword, hasCSRFInput := inspectFormInputs(n)
				lowerAction := strings.ToLower(action)

				// Plaintext HTTP submission check
				if strings.HasPrefix(lowerAction, "http://") || (hasPassword && !isHTTPS && !strings.HasPrefix(lowerAction, "https://")) {
					if len(res.insecureForms) < 5 {
						label := action
						if label == "" {
							label = "(current page)"
						}
						res.insecureForms = append(res.insecureForms, fmt.Sprintf("<form method=%q action=%q> (hasPassword=%v)", method, label, hasPassword))
					}
				}

				// Password inside GET form
				if hasPassword && method == "GET" && len(res.passwordGetForms) < 5 {
					res.passwordGetForms = append(res.passwordGetForms, fmt.Sprintf("<form method=%q action=%q>", method, action))
				}

				// POST form without CSRF input
				if method == "POST" && !hasCSRFInput && len(res.missingCSRFForms) < 5 {
					label := action
					if label == "" {
						label = "(self)"
					}
					res.missingCSRFForms = append(res.missingCSRFForms, fmt.Sprintf("<form method=\"POST\" action=%q>", label))
				}

			case "script":
				src := strings.TrimSpace(getAttr(n, "src"))
				if src != "" {
					if isHTTPS && strings.HasPrefix(strings.ToLower(src), "http://") && len(res.activeMixedContent) < 5 {
						res.activeMixedContent = append(res.activeMixedContent, fmt.Sprintf("<script src=%q>", src))
					}
					if isExternalAsset(src, targetHost) && strings.TrimSpace(getAttr(n, "integrity")) == "" && len(res.missingSRI) < 8 {
						res.missingSRI = append(res.missingSRI, fmt.Sprintf("<script src=%q>", src))
					}
				}

			case "link":
				rel := strings.ToLower(getAttr(n, "rel"))
				href := strings.TrimSpace(getAttr(n, "href"))
				if href != "" && strings.Contains(rel, "stylesheet") {
					if isHTTPS && strings.HasPrefix(strings.ToLower(href), "http://") && len(res.activeMixedContent) < 5 {
						res.activeMixedContent = append(res.activeMixedContent, fmt.Sprintf("<link rel=\"stylesheet\" href=%q>", href))
					}
					if isExternalAsset(href, targetHost) && strings.TrimSpace(getAttr(n, "integrity")) == "" && len(res.missingSRI) < 8 {
						res.missingSRI = append(res.missingSRI, fmt.Sprintf("<link rel=\"stylesheet\" href=%q>", href))
					}
				}

			case "iframe":
				src := strings.TrimSpace(getAttr(n, "src"))
				if isHTTPS && strings.HasPrefix(strings.ToLower(src), "http://") && len(res.activeMixedContent) < 5 {
					res.activeMixedContent = append(res.activeMixedContent, fmt.Sprintf("<iframe src=%q>", src))
				}

			case "img":
				src := strings.TrimSpace(getAttr(n, "src"))
				if isHTTPS && strings.HasPrefix(strings.ToLower(src), "http://") && len(res.passiveMixedContent) < 5 {
					res.passiveMixedContent = append(res.passiveMixedContent, fmt.Sprintf("<img src=%q>", src))
				}

			case "a":
				targetAttr := strings.ToLower(strings.TrimSpace(getAttr(n, "target")))
				href := strings.TrimSpace(getAttr(n, "href"))
				if targetAttr == "_blank" && isExternalAsset(href, targetHost) {
					rel := strings.ToLower(getAttr(n, "rel"))
					if !strings.Contains(rel, "noopener") && !strings.Contains(rel, "noreferrer") && len(res.tabnabbingLinks) < 5 {
						res.tabnabbingLinks = append(res.tabnabbingLinks, fmt.Sprintf("<a href=%q target=\"_blank\">", href))
					}
				}
			}
		}

		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return res
}

func inspectFormInputs(formNode *html.Node) (hasPassword bool, hasCSRF bool) {
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, "input") {
			typ := strings.ToLower(strings.TrimSpace(getAttr(n, "type")))
			name := strings.ToLower(strings.TrimSpace(getAttr(n, "name")))
			if typ == "password" {
				hasPassword = true
			}
			for _, hint := range csrfFieldHints {
				if strings.Contains(name, hint) {
					hasCSRF = true
					break
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(formNode)
	return
}

func getAttr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func isExternalAsset(rawURL, targetHost string) bool {
	if rawURL == "" {
		return false
	}
	lower := strings.ToLower(rawURL)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "//") {
		return false
	}
	if strings.HasPrefix(lower, "//") {
		rawURL = "https:" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	if targetHost == "" {
		return true
	}
	return !strings.EqualFold(u.Hostname(), targetHost)
}

func scanClientSecrets(body string) []string {
	var matches []string
	seen := make(map[string]bool)
	for _, sp := range clientSecretPatterns {
		found := sp.Regex.FindAllString(body, 2)
		for _, m := range found {
			masked := maskSecret(m)
			entry := fmt.Sprintf("%s: %s", sp.Name, masked)
			if !seen[entry] {
				seen[entry] = true
				matches = append(matches, entry)
			}
		}
	}
	return matches
}

func maskSecret(s string) string {
	if strings.HasPrefix(s, "-----BEGIN") {
		return s
	}
	if len(s) <= 10 {
		return s[:3] + "***"
	}
	return s[:6] + "..." + s[len(s)-4:]
}
