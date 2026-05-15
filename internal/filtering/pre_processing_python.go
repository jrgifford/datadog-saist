package filtering

import (
	"regexp"
	"strings"

	"github.com/DataDog/datadog-saist/internal/model"
)

// Simple heuristic for Python triple-quoted strings (often docstrings).
var (
	rePyTriple = regexp.MustCompile(`(?s)("""[\s\S]*?"""|'''[\s\S]*?''')`)
)

func stripPythonComments(code string) string {
	// Remove triple-quoted docstrings (heuristic).
	code = rePyTriple.ReplaceAllString(code, "")

	lines := strings.Split(code, "\n")
	out := lines[:0]
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// shouldAnalyzePythonSqliCtx checks for Python SQL injection patterns.
// Analyzes files with SQL string construction or database interaction.
func shouldAnalyzePythonSqliCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Database interaction patterns
	dbPatterns := []string{
		// Database modules
		"sqlite3",
		"psycopg2",
		"mysql",
		"pymysql",
		"cx_oracle",
		"pyodbc",
		"sqlalchemy",
		// Cursor/execute patterns
		"cursor(",
		".cursor(",
		"execute(",
		"executemany(",
		"callproc(",
		// Django ORM
		".raw(",
		".extra(",
		"rawsql",
		// Connection patterns
		"connection",
		"conn.",
		"db.",
	}

	// SQL keywords - use word-based matching
	sqlWords := []string{"select", "update", "insert", "delete", "from", "where", "call", "exec"}

	// String formatting patterns that suggest SQL injection risk
	stringFormattingPatterns := []string{
		"% (", // % formatting with tuple
		".format(",
		"f\"",
		"f'",
		"+ bar", // String concatenation with variable
		"+ param",
		"' +", // String concatenation patterns
		"\" +",
	}

	// SQL string construction patterns (direct SQL in string)
	sqlStringPatterns := []string{
		"\"select ",
		"'select ",
		"\"insert ",
		"'insert ",
		"\"update ",
		"'update ",
		"\"delete ",
		"'delete ",
	}

	hasDbPattern := containsAny(code, dbPatterns)
	hasSqlWord := containsAnyWord(code, sqlWords)
	hasStringFormatting := containsAny(code, stringFormattingPatterns)
	hasSqlString := containsAny(code, sqlStringPatterns)

	// Analyze if:
	// 1. DB pattern AND (SQL word OR string formatting), OR
	// 2. SQL string construction with string formatting (no DB pattern required)
	return (hasDbPattern && (hasSqlWord || hasStringFormatting)) ||
		(hasSqlString && hasStringFormatting)
}

// shouldAnalyzePythonXssCtx checks for Python XSS patterns.
// Triggers on HTML content, response sinks, or user input sources.
func shouldAnalyzePythonXssCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// HTML indicators
	htmlHints := []string{
		"<html", "<body", "<script", "<form", "<input", "<img", "<iframe",
		"<div", "<span", "<a ", "<h1", "<h2", "<p>",
	}

	// Response sinks - be more inclusive
	responseSinks := []string{
		"response(",
		"response.",
		"make_response",
		"render_template",
		"render_template_string",
		"httpresponse",
		"jsonresponse",
		"markup(",
		".write(",
		"return f\"",
		"return f'",
	}

	// User input sources - be more inclusive
	inputSources := []string{
		"request.args",
		"request.form",
		"request.values",
		"request.get_json",
		"request.data",
		"request.headers",
		"request.cookies",
		"flask.request",
	}

	hasHTML := containsAny(code, htmlHints)
	hasSink := containsAny(code, responseSinks)
	hasInput := containsAny(code, inputSources)

	// HTML content alone, or any sink with input
	return hasHTML || hasSink || hasInput
}

// Python Deserialization: require pickle/yaml operations
func shouldAnalyzePythonDeserializationCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Dangerous deserialization methods
	deserializationSinks := []string{
		"pickle.loads",
		"pickle.load",
		"cpickle.loads",
		"cpickle.load",
		"yaml.load(", // without safe_load
		"yaml.unsafe_load",
		"marshal.loads",
		"shelve.open",
		"dill.loads",
		"jsonpickle.decode",
	}

	// Safe patterns to exclude
	safePatterns := []string{
		"yaml.safe_load",
		"safeloader",
	}

	hasSink := containsAny(code, deserializationSinks)
	hasSafe := containsAny(code, safePatterns)

	// If using yaml.load, check it's not safe_load
	if strings.Contains(code, "yaml.load(") && !hasSafe {
		return true
	}

	return hasSink && !hasSafe
}

// Python Path Traversal: require file operations with user input
func shouldAnalyzePythonPathtraversalCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// File operation sinks
	fileSinks := []string{
		"open(",
		"send_file(",
		"send_from_directory(",
		"os.path.join(",
		"os.path.exists(",
		"os.path.isfile(",
		"os.path.isdir(",
		"os.path.abspath(",
		"os.path.realpath(",
		"os.listdir(",
		"os.remove(",
		"os.unlink(",
		"os.rename(",
		"os.makedirs(",
		"pathlib",
		"shutil.",
	}

	// User input sources - include ALL patterns
	inputSources := []string{
		"request.args",
		"request.form",
		"request.values",
		"request.files",
		"flask.request",
		// Additional source patterns
		"request.cookies",
		"request.headers",
		"request.get_json",
		"request.data",
	}

	hasSink := containsAny(code, fileSinks)
	hasInput := containsAny(code, inputSources)

	return hasSink && hasInput
}

func shouldAnalyzePythonBrokencryptoCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Check for crypto library usage first
	hasCryptoLibrary := containsAny(code, []string{
		"from cryptography",
		"cryptography.hazmat",
		"from crypto",
		"pycryptodome",
		"from pycrypto",
	})

	// WEAK crypto algorithm patterns (DES, 3DES, RC4, RC2, Blowfish)
	// Note: AES is NOT a weak algorithm
	weakCryptoPatterns := []string{
		// PyCrypto/PyCryptodome patterns
		"from crypto.cipher import des",
		"import des",
		"des.new(",
		"from crypto.cipher import des3",
		"des3.new(",
		"from crypto.cipher import arc4",
		"arc4.new(",
		"from crypto.cipher import arc2",
		"arc2.new(",
		"from crypto.cipher import blowfish",
		"blowfish.new(",
		// cryptography library patterns (hazmat)
		"algorithms.des",
		"algorithms.tripledes",
		"algorithms.3des",
		"algorithms.arc4",
		"algorithms.blowfish",
		"algorithms.idea",
		"algorithms.cast5",
		"algorithms.seed",
		// Algorithm string patterns (often loaded from config)
		"desede",
		"tripledes",
		"3des",
		"/des/",
		"des/ecb",
		"des/cbc",
		"rc4",
		"rc2",
		// Small RSA key sizes
		"key_size=512",
		"key_size=1024",
		"rsa_key_size=512",
		"rsa_key_size=1024",
	}

	// Analyze if has crypto library AND weak patterns
	// OR just weak patterns (defensive)
	hasWeakPattern := containsAny(code, weakCryptoPatterns)

	return hasCryptoLibrary && hasWeakPattern
}

func shouldAnalyzePythonCodeiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Python code execution functions
	codeExecAPIs := []string{
		"eval(",
		"exec(",
		"compile(",
		"__import__(",
		"importlib",
	}

	// User input sources
	inputSources := []string{
		"request.args",
		"request.form",
		"request.data",
		"request.json",
		"input(",
	}

	hasCodeExec := containsAny(code, codeExecAPIs)
	hasInput := containsAny(code, inputSources)

	return hasCodeExec && hasInput
}

func shouldAnalyzePythonLdapiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Python LDAP patterns: imports, operations, and DN components
	ldapPatterns := []string{
		// LDAP imports
		"import ldap",
		"from ldap",
		"ldap3",
		"python-ldap",
		// LDAP operations
		"ldap.search",
		"connection.search",
		"search_s(",
		"search_ext_s(",
		"simple_bind",
		"bind_s(",
		// LDAP filter patterns
		"filter=",
		"filter_str",
		"ldap_filter",
		"search_filter",
		// DN patterns
		"base_dn",
		"user_dn",
		"dc=",
		"cn=",
		"ou=",
	}

	return containsAny(code, ldapPatterns)
}

func shouldAnalyzePythonXpathiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Python XPath packages
	xpathAPIs := []string{
		"lxml",
		"etree",
		".xpath(",
		"from xml",
		"import xml",
	}

	return containsAny(code, xpathAPIs)
}

func shouldAnalyzePythonWeakhashCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Weak hash patterns: hashlib.md5 and hashlib.sha1 usage indicators.
	// The prompt handles security context filtering.
	weakHashPatterns := []string{
		// hashlib weak algorithms
		"hashlib.md5",
		"hashlib.sha1",
		"hashlib.new(\"md5\"",
		"hashlib.new(\"sha1\"",
		"hashlib.new('md5'",
		"hashlib.new('sha1'",
		// Direct calls
		"md5(",
		"sha1(",
		// Generic hashlib usage (let prompt decide)
		"hashlib",
		".hexdigest(",
		".digest(",
	}

	// Analyze if ANY weak hash pattern is present
	// Remove security context requirement - let the prompt handle it
	return containsAny(code, weakHashPatterns)
}

func shouldAnalyzePythonInsecurecookieCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// For CWE-614, ANY cookie added without Secure flag is vulnerable.
	// The cookie name/purpose doesn't matter.
	cookieSinks := []string{
		"set_cookie(",  // check pattern like response.set_cookie() - Flask/Django
		".set_cookie(", // check pattern like resp.set_cookie()
		"simplecookie", // check pattern like http.cookies.SimpleCookie
	}

	return containsAny(code, cookieSinks)
}

func shouldAnalyzePythonAccesscontrolCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Route definitions
	routePatterns := []string{
		"@app.route",
		"@router.",
		"@api.",
		"def get(",
		"def post(",
		"def put(",
		"def delete(",
	}

	// ID access patterns
	idAccessPatterns := []string{
		"request.args.get",
		"request.form.get",
		"<int:id>",
		"<id>",
		"get_object_or_404",
		"filter(",
	}

	hasRoute := containsAny(code, routePatterns)
	hasIdAccess := containsAny(code, idAccessPatterns)

	return hasRoute && hasIdAccess
}

func shouldAnalyzePythonTrustboundaryCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Session storage
	sessionStorage := []string{
		"session[",
		"flask.session",
		"request.session",
	}

	// User input - comprehensive patterns
	inputSources := []string{
		"request.args",
		"request.form",
		"request.data",
		"request.values",
		"request.cookies",
		"request.headers",
		"request.get",
		"request.post",
		"request.query_string",
	}

	hasSession := containsAny(code, sessionStorage)
	hasInput := containsAny(code, inputSources)

	return hasSession && hasInput
}

// Python Weak Randomness: detect random module in security contexts
func shouldAnalyzePythonWeakrandomnessCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Weak random sources - comprehensive list of random module functions
	weakRandomSources := []string{
		"import random",
		"from random",
		"random.random",
		"random.randint",
		"random.choice",
		"random.choices",
		"random.sample",
		"random.shuffle",
		"random.getrandbits",
		"random.gauss",
		"random.randrange",
		"random.uniform",
		"random.triangular",
		"random.betavariate",
		"random.expovariate",
		"random.gammavariate",
		"random.normalvariate",
		"random.vonmisesvariate",
		"random.paretovariate",
		"random.weibullvariate",
		"random.random(",
	}

	// Security context indicators
	securityContext := []string{
		"token",
		"password",
		"session",
		"secret",
		"key",
		"otp",
		"verification",
		"csrf",
		"nonce",
		"api_key",
		"apikey",
		"cookie",
		"rememberme",
		"remember_me",
		"auth",
		"login",
		"credential",
	}

	hasWeakRandom := containsAny(code, weakRandomSources)
	hasSecurityContext := containsAny(code, securityContext)

	return hasWeakRandom && hasSecurityContext
}

func shouldAnalyzePythonCmdiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Python command execution patterns
	cmdiPatterns := []string{
		// subprocess module
		"subprocess",
		"subprocess.run(",
		"subprocess.popen(",
		"subprocess.call(",
		"subprocess.check_output(",
		// os module
		"os.system(",
		"os.popen(",
		"os.spawn",
		// commands module (deprecated)
		"commands.getoutput(",
		// Shell patterns
		"shell=true",
		"/bin/sh",
		"/bin/bash",
	}

	return containsAny(code, cmdiPatterns)
}
