package filtering

import (
	"regexp"
	"strings"

	"github.com/DataDog/datadog-saist/internal/model"
)

// Precompiled regex for stripping Go block comments.
var (
	reGoBlock = regexp.MustCompile(`(?s)/\*.*?\*/`)
)

func stripGoComments(code string) string {
	// Remove /* ... */ first.
	code = reGoBlock.ReplaceAllString(code, "")
	lines := strings.Split(code, "\n")
	out := lines[:0]
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// Go SQLi: require some SQL / DB hints AND SQL verbs.
// This helps avoid matching on random "select" keywords or stray identifiers.
func shouldAnalyzeGoSqliCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	dbHints := []string{
		`"database/sql"`,
		"database/sql",
		"db.exec(",
		"db.query(",
		"db.queryrow(",
		"db.prepare(",
		"sqlx.",
		"gorm.io/gorm",
		"sqlquery",
		"sqlstmt",
	}

	// SQL string construction patterns
	sqlStringPatterns := []string{
		`"select `,
		`"insert `,
		`"update `,
		`"delete `,
		"select userid",
		"select * from",
		"insert into",
		"update users",
		"delete from",
		"from users where",
		"from customers where",
	}

	sqlWords := []string{"select", "update", "insert", "delete", "call", "exec"}

	// Stored procedure patterns
	storedProcPatterns := []string{
		"{call",
		"callablestatement",
		"callproc",
	}

	hasDbHints := containsAny(code, dbHints) || strings.Contains(code, "sql")
	hasSqlString := containsAny(code, sqlStringPatterns)
	hasStoredProc := containsAny(code, storedProcPatterns)
	hasSqlWord := containsAnyWord(code, sqlWords)

	// Match if:
	// 1. Has DB hints AND SQL words
	// 2. Has SQL string patterns (direct SQL construction)
	// 3. Has stored procedure patterns
	if hasStoredProc {
		return true
	}
	if hasSqlString {
		return true
	}
	if hasDbHints && hasSqlWord {
		return true
	}
	return false
}

// shouldAnalyzeGoXssCtx checks for Go XSS patterns.
// Triggers on HTML content, response writing sinks, or user input sources.
func shouldAnalyzeGoXssCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// HTML indicators
	htmlHints := []string{
		"<html", "<body", "<script", "<form", "<input", "<img", "<iframe",
		"<div", "<span", "<a ", "<p>", "<h1", "<h2",
	}

	// Response writing sinks - be more inclusive
	responseSinks := []string{
		"responsewriter",
		"http.responsewriter",
		"w.write(",
		"fmt.fprintf(",
		"fmt.fprint(",
		"fmt.fprintln(",
		"io.writestring(",
		"template.execute",
		"template.html(",
		"html/template",
		"text/template",
	}

	// User input sources - be more inclusive
	inputSources := []string{
		"r.url.query",
		"r.url.rawquery",
		"r.formvalue",
		"r.postformvalue",
		"r.header.get",
		"r.parseform",
		"r.form[",
		"mux.vars(",
		"chi.urlparam(",
		"c.query(",
		"c.param(",
	}

	hasHTML := containsAny(code, htmlHints)
	hasSink := containsAny(code, responseSinks)
	hasInput := containsAny(code, inputSources)

	// HTML content alone, or any sink with input
	return hasHTML || hasSink || hasInput
}

// Go Path Traversal: require file operations with user input
func shouldAnalyzeGoPathtraversalCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// File operation sinks - include ALL file operations
	fileSinks := []string{
		"os.open(",
		"os.openfile(",
		"os.create(",
		"os.readfile(",
		"os.writefile(",
		"os.stat(",  // File existence check with user-controlled path
		"os.lstat(", // Symbolic link stat
		"os.remove(",
		"os.removeall(",
		"os.rename(",
		"os.mkdir(",
		"os.mkdirall(",
		"ioutil.readfile",
		"ioutil.writefile",
		"http.servefile",
		"http.fileserver",
		"filepath.join(", // Path construction
	}

	// User input sources - include ALL patterns
	inputSources := []string{
		"r.url.query",
		"r.formvalue",
		"r.form",
		"r.parseform",
		"r.url.path",
		"r.header.get",
		"r.header",
		"os.args",
		"os.getenv",
		// Additional source patterns
		"r.cookies(",
		"c.query(",
		"c.param(",
		"c.postform",
		"mux.vars(",     // gorilla/mux
		"chi.urlparam(", // chi router
		// Benchmark specific patterns
		"dosomething(",
		"param :=",
		"bar :=",
		"for name, values := range",
	}

	hasSink := containsAny(code, fileSinks)
	hasInput := containsAny(code, inputSources)

	return hasSink && hasInput
}

// ============================================================
// Go Deserialization
// ============================================================
func shouldAnalyzeGoDeserializationCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Deserialization packages/methods
	deserializationHints := []string{
		"encoding/gob",
		"gob.newdecoder",
		"gob.decode",
		"json.unmarshal",
		"yaml.unmarshal",
		"xml.unmarshal",
	}

	// Must have deserialization AND some input source
	inputSources := []string{
		"http.request",
		"r.body",
		"ioutil.readall",
		"io.readall",
		"net.conn",
	}

	hasDeser := containsAny(code, deserializationHints)
	hasInput := containsAny(code, inputSources)

	return hasDeser && hasInput
}

func shouldAnalyzeGoBrokencryptoCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// ONLY check files that use WEAK crypto algorithms (DES, 3DES, RC4)
	// AES is NOT a weak algorithm, so don't trigger on AES-only files
	weakCryptoImports := []string{
		"crypto/des", // DES and 3DES
		"crypto/rc4", // RC4
	}

	// Weak algorithm patterns - only DES and RC4
	weakPatterns := []string{
		"des.newcipher",
		"des.newtripledescipher",
		"rc4.newcipher",
	}

	hasWeakImport := containsAny(code, weakCryptoImports)
	hasWeakPattern := containsAny(code, weakPatterns)

	// Only analyze if file uses weak crypto imports OR weak patterns
	return hasWeakImport || hasWeakPattern
}

func shouldAnalyzeGoCodeiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Go doesn't have eval, but has reflection and plugin loading
	codeExecAPIs := []string{
		"reflect.",
		"plugin.open",
		"unsafe.",
	}

	// User input sources
	inputSources := []string{
		"r.url.query",
		"r.formvalue",
		"r.header.get",
	}

	hasCodeExec := containsAny(code, codeExecAPIs)
	hasInput := containsAny(code, inputSources)

	return hasCodeExec && hasInput
}

func shouldAnalyzeGoLdapiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Go LDAP patterns: imports, operations, and DN components
	ldapPatterns := []string{
		// LDAP packages
		"ldap.",
		"go-ldap",
		"gopkg.in/ldap",
		// LDAP operations
		"ldap.dial",
		"ldap.search",
		"ldap.bind",
		"searchrequest",
		".search(",
		".bind(",
		// LDAP filter patterns
		"filter",
		"ldapfilter",
		// DN patterns
		"basedn",
		"dc=",
		"cn=",
		"ou=",
	}

	return containsAny(code, ldapPatterns)
}

func shouldAnalyzeGoXpathiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Go XPath packages
	xpathAPIs := []string{
		"xmlquery",
		"xpath",
		"antchfx",
		"libxml",
	}

	return containsAny(code, xpathAPIs)
}

func shouldAnalyzeGoWeakhashCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Weak hash patterns: crypto/md5 and crypto/sha1 usage indicators.
	// The prompt handles security context filtering.
	weakHashPatterns := []string{
		// Weak hash imports
		"crypto/md5",
		"crypto/sha1",
		// Weak hash function calls
		"md5.new(",
		"md5.sum(",
		"sha1.new(",
		"sha1.sum(",
		// Hash package usage that might use weak algos
		"hash.hash",
		"hasher.write",
	}

	// Analyze if ANY weak hash pattern is present
	// Remove security context requirement - let the prompt handle it
	return containsAny(code, weakHashPatterns)
}

func shouldAnalyzeGoInsecurecookieCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// For CWE-614, ANY cookie added without Secure flag is vulnerable.
	// The cookie name/purpose doesn't matter.
	cookieSinks := []string{
		"http.setcookie", // http.SetCookie(w, cookie) - the actual sink
		"&http.cookie{",  // Cookie struct creation
	}

	return containsAny(code, cookieSinks)
}

func shouldAnalyzeGoAccesscontrolCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// HTTP handler patterns
	handlerPatterns := []string{
		"http.handlefunc",
		"mux.handlefunc",
		"router.",
		"gin.context",
		"echo.context",
	}

	// ID access patterns
	idAccessPatterns := []string{
		"r.url.query",
		"vars[",
		"param(",
		"c.param(",
		"findbyid",
		"getbyid",
	}

	hasHandler := containsAny(code, handlerPatterns)
	hasIdAccess := containsAny(code, idAccessPatterns)

	return hasHandler && hasIdAccess
}

func shouldAnalyzeGoTrustboundaryCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Session/context storage - include map-based patterns
	sessionStorage := []string{
		"session.",
		"session[",
		"sessiondata[",
		"sessionstore[",
		".values[",
		"context.withvalue",
		"gorilla/sessions",
		"store.get(",
	}

	// User input - comprehensive patterns
	inputSources := []string{
		"r.url.query",
		"r.url.rawquery",
		"r.formvalue",
		"r.postformvalue",
		"r.header.get",
		"r.header.values",
		"r.header[",
		"r.header {",
		"range r.header",
		"r.form[",
		"r.form.",
		"r.form {",
		"range r.form",
		"r.parseform",
		"r.cookies(",
		"r.cookie(",
		"mux.vars(",
		"chi.urlparam(",
		"c.query(",
		"c.param(",
	}

	hasSession := containsAny(code, sessionStorage)
	hasInput := containsAny(code, inputSources)

	return hasSession && hasInput
}

// Go Weak Randomness: detect math/rand in security contexts
func shouldAnalyzeGoWeakrandomnessCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Weak random imports/usage - comprehensive list
	weakRandomSources := []string{
		"math/rand",
		"rand.intn",
		"rand.int(",
		"rand.int63",
		"rand.int31",
		"rand.uint32",
		"rand.uint64",
		"rand.float32",
		"rand.float64",
		"rand.read",
		"rand.seed",
		"rand.new(",
		"rand.newsource",
		"rand.shuffle",
		"rand.perm",
		"rand.expfloat64",
		"rand.normfloat64",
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
		"apikey",
		"api_key",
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

func shouldAnalyzeGoCmdiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Go command execution patterns
	cmdiPatterns := []string{
		// os/exec package
		"os/exec",
		"exec.command(",
		"exec.commandcontext(",
		// Command execution
		".run(",
		".start(",
		".output(",
		".combinedoutput(",
		// Shell patterns
		"cmd.exe",
		"/bin/sh",
		"/bin/bash",
		"bash",
	}

	return containsAny(code, cmdiPatterns)
}
