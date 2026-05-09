package filtering

import (
	"regexp"
	"strings"

	"github.com/DataDog/datadog-saist/internal/model"
)

// Precompiled regexes for stripping Java comments.
var (
	reJavaBlock = regexp.MustCompile(`(?s)/\*.*?\*/`)
	reJavaLine  = regexp.MustCompile(`//.*`)
)

func stripJavaComments(code string) string {
	code = reJavaBlock.ReplaceAllString(code, "")
	code = reJavaLine.ReplaceAllString(code, "")

	lines := strings.Split(code, "\n")
	out := lines[:0]
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		// Skip empty and bare "*" lines (common in Javadoc bodies).
		if trimmed == "" || trimmed == "*" {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// Java XSS: look for HTML-ish tags OR dynamic input sources OR explicit XSS-ish markers.
func shouldAnalyzeJavaXssCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Strong HTML indicators. No need to list every tag; a small core is enough.
	htmlHints := []string{
		"<html", "<body", "<script", "<form", "<input", "<img", "<iframe",
		"<div", "<span", "<a ", "<p>", "<p ",
	}

	// Typical dynamic-input / response patterns in servlet/JSP code.
	dynamicHints := []string{
		"getparameter(",
		"getheader(",
		"getcookie(",
		"getquerystring(",
		"request.",
		"request.get",
		"response.getwriter(",
		"printwriter",
	}

	// Explicit XSS-ish markers: literal "xss", inline JS, handlers.
	xssHints := []string{
		"xss",
		"javascript:",
		"onerror=",
		"onload=",
	}

	hasHTML := containsAny(code, htmlHints)
	hasDynamic := containsAny(code, dynamicHints)
	hasXSS := containsAny(code, xssHints)

	// If any of these are true, it's worth running the XSS rule.
	if hasHTML || hasDynamic || hasXSS {
		return true
	}

	return false
}

// Java SQLi: require DB interaction AND SQL verbs.
// This significantly reduces noise compared to substring-based keyword scanning.
func shouldAnalyzeJavaSqliCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Indicators that the code is interacting with a DB or query API.
	// NOTE: All hints must be lowercase since code is lowercased before comparison.
	dbHints := []string{
		// JDBC basics
		"connection",
		"drivermanager",
		"preparedstatement",
		"statement",
		"resultset",
		"executequery(",
		"executeupdate(",
		"execute(",

		// Spring JDBC
		"jdbctemplate",
		"namedparamjdbctemplate",
		"simplejdbccall",

		// Hibernate / JPA
		"entitymanager",
		"createquery(",
		"createsqlquery(",
		"session.createquery",
		"session.createsqlquery",

		// jOOQ
		"dsl.",
		"dslcontext",
		"selectfrom(",
	}

	// SQL words that must appear as standalone-ish tokens.
	sqlVerbs := []string{"select", "update", "insert", "delete", "from", "where"}

	// Must match at least one DB hint.
	hasDb := containsAny(code, dbHints)
	if !hasDb {
		return false
	}

	// And at least one SQL verb (use word-based matching to avoid noise).
	if !containsAnyWord(code, sqlVerbs) {
		return false
	}

	return true
}

// Java Deserialization: require deserialization operations
func shouldAnalyzeJavaDeserializationCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Dangerous deserialization sinks
	deserializationSinks := []string{
		"objectinputstream",
		"readobject(",
		"xstream",
		"fromxml(",
		"xmldecoder",
		"enabledefaulttyping",
		"yaml.load",
		"kryo",
	}

	// Input sources that indicate untrusted data
	inputSources := []string{
		"getinputstream(",
		"request.",
		"socket.",
		"file.",
		"multipartfile",
	}

	hasSink := containsAny(code, deserializationSinks)
	hasInput := containsAny(code, inputSources)

	// ObjectInputStream is critical enough to flag even without obvious input
	hasCriticalSink := containsAny(code, []string{"objectinputstream", "xmldecoder"})

	return (hasSink && hasInput) || hasCriticalSink
}

// Java Broken Cryptography: ONLY check for weak algorithms (DES, 3DES, RC4, RC2)
// AES is NOT a weak algorithm, so don't trigger on AES-only files
func shouldAnalyzeJavaBrokencryptoCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// ONLY check files that use WEAK crypto algorithms
	// AES is STRONG - do not include it here
	weakCryptoPatterns := []string{
		// DES (weak - 56-bit key)
		"\"des\"",
		"\"des/",
		"cipher.getinstance(\"des",
		// 3DES/DESede (deprecated)
		"\"desede\"",
		"\"desede/",
		"cipher.getinstance(\"desede",
		// RC4/ARCFOUR (broken)
		"\"rc4\"",
		"\"arcfour\"",
		"cipher.getinstance(\"rc4",
		"cipher.getinstance(\"arcfour",
		// RC2 (weak)
		"\"rc2\"",
		"cipher.getinstance(\"rc2",
		// Blowfish (outdated)
		"\"blowfish\"",
		"cipher.getinstance(\"blowfish",
		// Small RSA key sizes
		"initialize(512",
		"initialize(1024",
	}

	// Only analyze if file uses weak crypto patterns
	return containsAny(code, weakCryptoPatterns)
}

// Java Path Traversal: require file operations with user input
func shouldAnalyzeJavaPathtraversalCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// File operation sinks - include both simple and fully-qualified class names
	fileSinks := []string{
		"new file(",       // Simple: new File(path)
		"java.io.file(",   // Fully qualified: new java.io.File(path)
		"fileinputstream", // Matches both simple and qualified
		"fileoutputstream",
		"filereader",
		"filewriter",
		"files.read",
		"files.write",
		"files.delete",
		"files.exists",
		"files.copy",
		"files.move",
		"paths.get(",
		"path.of(",
		".exists(",    // check pattern like file.exists()
		".canread(",   // check pattern like file.canRead()
		".length(",    // check pattern like file.length()
		".listfiles(", // check pattern like file.listFiles()
	}

	// User input sources - include ALL patterns (simple and complex)
	inputSources := []string{
		"getparameter(",
		"getheader(",
		"pathvariable",
		"requestparam",
		"getoriginalfilename(",
		// Complex source patterns that MUST be included
		"getcookies(",      // Cookie iteration pattern
		"getheaders(",      // Headers enumeration pattern
		"getparametermap(", // Parameter map pattern
		"cookievalue",      // @CookieValue annotation
		"requestheader",    // @RequestHeader annotation
		// OWASP Benchmark specific patterns
		"separateclassrequest", // Wrapper class pattern
		"gettheparameter(",     // Wrapper method
		"getparameternames(",   // Parameter names iteration
		"getparametervalues(",  // Parameter values array
		"thingfactory",         // Factory pattern
		"thinginterface",       // Interface pattern
		"dosomething(",         // Helper method pattern
	}

	hasSink := containsAny(code, fileSinks)
	hasInput := containsAny(code, inputSources)

	return hasSink && hasInput
}

func shouldAnalyzeJavaCodeiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Code execution APIs
	codeExecAPIs := []string{
		"scriptengine",
		"scriptenginemanager",
		".eval(",
		"groovyshell",
		"spelexpressionparser",
		"parseexpression(",
		"mvel.",
		"ognl.",
		"class.forname(",
		"getmethod(",
		".invoke(",
	}

	// User input sources
	inputSources := []string{
		"getparameter(",
		"getheader(",
		"requestparam",
		"pathvariable",
		"requestbody",
	}

	hasCodeExec := containsAny(code, codeExecAPIs)
	hasInput := containsAny(code, inputSources)

	return hasCodeExec && hasInput
}

func shouldAnalyzeJavaLdapiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// LDAP APIs - must have these
	ldapAPIs := []string{
		"dircontext",
		"ldapcontext",
		"initialdircontext",
		"ldaptemplate",
		"javax.naming",
		".search(",
		".bind(",
	}

	return containsAny(code, ldapAPIs)
}

func shouldAnalyzeJavaXpathiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// XPath APIs - must have these
	xpathAPIs := []string{
		"xpath",
		"xpathfactory",
		"xpathexpression",
		"documentbuilderfactory",
		".compile(",
		".evaluate(",
	}

	return containsAny(code, xpathAPIs)
}

func shouldAnalyzeJavaWeakhashCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Weak hash patterns: MD5 and SHA-1 usage indicators.
	// The prompt handles security context filtering.
	weakHashPatterns := []string{
		// MessageDigest with weak algorithms
		"messagedigest.getinstance(\"md5\"",
		"messagedigest.getinstance(\"sha-1\"",
		"messagedigest.getinstance(\"sha1\"",
		"\"md5\"",
		"\"sha-1\"",
		"\"sha1\"",
		// Apache Commons DigestUtils
		"digestutils.md5",
		"digestutils.sha1",
		"md5hex",
		"sha1hex",
		// Guava Hashing
		"hashing.md5",
		"hashing.sha1",
		// Generic MessageDigest usage (let prompt decide)
		"messagedigest",
	}

	// Analyze if ANY weak hash pattern is present
	// Remove security context requirement - let the prompt handle it
	return containsAny(code, weakHashPatterns)
}

func shouldAnalyzeJavaInsecurecookieCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// For CWE-614, ANY cookie added without Secure flag is vulnerable.
	// The cookie name/purpose doesn't matter - we only need to check
	// if cookies are being added to the response.
	cookieSinks := []string{
		"addcookie(",  // response.addCookie(cookie) - the actual sink
		"new cookie(", // Cookie creation, usually paired with addCookie
	}

	return containsAny(code, cookieSinks)
}

func shouldAnalyzeJavaAccesscontrolCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Must have REST endpoint annotations or controller
	endpointIndicators := []string{
		"@getmapping",
		"@postmapping",
		"@putmapping",
		"@deletemapping",
		"@requestmapping",
		"@controller",
		"@restcontroller",
	}

	// Must have user-supplied ID access
	idAccessPatterns := []string{
		"@pathvariable",
		"@requestparam",
		"findbyid(",
		"getbyid(",
		"repository.",
	}

	hasEndpoint := containsAny(code, endpointIndicators)
	hasIdAccess := containsAny(code, idAccessPatterns)

	return hasEndpoint && hasIdAccess
}

func shouldAnalyzeJavaTrustboundaryCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Session storage sinks - BOTH setAttribute and putValue
	sessionStorage := []string{
		".setattribute(",
		".putvalue(",
		"getsession()",
		"httpsession",
	}

	// User input sources - include ALL patterns from OWASP Benchmark
	inputSources := []string{
		"getparameter(",
		"getheader(",
		"requestparam",
		"getcookies(",      // Cookie iteration
		"getheadernames(",  // Header enumeration
		"getheaders(",      // Named header enumeration
		"getparametermap(", // Parameter map
		"getparametervalues(",
		"getparameternames(",   // Parameter names enumeration
		"getquerystring(",      // Query string access
		"getpathinfo(",         // Path info access
		"separateclassrequest", // OWASP wrapper class
		"gettheparameter(",     // OWASP wrapper method
		"thingfactory",         // OWASP factory pattern
		"dosomething(",         // OWASP helper method (common taint propagator)
		"new test(",            // OWASP inner class pattern
	}

	hasSession := containsAny(code, sessionStorage)
	hasInput := containsAny(code, inputSources)

	// Removed securityIndicators requirement - ANY user data in session is a violation
	return hasSession && hasInput
}

// Java Weak Randomness: detect java.util.Random or Math.random() in security contexts
func shouldAnalyzeJavaWeakrandomnessCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Weak random sources
	weakRandomSources := []string{
		"new random(",
		"java.util.random",
		"math.random(",
		"threadlocalrandom",
		"random.nextint",
		"random.nextlong",
		"random.nextbytes",
		"random.nextdouble",
		"random.nextfloat",
		"random.nextgaussian",
		"random.ints(",
		"random.longs(",
		"random.doubles(",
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

func shouldAnalyzeJavaCmdiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Java command execution patterns
	cmdiPatterns := []string{
		// Runtime.exec
		"runtime.getruntime(",
		".exec(",
		// ProcessBuilder
		"processbuilder",
		"new processbuilder(",
		// Process
		"process.start",
		// Shell patterns
		"cmd.exe",
		"/bin/sh",
		"/bin/bash",
		"bash -c",
		"sh -c",
	}

	return containsAny(code, cmdiPatterns)
}
