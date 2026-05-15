package filtering

import (
	"strings"

	"github.com/DataDog/datadog-saist/internal/model"
)

// stripCSharpComments reuses reJavaBlock and reJavaLine from
// pre_processing_java.go since C# shares Java's /* */ and // comment syntax.
// Renaming or removing those regexes requires updating this function too.
func stripCSharpComments(code string) string {
	// C# uses same comment syntax as Java: /* ... */ and //
	code = reJavaBlock.ReplaceAllString(code, "")
	code = reJavaLine.ReplaceAllString(code, "")

	lines := strings.Split(code, "\n")
	out := lines[:0]
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		// Skip empty and XML doc comment lines (/// or bare *)
		if trimmed == "" || trimmed == "*" || strings.HasPrefix(trimmed, "///") {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// ============================================================
// C# Rules
// ============================================================

// C# SQLi: require DB interaction AND SQL verbs
func shouldAnalyzeCSharpSqliCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Database interaction indicators
	dbHints := []string{
		"sqlconnection",
		"sqlcommand",
		"sqldataadapter",
		"sqldatareader",
		"executenonquery(",
		"executereader(",
		"executescalar(",
		"dbcontext",
		"entity framework",
		"linq to sql",
		"dapper",
		"npgsqlconnection",
		"mysqlconnection",
		"oledbconnection",
	}

	// SQL verbs
	sqlVerbs := []string{"select", "update", "insert", "delete", "from", "where"}

	hasDb := containsAny(code, dbHints)
	if !hasDb {
		return false
	}

	return containsAnyWord(code, sqlVerbs)
}

// C# XSS: look for HTML content, response writing, or user input handling
func shouldAnalyzeCSharpXssCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// HTML indicators
	htmlHints := []string{
		"<html", "<body", "<script", "<form", "<input", "<img", "<iframe",
		"<div", "<span", "<a ", "<p>",
	}

	// Response writing sinks
	responseSinks := []string{
		"response.write",
		"response.writeasync",
		"writeasync(",
		"htmlhelper",
		"@html.raw",
		"html.raw(",
		"content(",
		"contentresult",
		"viewbag",
		"viewdata",
		"string.format(",
		"return content(",
	}

	// User input sources
	inputSources := []string{
		"request.querystring",
		"request.query",
		"request.query.keys",
		"request.form",
		"request.headers",
		"request.cookies",
		"request[",
		"httpcontext",
		"frombody",
		"fromquery",
		"fromroute",
		"fromform",
		"iheaderdictionary",
	}

	hasHTML := containsAny(code, htmlHints)
	hasSink := containsAny(code, responseSinks)
	hasInput := containsAny(code, inputSources)

	return hasHTML || (hasSink && hasInput)
}

// C# Deserialization: require deserialization operations
func shouldAnalyzeCSharpDeserializationCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Dangerous deserialization sinks
	deserializationSinks := []string{
		"binaryformatter",
		"objectstateformatter",
		"soapformatter",
		"netdatacontractserializer",
		"losformatter",
		"jsonconvert.deserializeobject",
		"javascriptserializer",
		"xmlserializer",
		"datacontractserializer",
		"typenamehanding",
	}

	// Input sources
	inputSources := []string{
		"stream",
		"request.",
		"file.",
		"httpcontext",
	}

	hasSink := containsAny(code, deserializationSinks)
	hasInput := containsAny(code, inputSources)

	// BinaryFormatter is critical enough to flag even without obvious input
	hasCriticalSink := containsAny(code, []string{"binaryformatter", "objectstateformatter"})

	return (hasSink && hasInput) || hasCriticalSink
}

// C# Broken Cryptography: ONLY check for weak algorithms (DES, 3DES, RC2)
// AES is NOT a weak algorithm, so don't trigger on AES-only files
func shouldAnalyzeCSharpBrokencryptoCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// ONLY check files that use WEAK crypto algorithms
	// AES is STRONG - do not include it here
	weakCryptoPatterns := []string{
		// DES (weak - 56-bit key)
		"des.create",
		"descryptoserviceprovider",
		"new des(",
		// 3DES/TripleDES (deprecated)
		"tripledes.create",
		"tripledescryptoserviceprovider",
		"new tripledes(",
		// RC2 (weak)
		"rc2.create",
		"rc2cryptoserviceprovider",
		"new rc2(",
		// Small RSA key sizes
		"rsa.create(512",
		"rsa.create(1024",
		"keysize = 512",
		"keysize = 1024",
	}

	// Only analyze if file uses weak crypto patterns
	return containsAny(code, weakCryptoPatterns)
}

// C# Path Traversal: require file operations with user input
func shouldAnalyzeCSharpPathtraversalCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// File operation keywords - file matches if ANY keyword is present
	keywords := []string{
		"file.open",
		"file.read",
		"file.write",
		"file.delete",
		"filestream",
		"streamreader",
		"streamwriter",
		"path.combine",
		"path.getfullpath",
		// Additional patterns for coverage
		"fileinfo",
		"directoryinfo",
		"physicalfile",
		"directory.",
	}

	return containsAny(code, keywords)
}

// C# Code Injection: require code execution APIs with user input
func shouldAnalyzeCSharpCodeiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Code execution APIs
	codeExecAPIs := []string{
		"csharpcodeprovider",
		"compileassemblyfromsource",
		"assembly.load",
		"activator.createinstance",
		"type.invokemember",
		"methodinfo.invoke",
		"expression.compile",
		"roslyn",
	}

	// User input sources
	inputSources := []string{
		"request.",
		"frombody",
		"fromquery",
		"httpcontext",
	}

	hasCodeExec := containsAny(code, codeExecAPIs)
	hasInput := containsAny(code, inputSources)

	return hasCodeExec && hasInput
}

// shouldAnalyzeCSharpLdapiCtx checks for C# LDAP injection patterns.
func shouldAnalyzeCSharpLdapiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// C# LDAP patterns: DirectoryServices, connection, and DN components
	ldapPatterns := []string{
		// DirectoryServices namespace
		"directoryentry",
		"directorysearcher",
		"system.directoryservices",
		// LDAP connection
		"ldapconnection",
		"novell.directory.ldap",
		// Search operations
		".findall(",
		".findone(",
		"searchrequest",
		"sendrequest(",
		// Filter property
		".filter",
		"searcher.filter",
		// DN patterns
		"ldap://",
		"dc=",
		"cn=",
		"ou=",
	}

	return containsAny(code, ldapPatterns)
}

func shouldAnalyzeCSharpCmdiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// C# command execution patterns: Process class and shell execution
	cmdiPatterns := []string{
		// Process class
		"process.start(",
		"new process(",
		"processstartinfo",
		"new processstartinfo(",
		// StartInfo properties
		".startinfo",
		".filename",
		".arguments",
		// Shell patterns
		"cmd.exe",
		"cmd /c",
		"powershell",
		"bash",
		// System.Diagnostics namespace
		"system.diagnostics.process",
	}

	return containsAny(code, cmdiPatterns)
}

// C# XPath Injection: require XPath APIs
func shouldAnalyzeCSharpXpathiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// XPath APIs
	xpathAPIs := []string{
		"xpathnavigator",
		"xpathdocument",
		"selectsinglenode",
		"selectnodes",
		"xpathexpression",
		"xpath",
		"xmldocument",
	}

	return containsAny(code, xpathAPIs)
}

// shouldAnalyzeCSharpWeakhashCtx checks for C# weak hash algorithm usage.
func shouldAnalyzeCSharpWeakhashCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Weak hash patterns: MD5 and SHA1 usage indicators.
	// The prompt handles security context filtering.
	weakHashPatterns := []string{
		// MD5 variants
		"md5.create",
		"md5cryptoserviceprovider",
		"new md5cryptoserviceprovider",
		"md5managed",
		"md5cng",
		// SHA1 variants
		"sha1.create",
		"sha1cryptoserviceprovider",
		"new sha1cryptoserviceprovider",
		"sha1managed",
		"sha1cng",
		// HMAC weak variants
		"hmacmd5",
		"hmacsha1",
		// HashAlgorithm.Create with weak algos
		"hashalgorithm.create(\"md5\"",
		"hashalgorithm.create(\"sha1\"",
		// Generic hash usage (let prompt decide)
		"computehash(",
	}

	// Analyze if ANY weak hash pattern is present
	// Remove security context requirement - let the prompt handle it
	return containsAny(code, weakHashPatterns)
}

// C# Insecure Cookie: require cookie operations
func shouldAnalyzeCSharpInsecurecookieCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Cookie sinks
	cookieSinks := []string{
		"response.cookies.append",
		"response.cookies.add",
		"new cookie(",
		"cookieoptions",
		"httpcontext.response.cookies",
	}

	return containsAny(code, cookieSinks)
}

// C# Access Control (IDOR): require endpoint with ID access
func shouldAnalyzeCSharpAccesscontrolCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Endpoint indicators
	endpointIndicators := []string{
		"[httpget]",
		"[httppost]",
		"[httpput]",
		"[httpdelete]",
		"[route(",
		"[apicontroller]",
		"controllerbase",
		"controller",
	}

	// ID access patterns
	idAccessPatterns := []string{
		"fromroute",
		"fromquery",
		"findbyid",
		"getbyid",
		"find(",
		"firstordefault(",
		"singleordefault(",
	}

	hasEndpoint := containsAny(code, endpointIndicators)
	hasIdAccess := containsAny(code, idAccessPatterns)

	return hasEndpoint && hasIdAccess
}

// C# Trust Boundary: file matches if ANY keyword is present
func shouldAnalyzeCSharpTrustboundaryCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Session and trust boundary keywords - file matches if ANY keyword is present
	keywords := []string{
		"session",
		"httpcontext.session",
		"ihttpsessionfeature",
		"tempdata",
		"request.form",
		"request.query",
		"claimsprincipal",
		"httpcontext.user",
		// Additional patterns for coverage
		"setstring",
		"setint32",
		"viewdata",
		"viewbag",
	}

	return containsAny(code, keywords)
}

// C# Weak Randomness: detect System.Random in security contexts
func shouldAnalyzeCSharpWeakrandomnessCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Weak random sources
	weakRandomSources := []string{
		"new random(",
		"random.next",
		"random.nextdouble",
		"random.nextbytes",
		"random.nextsingle",
		"random.nextint64",
		"system.random",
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
