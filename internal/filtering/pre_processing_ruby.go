package filtering

import (
	"regexp"
	"strings"

	"github.com/DataDog/datadog-saist/internal/model"
)

var reRubyBlock = regexp.MustCompile(`(?ms)^=begin.*?^=end`)

var (
	reRubyWeakRandomCall   = regexp.MustCompile(`\brandom\.\w+`)
	reRubyWeakRandTopLevel = regexp.MustCompile(`\brand\(`)
	reRubyWeakKernelRand   = regexp.MustCompile(`\bkernel\.rand\b`)
	reRubySecureRandomCall = regexp.MustCompile(`\bsecurerandom\.\w+`)
)

func stripRubyComments(code string) string {
	code = reRubyBlock.ReplaceAllString(code, "")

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

// Ruby SQLi: require DB interaction AND SQL verbs, OR direct SQL strings with #{ } interpolation.
func shouldAnalyzeRubySqliCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	dbHints := []string{
		"activerecord",
		".find_by_sql(",
		".exec_query(",
		".execute(",
		".where(",
		".connection.execute",
		"sequel",
		"mysql2",
		"pg.connect",
		"sqlite3",
		"dataset.where",
		"dm-core",
		"mongoid",
	}

	sqlWords := []string{"select", "update", "insert", "delete", "from", "where"}

	sqlStringPatterns := []string{
		`"select `,
		`'select `,
		`"insert `,
		`'insert `,
		`"update `,
		`'update `,
		`"delete `,
		`'delete `,
	}

	hasDb := containsAny(code, dbHints)
	hasSqlWord := containsAnyWord(code, sqlWords)
	hasSqlString := containsAny(code, sqlStringPatterns)
	hasInterp := strings.Contains(code, "#{")

	if hasDb && hasSqlWord {
		return true
	}
	if hasSqlString && hasInterp {
		return true
	}
	return false
}

// Ruby Command Injection: any of Ruby's shell-execution sinks present.
func shouldAnalyzeRubyCmdiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	cmdiPatterns := []string{
		"`",
		"%x{",
		"system(",
		"exec(",
		"popen(",
		"popen3",
		"popen2",
		"process.spawn",
		"kernel.spawn",
		"io.popen",
		"open3.",
		"pty.spawn",
		"/bin/sh",
		"/bin/bash",
		"cmd.exe",
	}

	return containsAny(code, cmdiPatterns)
}

// Ruby XSS: HTML content alone, OR (rendering sink AND request source).
func shouldAnalyzeRubyXssCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	htmlHints := []string{
		"<html", "<body", "<script", "<form", "<input", "<img", "<iframe",
		"<div", "<span", "<a ", "<p>", "<p ",
	}

	sinks := []string{
		".html_safe",
		"raw(",
		"<%==",
		"concat(",
		"render :inline",
		"render inline:",
		"render text:",
		"response.body =",
		"content_tag(",
		"sanitize(",
	}

	sources := []string{
		"params[",
		"params.require(",
		"params.permit",
		"request.params",
		"request.cookies",
		"cookies[",
		"session[",
		"request.headers[",
		"flash[",
	}

	hasHTML := containsAny(code, htmlHints)
	hasSink := containsAny(code, sinks)
	hasSource := containsAny(code, sources)

	return hasHTML || (hasSink && hasSource)
}

// Ruby Deserialization: critical sinks alone (Marshal.load), OR (dangerous sink AND input).
// yaml.safe_load and psych.safe_load don't match the dangerousSinks substrings
// (yaml.load(, psych.load), so files using only safe variants correctly return
// false without an early-return short-circuit. The previous early-return caused a
// false negative when both safe and unsafe variants appeared in the same file.
func shouldAnalyzeRubyDeserializationCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	criticalSinks := []string{
		"marshal.load(",
		"marshal.restore(",
	}

	dangerousSinks := []string{
		"yaml.load(",
		"yaml.unsafe_load",
		"psych.load",
		"oj.load(",
		"messagepack.unpack",
	}

	inputs := []string{
		"params",
		"request.body",
		"file.read",
		"socket",
	}

	if containsAny(code, criticalSinks) {
		return true
	}
	return containsAny(code, dangerousSinks) && containsAny(code, inputs)
}

// Ruby Broken Crypto: only flag files that use weak algorithms (DES, 3DES, RC4, RC2, Blowfish, small RSA).
func shouldAnalyzeRubyBrokencryptoCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	weakPatterns := []string{
		"openssl::cipher::des",
		"cipher.new('des'",
		"cipher.new(\"des\"",
		"'des-cbc'",
		"'des-ecb'",
		"'des-ede'",
		"\"des-cbc\"",
		"\"des-ecb\"",
		"\"des-ede\"",
		"'rc4'",
		"\"rc4\"",
		"'rc2'",
		"\"rc2\"",
		"'bf-cbc'",
		"\"bf-cbc\"",
		"rsa.generate(512)",
		"rsa.generate(1024)",
	}

	return containsAny(code, weakPatterns)
}

// Ruby Path Traversal: file operation sink AND user input source.
func shouldAnalyzeRubyPathtraversalCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	sinks := []string{
		"file.open(",
		"file.read(",
		"file.write(",
		"file.delete(",
		"file.new(",
		"io.read(",
		"io.write(",
		"kernel.open(",
		"pathname.new(",
		"dir.glob(",
		"fileutils.",
		"send_file ",
		"send_data ",
	}

	sources := []string{
		"params[",
		"params.require",
		"request.params",
		"request.body",
		"request.headers[",
		"cookies[",
		"uploaded_file",
	}

	return containsAny(code, sinks) && containsAny(code, sources)
}

// Ruby Code Injection: dynamic evaluation sink AND user input source.
func shouldAnalyzeRubyCodeiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	sinks := []string{
		"eval(",
		"instance_eval(",
		"class_eval(",
		"module_eval(",
		"binding.eval",
		"send(",
		"public_send(",
		"__send__(",
		"define_method",
		"const_get(",
		"constantize",
		"safe_constantize",
	}

	sources := []string{
		"params[",
		"request.params",
		"request.body",
		"cookies[",
		"session[",
	}

	return containsAny(code, sinks) && containsAny(code, sources)
}

// Ruby LDAP Injection: any LDAP API or DN component present.
func shouldAnalyzeRubyLdapiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	patterns := []string{
		"net::ldap",
		"require 'net/ldap'",
		"require \"net/ldap\"",
		"require 'net-ldap'",
		"require \"net-ldap\"",
		"ldap.bind",
		"ldap.search",
		":filter =>",
		"filter:",
		"dc=",
		"cn=",
		"ou=",
	}

	return containsAny(code, patterns)
}

// Ruby XPath Injection: any XPath API present.
func shouldAnalyzeRubyXpathiCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	patterns := []string{
		"nokogiri",
		"require 'nokogiri'",
		"require \"nokogiri\"",
		".xpath(",
		".at_xpath(",
		"rexml",
		"require 'rexml'",
		"require \"rexml\"",
		"rexml/document",
		"xpath::",
	}

	return containsAny(code, patterns)
}

// Ruby Weak Hash: MD5 or SHA-1 usage (prompt decides security context).
func shouldAnalyzeRubyWeakhashCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	patterns := []string{
		"digest::md5",
		"digest::sha1",
		"digest/md5",
		"digest/sha1",
		"md5.new",
		"md5.hexdigest",
		"md5.digest",
		"sha1.new",
		"sha1.hexdigest",
		"openssl::digest::md5",
		"openssl::digest::sha1",
		"openssl::digest.new('md5'",
		"openssl::digest.new(\"md5\"",
		"openssl::digest.new('sha1'",
		"openssl::digest.new(\"sha1\"",
	}

	return containsAny(code, patterns)
}

// Ruby Insecure Cookie: any cookie sink (CWE-614 — prompt checks Secure flag).
func shouldAnalyzeRubyInsecurecookieCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	sinks := []string{
		"cookies[",
		"cookies.signed[",
		"cookies.encrypted[",
		"cookies.permanent[",
		"response.set_cookie",
		"set_cookie(",
	}

	return containsAny(code, sinks)
}

// Ruby Access Control / IDOR: HTTP endpoint AND user-supplied ID lookup.
func shouldAnalyzeRubyAccesscontrolCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	endpoints := []string{
		"applicationcontroller",
		"actioncontroller",
		"< actioncontroller",
		"def index",
		"def show",
		"def create",
		"def update",
		"def destroy",
		"before_action",
		"before_filter",
		"skip_before_action",
		"get '/",
		"post '/",
		"put '/",
		"delete '/",
		"get \"/",
		"post \"/",
		"put \"/",
		"delete \"/",
	}

	idAccess := []string{
		"params[:id]",
		"params['id']",
		"params[\"id\"]",
		".find(params",
		".find_by(",
		".find_by_id(",
		"where(id:",
		"where(\"id =",
	}

	return containsAny(code, endpoints) && containsAny(code, idAccess)
}

// Ruby Trust Boundary: session/cookie/flash storage AND user input source.
func shouldAnalyzeRubyTrustboundaryCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	sessionStorage := []string{
		"session[",
		"cookies[",
		"flash[",
	}

	sources := []string{
		"params[",
		"request.params",
		"request.body",
		"request.headers[",
		"request.env[",
	}

	return containsAny(code, sessionStorage) && containsAny(code, sources)
}

// Ruby Weak Randomness: Random.X / Kernel.rand / top-level rand() in security contexts.
// Uses regex word boundaries to distinguish Random.rand from SecureRandom.rand.
func shouldAnalyzeRubyWeakrandomnessCtx(ctx *model.DetectionContext) bool {
	code := getStrippedCode(ctx)

	// Strip SecureRandom.X calls so they don't false-trigger \brand( and
	// (for clarity) so the regex set has a single source of truth.
	scrubbed := reRubySecureRandomCall.ReplaceAllString(code, "")

	hasWeakRandom := reRubyWeakRandomCall.MatchString(scrubbed) ||
		reRubyWeakRandTopLevel.MatchString(scrubbed) ||
		reRubyWeakKernelRand.MatchString(scrubbed)

	if !hasWeakRandom {
		return false
	}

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

	return containsAny(code, securityContext)
}
