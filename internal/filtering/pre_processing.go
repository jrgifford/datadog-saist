package filtering

import (
	"regexp"
	"strings"

	"github.com/DataDog/datadog-saist/internal/log"
	"github.com/DataDog/datadog-saist/internal/model"
)

// Token splitter for word-ish matching.
var (
	reTokenSplit = regexp.MustCompile(`[^a-z0-9_]+`)
)

// codeUsedForDetection strips comments / docstrings etc. before keyword matching.
func codeUsedForDetection(inputCode string, language model.Language) string {
	switch language {
	case model.Java:
		return stripJavaComments(inputCode)
	case model.Go:
		return stripGoComments(inputCode)
	case model.Python:
		return stripPythonComments(inputCode)
	case model.CSharp:
		return stripCSharpComments(inputCode)
	case model.Ruby:
		return stripRubyComments(inputCode)
	default:
		return inputCode
	}
}

// StripCodeForDetection returns lowercased code with comments/docstrings stripped.
// Call this once per file and store in DetectionContext.StrippedCode to avoid
// redundant regex operations when checking multiple rules against the same file.
func StripCodeForDetection(code string, language model.Language) string {
	return codeUsedForDetection(strings.ToLower(code), language)
}

// getStrippedCode returns the stripped code from context, computing it if not cached.
func getStrippedCode(ctx *model.DetectionContext) string {
	if ctx.StrippedCode != "" {
		return ctx.StrippedCode
	}
	return codeUsedForDetection(strings.ToLower(ctx.Code), ctx.Language)
}

func containsAny(code string, keywords []string) bool {
	for _, kw := range keywords {
		if strings.Contains(code, kw) {
			return true
		}
	}
	return false
}

func containsAnyWord(code string, words []string) bool {
	tokens := reTokenSplit.Split(code, -1)
	seen := make(map[string]struct{}, len(tokens))
	for _, t := range tokens {
		if t == "" {
			continue
		}
		seen[t] = struct{}{}
	}
	for _, w := range words {
		if _, ok := seen[w]; ok {
			return true
		}
	}
	return false
}

type ruleFilterFunc func(ctx *model.DetectionContext) bool

var ruleFilters = map[string]ruleFilterFunc{
	// SQL Injection
	"datadog/python-sqli": shouldAnalyzePythonSqliCtx,
	"datadog/go-sqli":     shouldAnalyzeGoSqliCtx,
	"datadog/java-sqli":   shouldAnalyzeJavaSqliCtx,
	"datadog/csharp-sqli": shouldAnalyzeCSharpSqliCtx,
	"datadog/ruby-sqli":   shouldAnalyzeRubySqliCtx,

	// Command Injection
	"datadog/java-cmdi":   shouldAnalyzeJavaCmdiCtx,
	"datadog/go-cmdi":     shouldAnalyzeGoCmdiCtx,
	"datadog/python-cmdi": shouldAnalyzePythonCmdiCtx,
	"datadog/csharp-cmdi": shouldAnalyzeCSharpCmdiCtx,
	"datadog/ruby-cmdi":   shouldAnalyzeRubyCmdiCtx,

	// XSS
	"datadog/java-xss":   shouldAnalyzeJavaXssCtx,
	"datadog/go-xss":     shouldAnalyzeGoXssCtx,
	"datadog/python-xss": shouldAnalyzePythonXssCtx,
	"datadog/csharp-xss": shouldAnalyzeCSharpXssCtx,
	"datadog/ruby-xss":   shouldAnalyzeRubyXssCtx,

	// Deserialization
	"datadog/java-deserialization":   shouldAnalyzeJavaDeserializationCtx,
	"datadog/go-deserialization":     shouldAnalyzeGoDeserializationCtx,
	"datadog/python-deserialization": shouldAnalyzePythonDeserializationCtx,
	"datadog/csharp-deserialization": shouldAnalyzeCSharpDeserializationCtx,
	"datadog/ruby-deserialization":   shouldAnalyzeRubyDeserializationCtx,

	// Broken Cryptography
	"datadog/java-brokencrypto":   shouldAnalyzeJavaBrokencryptoCtx,
	"datadog/go-brokencrypto":     shouldAnalyzeGoBrokencryptoCtx,
	"datadog/python-brokencrypto": shouldAnalyzePythonBrokencryptoCtx,
	"datadog/csharp-brokencrypto": shouldAnalyzeCSharpBrokencryptoCtx,
	"datadog/ruby-brokencrypto":   shouldAnalyzeRubyBrokencryptoCtx,

	// Path Traversal
	"datadog/java-pathtraversal":   shouldAnalyzeJavaPathtraversalCtx,
	"datadog/go-pathtraversal":     shouldAnalyzeGoPathtraversalCtx,
	"datadog/python-pathtraversal": shouldAnalyzePythonPathtraversalCtx,
	"datadog/csharp-pathtraversal": shouldAnalyzeCSharpPathtraversalCtx,
	"datadog/ruby-pathtraversal":   shouldAnalyzeRubyPathtraversalCtx,

	// Code Injection
	"datadog/java-codei":   shouldAnalyzeJavaCodeiCtx,
	"datadog/go-codei":     shouldAnalyzeGoCodeiCtx,
	"datadog/python-codei": shouldAnalyzePythonCodeiCtx,
	"datadog/csharp-codei": shouldAnalyzeCSharpCodeiCtx,
	"datadog/ruby-codei":   shouldAnalyzeRubyCodeiCtx,

	// LDAP Injection
	"datadog/java-ldapi":   shouldAnalyzeJavaLdapiCtx,
	"datadog/go-ldapi":     shouldAnalyzeGoLdapiCtx,
	"datadog/python-ldapi": shouldAnalyzePythonLdapiCtx,
	"datadog/csharp-ldapi": shouldAnalyzeCSharpLdapiCtx,
	"datadog/ruby-ldapi":   shouldAnalyzeRubyLdapiCtx,

	// XPath Injection
	"datadog/java-xpathi":   shouldAnalyzeJavaXpathiCtx,
	"datadog/go-xpathi":     shouldAnalyzeGoXpathiCtx,
	"datadog/python-xpathi": shouldAnalyzePythonXpathiCtx,
	"datadog/csharp-xpathi": shouldAnalyzeCSharpXpathiCtx,
	"datadog/ruby-xpathi":   shouldAnalyzeRubyXpathiCtx,

	// Weak Hash
	"datadog/java-weakhash":   shouldAnalyzeJavaWeakhashCtx,
	"datadog/go-weakhash":     shouldAnalyzeGoWeakhashCtx,
	"datadog/python-weakhash": shouldAnalyzePythonWeakhashCtx,
	"datadog/csharp-weakhash": shouldAnalyzeCSharpWeakhashCtx,
	"datadog/ruby-weakhash":   shouldAnalyzeRubyWeakhashCtx,

	// Insecure Cookie
	"datadog/java-insecurecookie":   shouldAnalyzeJavaInsecurecookieCtx,
	"datadog/go-insecurecookie":     shouldAnalyzeGoInsecurecookieCtx,
	"datadog/python-insecurecookie": shouldAnalyzePythonInsecurecookieCtx,
	"datadog/csharp-insecurecookie": shouldAnalyzeCSharpInsecurecookieCtx,
	"datadog/ruby-insecurecookie":   shouldAnalyzeRubyInsecurecookieCtx,

	// Access Control
	"datadog/java-accesscontrol":   shouldAnalyzeJavaAccesscontrolCtx,
	"datadog/go-accesscontrol":     shouldAnalyzeGoAccesscontrolCtx,
	"datadog/python-accesscontrol": shouldAnalyzePythonAccesscontrolCtx,
	"datadog/csharp-accesscontrol": shouldAnalyzeCSharpAccesscontrolCtx,
	"datadog/ruby-accesscontrol":   shouldAnalyzeRubyAccesscontrolCtx,

	// Trust Boundary
	"datadog/java-trustboundary":   shouldAnalyzeJavaTrustboundaryCtx,
	"datadog/go-trustboundary":     shouldAnalyzeGoTrustboundaryCtx,
	"datadog/python-trustboundary": shouldAnalyzePythonTrustboundaryCtx,
	"datadog/csharp-trustboundary": shouldAnalyzeCSharpTrustboundaryCtx,
	"datadog/ruby-trustboundary":   shouldAnalyzeRubyTrustboundaryCtx,

	// Weak Randomness
	"datadog/java-weakrandomness":   shouldAnalyzeJavaWeakrandomnessCtx,
	"datadog/go-weakrandomness":     shouldAnalyzeGoWeakrandomnessCtx,
	"datadog/python-weakrandomness": shouldAnalyzePythonWeakrandomnessCtx,
	"datadog/csharp-weakrandomness": shouldAnalyzeCSharpWeakrandomnessCtx,
	"datadog/ruby-weakrandomness":   shouldAnalyzeRubyWeakrandomnessCtx,
}

// ShouldAnalyze does a very early, cheap filter to decide if a file is worth
// running a given rule on. Return true => run the rule. Return false => skip.
func ShouldAnalyze(detectionContext *model.DetectionContext, logger log.DDSourceLogger) bool {
	if detectionContext.Code == "" {
		return false
	}

	// If we have a specialized filter for this rule, use it.
	if f, ok := ruleFilters[detectionContext.Rule.ID]; ok {
		res := f(detectionContext)
		return res
	}

	// Fallback: keyword-based OR logic using keywordsPerRuleId.
	keywords := detectionContext.Rule.FileSearchKeywords
	if len(keywords) == 0 {
		// No filter configured: analyze everything for this rule.
		return true
	}

	// Use cached stripped code if available, otherwise compute it
	codeForDetection := getStrippedCode(detectionContext)

	for _, keyword := range keywords {
		// Assumes keywords are already lowercase.
		if strings.Contains(codeForDetection, strings.ToLower(keyword)) {
			return true
		}
	}

	return false
}
