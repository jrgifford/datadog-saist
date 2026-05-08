# Ruby Language Support — Design

**Status:** Proposed
**Date:** 2026-05-08
**Scope:** Add full Ruby parity to datadog-saist — Ruby files analyzed by all 14 vulnerability rules with the same caliber of pre-filter, context extraction, and test/generated-file detection that Java/Python/Go currently have.

## Goal

Ruby files are first-class citizens in the SAIST pipeline. A user pointing the analyzer at a Rails or Sinatra repo gets the same depth of analysis they'd get on an equivalent Java or Python codebase.

## Approach

Mirror the existing per-language extension pattern. Every site that switches on `model.{Java,Go,Python,CSharp}` gets a `model.Ruby` arm. Test/generated-file detection, comment stripping, tree-sitter context, and pre-filters all extend the same shapes. As prerequisite cleanup, `internal/filtering/pre_processing.go` (currently 2,183 lines, ~56 functions) is split into per-language files so the Ruby additions land in a focused new file rather than bloating the existing one.

### Two-commit shape

1. **Refactor commit:** Pure file split of `pre_processing.go`. No behavior change, no new tests, no new symbols. Reviewable as diff-only file moves.
2. **Ruby-add commit:** Everything else — language enum, file routing, llmcontext, filters, test/generated detection, embedded prompt stubs, dependency manifest updates, tests.

This separation keeps the refactor reviewable on its own and the Ruby additions readable without hunting through unrelated cleanup.

## Out of scope

- **ERB/Haml/Slim template parsing.** Templates are not pure Ruby; tree-sitter-ruby will not parse them cleanly. Templates are where XSS commonly surfaces; deferring is a known coverage gap, but the parsing complexity warrants its own design.
- **Real prompt content for embedded agent rule files.** The existing `internal/agents/datadog-{lang}-{rule}.md` files are placeholder stubs (`"Put local version of the prompt here."`); Ruby ones match. Real prompts come from the Datadog API at runtime.
- **Filling the C# llmcontext gap.** C# is partially wired today (no `llmcontext_csharp.go`, no test heuristics) — pre-existing and not Ruby's concern.

## Touchpoints

### Language enum & file routing

`internal/model/language.go`
- Add `Ruby` to the `Language` enum.
- `String()` returns `"Ruby"`.
- `GetLanguage` recognizes `.rb`, `.rake`, `.gemspec`, `.ru`, `.podspec`, `.thor`.
- `GetAllLanguages` includes `Ruby`.

`internal/utils/cache.go`
- `InferLanguagesFromGlobs` adds Ruby cases for the six extensions above.

`internal/codesecurity/match.go`
- `languageKeyFromModel` adds `case model.Ruby: return "ruby"`.

### Tree-sitter context extraction

`internal/llmcontext/llmcontext.go`
- Register `model.Ruby` in `contextRetrievers`, wired to `RubyGetTags` and the `tree-sitter-ruby` binding.

`internal/llmcontext/llmcontext_ruby.go` (new)
- Mirrors `llmcontext_python.go`. Defines:
  - `RubyFunctionsToNotRegister`: `setup`, `teardown`, RSpec lifecycle hooks (`before`, `after`, `around`).
  - `RubyLibraryToFrameworks`: empty map (skeleton, like Python's).
  - `RubyGetTags(GetFunctionData) ([]model.Tag, error)`.

`internal/llmcontext/tree-sitter-tags/ruby.scm` (new)
- Tree-sitter query capturing class definitions, module definitions, method definitions, and call references with `@name` / `@definition.*` / `@reference.call` captures matching the existing `.scm` conventions.

### Pre-detection filters (refactor + Ruby add)

**Refactor commit:**

`internal/filtering/pre_processing.go` keeps only:
- The dispatcher: `ruleFilters` map, `ShouldAnalyze`, `StripCodeForDetection`, `getStrippedCode`.
- Shared utilities: `containsAny`, `containsAnyWord`, `reTokenSplit`.
- The comment-stripping switch: `codeUsedForDetection` (unchanged — still routes to the four existing per-language `strip*Comments` helpers, which now live in their own files).

Per-language files (new, from refactor):
- `internal/filtering/pre_processing_java.go` — all `shouldAnalyzeJava*` funcs, `stripJavaComments`, `reJavaBlock`/`reJavaLine`.
- `internal/filtering/pre_processing_go.go` — all `shouldAnalyzeGo*` funcs, `stripGoComments`, `reGoBlock`.
- `internal/filtering/pre_processing_python.go` — all `shouldAnalyzePython*` funcs, `stripPythonComments`, `rePyTriple`.
- `internal/filtering/pre_processing_csharp.go` — all `shouldAnalyzeCSharp*` funcs, `stripCSharpComments`.

**Ruby-add commit:**

`internal/filtering/pre_processing_ruby.go` (new)
- 14 `shouldAnalyzeRuby*Ctx` funcs (matrix below).
- `stripRubyComments`: removes `=begin`/`=end` block comments and `#` line comments. Does not heredoc-track — false negatives in stripping just mean keyword filtering keeps more candidate text, which is conservative.
- All 14 funcs registered in `pre_processing.go`'s `ruleFilters` map.

`internal/filtering/pre_processing.go`
- `codeUsedForDetection` adds `case model.Ruby: return stripRubyComments(inputCode)`.

### Test/generated file detection

`internal/analysis/filtering_utils.go`
- `DefaultIgnoredGlobs`: keep existing Ruby vendor globs (already present).
- `rubyTestPathPatterns` (new): `**/spec/**/*.rb`, `**/*_spec.rb`, `**/test/**/*.rb`, `**/*_test.rb`, `**/features/**/*.rb`, `**/spec_helper.rb`, `**/rails_helper.rb`, `**/test_helper.rb`, `**/factories/**`, `**/fixtures/**`.
- `hasTestLikePath`: add `case model.Ruby` matching `defaultTestPaths` plus `rubyTestPathPatterns`.
- `hasTestLikeImport`: add `case model.Ruby: return rubyHasTestLikeImport(code)`. Recognizes `require 'rspec'`, `require 'minitest'`, `require 'test/unit'`, `require 'cucumber'`, `RSpec.describe`, `Minitest::Test`.
- `IsGeneratedFileFromContent` and `IsGeneratedFileByContent`: add `case model.Ruby` checking for `"This file is auto-generated"`, `"ActiveRecord::Schema"` (Rails `db/schema.rb`), `ProtoBufHeader`, generic `"Generated by"` in the first 400 bytes.
- `isGeneratedFileSuffix`: add `_pb.rb` (protobuf-generated), `_services_pb.rb` (gRPC-generated).

### Embedded agent prompts

14 new files under `internal/agents/`:
- `datadog-ruby-cmdi.md`
- `datadog-ruby-sqli.md`
- `datadog-ruby-xss.md`
- `datadog-ruby-xpathi.md`
- `datadog-ruby-deserialization.md`
- `datadog-ruby-brokencrypto.md`
- `datadog-ruby-pathtraversal.md`
- `datadog-ruby-codei.md`
- `datadog-ruby-ldapi.md`
- `datadog-ruby-weakhash.md`
- `datadog-ruby-insecurecookie.md`
- `datadog-ruby-accesscontrol.md`
- `datadog-ruby-trustboundary.md`
- `datadog-ruby-weakrandomness.md`

Each contains the placeholder text matching existing files. The `embed.FS` in `embedded.go` already globs `*.md`, so no code change there.

### Dependency manifest

- `go.mod`: add `github.com/tree-sitter/tree-sitter-ruby` as a direct dependency. The library is already transitive in `go.sum` (`v0.21.1-0.20240818211811-7dbc1e2d0e2d`); promotion is the only change.
- `go.sum`: `go mod tidy` adjusts hash lines.
- `LICENSE-3rdparty.csv`: add tree-sitter-ruby license entry.

## Pre-filter heuristics — Ruby vulnerability matrix

Each filter follows the existing pattern: get stripped lowercased code, check sink and source patterns, return `bool`. All string patterns are lowercase (code is lowercased before comparison).

### SQLi (`shouldAnalyzeRubySqliCtx`)
- DB hints: `activerecord`, `.find_by_sql(`, `.exec_query(`, `.execute(`, `.where(`, `.connection.execute`, `sequel`, `mysql2`, `pg.connect`, `sqlite3`, `dataset.where`, `dm-core`, `mongoid`.
- SQL words (word-match): `select`, `update`, `insert`, `delete`, `from`, `where`.
- String construction: `"select `, `'select `, `#{`, `"insert `, `"update `, `"delete `.
- Match if: (DB hint AND SQL word) OR (SQL string with `#{` interpolation).

### Command Injection (`shouldAnalyzeRubyCmdiCtx`)
- Sinks: `` ` `` (backtick), `%x{`, `system(`, `exec(`, `popen(`, `popen3`, `popen2`, `process.spawn`, `kernel.spawn`, `io.popen`, `open3.`, `pty.spawn`.
- Shell hints: `/bin/sh`, `/bin/bash`, `cmd.exe`.
- Match if: any sink present.
- Note: backticks are Ruby's idiomatic shell-execution form (`` result = `ls` ``) and are a reliable sink after comment stripping. They are not heredoc delimiters (`<<`) or regex delimiters (`/.../` or `%r{}`) in Ruby. The remaining false-positive case is backticks inside double-quoted string literals (`"some `text`"`) — syntactically legal but extremely rare.

### XSS (`shouldAnalyzeRubyXssCtx`)
- HTML hints: `<html`, `<script`, `<form`, `<iframe`, `<div`, `<a `, `<p>`, `<span`, `<img` (same as Java/Python).
- Sinks: `.html_safe`, `raw(`, `<%==`, `concat(`, `render :inline`, `render inline:`, `render text:`, `response.body =`, `content_tag(`, `sanitize(`.
- Sources: `params[`, `params.require(`, `params.permit`, `request.params`, `request.cookies`, `cookies[`, `session[`, `request.headers[`, `flash[`.
- Match if: HTML hint OR (sink AND source).

### Deserialization (`shouldAnalyzeRubyDeserializationCtx`)
- Dangerous sinks: `marshal.load(`, `marshal.restore(`, `yaml.load(`, `yaml.unsafe_load`, `psych.load`, `oj.load(`, `messagepack.unpack`.
- Safe patterns: `yaml.safe_load`, `psych.safe_load`.
- Critical sink (flag without input source, like Java's `objectinputstream`): `marshal.load(`, `marshal.restore(`.
- Inputs: `params`, `request.body`, `file.read`, `socket`.
- Match if: (dangerous sink AND not safe variant AND input) OR critical sink.

### Broken Crypto (`shouldAnalyzeRubyBrokencryptoCtx`)
- Crypto library hints: `openssl::cipher`, `require 'openssl'`, `rbnacl`, `bcrypt`.
- Weak algorithm patterns: `openssl::cipher::des`, `cipher.new('des'`, `cipher.new("des"`, `'des-cbc'`, `'des-ecb'`, `'des-ede'`, `'rc4'`, `'rc2'`, `'bf-cbc'` (Blowfish), small RSA: `rsa.generate(512)`, `rsa.generate(1024)`.
- Match if: any weak pattern present.

### Path Traversal (`shouldAnalyzeRubyPathtraversalCtx`)
- Sinks: `file.open(`, `file.read(`, `file.write(`, `file.delete(`, `file.new(`, `io.read(`, `io.write(`, `kernel.open(`, `pathname.new(`, `dir.glob(`, `fileutils.`, `send_file `, `send_data `.
- Sources: `params[`, `params.require`, `request.params`, `request.body`, `request.headers[`, `cookies[`, `uploaded_file`.
- Match if: sink AND source.

### Code Injection (`shouldAnalyzeRubyCodeiCtx`)
- Sinks: `eval(`, `instance_eval(`, `class_eval(`, `module_eval(`, `binding.eval`, `send(`, `public_send(`, `__send__(`, `define_method`, `const_get(`, `constantize`, `safe_constantize`.
- Sources: `params[`, `request.params`, `request.body`, `cookies[`, `session[`.
- Match if: sink AND source.

### LDAP Injection (`shouldAnalyzeRubyLdapiCtx`)
- LDAP patterns: `net::ldap`, `require 'net/ldap'`, `require 'net-ldap'`, `ldap.bind`, `ldap.search`, `:filter =>`, `filter:`, `dc=`, `cn=`, `ou=`.
- Match if: any pattern present.

### XPath Injection (`shouldAnalyzeRubyXpathiCtx`)
- XPath patterns: `nokogiri`, `require 'nokogiri'`, `.xpath(`, `.at_xpath(`, `rexml`, `require 'rexml'`, `rexml/document`, `xpath::`.
- Match if: any pattern present.

### Weak Hash (`shouldAnalyzeRubyWeakhashCtx`)
- Weak hash patterns: `digest::md5`, `digest::sha1`, `digest/md5`, `digest/sha1`, `md5.new`, `md5.hexdigest`, `md5.digest`, `sha1.new`, `sha1.hexdigest`, `openssl::digest::md5`, `openssl::digest::sha1`, `openssl::digest.new('md5'`, `openssl::digest.new('sha1'`.
- Match if: any pattern present (mirrors existing langs — let prompt decide context).

### Insecure Cookie (`shouldAnalyzeRubyInsecurecookieCtx`)
- Cookie sinks: `cookies[`, `cookies.signed[`, `cookies.encrypted[`, `cookies.permanent[`, `response.set_cookie`, `set_cookie(`.
- Match if: any sink present.

### Access Control / IDOR (`shouldAnalyzeRubyAccesscontrolCtx`)
- Endpoint indicators: `applicationcontroller`, `actioncontroller`, `< actioncontroller`, `def index`, `def show`, `def create`, `def update`, `def destroy`, `before_action`, `before_filter`, `skip_before_action`, Sinatra: `get '/`, `post '/`, `put '/`, `delete '/`.
- ID access: `params[:id]`, `params['id']`, `.find(params`, `.find_by(`, `.find_by_id(`, `where(id:`, `where("id =`.
- Match if: endpoint AND id access.

### Trust Boundary (`shouldAnalyzeRubyTrustboundaryCtx`)
- Session storage: `session[`, `cookies[`, `flash[`.
- Sources: `params[`, `request.params`, `request.body`, `request.headers[`, `request.env[`.
- Match if: session storage AND source.

### Weak Randomness (`shouldAnalyzeRubyWeakrandomnessCtx`)

Unlike the other Ruby filters, weak-randomness detection uses compiled regexes instead of substring matching. The reason: Ruby has both `Random.rand` (weak) and `SecureRandom.rand` (strong). Once lowercased, both contain `random.rand` — substring matching cannot tell them apart, and a global "any `securerandom.` excludes the file" rule produces false negatives in mixed files (file uses `SecureRandom.uuid` for tokens but `Random.rand` for password reset codes — should still be flagged).

Word-boundary regexes give per-call precision: `\b` is a zero-width assertion at word/non-word boundary, so `\brandom\.` matches `Random.rand` (boundary between space and `r`) but not `SecureRandom.rand` (no boundary between `e` and `r`).

- Weak random regexes (compiled package-level vars):
  - `reRubyWeakRandomCall` = `\brandom\.\w+` — matches `Random.rand`, `Random.new`, `Random.bytes`, etc., but not `SecureRandom.X`.
  - `reRubyWeakRandTopLevel` = `\brand\(` — matches top-level `rand(...)`.
  - `reRubyWeakKernelRand` = `\bkernel\.rand\b` — matches `Kernel.rand`.
- Security context: `token`, `password`, `session`, `secret`, `key`, `otp`, `verification`, `csrf`, `nonce`, `apikey`, `api_key`, `cookie`, `rememberme`, `remember_me`, `auth`, `login`, `credential`.
- Match if: any weak-random regex matches AND security context (substring) is present.

## Testing & verification

Per `AGENTS.md`: `_test.go` suffix, no table tests, use `github.com/stretchr/testify/assert`.

### New test files

- `internal/model/language_test.go` (extend) — `GetLanguage` for each new ext, `String()` returns `"Ruby"`, `GetAllLanguages` includes `Ruby`.
- `internal/utils/cache_test.go` — `InferLanguagesFromGlobs` returns `[Ruby]` for ruby globs, multi-lang for mixed.
- `internal/codesecurity/match_test.go` (extend or create) — `languageKeyFromModel(model.Ruby) == "ruby"`.
- `internal/llmcontext/llmcontext_test.go` (extend) — parse a small Ruby fixture (class with method definitions and a call); assert tags include expected definition and reference names.
- `internal/filtering/pre_processing_ruby_test.go` (new) — for each of the 14 `shouldAnalyzeRuby*Ctx` funcs, one positive case (real-looking vulnerable snippet from a targeted framework) and one negative case (similar surface but no actual sink/source pairing). Named `TestShouldAnalyzeRubySqli_Positive`, `TestShouldAnalyzeRubySqli_Negative`, etc.
- `internal/analysis/filtering_utils_test.go` (extend) — Ruby cases for `IsTestFileByPath` (e.g., `spec/foo_spec.rb` → true, `lib/foo.rb` → false), `IsTestFileByContent` (`require 'rspec'` → true), `IsGeneratedFileByContent` (`ActiveRecord::Schema.define` header → true), `_pb.rb` suffix → true.

### Refactor-commit verification

- `go test ./...` passes identically before and after the file split.
- `go vet ./...` clean.
- `golangci-lint run` clean.
- No new tests in the refactor commit — its only contract is "same behavior, different file layout."

### Ruby-add commit verification

- `go test ./...` passes (new tests included).
- `go vet ./...` and `golangci-lint run` clean.
- `go mod tidy` produces a clean diff (only the tree-sitter-ruby promotion to direct dep).
- Manual smoke: run `./bin/datadog-saist --directory <fixture-with-ruby> --output /tmp/out.sarif --detection-model <model>` against a small Rails fixture; confirm Ruby files produce SARIF results.

## Risks & decisions

**`marshal.load` flagged as critical sink without input source.** Matches Java's `objectinputstream` precedent. `Marshal.load` on untrusted Ruby data is universally dangerous; the false-positive cost on internal-only deserialization is low compared to the value of catching every external-data instance.

**Weak-randomness uses regex, not substring matching.** Ruby's `Random.rand` (weak) and `SecureRandom.rand` (strong) collide under substring matching once lowercased. The weak-random filter uses compiled `\b`-anchored regexes so a file using both `SecureRandom.uuid` and `Random.rand` is correctly flagged. This is a deliberate departure from the substring pattern used by every other filter in the package.

**tree-sitter-ruby version pin.** Currently transitive at `v0.21.1-0.20240818211811-7dbc1e2d0e2d`. Direct-dep promotion uses the resolved version; no explicit upgrade.

**Heredoc-aware comment stripping out of scope.** `stripRubyComments` removes `=begin`/`=end` blocks and `#` line comments without tracking heredoc string boundaries. False negatives in stripping leave more candidate text, which is conservative for keyword filtering.

**Templates (ERB/Haml/Slim) deferred.** Known XSS coverage gap. tree-sitter-ruby cannot parse them; needs separate design.
