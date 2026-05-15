package filtering

import (
	"testing"

	"github.com/DataDog/datadog-saist/internal/model"
	"github.com/DataDog/datadog-saist/internal/model/api"
	"github.com/stretchr/testify/assert"
)

func rubyCtx(code string, ruleID string) *model.DetectionContext {
	return &model.DetectionContext{
		Code:     code,
		Language: model.Ruby,
		Rule:     api.AiPrompt{ID: ruleID},
	}
}

func TestShouldAnalyzeRubySqli_Positive_ActiveRecord(t *testing.T) {
	code := `class UserRepo
  def find(id)
    User.where("id = #{id}").first
  end
end`
	assert.True(t, shouldAnalyzeRubySqliCtx(rubyCtx(code, "datadog/ruby-sqli")))
}

func TestShouldAnalyzeRubySqli_Positive_RawSelect(t *testing.T) {
	code := `sql = "SELECT * FROM users WHERE name = '#{name}'"
ActiveRecord::Base.connection.execute(sql)`
	assert.True(t, shouldAnalyzeRubySqliCtx(rubyCtx(code, "datadog/ruby-sqli")))
}

func TestShouldAnalyzeRubySqli_Negative_NoSql(t *testing.T) {
	code := `class User
  def initialize(name)
    @name = name
  end
end`
	assert.False(t, shouldAnalyzeRubySqliCtx(rubyCtx(code, "datadog/ruby-sqli")))
}

func TestShouldAnalyzeRubyCmdi_Positive_Backtick(t *testing.T) {
	code := "result = `ls #{params[:dir]}`"
	assert.True(t, shouldAnalyzeRubyCmdiCtx(rubyCtx(code, "datadog/ruby-cmdi")))
}

func TestShouldAnalyzeRubyCmdi_Positive_System(t *testing.T) {
	code := `system("rm -rf #{path}")`
	assert.True(t, shouldAnalyzeRubyCmdiCtx(rubyCtx(code, "datadog/ruby-cmdi")))
}

func TestShouldAnalyzeRubyCmdi_Positive_PercentX(t *testing.T) {
	code := `out = %x{cat #{file}}`
	assert.True(t, shouldAnalyzeRubyCmdiCtx(rubyCtx(code, "datadog/ruby-cmdi")))
}

func TestShouldAnalyzeRubyCmdi_Negative_NoExec(t *testing.T) {
	code := `class Greeter
  def hello
    puts "hi"
  end
end`
	assert.False(t, shouldAnalyzeRubyCmdiCtx(rubyCtx(code, "datadog/ruby-cmdi")))
}

func TestShouldAnalyzeRubyXss_Positive_HtmlSafe(t *testing.T) {
	code := `def show
  @html = params[:bio].html_safe
end`
	assert.True(t, shouldAnalyzeRubyXssCtx(rubyCtx(code, "datadog/ruby-xss")))
}

func TestShouldAnalyzeRubyXss_Positive_RawWithParams(t *testing.T) {
	code := `<%= raw(params[:msg]) %>`
	assert.True(t, shouldAnalyzeRubyXssCtx(rubyCtx(code, "datadog/ruby-xss")))
}

func TestShouldAnalyzeRubyXss_Positive_HtmlContent(t *testing.T) {
	code := `<div><script>alert(1)</script></div>`
	assert.True(t, shouldAnalyzeRubyXssCtx(rubyCtx(code, "datadog/ruby-xss")))
}

func TestShouldAnalyzeRubyXss_Negative_PlainModel(t *testing.T) {
	code := `class User
  attr_accessor :name
end`
	assert.False(t, shouldAnalyzeRubyXssCtx(rubyCtx(code, "datadog/ruby-xss")))
}

func TestShouldAnalyzeRubyDeserialization_Positive_Marshal(t *testing.T) {
	code := `obj = Marshal.load(some_data)`
	assert.True(t, shouldAnalyzeRubyDeserializationCtx(rubyCtx(code, "datadog/ruby-deserialization")))
}

func TestShouldAnalyzeRubyDeserialization_Positive_YamlLoadWithRequest(t *testing.T) {
	code := `obj = YAML.load(request.body.read)`
	assert.True(t, shouldAnalyzeRubyDeserializationCtx(rubyCtx(code, "datadog/ruby-deserialization")))
}

func TestShouldAnalyzeRubyDeserialization_Negative_YamlSafeLoad(t *testing.T) {
	code := `obj = YAML.safe_load(request.body.read)`
	assert.False(t, shouldAnalyzeRubyDeserializationCtx(rubyCtx(code, "datadog/ruby-deserialization")))
}

func TestShouldAnalyzeRubyDeserialization_Negative_NoSink(t *testing.T) {
	code := `class User
end`
	assert.False(t, shouldAnalyzeRubyDeserializationCtx(rubyCtx(code, "datadog/ruby-deserialization")))
}

func TestShouldAnalyzeRubyDeserialization_Positive_MixedSafeAndUnsafe(t *testing.T) {
	// File contains both YAML.safe_load (safe) and YAML.load(params[:x]) (unsafe).
	// Filter must still flag because the unsafe call exists.
	code := `def parse_trusted(s)
  YAML.safe_load(s)
end

def parse_user(req)
  YAML.load(req.params[:payload])
end`
	assert.True(t, shouldAnalyzeRubyDeserializationCtx(rubyCtx(code, "datadog/ruby-deserialization")))
}

func TestShouldAnalyzeRubyBrokencrypto_Positive_DesCipher(t *testing.T) {
	code := `c = OpenSSL::Cipher.new('des-cbc')`
	assert.True(t, shouldAnalyzeRubyBrokencryptoCtx(rubyCtx(code, "datadog/ruby-brokencrypto")))
}

func TestShouldAnalyzeRubyBrokencrypto_Positive_SmallRsa(t *testing.T) {
	code := `key = OpenSSL::PKey::RSA.generate(512)`
	assert.True(t, shouldAnalyzeRubyBrokencryptoCtx(rubyCtx(code, "datadog/ruby-brokencrypto")))
}

func TestShouldAnalyzeRubyBrokencrypto_Negative_AesOnly(t *testing.T) {
	code := `c = OpenSSL::Cipher.new('aes-256-gcm')`
	assert.False(t, shouldAnalyzeRubyBrokencryptoCtx(rubyCtx(code, "datadog/ruby-brokencrypto")))
}

func TestShouldAnalyzeRubyPathtraversal_Positive_FileOpenWithParams(t *testing.T) {
	code := `File.open(params[:filename])`
	assert.True(t, shouldAnalyzeRubyPathtraversalCtx(rubyCtx(code, "datadog/ruby-pathtraversal")))
}

func TestShouldAnalyzeRubyPathtraversal_Positive_SendFile(t *testing.T) {
	code := `send_file params[:path]`
	assert.True(t, shouldAnalyzeRubyPathtraversalCtx(rubyCtx(code, "datadog/ruby-pathtraversal")))
}

func TestShouldAnalyzeRubyPathtraversal_Negative_NoSource(t *testing.T) {
	code := `File.open("/etc/hostname")`
	assert.False(t, shouldAnalyzeRubyPathtraversalCtx(rubyCtx(code, "datadog/ruby-pathtraversal")))
}

func TestShouldAnalyzeRubyCodei_Positive_Eval(t *testing.T) {
	code := `eval(params[:expr])`
	assert.True(t, shouldAnalyzeRubyCodeiCtx(rubyCtx(code, "datadog/ruby-codei")))
}

func TestShouldAnalyzeRubyCodei_Positive_Send(t *testing.T) {
	code := `obj.send(params[:method])`
	assert.True(t, shouldAnalyzeRubyCodeiCtx(rubyCtx(code, "datadog/ruby-codei")))
}

func TestShouldAnalyzeRubyCodei_Negative_NoSource(t *testing.T) {
	code := `eval("1 + 1")`
	assert.False(t, shouldAnalyzeRubyCodeiCtx(rubyCtx(code, "datadog/ruby-codei")))
}

func TestShouldAnalyzeRubyLdapi_Positive_NetLdap(t *testing.T) {
	code := `require 'net/ldap'
ldap = Net::LDAP.new
ldap.bind`
	assert.True(t, shouldAnalyzeRubyLdapiCtx(rubyCtx(code, "datadog/ruby-ldapi")))
}

func TestShouldAnalyzeRubyLdapi_Negative_NoLdap(t *testing.T) {
	code := `class Foo; end`
	assert.False(t, shouldAnalyzeRubyLdapiCtx(rubyCtx(code, "datadog/ruby-ldapi")))
}

func TestShouldAnalyzeRubyXpathi_Positive_Nokogiri(t *testing.T) {
	code := `doc = Nokogiri::XML(input)
doc.xpath("//user[@name='#{name}']")`
	assert.True(t, shouldAnalyzeRubyXpathiCtx(rubyCtx(code, "datadog/ruby-xpathi")))
}

func TestShouldAnalyzeRubyXpathi_Negative_PlainXml(t *testing.T) {
	code := `class User; end`
	assert.False(t, shouldAnalyzeRubyXpathiCtx(rubyCtx(code, "datadog/ruby-xpathi")))
}

func TestShouldAnalyzeRubyWeakhash_Positive_Md5(t *testing.T) {
	code := `Digest::MD5.hexdigest(password)`
	assert.True(t, shouldAnalyzeRubyWeakhashCtx(rubyCtx(code, "datadog/ruby-weakhash")))
}

func TestShouldAnalyzeRubyWeakhash_Positive_OpenSslSha1(t *testing.T) {
	code := `OpenSSL::Digest.new('sha1')`
	assert.True(t, shouldAnalyzeRubyWeakhashCtx(rubyCtx(code, "datadog/ruby-weakhash")))
}

func TestShouldAnalyzeRubyWeakhash_Negative_Sha256(t *testing.T) {
	code := `Digest::SHA256.hexdigest(input)`
	assert.False(t, shouldAnalyzeRubyWeakhashCtx(rubyCtx(code, "datadog/ruby-weakhash")))
}

func TestShouldAnalyzeRubyInsecurecookie_Positive_CookiesAssign(t *testing.T) {
	code := `cookies[:user] = "value"`
	assert.True(t, shouldAnalyzeRubyInsecurecookieCtx(rubyCtx(code, "datadog/ruby-insecurecookie")))
}

func TestShouldAnalyzeRubyInsecurecookie_Positive_SetCookie(t *testing.T) {
	code := `response.set_cookie("session", value: "abc")`
	assert.True(t, shouldAnalyzeRubyInsecurecookieCtx(rubyCtx(code, "datadog/ruby-insecurecookie")))
}

func TestShouldAnalyzeRubyInsecurecookie_Negative_NoCookies(t *testing.T) {
	code := `class Foo; end`
	assert.False(t, shouldAnalyzeRubyInsecurecookieCtx(rubyCtx(code, "datadog/ruby-insecurecookie")))
}

func TestShouldAnalyzeRubyAccesscontrol_Positive_RailsController(t *testing.T) {
	code := `class UsersController < ApplicationController
  def show
    @user = User.find(params[:id])
  end
end`
	assert.True(t, shouldAnalyzeRubyAccesscontrolCtx(rubyCtx(code, "datadog/ruby-accesscontrol")))
}

func TestShouldAnalyzeRubyAccesscontrol_Positive_Sinatra(t *testing.T) {
	code := `get '/users/:id' do
  User.find_by_id(params[:id])
end`
	assert.True(t, shouldAnalyzeRubyAccesscontrolCtx(rubyCtx(code, "datadog/ruby-accesscontrol")))
}

func TestShouldAnalyzeRubyAccesscontrol_Negative_PlainModel(t *testing.T) {
	code := `class User
  def initialize; end
end`
	assert.False(t, shouldAnalyzeRubyAccesscontrolCtx(rubyCtx(code, "datadog/ruby-accesscontrol")))
}

func TestShouldAnalyzeRubyTrustboundary_Positive_SessionWriteFromParams(t *testing.T) {
	code := `session[:role] = params[:role]`
	assert.True(t, shouldAnalyzeRubyTrustboundaryCtx(rubyCtx(code, "datadog/ruby-trustboundary")))
}

func TestShouldAnalyzeRubyTrustboundary_Negative_NoSession(t *testing.T) {
	code := `puts params[:role]`
	assert.False(t, shouldAnalyzeRubyTrustboundaryCtx(rubyCtx(code, "datadog/ruby-trustboundary")))
}

func TestShouldAnalyzeRubyWeakrandomness_Positive_RandomRandWithToken(t *testing.T) {
	code := `def make_token
  Random.rand(10000).to_s
end`
	assert.True(t, shouldAnalyzeRubyWeakrandomnessCtx(rubyCtx(code, "datadog/ruby-weakrandomness")))
}

func TestShouldAnalyzeRubyWeakrandomness_Positive_BareRandWithPassword(t *testing.T) {
	code := `def make_password
  rand(99999)
end`
	assert.True(t, shouldAnalyzeRubyWeakrandomnessCtx(rubyCtx(code, "datadog/ruby-weakrandomness")))
}

func TestShouldAnalyzeRubyWeakrandomness_Positive_MixedFile(t *testing.T) {
	// File uses both SecureRandom (strong) and Random.rand (weak) — must still flag.
	code := `def make_id
  SecureRandom.uuid
end

def make_password_token
  Random.rand(99999)
end`
	assert.True(t, shouldAnalyzeRubyWeakrandomnessCtx(rubyCtx(code, "datadog/ruby-weakrandomness")))
}

func TestShouldAnalyzeRubyWeakrandomness_Negative_OnlySecureRandom(t *testing.T) {
	code := `def make_password
  SecureRandom.hex(16)
end`
	assert.False(t, shouldAnalyzeRubyWeakrandomnessCtx(rubyCtx(code, "datadog/ruby-weakrandomness")))
}

func TestShouldAnalyzeRubyWeakrandomness_Negative_NoSecurityContext(t *testing.T) {
	code := `def shuffle_cards
  Random.rand(52)
end`
	assert.False(t, shouldAnalyzeRubyWeakrandomnessCtx(rubyCtx(code, "datadog/ruby-weakrandomness")))
}

func TestShouldAnalyzeRubyWeakrandomness_Negative_SecureRandomRand(t *testing.T) {
	// SecureRandom.rand IS cryptographically strong despite the substring "rand".
	// The filter must not flag it.
	code := `def make_token
  SecureRandom.rand(99999)
end`
	assert.False(t, shouldAnalyzeRubyWeakrandomnessCtx(rubyCtx(code, "datadog/ruby-weakrandomness")))
}
