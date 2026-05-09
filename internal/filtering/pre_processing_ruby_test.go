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
