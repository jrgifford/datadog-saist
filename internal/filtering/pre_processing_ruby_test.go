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
