package llmcontext

import (
	_ "embed"
	"strings"

	"github.com/DataDog/datadog-saist/internal/model"
	treesitter "github.com/tree-sitter/go-tree-sitter"
	treesitterruby "github.com/tree-sitter/tree-sitter-ruby/bindings/go"
)

var RubyFunctionsToNotRegister = map[string]struct{}{
	"setup":    {},
	"teardown": {},
	"before":   {},
	"after":    {},
	"around":   {},
}

var RubyLibraryToFrameworks = map[string]string{}

//go:embed tree-sitter-tags/ruby.scm
var rubyTagsQuery []byte

// nolint:dupl
func RubyGetTags(data GetFunctionData) ([]model.Tag, error) {
	res := make([]model.Tag, 0)

	query, err := treesitter.NewQuery(treesitter.NewLanguage(treesitterruby.Language()), string(rubyTagsQuery))
	if err != nil {
		return res, err
	}
	defer query.Close()

	queryCursor := treesitter.NewQueryCursor()
	matches := queryCursor.Matches(query, data.root, nil)
	captureNames := query.CaptureNames()
	for {
		match := matches.Next()
		if match == nil {
			break
		}

		tagType := model.TagUnknown
		tagName := ""
		for _, capture := range match.Captures {
			captureName := captureNames[capture.Index]
			node := capture.Node
			if captureName == CaptureNameIdentifier {
				tagName = node.Utf8Text(data.code)
			}

			if strings.Contains(captureName, "definition") {
				tagType = model.TagDefinition
			}

			if strings.Contains(captureName, "reference") {
				tagType = model.TagReference
			}
		}

		if tagName != "" {
			_, ok := RubyFunctionsToNotRegister[tagName]
			if ok {
				continue
			}

			res = append(res, model.Tag{
				Type:     tagType,
				Name:     tagName,
				Path:     data.path,
				Language: data.language,
			})
		}
	}

	return res, nil
}
