package policy

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"unicode"
	"unicode/utf8"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"
	"github.com/vektah/gqlparser/v2/validator"
)

const (
	reservedPrefix = "gwProxy"
	repoIDField    = reservedPrefix + "RepositoryID"
	repoNameField  = reservedPrefix + "RepositoryName"
	headRepoField  = reservedPrefix + "HeadRepository"
	itemRepoField  = reservedPrefix + "ItemRepository"
	typeField      = reservedPrefix + "Type"
	rootNodeVar    = reservedPrefix + "RepositoryNode"
)

var (
	ErrRepositoryChanged = errors.New("GitHub did not return the authorized repository")
	ErrUpstreamResponse  = errors.New("invalid GitHub response for a scoped read")
)

// ScopedRead carries the evidence selections and the registered response
// projection. Construct it from a validated read before sending a request.
type ScopedRead struct {
	Request Request
	plan    *GraphQL
	root    responseObject
}

type responseObject map[string]*responseField

type responseField struct {
	name, parent string
	typ          *ast.Type
	nested       responseObject
	parents      []string
	runtimeTypes []string
	boundToRepo  bool
	linkedNodes  bool
	suppressed   bool
}

// Scoped adds provider identity evidence. Scoped consumers must use Project
// to verify that evidence and authorize related resources before responding.
func (p *GraphQL) Scoped() (*ScopedRead, error) {
	schema, err := loadSchema()
	if err != nil {
		return nil, err
	}
	doc, err := parser.ParseQuery(&ast.Source{Input: p.Request.Query})
	if err != nil || len(doc.Operations) != 1 || len(doc.Operations[0].SelectionSet) != 1 {
		return nil, ErrInvalid
	}
	if errs := validator.ValidateWithRules(schema, doc, nil); len(errs) != 0 {
		return nil, ErrInvalid
	}
	op := doc.Operations[0]
	root, ok := op.SelectionSet[0].(*ast.Field)
	if !ok || root.Name != "repository" {
		return nil, ErrInvalid
	}
	projection := responseObject{}
	planner := scopedPlanner{schema: schema, fragments: map[string]bool{}}
	if err := planner.annotate(root.SelectionSet, projection, []string{"Repository"}); err != nil {
		return nil, err
	}
	root.Name = "node"
	root.Arguments = ast.ArgumentList{&ast.Argument{Name: "id", Value: &ast.Value{Kind: ast.Variable, Raw: rootNodeVar}}}
	root.SelectionSet = ast.SelectionSet{&ast.InlineFragment{
		TypeCondition: "Repository",
		SelectionSet:  append(root.SelectionSet, repositoryEvidence()...),
	}}
	used := make(map[string]bool)
	collectSelectionVariables(op.SelectionSet, used)
	for _, fragment := range doc.Fragments {
		collectSelectionVariables(fragment.SelectionSet, used)
	}
	op.VariableDefinitions = slices.DeleteFunc(op.VariableDefinitions, func(def *ast.VariableDefinition) bool {
		return !used[def.Variable]
	})
	op.VariableDefinitions = append(op.VariableDefinitions, &ast.VariableDefinition{Variable: rootNodeVar, Type: ast.NonNullNamedType("ID", nil)})
	if errs := validator.ValidateWithRules(schema, doc, nil); len(errs) != 0 {
		return nil, ErrUnmapped
	}
	var query bytes.Buffer
	formatter.NewFormatter(&query).FormatQueryDocument(doc)
	request := p.Request
	request.Query = query.String()
	request.Variables = make(map[string]any)
	for name, value := range p.Request.Variables {
		if used[name] {
			request.Variables[name] = value
		}
	}
	return &ScopedRead{Request: request, plan: p, root: projection}, nil
}

// ForRepository binds the node selector to evidence obtained by the gateway
// from the authorized numeric repository route. The client cannot supply it.
func (s *ScopedRead) ForRepository(nodeID string) (Request, error) {
	if nodeID == "" || len(nodeID) > 256 || !utf8.ValidString(nodeID) || slices.ContainsFunc([]rune(nodeID), func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) {
		return Request{}, ErrUpstreamResponse
	}
	request := s.Request
	request.Variables = maps.Clone(s.Request.Variables)
	request.Variables[rootNodeVar] = nodeID
	return request, nil
}

func collectSelectionVariables(set ast.SelectionSet, used map[string]bool) {
	for _, selection := range set {
		switch s := selection.(type) {
		case *ast.Field:
			for _, arg := range s.Arguments {
				collectValueVariables(arg.Value, used)
			}
			collectSelectionVariables(s.SelectionSet, used)
		case *ast.InlineFragment:
			collectSelectionVariables(s.SelectionSet, used)
		}
	}
}

func collectValueVariables(value *ast.Value, used map[string]bool) {
	if value.Kind == ast.Variable {
		used[value.Raw] = true
	}
	for _, child := range value.Children {
		collectValueVariables(child.Value, used)
	}
}

type scopedPlanner struct {
	schema    *ast.Schema
	fragments map[string]bool
}

func (p scopedPlanner) annotate(set ast.SelectionSet, projection responseObject, parents []string) error {
	for _, selection := range set {
		switch s := selection.(type) {
		case *ast.Field:
			parent := s.ObjectDefinition.Name
			if len(s.Directives) != 0 {
				return ErrUnmapped
			}
			// Store the original fields before appending policy-only selections.
			children := s.SelectionSet
			f := &responseField{name: s.Name, parent: parent, typ: s.Definition.Type, parents: parents}
			scope := relatedFields[fieldKey{parent, s.Name}]
			if projection[s.Alias] != nil {
				// These registered commands emit one field per response key,
				// except for same-name scalar fields on disjoint actors.
				prev := projection[s.Alias]
				if prev.name == f.name && prev.typ.Name() == f.typ.Name() && len(children) == 0 && scope == "" && len(prev.nested) == 0 && !prev.suppressed {
					prev.parents = append(slices.Clip(prev.parents), parents...)
					continue
				}
				return ErrUnmapped
			}
			projection[s.Alias] = f
			switch {
			case scope == Projects || scope == StatusChecks || (parent == "Issue" && s.Name == "subIssuesSummary"):
				// No repository grant covers organization projects. Status
				// checks can reference several providers and repositories;
				// summary counts can include unauthorized issues.
				f.suppressed = true
				s.Directives = ast.DirectiveList{&ast.Directive{Name: "skip", Arguments: ast.ArgumentList{
					&ast.Argument{Name: "if", Value: &ast.Value{Kind: ast.BooleanValue, Raw: "true"}},
				}}}
				continue
			case scope == ForkParent || (scope == HeadRepository && s.Name == "headRepository") || (scope == LinkedIssues && s.Name == "repository"):
				s.SelectionSet = append(s.SelectionSet, repositoryEvidence()...)
			}
			switch f.typ.Name() {
			case "Issue", "PullRequest":
				f.boundToRepo = true
				s.SelectionSet = append(s.SelectionSet, evidenceEdge(itemRepoField, "repository"))
			}
			if len(children) != 0 {
				typeName := f.typ.Name()
				types := scopedObjectTypes(p.schema, typeName)
				if len(types) == 0 {
					return ErrUnmapped
				}
				if p.schema.Types[typeName].IsAbstractType() {
					f.runtimeTypes = types
					s.SelectionSet = append(s.SelectionSet, &ast.Field{Alias: typeField, Name: "__typename"})
				}
				f.nested = responseObject{}
				if err := p.annotate(children, f.nested, types); err != nil {
					return err
				}
				if scope == LinkedIssues && s.Name != "parent" && s.Name != "repository" {
					for _, child := range children {
						nodes, ok := child.(*ast.Field)
						if !ok {
							return ErrUnmapped
						}
						if nodes.Name == "nodes" {
							f.nested[nodes.Alias].linkedNodes = true
						}
					}
				}
				if s.Definition.Type.Name() == "PullRequest" && needsHeadEvidence(f.nested) {
					s.SelectionSet = append(s.SelectionSet, evidenceEdge(headRepoField, "headRepository"))
				}
			}
		case *ast.InlineFragment:
			if len(s.Directives) != 0 {
				return ErrUnmapped
			}
			types := narrowObjectTypes(p.schema, parents, s.TypeCondition)
			if len(types) == 0 {
				return ErrUnmapped
			}
			if err := p.annotate(s.SelectionSet, projection, types); err != nil {
				return err
			}
		case *ast.FragmentSpread:
			if len(s.Directives) != 0 || len(s.Definition.Directives) != 0 || p.fragments[s.Name] {
				return ErrUnmapped
			}
			p.fragments[s.Name] = true
			types := narrowObjectTypes(p.schema, parents, s.Definition.TypeCondition)
			if len(types) == 0 {
				return ErrUnmapped
			}
			if err := p.annotate(s.Definition.SelectionSet, projection, types); err != nil {
				return err
			}
		}
	}
	return nil
}

func needsHeadEvidence(set responseObject) bool {
	for _, f := range set {
		if f.parent == "PullRequest" && f.name == "headRepositoryOwner" {
			return true
		}
	}
	return false
}

func repositoryEvidence() ast.SelectionSet {
	return ast.SelectionSet{
		&ast.Field{Alias: repoIDField, Name: "fullDatabaseId"},
		&ast.Field{Alias: repoNameField, Name: "nameWithOwner"},
	}
}

func evidenceEdge(alias, name string) *ast.Field {
	return &ast.Field{Alias: alias, Name: name, SelectionSet: repositoryEvidence()}
}
