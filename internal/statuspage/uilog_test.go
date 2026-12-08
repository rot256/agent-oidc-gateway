package statuspage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

const (
	gatewayModulePrefix  = "github.com/rot256/agent-oidc-gateway/"
	auditlogImportPath   = gatewayModulePrefix + "internal/auditlog"
	stdlibSlogImportPath = "log/slog"
)

type auditTypeKind uint8

const (
	auditTypeUnknown auditTypeKind = iota
	auditTypeLogger
	auditTypeSlog
	auditTypeStruct
	auditTypePkg
)

type auditExprType struct {
	kind       auditTypeKind
	pkgDir     string
	typeName   string
	importPath string
}

type auditScanFile struct {
	ast     *ast.File
	imports map[string]string
	dotImps []string
}

type auditStructInfo struct {
	fields   map[string]auditExprType
	embedded []auditExprType
}

type auditFuncKey struct {
	pkgDir   string
	recvType string
	name     string
}

func (k auditFuncKey) String() string {
	if k.recvType != "" {
		return k.pkgDir + ".(" + k.recvType + ")." + k.name
	}
	return k.pkgDir + "." + k.name
}

type auditFuncDecl struct {
	key        auditFuncKey
	file       *auditScanFile
	decl       *ast.FuncDecl
	recvIdent  string
	recvType   auditExprType
	paramNames []string
	paramTypes []auditExprType
	returnType auditExprType
}

type auditScanPkg struct {
	dir     string
	files   []*auditScanFile
	consts  map[string]string
	structs map[string]*auditStructInfo
	vars    map[string]auditExprType
	funcs   map[auditFuncKey]*auditFuncDecl
}

func newAuditScanPkg(dir string) *auditScanPkg {
	return &auditScanPkg{
		dir:     dir,
		consts:  make(map[string]string),
		structs: make(map[string]*auditStructInfo),
		vars:    make(map[string]auditExprType),
		funcs:   make(map[auditFuncKey]*auditFuncDecl),
	}
}

func addAuditScanFile(pkg *auditScanPkg, af *ast.File) {
	sf := &auditScanFile{
		ast:     af,
		imports: make(map[string]string),
	}
	for _, imp := range af.Imports {
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if imp.Name != nil {
			switch imp.Name.Name {
			case "_":
				continue
			case ".":
				sf.dotImps = append(sf.dotImps, impPath)
			default:
				sf.imports[imp.Name.Name] = impPath
			}
			continue
		}
		sf.imports[path.Base(impPath)] = impPath
	}
	pkg.files = append(pkg.files, sf)
}

func scanAuditPackages(t *testing.T, fset *token.FileSet, pkgs map[string]*auditScanPkg) (map[string][]string, []string) {
	t.Helper()

	pkgImportAlias := make(map[string]string, len(pkgs))
	for dir, pkg := range pkgs {
		if len(pkg.files) > 0 {
			pkgImportAlias[gatewayModulePrefix+dir] = pkg.files[0].ast.Name.Name
		}
	}
	for _, pkg := range pkgs {
		for _, sf := range pkg.files {
			for alias, impPath := range sf.imports {
				if realName, ok := pkgImportAlias[impPath]; ok && alias == path.Base(impPath) && realName != alias {
					sf.imports[realName] = impPath
				}
			}
		}
	}

	resolveTypeExpr := func(expr ast.Expr, sf *auditScanFile, curPkgDir string) auditExprType {
		for {
			switch x := expr.(type) {
			case *ast.StarExpr:
				expr = x.X
			case *ast.ParenExpr:
				expr = x.X
			case *ast.ArrayType:
				expr = x.Elt
			default:
				goto unwrapped
			}
		}
	unwrapped:
		switch x := expr.(type) {
		case *ast.Ident:
			for _, dotImp := range sf.dotImps {
				if dotImp == auditlogImportPath && x.Name == "Logger" {
					return auditExprType{kind: auditTypeLogger}
				}
				if dotImp == stdlibSlogImportPath && x.Name == "Logger" {
					return auditExprType{kind: auditTypeSlog}
				}
			}
			return auditExprType{kind: auditTypeStruct, pkgDir: curPkgDir, typeName: x.Name}
		case *ast.SelectorExpr:
			pkgID, ok := x.X.(*ast.Ident)
			if !ok {
				return auditExprType{}
			}
			impPath, ok := sf.imports[pkgID.Name]
			if !ok {
				return auditExprType{}
			}
			switch {
			case impPath == auditlogImportPath && x.Sel.Name == "Logger":
				return auditExprType{kind: auditTypeLogger}
			case impPath == stdlibSlogImportPath && x.Sel.Name == "Logger":
				return auditExprType{kind: auditTypeSlog}
			case strings.HasPrefix(impPath, gatewayModulePrefix):
				return auditExprType{
					kind:     auditTypeStruct,
					pkgDir:   strings.TrimPrefix(impPath, gatewayModulePrefix),
					typeName: x.Sel.Name,
				}
			}
		}
		return auditExprType{}
	}

	// Pass 1: collect constants, struct definitions, package vars, and function signatures.
	for pkgDir, pkg := range pkgs {
		for _, sf := range pkg.files {
			for _, decl := range sf.ast.Decls {
				switch d := decl.(type) {
				case *ast.GenDecl:
					switch d.Tok {
					case token.CONST:
						for _, spec := range d.Specs {
							vs, ok := spec.(*ast.ValueSpec)
							if !ok {
								continue
							}
							for i, name := range vs.Names {
								if i < len(vs.Values) {
									if s, ok := evalStringLiteralOrConcat(vs.Values[i], pkg.consts); ok {
										pkg.consts[name.Name] = s
									}
								}
							}
						}
					case token.TYPE:
						for _, spec := range d.Specs {
							ts, ok := spec.(*ast.TypeSpec)
							if !ok {
								continue
							}
							st, ok := ts.Type.(*ast.StructType)
							if !ok || st.Fields == nil {
								continue
							}
							info := &auditStructInfo{fields: make(map[string]auditExprType)}
							for _, field := range st.Fields.List {
								ft := resolveTypeExpr(field.Type, sf, pkgDir)
								if ft.kind == auditTypeUnknown {
									continue
								}
								if len(field.Names) == 0 {
									info.embedded = append(info.embedded, ft)
									if ft.typeName != "" {
										info.fields[ft.typeName] = ft
									}
									continue
								}
								for _, fn := range field.Names {
									info.fields[fn.Name] = ft
								}
							}
							pkg.structs[ts.Name.Name] = info
						}
					case token.VAR:
						for _, spec := range d.Specs {
							vs, ok := spec.(*ast.ValueSpec)
							if !ok {
								continue
							}
							explicit := resolveTypeExpr(vs.Type, sf, pkgDir)
							for _, name := range vs.Names {
								if explicit.kind != auditTypeUnknown {
									pkg.vars[name.Name] = explicit
								}
							}
						}
					}
				case *ast.FuncDecl:
					var recvName, recvIdent string
					var recvTyp auditExprType
					if d.Recv != nil && len(d.Recv.List) > 0 {
						rf := d.Recv.List[0]
						recvTyp = resolveTypeExpr(rf.Type, sf, pkgDir)
						recvName = recvTyp.typeName
						if len(rf.Names) > 0 {
							recvIdent = rf.Names[0].Name
						}
					}
					key := auditFuncKey{pkgDir: pkgDir, recvType: recvName, name: d.Name.Name}
					fd := &auditFuncDecl{
						key:       key,
						file:      sf,
						decl:      d,
						recvIdent: recvIdent,
						recvType:  recvTyp,
					}
					if d.Type.Params != nil {
						for _, pf := range d.Type.Params.List {
							pt := resolveTypeExpr(pf.Type, sf, pkgDir)
							if len(pf.Names) == 0 {
								fd.paramNames = append(fd.paramNames, "")
								fd.paramTypes = append(fd.paramTypes, pt)
								continue
							}
							for _, pn := range pf.Names {
								fd.paramNames = append(fd.paramNames, pn.Name)
								fd.paramTypes = append(fd.paramTypes, pt)
							}
						}
					}
					if d.Type.Results != nil && len(d.Type.Results.List) > 0 {
						fd.returnType = resolveTypeExpr(d.Type.Results.List[0].Type, sf, pkgDir)
					}
					pkg.funcs[key] = fd
				}
			}
		}
	}

	var lookupStructField func(pkgDir, typeName, field string, depth int) auditExprType
	lookupStructField = func(pkgDir, typeName, field string, depth int) auditExprType {
		if depth > 6 {
			return auditExprType{}
		}
		p := pkgs[pkgDir]
		if p == nil {
			return auditExprType{}
		}
		si := p.structs[typeName]
		if si == nil {
			return auditExprType{}
		}
		if t, ok := si.fields[field]; ok {
			return t
		}
		for _, emb := range si.embedded {
			if emb.kind == auditTypeLogger && field == "Logger" {
				return emb
			}
			if emb.kind == auditTypeStruct {
				if t := lookupStructField(emb.pkgDir, emb.typeName, field, depth+1); t.kind != auditTypeUnknown {
					return t
				}
			}
		}
		return auditExprType{}
	}

	var lookupMethod func(pkgDir, typeName, method string, depth int) *auditFuncDecl
	lookupMethod = func(pkgDir, typeName, method string, depth int) *auditFuncDecl {
		if depth > 6 {
			return nil
		}
		p := pkgs[pkgDir]
		if p == nil {
			return nil
		}
		if fd, ok := p.funcs[auditFuncKey{pkgDir: pkgDir, recvType: typeName, name: method}]; ok {
			return fd
		}
		if si := p.structs[typeName]; si != nil {
			for _, emb := range si.embedded {
				if emb.kind == auditTypeStruct {
					if fd := lookupMethod(emb.pkgDir, emb.typeName, method, depth+1); fd != nil {
						return fd
					}
				}
			}
		}
		return nil
	}

	var resolveExprType func(expr ast.Expr, sf *auditScanFile, pkg *auditScanPkg, locals map[string]auditExprType) auditExprType
	resolveExprType = func(expr ast.Expr, sf *auditScanFile, pkg *auditScanPkg, locals map[string]auditExprType) auditExprType {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			return resolveExprType(e.X, sf, pkg, locals)
		case *ast.StarExpr:
			return resolveExprType(e.X, sf, pkg, locals)
		case *ast.UnaryExpr:
			if e.Op == token.AND {
				return resolveExprType(e.X, sf, pkg, locals)
			}
		case *ast.CompositeLit:
			return resolveTypeExpr(e.Type, sf, pkg.dir)
		case *ast.IndexExpr:
			return resolveExprType(e.X, sf, pkg, locals)
		case *ast.Ident:
			if t, ok := locals[e.Name]; ok && t.kind != auditTypeUnknown {
				return t
			}
			if t, ok := pkg.vars[e.Name]; ok && t.kind != auditTypeUnknown {
				return t
			}
			if impPath, ok := sf.imports[e.Name]; ok {
				return auditExprType{kind: auditTypePkg, importPath: impPath}
			}
		case *ast.SelectorExpr:
			base := resolveExprType(e.X, sf, pkg, locals)
			switch base.kind {
			case auditTypePkg:
				if strings.HasPrefix(base.importPath, gatewayModulePrefix) {
					targetDir := strings.TrimPrefix(base.importPath, gatewayModulePrefix)
					if targetPkg := pkgs[targetDir]; targetPkg != nil {
						if v, ok := targetPkg.vars[e.Sel.Name]; ok {
							return v
						}
					}
				}
			case auditTypeStruct:
				return lookupStructField(base.pkgDir, base.typeName, e.Sel.Name, 0)
			}
		case *ast.CallExpr:
			switch fn := e.Fun.(type) {
			case *ast.Ident:
				for _, dotImp := range sf.dotImps {
					if dotImp == auditlogImportPath && fn.Name == "New" {
						return auditExprType{kind: auditTypeLogger}
					}
				}
				if fd, ok := pkg.funcs[auditFuncKey{pkgDir: pkg.dir, name: fn.Name}]; ok {
					return fd.returnType
				}
			case *ast.SelectorExpr:
				base := resolveExprType(fn.X, sf, pkg, locals)
				switch base.kind {
				case auditTypePkg:
					if base.importPath == auditlogImportPath && fn.Sel.Name == "New" {
						return auditExprType{kind: auditTypeLogger}
					}
					if base.importPath == stdlibSlogImportPath && (fn.Sel.Name == "New" || fn.Sel.Name == "Default" || fn.Sel.Name == "With") {
						return auditExprType{kind: auditTypeSlog}
					}
					if strings.HasPrefix(base.importPath, gatewayModulePrefix) {
						targetDir := strings.TrimPrefix(base.importPath, gatewayModulePrefix)
						if targetPkg := pkgs[targetDir]; targetPkg != nil {
							if fd, ok := targetPkg.funcs[auditFuncKey{pkgDir: targetDir, name: fn.Sel.Name}]; ok {
								return fd.returnType
							}
						}
					}
				case auditTypeLogger:
					if fn.Sel.Name == "Slog" {
						return auditExprType{kind: auditTypeSlog}
					}
				case auditTypeSlog:
					if fn.Sel.Name == "With" || fn.Sel.Name == "WithGroup" {
						return auditExprType{kind: auditTypeSlog}
					}
				case auditTypeStruct:
					if fd := lookupMethod(base.pkgDir, base.typeName, fn.Sel.Name, 0); fd != nil {
						return fd.returnType
					}
				}
			}
		}
		return auditExprType{}
	}

	// Resolve package-level var initializers such as `var defaultLog = auditlog.New(...)`.
	for _, pkg := range pkgs {
		for _, sf := range pkg.files {
			for _, decl := range sf.ast.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.VAR {
					continue
				}
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						if pkg.vars[name.Name].kind == auditTypeUnknown && i < len(vs.Values) {
							if t := resolveExprType(vs.Values[i], sf, pkg, nil); t.kind != auditTypeUnknown {
								pkg.vars[name.Name] = t
							}
						}
					}
				}
			}
		}
	}

	type observedCall struct {
		pkg           *auditScanPkg
		sf            *auditScanFile
		fn            *auditFuncDecl
		closureParams []string
		call          *ast.CallExpr
		pos           token.Pos
		args          []ast.Expr
		ellipsis      bool
		// Resolved direct logger call (if >= 0) or resolved internal callee key.
		directArgIdx int
		callee       auditFuncKey
		hasCallee    bool
	}

	var allCalls []observedCall

	classifyCall := func(call *ast.CallExpr, sf *auditScanFile, pkg *auditScanPkg, locals map[string]auditExprType) (int, auditFuncKey, bool) {
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			if _, isLocal := locals[fn.Name]; !isLocal {
				key := auditFuncKey{pkgDir: pkg.dir, name: fn.Name}
				if _, ok := pkg.funcs[key]; ok {
					return -1, key, true
				}
			}
		case *ast.SelectorExpr:
			base := resolveExprType(fn.X, sf, pkg, locals)
			switch base.kind {
			case auditTypeLogger:
				switch fn.Sel.Name {
				case "Info", "Warn", "Error":
					return 0, auditFuncKey{}, false
				case "Emit":
					if len(call.Args) >= 2 {
						if sel, ok := call.Args[1].(*ast.SelectorExpr); ok && sel.Sel.Name == "event" {
							if bt := resolveExprType(sel.X, sf, pkg, locals); bt.kind == auditTypeStruct && bt.typeName == "deferredAudit" {
								return -1, auditFuncKey{}, false
							}
						}
					}
					return 1, auditFuncKey{}, false
				}
			case auditTypeSlog:
				switch fn.Sel.Name {
				case "Info", "Warn", "Error", "Debug":
					return 0, auditFuncKey{}, false
				case "InfoContext", "WarnContext", "ErrorContext", "DebugContext":
					return 1, auditFuncKey{}, false
				case "Log", "LogAttrs":
					return 2, auditFuncKey{}, false
				}
			case auditTypePkg:
				if strings.HasPrefix(base.importPath, gatewayModulePrefix) {
					targetDir := strings.TrimPrefix(base.importPath, gatewayModulePrefix)
					if targetPkg := pkgs[targetDir]; targetPkg != nil {
						key := auditFuncKey{pkgDir: targetDir, name: fn.Sel.Name}
						if _, ok := targetPkg.funcs[key]; ok {
							return -1, key, true
						}
					}
				}
			case auditTypeStruct:
				if fd := lookupMethod(base.pkgDir, base.typeName, fn.Sel.Name, 0); fd != nil {
					return -1, fd.key, true
				}
			}
		}
		return -1, auditFuncKey{}, false
	}

	var walkBlock func(node ast.Node, sf *auditScanFile, pkg *auditScanPkg, fn *auditFuncDecl, locals map[string]auditExprType, closureParams []string)
	walkBlock = func(node ast.Node, sf *auditScanFile, pkg *auditScanPkg, fn *auditFuncDecl, locals map[string]auditExprType, closureParams []string) {
		if node == nil {
			return
		}
		ast.Inspect(node, func(n ast.Node) bool {
			if n == nil {
				return false
			}
			switch stmt := n.(type) {
			case *ast.FuncLit:
				childLocals := make(map[string]auditExprType, len(locals)+4)
				for k, v := range locals {
					childLocals[k] = v
				}
				childParams := slices.Clone(closureParams)
				if stmt.Type.Params != nil {
					for _, pf := range stmt.Type.Params.List {
						pt := resolveTypeExpr(pf.Type, sf, pkg.dir)
						for _, pn := range pf.Names {
							childLocals[pn.Name] = pt
							childParams = append(childParams, pn.Name)
						}
					}
				}
				walkBlock(stmt.Body, sf, pkg, fn, childLocals, childParams)
				return false
			case *ast.DeclStmt:
				if gd, ok := stmt.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
					for _, spec := range gd.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						explicit := resolveTypeExpr(vs.Type, sf, pkg.dir)
						for i, name := range vs.Names {
							t := explicit
							if t.kind == auditTypeUnknown && i < len(vs.Values) {
								t = resolveExprType(vs.Values[i], sf, pkg, locals)
							}
							if t.kind != auditTypeUnknown {
								locals[name.Name] = t
							}
						}
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range stmt.Lhs {
					id, ok := lhs.(*ast.Ident)
					if !ok || id.Name == "_" {
						continue
					}
					if i < len(stmt.Rhs) {
						if t := resolveExprType(stmt.Rhs[i], sf, pkg, locals); t.kind != auditTypeUnknown {
							locals[id.Name] = t
						}
					}
				}
			case *ast.CompositeLit:
				if ct := resolveTypeExpr(stmt.Type, sf, pkg.dir); ct.kind == auditTypeStruct && ct.typeName == "deferredAudit" {
					var evExpr, argsExpr ast.Expr
					for _, elt := range stmt.Elts {
						kv, ok := elt.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						k, ok := kv.Key.(*ast.Ident)
						if !ok {
							continue
						}
						switch k.Name {
						case "event":
							evExpr = kv.Value
						case "args":
							argsExpr = kv.Value
						}
					}
					if evExpr != nil {
						synthArgs := []ast.Expr{evExpr}
						if argsExpr != nil {
							synthArgs = append(synthArgs, argsExpr)
						}
						allCalls = append(allCalls, observedCall{
							pkg:           pkg,
							sf:            sf,
							fn:            fn,
							closureParams: closureParams,
							pos:           stmt.Pos(),
							args:          synthArgs,
							ellipsis:      argsExpr != nil,
							directArgIdx:  0,
						})
					}
				}
			case *ast.CallExpr:
				directIdx, callee, hasCallee := classifyCall(stmt, sf, pkg, locals)
				if directIdx >= 0 || hasCallee {
					allCalls = append(allCalls, observedCall{
						pkg:           pkg,
						sf:            sf,
						fn:            fn,
						closureParams: closureParams,
						call:          stmt,
						pos:           stmt.Pos(),
						args:          stmt.Args,
						ellipsis:      stmt.Ellipsis.IsValid(),
						directArgIdx:  directIdx,
						callee:        callee,
						hasCallee:     hasCallee,
					})
				}
			}
			return true
		})
	}

	for _, pkg := range pkgs {
		for _, fd := range pkg.funcs {
			if fd.decl.Body == nil {
				continue
			}
			locals := make(map[string]auditExprType, len(fd.paramNames)+2)
			if fd.recvIdent != "" && fd.recvType.kind != auditTypeUnknown {
				locals[fd.recvIdent] = fd.recvType
			}
			for i, pn := range fd.paramNames {
				if pn != "" && fd.paramTypes[i].kind != auditTypeUnknown {
					locals[pn] = fd.paramTypes[i]
				}
			}
			walkBlock(fd.decl.Body, fd.file, pkg, fd, locals, nil)
		}
	}

	// Fixed-point discovery of forwarding wrappers: any function or method that
	// passes one of its formal parameters as the audit event name to a direct
	// logger call or another forwarding wrapper is itself a forwarding wrapper.
	wrappers := make(map[auditFuncKey]int)
	for {
		changed := false
		for _, oc := range allCalls {
			if oc.fn == nil {
				continue
			}
			argIdx := oc.directArgIdx
			if argIdx < 0 && oc.hasCallee {
				if wIdx, ok := wrappers[oc.callee]; ok {
					argIdx = wIdx
				}
			}
			if argIdx < 0 || argIdx >= len(oc.args) {
				continue
			}
			argID, ok := oc.args[argIdx].(*ast.Ident)
			if !ok {
				continue
			}
			paramIdx := slices.Index(oc.fn.paramNames, argID.Name)
			if paramIdx < 0 {
				continue
			}
			if _, exists := wrappers[oc.fn.key]; !exists {
				wrappers[oc.fn.key] = paramIdx
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	resolveConstArg := func(expr ast.Expr, sf *auditScanFile, pkg *auditScanPkg) (string, bool) {
		if s, ok := evalStringLiteralOrConcat(expr, pkg.consts); ok && s != "" {
			return s, true
		}
		if sel, ok := expr.(*ast.SelectorExpr); ok {
			if pkgID, ok := sel.X.(*ast.Ident); ok {
				if impPath, ok := sf.imports[pkgID.Name]; ok && strings.HasPrefix(impPath, gatewayModulePrefix) {
					targetDir := strings.TrimPrefix(impPath, gatewayModulePrefix)
					if targetPkg := pkgs[targetDir]; targetPkg != nil {
						v, ok := targetPkg.consts[sel.Sel.Name]
						return v, ok && v != ""
					}
				}
			}
		}
		return "", false
	}

	emitted := make(map[string][]string)
	for _, oc := range allCalls {
		argIdx := oc.directArgIdx
		if argIdx < 0 && oc.hasCallee {
			if wIdx, ok := wrappers[oc.callee]; ok {
				argIdx = wIdx
			}
		}
		if argIdx < 0 || argIdx >= len(oc.args) {
			continue
		}
		if oc.fn != nil {
			if wIdx, isWrapper := wrappers[oc.fn.key]; isWrapper {
				if argID, ok := oc.args[argIdx].(*ast.Ident); ok && argID.Name == oc.fn.paramNames[wIdx] {
					continue
				}
			}
		}
		if argID, ok := oc.args[argIdx].(*ast.Ident); ok && slices.Contains(oc.closureParams, argID.Name) {
			continue
		}
		pos := fset.Position(oc.pos)
		loc := oc.pkg.dir + ":" + filepath.Base(pos.Filename) + ":" + strconv.Itoa(pos.Line)
		eventName, ok := resolveConstArg(oc.args[argIdx], oc.sf, oc.pkg)
		if !ok {
			t.Fatalf("unresolved dynamic audit event argument at %s", loc)
		}
		emitted[eventName] = append(emitted[eventName], loc)
	}

	wrapperList := make([]string, 0, len(wrappers))
	for k := range wrappers {
		wrapperList = append(wrapperList, k.String())
	}
	slices.Sort(wrapperList)
	return emitted, wrapperList
}

func evalStringLiteralOrConcat(expr ast.Expr, pkgConsts map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			s, err := strconv.Unquote(e.Value)
			return s, err == nil
		}
	case *ast.Ident:
		v, ok := pkgConsts[e.Name]
		return v, ok
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			l, lok := evalStringLiteralOrConcat(e.X, pkgConsts)
			r, rok := evalStringLiteralOrConcat(e.Y, pkgConsts)
			if lok && rok {
				return l + r, true
			}
		}
	}
	return "", false
}

func TestEveryEmittedAuditEventIsAllowlistedOrExcluded(t *testing.T) {
	repoRoot := filepath.Clean("../..")
	scanDirs := []string{
		filepath.Join(repoRoot, "cmd", "gateway"),
		filepath.Join(repoRoot, "internal"),
	}

	fset := token.NewFileSet()
	pkgs := make(map[string]*auditScanPkg)

	for _, scanDir := range scanDirs {
		err := filepath.WalkDir(scanDir, func(filePath string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, err := filepath.Rel(repoRoot, filePath)
			if err != nil {
				return err
			}
			relSlash := filepath.ToSlash(rel)
			if d.IsDir() {
				if relSlash == "internal/auditlog" ||
					relSlash == "internal/gwclient" ||
					strings.HasPrefix(relSlash, "internal/testfixture") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			af, err := parser.ParseFile(fset, filePath, nil, 0)
			if err != nil {
				return err
			}
			pkgDir := filepath.ToSlash(filepath.Dir(rel))
			pkg := pkgs[pkgDir]
			if pkg == nil {
				pkg = newAuditScanPkg(pkgDir)
				pkgs[pkgDir] = pkg
			}
			addAuditScanFile(pkg, af)
			return nil
		})
		if err != nil {
			t.Fatalf("scan repository audit emitters: %v", err)
		}
	}

	emitted, wrappers := scanAuditPackages(t, fset, pkgs)
	if len(emitted) == 0 {
		t.Fatal("AST scan found zero audit events")
	}

	wantWrappers := []string{
		"internal/github.(Service).logInfo",
		"internal/github.(Service).logWarn",
		"internal/hcloudproxy.(Handler).logAlert",
		"internal/hcloudproxy.(Handler).logWarn",
		"internal/sshgw.(bastionConn).logRefused",
		"internal/tokenproxy.(Handler).logAlert",
		"internal/tokenproxy.(Handler).logInfo",
		"internal/tokenproxy.(Handler).logWarn",
	}
	for _, w := range wantWrappers {
		if !slices.Contains(wrappers, w) {
			t.Errorf("forwarding wrapper %q was not discovered (got %v)", w, wrappers)
		}
	}

	safeFieldSet := map[string]struct{}{
		"actor":            {},
		"alert":            {},
		"bearer_id":        {},
		"client":           {},
		"code":             {},
		"direction":        {},
		"exit_status":      {},
		"expires_at":       {},
		"expires_on":       {},
		"grant":            {},
		"instance":         {},
		"location":         {},
		"operation":        {},
		"principal_id":     {},
		"reason":           {},
		"result":           {},
		"session":          {},
		"sessions_revoked": {},
		"stage":            {},
		"status":           {},
		"sub":              {},
		"tool":             {},
		"valid_before":     {},
	}

	for name, fields := range uiLogFields {
		if _, both := uiExcludedLogEvents[name]; both {
			t.Errorf("audit event %q is both allowlisted in uiLogFields and in uiExcludedLogEvents", name)
		}
		if fields == nil {
			t.Errorf("allowlisted audit event %q has nil field slice (must be explicit, e.g. []string{})", name)
		}
		if _, seen := emitted[name]; !seen {
			t.Errorf("allowlisted audit event %q is never emitted anywhere in cmd/gateway or internal", name)
		}
		for _, f := range fields {
			if _, ok := safeFieldSet[f]; !ok {
				t.Errorf("allowlisted audit event %q exposes non-safe or unreviewed attribute %q on /log", name, f)
			}
		}
	}

	// Explicit field-provenance invariants on events whose raw producer inputs
	// carry form strings or filesystem errors.
	if !slices.Equal(uiLogFields["config_reload_failed"], []string{}) {
		t.Errorf("config_reload_failed must not expose raw error strings on /log: got %v", uiLogFields["config_reload_failed"])
	}
	if !slices.Equal(uiLogFields["session_revoke_denied"], []string{"actor"}) {
		t.Errorf("session_revoke_denied must only expose actor on /log: got %v", uiLogFields["session_revoke_denied"])
	}

	for name, reason := range uiExcludedLogEvents {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("excluded audit event %q must document a non-empty exclusion reason", name)
		}
		if _, seen := emitted[name]; !seen {
			t.Errorf("excluded audit event %q is never emitted anywhere in cmd/gateway or internal", name)
		}
	}

	for name, locs := range emitted {
		_, allowed := uiLogFields[name]
		_, excluded := uiExcludedLogEvents[name]
		if !allowed && !excluded {
			t.Errorf("emitted audit event %q (at %v) is neither allowlisted in UILogFields nor listed in uiExcludedLogEvents", name, locs)
		}
	}

}

func TestAuditASTScannerDetectsNonStandardLoggerNamesAndWrappers(t *testing.T) {
	const eventsSrc = `package events
const ExportedEvent = "cross_pkg_const_event"
`
	const workerSrc = `package worker

import (
	"context"
	al "github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/events"
)

type engine struct {
	audit *al.Logger
}

type sessionConn struct {
	eng *engine
}

func (e *engine) logger() *al.Logger {
	return e.audit
}

func (c *sessionConn) emitInner(kind string, code int) {
	c.eng.audit.Warn(kind, "code", code)
}

func (c *sessionConn) emitOuter(code int, eventName string) {
	c.emitInner(eventName, code)
}

func emitPkgHelper(sink *al.Logger, ev string) {
	sink.Info(ev)
}

func runAll(ctx context.Context, c *sessionConn) {
	c.eng.audit.Info("via_chained_audit_field")
	c.eng.logger().Error("via_method_return_logger")
	c.emitOuter(403, "via_two_hop_wrapper")

	recorder := al.New(nil, 8)
	emitPkgHelper(recorder, events.ExportedEvent)
	sl := recorder.Slog().With("component", "worker")
	sl.Warn("via_slog_local")
	sl.InfoContext(ctx, "via_slog_info_context")
}
`

	fset := token.NewFileSet()
	pkgs := make(map[string]*auditScanPkg)

	evAST, err := parser.ParseFile(fset, "events.go", eventsSrc, 0)
	if err != nil {
		t.Fatal(err)
	}
	evPkg := newAuditScanPkg("internal/events")
	addAuditScanFile(evPkg, evAST)
	pkgs["internal/events"] = evPkg

	wkAST, err := parser.ParseFile(fset, "worker.go", workerSrc, 0)
	if err != nil {
		t.Fatal(err)
	}
	wkPkg := newAuditScanPkg("internal/worker")
	addAuditScanFile(wkPkg, wkAST)
	pkgs["internal/worker"] = wkPkg

	emitted, wrappers := scanAuditPackages(t, fset, pkgs)
	for _, wantEvent := range []string{
		"via_chained_audit_field",
		"via_method_return_logger",
		"via_two_hop_wrapper",
		"cross_pkg_const_event",
		"via_slog_local",
		"via_slog_info_context",
	} {
		if len(emitted[wantEvent]) != 1 {
			t.Errorf("emitted[%q] = %v, want 1 location", wantEvent, emitted[wantEvent])
		}
	}
	wantWrappers := []string{
		"internal/worker.(sessionConn).emitInner",
		"internal/worker.(sessionConn).emitOuter",
		"internal/worker.emitPkgHelper",
	}
	if !slices.Equal(wrappers, wantWrappers) {
		t.Errorf("discovered wrappers = %v, want %v", wrappers, wantWrappers)
	}
}

func TestUILogBackendFieldAllowlistsAndRedactionAlerts(t *testing.T) {
	log := auditlog.New(io.Discard, 50)

	log.Info("github_tool_call", "session", "sess-gh", "grant", "gr-gh", "tool", "pr_view", "status", 200, "repo", "private-org/secret-repo")
	log.Info("git_op", "session", "sess-git", "grant", "gr-git", "repo", "private-org/secret-repo", "direction", "push", "refs", "refs/heads/agent/a/secret", "result", "ok", "exit_status", 0)
	log.Info("ssh_bastion_channel", "session", "sess-ssh", "grant", "gr-ssh", "box", "secret-box", "account", "root", "operation", "exec", "command_bytes", 42, "exit_status", 0)
	log.Info("token_proxy_request", "session", "sess-tok", "grant", "gr-tok", "secret_name", "secret-api-key", "destination", "https://private.internal", "method", "POST", "status", 200)
	log.Error("token_response_secret_redacted", "alert", true, "session", "sess-tok", "grant", "gr-tok", "secret_name", "secret-api-key", "destination", "https://private.internal", "location", "body")
	log.Info("aws_credentials_issued", "session", "sess-aws", "grant", "gr-aws", "source_identity", "private-src", "expires_at", "2026-12-08T01:00:00Z")
	log.Info("hcloud_proxy_request", "session", "sess-hc", "grant", "gr-hc", "project", "private-hcloud-proj", "route", "/servers", "resource_id", "9999", "status", 200)
	log.Error("hcloud_project_mismatch", "alert", true, "session", "sess-hc", "grant", "gr-hc", "project", "wrong-proj", "approved_project", "private-hcloud-proj", "status", 403)
	log.Error("hcloud_response_secret_redacted", "alert", true, "session", "sess-hc", "grant", "gr-hc", "project", "private-hcloud-proj", "location", "headers")
	log.Info("cloudflare_token_minted", "grant", "gr-cf", "scope", "dns", "target", "secret-zone.example", "cloudflare_id", "cf-id-1", "expires_on", "2026-12-08T02:00:00Z")
	log.Warn("cloudflare_resource_mismatch", "alert", true, "session", "sess-cf", "principal_id", "pid-cf", "grant", "gr-cf", "bearer_id", "br-cf")
	log.Info("bearer_issued", "principal_id", "pid-br", "grant", "gr-br", "bearer_id", "br-1", "project", "private-hcloud-proj")
	log.Warn("bearer_peer_mismatch", "principal_id", "pid-br", "bearer_id", "br-1")
	log.Info("grant_released", "principal_id", "pid-rel", "grant", "gr-rel")

	request := renderTestUI(t, &reviewRenderService{}, log)
	page := request(http.MethodGet, "/log", nil)
	expectPage(t, page, http.StatusOK,
		[]string{
			"GitHub tool call", "sess-gh", "gr-gh", "pr_view",
			"Git operation", "sess-git", "gr-git", "push",
			"SSH bastion channel", "sess-ssh", "gr-ssh", "exec",
			"Token proxy request", "sess-tok", "gr-tok",
			"Token response secret redacted", "body",
			"AWS credentials issued", "sess-aws", "gr-aws",
			"Hetzner proxy request", "sess-hc", "gr-hc",
			"Hetzner project mismatch",
			"Hetzner response secret redacted", "headers",
			"Cloudflare token minted", "gr-cf",
			"Cloudflare resource mismatch", "sess-cf", "pid-cf", "br-cf",
			"Bearer issued", "pid-br", "gr-br", "br-1",
			"Bearer peer mismatch",
			"Grant released", "pid-rel", "gr-rel",
		},
		[]string{
			"private-org/secret-repo",
			"refs/heads/agent/a/secret",
			"secret-box",
			"secret-api-key",
			"https://private.internal",
			"private-src",
			"private-hcloud-proj",
			"wrong-proj",
			"/servers",
			"9999",
			"secret-zone.example",
			"cf-id-1",
		},
	)

	got := filterLogForUI(log.Tail())
	if len(got) != 14 {
		t.Fatalf("filtered count = %d, want 14", len(got))
	}
	for _, e := range got {
		if slices.Equal(uiLogFields[e.Message], []string{}) {
			continue
		}
		if len(e.Attrs) == 0 {
			t.Errorf("event %q lost all attributes in filterLogForUI", e.Message)
		}
	}
}

func encryptTestSOPSYAML(t *testing.T, plainYAML []byte, recipient string) []byte {
	t.Helper()
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plainYAML)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := sopsage.MasterKeyFromRecipient(recipient)
	if err != nil {
		t.Fatal(err)
	}
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:    []sops.KeyGroup{{mk}},
			LastModified: time.Now().UTC(),
			Version:      "3.13.3",
		},
	}
	dk, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{keyservice.NewLocalClient()})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dk, cipher)
	if err != nil {
		t.Fatal(err)
	}
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dk, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	encYAML, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatal(err)
	}
	return encYAML
}

func TestUILogRealEmittersSanitizeDeniedRevokeAndReloadErrors(t *testing.T) {
	fileKey := agekey.NewX25519(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshKeyIndent := strings.ReplaceAll(strings.TrimRight(string(pem.EncodeToMemory(sshBlock)), "\n"), "\n", "\n    ")

	const clientTok = enrolled.Token
	baseYAML := `instance: gw1
listen:
  addr: 127.0.0.1:8443
  cert: /tmp/cert.pem
  key: test-tls-key
status_page:
  addr: 127.0.0.1:8444
  cert: /tmp/status.crt
  key: /tmp/status.key
idp:
  issuer: https://idp.example
  client_id: gateway-gw1
clients:
  agent-one:
    token_hash: "` + config.HashClientToken(clientTok) + `"
credential_groups:
  all-github: ["github:* *"]
access:
  "gateway:sessions": ["user:approver-1", "user:viewer-only"]
  "gateway:revoke": ["user:approver-1"]
  all-github: "none"
lifetimes:
  access: 1h
github:
  token: ghp_test_token_value
  ssh_key: |
    ` + sshKeyIndent + `
  host_keys: ["ssh-ed25519 AAAA"]
  identity: { name: Owner, email: owner@example.com }
  push: { force_own_prefix: false, deny_github_dir: true }
signing:
  key: |
    ` + sshKeyIndent + `
`
	nsCfg := enrolled.Namespace(t, time.Now())
	plainYAML := append([]byte(baseYAML), enrolled.YAML(nsCfg)...)
	encYAML := encryptTestSOPSYAML(t, plainYAML, fileKey.Recipient().String())

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "file.agekey")
	if err := os.WriteFile(keyPath, []byte(fileKey.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loadOpts := config.LoadOptions{
		AgeIdentities: []string{fileKey.String()},
		Providers:     []config.IdentityProvider{config.FileIdentityProvider{Path: keyPath}},
		Policy: config.LoadPolicy{
			AllowedKeyTypes:   []string{"age"},
			AllowedRecipients: []string{fileKey.Recipient().String()},
		},
	}

	var stderrBuf bytes.Buffer
	log := auditlog.New(&stderrBuf, 200)
	svc, err := credservice.NewManager(encYAML, loadOpts, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// Enroll a live agent identity so we have both a real live principal/session
	// and unvalidated attacker form strings.
	peerReq, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, clientTok, "ws")
	liveID, err := svc.Admit(peerReq)
	if err != nil {
		t.Fatal(err)
	}
	accessRes, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: liveID,
		Lifetime: "1h",
		Pairs:    []credservice.PairInput{{Permission: "github:read", Target: "acme/widgets"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	h := NewHandler(svc, &stubUIAuth{}, log, "gw1", WithBaseURL("https://ui.example"))
	sessionFor := func(username string) func(string, string, url.Values) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		if err := h.createSession(w, "https://idp.example", idp.User{Sub: username, Username: username}); err != nil {
			t.Fatal(err)
		}
		cookie := w.Result().Cookies()[0]
		return func(method, target string, fields url.Values) *httptest.ResponseRecorder {
			r := httptest.NewRequest(method, "https://ui.example"+target, strings.NewReader(fields.Encode()))
			r.AddCookie(cookie)
			r.Header.Set("Origin", "https://ui.example")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			return rec
		}
	}

	viewerReq := sessionFor("viewer-only")
	agentsPage := viewerReq(http.MethodGet, "/", nil)
	if agentsPage.Code != http.StatusOK {
		t.Fatalf("GET / by viewer-only = %d", agentsPage.Code)
	}
	csrf := extractCSRF(t, agentsPage.Body.String())

	const rawPrincipalCanary = "attacker-raw-principal-form-canary"
	const rawSessionCanary = "attacker-raw-session-form-canary"

	// 1. Denied POST /revoke/identity with raw form input via statuspage.Handler.
	deniedPost := viewerReq(http.MethodPost, "/revoke/identity", url.Values{
		"csrf_token":   {csrf},
		"principal_id": {rawPrincipalCanary},
	})
	if deniedPost.Code != http.StatusForbidden {
		t.Fatalf("POST /revoke/identity by viewer-only = %d, want 403", deniedPost.Code)
	}
	// Also test denied RevokeIdentity against a live principal and denied RevokeSession.
	if err := svc.RevokeIdentity(t.Context(), liveID.ID(), "viewer-only", nil); !errors.Is(err, credservice.ErrNotAuthorized) {
		t.Fatalf("RevokeIdentity = %v, want ErrNotAuthorized", err)
	}
	if err := svc.RevokeSession(t.Context(), rawSessionCanary, "viewer-only", nil); !errors.Is(err, credservice.ErrNotAuthorized) {
		t.Fatalf("RevokeSession = %v, want ErrNotAuthorized", err)
	}
	if err := svc.RevokeSession(t.Context(), accessRes.SessionID, "viewer-only", nil); !errors.Is(err, credservice.ErrNotAuthorized) {
		t.Fatalf("RevokeSession(live) = %v, want ErrNotAuthorized", err)
	}

	// Verify stderr itself omitted the unknown raw form values and UI snapshot
	// stripped session/principal_id even when known.
	if strings.Contains(stderrBuf.String(), rawPrincipalCanary) || strings.Contains(stderrBuf.String(), rawSessionCanary) {
		t.Fatalf("raw unvalidated form input leaked to structured audit log: %s", stderrBuf.String())
	}
	for _, entry := range filterLogForUI(log.Tail()) {
		if entry.Message == "session_revoke_denied" {
			if len(entry.Attrs) != 1 || entry.Attrs[0].Key != "actor" || entry.Attrs[0].Value != "viewer-only" {
				t.Fatalf("unexpected session_revoke_denied UI attrs: %+v", entry.Attrs)
			}
		}
	}

	// 2. Real reload failures carrying filesystem paths (watcher read error and
	// namestore snapshot write failure when NameStateDir is offline).
	const secretConfigPath = "/var/lib/gateway/secret-config-dir/gateway.sops.yaml"
	if err := svc.ReloadReadResult(nil, errors.New("open "+secretConfigPath+": permission denied")); err == nil {
		t.Fatal("expected ReloadReadResult error")
	}
	nameStateDir := nsCfg.NameStateDir
	if err := os.Rename(nameStateDir, nameStateDir+".offline"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Rename(nameStateDir+".offline", nameStateDir) })

	cutoffYAML := strings.Replace(string(plainYAML), "  agent-one:\n", "  agent-one:\n    identities_not_before: 2030-01-01T00:00:00Z\n", 1)
	if err := svc.Reload(encryptTestSOPSYAML(t, []byte(cutoffYAML), fileKey.Recipient().String())); err == nil {
		t.Fatal("expected Reload failure when NameStateDir is offline")
	}
	// Confirm the real producer logged the filesystem path in stderr's reason field...
	if !strings.Contains(stderrBuf.String(), nameStateDir) {
		t.Fatalf("expected stderr config_reload_failed to contain %q, got:\n%s", nameStateDir, stderrBuf.String())
	}

	// ...while /log renders both events without exposing any raw form input or path.
	logPage := viewerReq(http.MethodGet, "/log", nil)
	expectPage(t, logPage, http.StatusOK,
		[]string{
			"Agent access revocation denied",
			"viewer-only",
			"Config reload failed",
		},
		[]string{
			rawPrincipalCanary,
			rawSessionCanary,
			secretConfigPath,
			"secret-config-dir",
			nameStateDir,
		},
	)
}
