package statuspage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	ghsvc "github.com/rot256/agent-oidc-gateway/internal/github"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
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

func scanAuditPackages(t *testing.T, fset *token.FileSet, pkgs map[string]*auditScanPkg) (map[string][]string, map[string][]string, map[string][]string, map[string][]string, []string) {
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

	isEmptyStringLiteral := func(expr ast.Expr, pkg *auditScanPkg) bool {
		s, ok := evalStringLiteralOrConcat(expr, pkg.consts)
		return ok && s == ""
	}

	callExprHasClientKey := func(args []ast.Expr, startIdx int, sf *auditScanFile, pkg *auditScanPkg) bool {
		for i := startIdx; i < len(args); i += 2 {
			if s, ok := resolveConstArg(args[i], sf, pkg); ok && s == "client" {
				if i+1 >= len(args) || isEmptyStringLiteral(args[i+1], pkg) {
					return false
				}
				return true
			}
		}
		return false
	}

	compositeOrAppendHasClientKey := func(node ast.Node, sf *auditScanFile, pkg *auditScanPkg) bool {
		if node == nil {
			return false
		}
		found := false
		ast.Inspect(node, func(n ast.Node) bool {
			if found || n == nil {
				return false
			}
			switch x := n.(type) {
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "append" && len(x.Args) >= 3 && !x.Ellipsis.IsValid() {
					if callExprHasClientKey(x.Args, 1, sf, pkg) {
						found = true
						return false
					}
				}
			case *ast.CompositeLit:
				if len(x.Elts) >= 2 && callExprHasClientKey(x.Elts, 0, sf, pkg) {
					found = true
					return false
				}
			}
			return true
		})
		return found
	}

	// Discover attribute-building helpers (functions/methods with a return value
	// whose returned slice carries a "client" key, directly or transitively).
	attrHelpers := make(map[auditFuncKey]bool)
	for _, pkg := range pkgs {
		for key, fd := range pkg.funcs {
			if fd.decl.Body == nil || fd.decl.Type.Results == nil || len(fd.decl.Type.Results.List) == 0 {
				continue
			}
			if compositeOrAppendHasClientKey(fd.decl.Body, fd.file, pkg) {
				attrHelpers[key] = true
			}
		}
	}
	for {
		changed := false
		for _, oc := range allCalls {
			if oc.fn == nil || !oc.hasCallee || !attrHelpers[oc.callee] {
				continue
			}
			if oc.fn.decl.Type.Results == nil || len(oc.fn.decl.Type.Results.List) == 0 {
				continue
			}
			if !attrHelpers[oc.fn.key] {
				attrHelpers[oc.fn.key] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	callLookup := make(map[*ast.CallExpr]observedCall, len(allCalls))
	for _, oc := range allCalls {
		if oc.call != nil {
			callLookup[oc.call] = oc
		}
	}

	var sliceExprCarriesClient func(expr ast.Expr, sf *auditScanFile, pkg *auditScanPkg, fn *auditFuncDecl, depth int) bool
	sliceIdentCarriesClient := func(name string, sf *auditScanFile, pkg *auditScanPkg, fn *auditFuncDecl, depth int) bool {
		if fn == nil || fn.decl.Body == nil || depth > 6 {
			return false
		}
		matched := false
		ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
			if matched || n == nil {
				return false
			}
			as, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for i, lhs := range as.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name != name || i >= len(as.Rhs) {
					continue
				}
				rhs := as.Rhs[i]
				if fl, ok := rhs.(*ast.FuncLit); ok {
					if compositeOrAppendHasClientKey(fl.Body, sf, pkg) {
						matched = true
						return false
					}
					continue
				}
				if sliceExprCarriesClient(rhs, sf, pkg, fn, depth+1) {
					matched = true
					return false
				}
			}
			return true
		})
		return matched
	}

	sliceExprCarriesClient = func(expr ast.Expr, sf *auditScanFile, pkg *auditScanPkg, fn *auditFuncDecl, depth int) bool {
		if expr == nil || depth > 6 {
			return false
		}
		if compositeOrAppendHasClientKey(expr, sf, pkg) {
			return true
		}
		switch e := expr.(type) {
		case *ast.ParenExpr:
			return sliceExprCarriesClient(e.X, sf, pkg, fn, depth+1)
		case *ast.CallExpr:
			if fnIdent, ok := e.Fun.(*ast.Ident); ok && fnIdent.Name == "append" && len(e.Args) > 0 {
				if sliceExprCarriesClient(e.Args[0], sf, pkg, fn, depth+1) {
					return true
				}
				if e.Ellipsis.IsValid() && len(e.Args) == 2 && sliceExprCarriesClient(e.Args[1], sf, pkg, fn, depth+1) {
					return true
				}
			}
			if oc, ok := callLookup[e]; ok && oc.hasCallee && attrHelpers[oc.callee] {
				return true
			}
			if fnIdent, ok := e.Fun.(*ast.Ident); ok {
				return sliceIdentCarriesClient(fnIdent.Name, sf, pkg, fn, depth+1)
			}
		case *ast.Ident:
			return sliceIdentCarriesClient(e.Name, sf, pkg, fn, depth+1)
		}
		return false
	}

	callCarriesClient := func(oc observedCall, argIdx int, clientWrappers map[auditFuncKey]bool) bool {
		if oc.hasCallee && clientWrappers[oc.callee] {
			return true
		}
		if argIdx+1 >= len(oc.args) {
			return false
		}
		attrArgs := oc.args[argIdx+1:]
		if !oc.ellipsis {
			return callExprHasClientKey(attrArgs, 0, oc.sf, oc.pkg)
		}
		if callExprHasClientKey(attrArgs[:len(attrArgs)-1], 0, oc.sf, oc.pkg) {
			return true
		}
		return sliceExprCarriesClient(attrArgs[len(attrArgs)-1], oc.sf, oc.pkg, oc.fn, 0)
	}

	// Fixed-point discovery of forwarding wrappers that attach "client": a
	// forwarding wrapper qualifies iff it has at least one forwarding emission
	// and every forwarding emission in its body carries "client".
	clientWrappers := make(map[auditFuncKey]bool)
	for {
		changed := false
		for wKey, wParamIdx := range wrappers {
			if clientWrappers[wKey] {
				continue
			}
			sawForward := false
			allCarryClient := true
			for _, oc := range allCalls {
				if oc.fn == nil || oc.fn.key != wKey {
					continue
				}
				argIdx := oc.directArgIdx
				if argIdx < 0 && oc.hasCallee {
					if cIdx, ok := wrappers[oc.callee]; ok {
						argIdx = cIdx
					}
				}
				if argIdx < 0 || argIdx >= len(oc.args) {
					continue
				}
				argID, ok := oc.args[argIdx].(*ast.Ident)
				if !ok || argID.Name != oc.fn.paramNames[wParamIdx] {
					continue
				}
				sawForward = true
				if !callCarriesClient(oc, argIdx, clientWrappers) {
					allCarryClient = false
					break
				}
			}
			if sawForward && allCarryClient {
				clientWrappers[wKey] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	wrapperClientParam := make(map[auditFuncKey]int)
	for wKey := range clientWrappers {
		if targetPkg := pkgs[wKey.pkgDir]; targetPkg != nil {
			if fd := targetPkg.funcs[wKey]; fd != nil {
				for idx, pn := range fd.paramNames {
					if pn == "client" || pn == "clientID" {
						wrapperClientParam[wKey] = idx
						break
					}
				}
			}
		}
	}

	emitted := make(map[string][]string)
	emittedWithClient := make(map[string][]string)
	emittedWithoutClient := make(map[string][]string)
	emittedEmptyClient := make(map[string][]string)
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
		if callCarriesClient(oc, argIdx, clientWrappers) {
			emittedWithClient[eventName] = append(emittedWithClient[eventName], loc)
			if oc.hasCallee {
				if cpIdx, hasCP := wrapperClientParam[oc.callee]; hasCP && cpIdx < len(oc.args) {
					if isEmptyStringLiteral(oc.args[cpIdx], oc.pkg) {
						emittedEmptyClient[eventName] = append(emittedEmptyClient[eventName], loc)
					}
				}
			}
		} else {
			emittedWithoutClient[eventName] = append(emittedWithoutClient[eventName], loc)
		}
	}

	wrapperList := make([]string, 0, len(wrappers))
	for k := range wrappers {
		wrapperList = append(wrapperList, k.String())
	}
	slices.Sort(wrapperList)
	return emitted, emittedWithClient, emittedWithoutClient, emittedEmptyClient, wrapperList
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
		filepath.Join(repoRoot, "cmd", "baxter"),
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

	emitted, emittedWithClient, emittedWithoutClient, emittedEmptyClient, wrappers := scanAuditPackages(t, fset, pkgs)
	if len(emitted) == 0 {
		t.Fatal("AST scan found zero audit events")
	}

	wantWrappers := []string{
		"internal/credservice.(memoryCore).queueInfoLocked",
		"internal/credservice.(memoryCore).queueWarnLocked",
		"internal/gitgw.(Handler).logInfo",
		"internal/gitgw.(Handler).logWarn",
		"internal/github.(Service).logInfo",
		"internal/github.(Service).logWarn",
		"internal/hcloudproxy.(Handler).logAlert",
		"internal/hcloudproxy.(Handler).logWarn",
		"internal/sshgw.(boxConn).logRefused",
		"internal/sshgw.(boxConn).logWarn",
		"internal/sshgw.(gitConn).logWarn",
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
		"capability":       {},
		"client":           {},
		"code":             {},
		"confidence":       {},
		"deadline":         {},
		"decided_by":       {},
		"decider":          {},
		"decision":         {},
		"direction":        {},
		"exit_status":      {},
		"expires_at":       {},
		"expires_on":       {},
		"fallback":         {},
		"grant":            {},
		"instance":         {},
		"intent":           {},
		"lifetime":         {},
		"location":         {},
		"max_lifetime":     {},
		"model":            {},
		"operation":        {},
		"owner":            {},
		"permission":       {},
		"principal_id":     {},
		"agent_id":         {},
		"reason":           {},
		"ref":              {},
		"refresh":          {},
		"replaced_by":      {},
		"replaces":         {},
		"result":           {},
		"session":          {},
		"sessions_revoked": {},
		"stage":            {},
		"status":           {},
		"sub":              {},
		"target":           {},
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
			t.Errorf("allowlisted audit event %q is never emitted anywhere in cmd/baxter or internal", name)
		}
		for _, f := range fields {
			if _, ok := safeFieldSet[f]; !ok {
				t.Errorf("allowlisted audit event %q exposes non-safe or unreviewed attribute %q on /log", name, f)
			}
		}
		_, isOp := operatorUILogEvents[name]
		_, isUnattr := unattributedUILogEvents[name]
		if !isOp && !isUnattr {
			if len(emittedWithoutClient[name]) > 0 {
				t.Errorf("allowlisted client audit event %q is emitted without \"client\" attribute at %v", name, emittedWithoutClient[name])
			}
			if len(emittedWithClient[name]) == 0 {
				t.Errorf("allowlisted client audit event %q has zero \"client\"-attributed emitters", name)
			}
			// Only pre-auth refusal events that can fire before client authentication
			// succeeds may pass "" to a client-attaching wrapper on their pre-auth path.
			if name != "hcloud_proxy_denied" && name != "token_proxy_denied" {
				if len(emittedEmptyClient[name]) > 0 {
					t.Errorf("allowlisted post-auth client audit event %q passes empty \"\" client literal at %v", name, emittedEmptyClient[name])
				}
			}
		}
		if isUnattr {
			if len(emittedWithClient[name]) != len(emittedEmptyClient[name]) {
				t.Errorf("unattributed audit event %q must never attach a non-empty \"client\" attribute (with=%v empty=%v)",
					name, emittedWithClient[name], emittedEmptyClient[name])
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
			t.Errorf("excluded audit event %q is never emitted anywhere in cmd/baxter or internal", name)
		}
	}

	for name, locs := range emitted {
		_, allowed := uiLogFields[name]
		_, excluded := uiExcludedLogEvents[name]
		if !allowed && !excluded {
			t.Errorf("emitted audit event %q (at %v) is neither allowlisted in UILogFields nor listed in uiExcludedLogEvents", name, locs)
		}
	}

	for name := range operatorUILogEvents {
		if _, ok := uiLogFields[name]; !ok {
			t.Errorf("operatorUILogEvents entry %q is not in uiLogFields", name)
		}
		if _, both := unattributedUILogEvents[name]; both {
			t.Errorf("event %q is in both operatorUILogEvents and unattributedUILogEvents", name)
		}
		if _, both := clientAlertUILogEvents[name]; both {
			t.Errorf("event %q is in both operatorUILogEvents and clientAlertUILogEvents", name)
		}
	}
	for name := range unattributedUILogEvents {
		if _, ok := uiLogFields[name]; !ok {
			t.Errorf("unattributedUILogEvents entry %q is not in uiLogFields", name)
		}
		if _, both := clientAlertUILogEvents[name]; both {
			t.Errorf("event %q is in both unattributedUILogEvents and clientAlertUILogEvents", name)
		}
	}
	for name := range clientAlertUILogEvents {
		if _, ok := uiLogFields[name]; !ok {
			t.Errorf("clientAlertUILogEvents entry %q is not in uiLogFields", name)
		}
	}
	for _, authEvent := range []string{"ui_login_not_authorized", "ui_login_succeeded", "ui_logout"} {
		if _, bad := operatorUILogEvents[authEvent]; bad {
			t.Errorf("%s must not share the operator ring", authEvent)
		}
		if _, ok := unattributedUILogEvents[authEvent]; !ok {
			t.Errorf("%s must be routed to unattributedUILogEvents", authEvent)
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

func emitWithClientWrapper(sink *al.Logger, client, ev string) {
	sink.Info(ev, "client", client)
}

func runAll(ctx context.Context, c *sessionConn) {
	c.eng.audit.Info("via_chained_audit_field", "client", "c-1")
	c.eng.audit.Info("via_empty_direct_client", "client", "")
	c.eng.logger().Error("via_method_return_logger", "other", "client")
	c.emitOuter(403, "via_two_hop_wrapper")

	recorder := al.New(nil, 8)
	emitPkgHelper(recorder, events.ExportedEvent)
	emitWithClientWrapper(recorder, "c-2", "via_client_wrapper")
	emitWithClientWrapper(recorder, "", "via_empty_wrapper_client")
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

	emitted, emittedWithClient, emittedWithoutClient, emittedEmptyClient, wrappers := scanAuditPackages(t, fset, pkgs)
	for _, wantEvent := range []string{
		"via_chained_audit_field",
		"via_empty_direct_client",
		"via_method_return_logger",
		"via_two_hop_wrapper",
		"cross_pkg_const_event",
		"via_client_wrapper",
		"via_empty_wrapper_client",
		"via_slog_local",
		"via_slog_info_context",
	} {
		if len(emitted[wantEvent]) != 1 {
			t.Errorf("emitted[%q] = %v, want 1 location", wantEvent, emitted[wantEvent])
		}
	}
	for _, wantWithClient := range []string{"via_chained_audit_field", "via_client_wrapper"} {
		if len(emittedWithClient[wantWithClient]) != 1 || len(emittedWithoutClient[wantWithClient]) != 0 || len(emittedEmptyClient[wantWithClient]) != 0 {
			t.Errorf("client attribution for %q: with=%v without=%v empty=%v, want 1/0/0",
				wantWithClient, emittedWithClient[wantWithClient], emittedWithoutClient[wantWithClient], emittedEmptyClient[wantWithClient])
		}
	}
	for _, wantWithoutClient := range []string{"via_empty_direct_client", "via_method_return_logger", "via_two_hop_wrapper", "cross_pkg_const_event"} {
		if len(emittedWithClient[wantWithoutClient]) != 0 || len(emittedWithoutClient[wantWithoutClient]) != 1 {
			t.Errorf("client attribution for %q: with=%v without=%v, want 0/1",
				wantWithoutClient, emittedWithClient[wantWithoutClient], emittedWithoutClient[wantWithoutClient])
		}
	}
	if len(emittedEmptyClient["via_empty_wrapper_client"]) != 1 {
		t.Errorf("emittedEmptyClient[via_empty_wrapper_client] = %v, want 1", emittedEmptyClient["via_empty_wrapper_client"])
	}
	wantWrappers := []string{
		"internal/worker.(sessionConn).emitInner",
		"internal/worker.(sessionConn).emitOuter",
		"internal/worker.emitPkgHelper",
		"internal/worker.emitWithClientWrapper",
	}
	if !slices.Equal(wrappers, wantWrappers) {
		t.Errorf("discovered wrappers = %v, want %v", wrappers, wantWrappers)
	}
}

func TestUILogAutoDecisionExplanation(t *testing.T) {
	log := auditlog.New(io.Discard, 10)
	log.Info("auto_decision", "decision", "deny", "reason", "Outside <branch>", "prompt", "private-task-text")
	request := renderTestUI(t, &reviewRenderService{}, log)
	expectPage(t, request(http.MethodGet, "/log", nil), http.StatusOK,
		[]string{"Outside &lt;branch&gt;"}, []string{"private-task-text", "Outside <branch>"})
}

func TestUILogBackendFieldAllowlists(t *testing.T) {
	log := auditlog.New(io.Discard, 50)

	log.Info("github_tool_call", "session", "sess-gh", "grant", "gr-gh", "tool", "pr_view", "status", 200, "repo", "private-org/secret-repo")
	log.Info("git_op", "session", "sess-git", "grant", "gr-git", "repo", "private-org/secret-repo", "direction", "push", "refs", "refs/heads/agent/a/secret", "result", "ok", "exit_status", 0)
	log.Warn("git_relay_failed", "session", "sess-git", "grant", "gr-git", "repo", "private-org/failed-repo", "direction", "fetch", "exit_status", 255, "reason", "output_incomplete", "log_id", "private-log-id")
	log.Info("ssh_box_channel", "session", "sess-ssh", "grant", "gr-ssh", "box", "secret-box", "account", "root", "operation", "exec", "command_bytes", 42, "exit_status", 0)
	log.Info("token_proxy_request", "session", "sess-tok", "grant", "gr-tok", "secret_name", "secret-api-key", "destination", "https://private.internal", "method", "POST", "status", 200)
	log.Info("aws_credentials_issued", "session", "sess-aws", "grant", "gr-aws", "source_identity", "private-src", "expires_at", "2026-12-08T01:00:00Z")
	log.Info("hcloud_proxy_request", "session", "sess-hc", "grant", "gr-hc", "project", "private-hcloud-proj", "route", "/servers", "resource_id", "9999", "status", 200)
	log.Error("hcloud_project_mismatch", "alert", true, "session", "sess-hc", "grant", "gr-hc", "project", "wrong-proj", "approved_project", "private-hcloud-proj", "status", 403)
	log.Info("cloudflare_token_minted", "grant", "gr-cf", "scope", "dns", "target", "secret-zone.example", "cloudflare_id", "cf-id-1", "expires_on", "2026-12-08T02:00:00Z")
	log.Warn("cloudflare_resource_mismatch", "alert", true, "session", "sess-cf", "principal_id", "pid-cf", "grant", "gr-cf", "bearer_id", "br-cf")
	log.Info("bearer_issued", "principal_id", "pid-br", "grant", "gr-br", "bearer_id", "br-1", "expires_at", "2026-12-08T04:00:00Z", "project", "private-hcloud-proj")
	log.Info("bearer_reused", "principal_id", "pid-br", "grant", "gr-br", "bearer_id", "br-1", "expires_at", "2026-12-08T05:00:00Z", "project", "private-hcloud-proj")
	log.Warn("bearer_peer_mismatch", "principal_id", "pid-br", "bearer_id", "br-1")
	log.Info("grant_released", "principal_id", "pid-rel", "grant", "gr-rel")

	request := renderTestUI(t, &reviewRenderService{}, log)
	page := request(http.MethodGet, "/log", nil)
	expectPage(t, page, http.StatusOK,
		[]string{
			"GitHub Tool Call", "sess-gh", "gr-gh", "pr_view",
			"Git Operation", "sess-git", "gr-git", "push",
			"Git Relay Failed", "fetch", "255", "output_incomplete",
			"SSH Box Channel", "sess-ssh", "gr-ssh", "exec",
			"Token Proxy Request", "sess-tok", "gr-tok",
			"AWS Credentials Issued", "sess-aws", "gr-aws",
			"Hetzner Proxy Request", "sess-hc", "gr-hc",
			"Hetzner Project Mismatch",
			"Cloudflare Token Minted", "gr-cf",
			"Cloudflare Resource Mismatch", "sess-cf", "pid-cf", "br-cf",
			"Bearer Issued", "pid-br", "gr-br", "br-1", "2026-12-08 04:00 UTC",
			"Bearer Reused", "2026-12-08 05:00 UTC",
			"Bearer Peer Mismatch",
			"Grant Released", "pid-rel", "gr-rel",
		},
		[]string{
			"private-org/secret-repo",
			"private-org/failed-repo",
			"private-log-id",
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

func TestUILogTailNotFlushableByOneClient(t *testing.T) {
	log := auditlog.New(io.Discard, 24)
	request := renderTestUI(t, &reviewRenderService{}, log)

	// Operator & honest client events recorded before the floods.
	log.Info("config_reloaded")
	log.Info("identity_authority_started", "session", "sess-honest", "principal_id", "pid-honest", "client", "client-honest")
	log.Info("grant_approved", "session", "sess-honest", "grant", "gr-honest", "client", "client-honest")
	log.Info("commit_signed", "session", "sess-honest", "grant", "gr-honest", "client", "client-honest")

	// 1. Enrollment-only & control-plane flood: 10,000 excluded control logs
	// must never enter any /log ring.
	for i := range 10000 {
		log.Info("gw_control_request", "method", "POST", "route", "/gw/v1/enroll",
			"client", "client-noisy", "principal_id", fmt.Sprintf("pid-enroll-only-%d", i), "outcome", "ok", "duration_ms", 1)
		if i < 400 {
			log.Info("agent_control", "method", "GET", "route", "/gw/v1/capabilities", "principal_id", "pid-noisy", "status", 200, "duration_ms", i)
			log.Info("request_created", "session", "sess-noisy-0", "request", fmt.Sprintf("req-%d", i))
		}
	}

	// 2. Single compromised client ("client-noisy") churning 10,000 authorities
	// with 3 grants each (30,000 grants) rotates only client-noisy's ring.
	for id := range 10000 {
		sessID := fmt.Sprintf("sess-noisy-%d", id)
		pid := fmt.Sprintf("pid-noisy-%d", id)
		log.Info("identity_authority_started", "session", sessID, "principal_id", pid, "client", "client-noisy")
		for g := range 3 {
			grantID := fmt.Sprintf("gr-noisy-%d-%d", id, g)
			log.Info("grant_auto_approved", "session", sessID, "grant", grantID, "client", "client-noisy")
			if id < 12 && g == 0 {
				log.Error("token_destination_mismatch", "alert", true, "session", sessID, "grant", grantID, "status", 403, "client", "client-noisy")
			}
		}
		if id >= 9996 {
			log.Warn("ssh_request_refused", "session", sessID, "type", "pty-req", "client", "client-noisy")
		}
		log.Info("identity_authority_ended", "session", sessID, "principal_id", pid, "client", "client-noisy", "reason", "revoked_by_owner")
	}

	// Honest client's direct-client-attributed alert and events land in
	// client-honest's ring, with bearer_peer_mismatch preserved in its alert
	// sub-ring even after >8 ordinary client-honest events and an unattributed flood.
	log.Warn("bearer_peer_mismatch", "principal_id", "pid-honest", "bearer_id", "br-honest-alert", "client", "client-honest")
	for range 6 {
		log.Warn("ssh_request_refused", "session", "sess-honest", "type", "env", "client", "client-honest")
	}
	log.Info("github_tool_call", "session", "sess-honest", "grant", "gr-honest", "tool", "pr_view", "status", 200, "client", "client-honest")
	log.Info("cloudflare_token_minted", "grant", "gr-honest", "expires_on", "2026-12-08T03:00:00Z", "client", "client-honest")
	log.Info("grant_revoked", "session", "sess-honest", "grant", "gr-revoked", "actor", "alice-owner")

	// 3. Unauthenticated refusal + UI sign-in/logout flood AFTER honest events:
	// rotates the 16-entry unattributed ring without touching operator or client-honest.
	for i := range 200 {
		log.Info("ui_login_succeeded", "sub", fmt.Sprintf("limited-user-%d", i))
		log.Info("ui_logout", "sub", fmt.Sprintf("limited-user-%d", i))
		log.Warn("ssh_auth_rejected", "reason", "invalid_certificate")
		log.Warn("ssh_auth_rejected", "session", fmt.Sprintf("stale-sess-%d", i), "reason", "session_not_live")
		log.Warn("token_proxy_denied", "reason", "invalid_token", "status", 401)
	}

	page := request(http.MethodGet, "/log", nil)
	expectPage(t, page, http.StatusOK,
		[]string{
			"Config Reloaded",
			"Grant Approved", "gr-honest",
			"Grant Revoked", "gr-revoked",
			"Bearer Peer Mismatch", "br-honest-alert",
			"GitHub Tool Call", "pr_view",
			"Cloudflare Token Minted",
			"Token Destination Mismatch",
			"SSH Request Refused",
		},
		[]string{
			"req-0",
			"/gw/v1/capabilities",
		},
	)

	// Verify saturating operator, unattributed, and >maxUILogClients client rings
	// never exceeds 200 retained entries and evicts the least-recently-active client.
	tail := newUILogTail()
	for range 100 {
		tail.Record(auditlog.Entry{Message: "config_reloaded"})
		tail.Record(auditlog.Entry{Message: "ui_login_not_authorized", Attrs: []auditlog.Attr{{Key: "sub", Value: "denied"}}})
	}
	evictedKey := auditlog.ClientRingKey("overflow-client-0")
	for c := range maxUILogClients + 3 {
		name := fmt.Sprintf("overflow-client-%d", c)
		ck := auditlog.ClientRingKey(name)
		sess := fmt.Sprintf("overflow-sess-%d", c)
		for range 20 {
			tail.Record(auditlog.Entry{
				Message:   "identity_authority_started",
				ClientKey: ck,
				Attrs:     []auditlog.Attr{{Key: "session", Value: sess}, {Key: "principal_id", Value: fmt.Sprintf("p-%d", c)}, {Key: "client", Value: name}},
			})
			tail.Record(auditlog.Entry{
				Message:   "token_destination_mismatch",
				ClientKey: ck,
				Attrs:     []auditlog.Attr{{Key: "alert", Value: "true"}, {Key: "session", Value: sess}, {Key: "grant", Value: "g"}, {Key: "status", Value: "403"}},
			})
		}
	}
	snap := tail.Snapshot()
	if len(snap) != 200 {
		t.Fatalf("saturated Snapshot() len = %d, want 200", len(snap))
	}
	tail.mu.Lock()
	_, stillPresent := tail.clients[evictedKey]
	tail.mu.Unlock()
	if stillPresent {
		t.Fatal("least-recently-active overflow-client-0 was not evicted when maxUILogClients was exceeded")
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

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitForCondition(t *testing.T, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if !time.Now().Before(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(5 * time.Millisecond)
	}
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
status-page:
  addr: 127.0.0.1:8444
  cert: /tmp/status.crt
  key: /tmp/status.key
idp:
  issuer: https://idp.example
  client-id: gateway-gw1
clients:
  agent-one:
    token-hash: "` + config.HashClientToken(clientTok) + `"
credential-groups:
  all-github: ["github:* *"]
access:
  "gateway:sessions": ["user:approver-1", "user:viewer-only"]
  "gateway:revoke": ["user:approver-1"]
  all-github: "none"
lifetimes:
  idle: 1h
github:
  token: ghp_test_token_value
  ssh-key: |
    ` + sshKeyIndent + `
  host-keys: ["ssh-ed25519 AAAA"]
  identity: { name: Owner, email: owner@example.com }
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

	var stderrBuf syncLogBuffer
	log := auditlog.New(&stderrBuf, 200)
	svc, err := credservice.NewManager(encYAML, loadOpts, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// Enroll a live agent identity so we have both a real live principal/session
	// and unvalidated attacker form strings.
	peerReq, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, clientTok)
	liveID, err := svc.Admit(peerReq)
	if err != nil {
		t.Fatal(err)
	}
	accessRes, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: liveID,
		Lifetime: "1h",
		Pairs:    []credservice.PairInput{{Permission: "github:contents:read", Target: "acme/widgets"}},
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

	// Wait for the 3 service-emitted session_revoke_denied records (POST /revoke/identity
	// returns 403 at the statuspage ACL gate before calling RevokeIdentity) to finish
	// draining asynchronously to stderr.
	waitForCondition(t, "3 session_revoke_denied audit records", func() bool {
		return strings.Count(stderrBuf.String(), `"msg":"session_revoke_denied"`) == 3
	})

	// Verify stderr itself omitted the unknown raw form values and UI snapshot
	// stripped session/principal_id even when known.
	if strings.Contains(stderrBuf.String(), rawPrincipalCanary) || strings.Contains(stderrBuf.String(), rawSessionCanary) {
		t.Fatalf("raw unvalidated form input leaked to structured audit log: %s", stderrBuf.String())
	}
	for _, entry := range h.uiLog.Snapshot() {
		if entry.Message == "session_revoke_denied" {
			if len(entry.Attrs) != 1 || entry.Attrs[0].Key != "actor" || entry.Attrs[0].Value != "viewer-only" {
				t.Fatalf("unexpected session_revoke_denied UI attrs: %+v", entry.Attrs)
			}
		}
	}

	// 2. Real reload failures carrying filesystem paths (watcher read error and
	// namestore snapshot write failure when NameStateDir is offline).
	const secretConfigPath = "/var/lib/baxter/secret-config-dir/baxter.sops.yaml"
	if err := svc.ReloadReadResult(nil, errors.New("open "+secretConfigPath+": permission denied")); err == nil {
		t.Fatal("expected ReloadReadResult error")
	}
	nameStateDir := nsCfg.NameStateDir
	if err := os.Rename(nameStateDir, nameStateDir+".offline"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Rename(nameStateDir+".offline", nameStateDir) })

	cutoffYAML := strings.Replace(string(plainYAML), "  agent-one:\n", "  agent-one:\n    identities-not-before: 2030-01-01T00:00:00Z\n", 1)
	if err := svc.Reload(encryptTestSOPSYAML(t, []byte(cutoffYAML), fileKey.Recipient().String())); err == nil {
		t.Fatal("expected Reload failure when NameStateDir is offline")
	}
	waitForCondition(t, "2 config_reload_failed audit records", func() bool {
		return strings.Count(stderrBuf.String(), `"msg":"config_reload_failed"`) == 2
	})
	// Confirm config_reload_failed logs only fixed ReloadFailure codes and never filesystem paths.
	if strings.Contains(stderrBuf.String(), nameStateDir) || strings.Contains(stderrBuf.String(), secretConfigPath) {
		t.Fatalf("stderr config_reload_failed must not leak filesystem paths, got:\n%s", stderrBuf.String())
	}
	if !strings.Contains(stderrBuf.String(), `"reason":"read_failed"`) || !strings.Contains(stderrBuf.String(), `"reason":"enrollment_activation_failed"`) {
		t.Fatalf("expected fixed ReloadFailure reasons in stderr, got:\n%s", stderrBuf.String())
	}

	// ...while /log renders both events without exposing any raw form input or path.
	logPage := viewerReq(http.MethodGet, "/log", nil)
	expectPage(t, logPage, http.StatusOK,
		[]string{
			"Agent Access Revocation Denied",
			"viewer-only",
			"Config Reload Failed",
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

func TestUILogDeniedLoginsAndAWSUnionsIsolatedAcrossRealEmitters(t *testing.T) {
	nowFn := time.Now

	var failSTS atomic.Bool
	stsSrv := stsfake.NewServer(t, nowFn, func(r *http.Request, call stsfake.Call) bool {
		return !failSTS.Load()
	})

	const (
		awsTmpl    = "fixed"
		awsRes1    = "arn:aws:s3:::bucket-one/obj"
		awsRes2    = "arn:aws:s3:::bucket-two/obj"
		awsRoleARN = "arn:aws:iam::123456789012:role/fixture"
		awsSessPol = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"},{"Effect":"Allow","Action":"sts:GetScopedCredentials","Resource":"*","Condition":{"NumericLessThanEqualsIfExists":{"sts:DurationSeconds":"900"}}}]}`
	)
	tokAlpha := "gwc_alpha" + enrolled.Token[len("gwc_alpha"):]
	tokBeta := "gwc_beta_" + enrolled.Token[len("gwc_beta_"):]

	cfg := enrolled.Config(t, testStatusConfig(), nowFn())
	cfg.AgentIdentity.CertLifetime = config.Duration(48 * time.Hour)
	cfg.Clients = map[string]config.ClientConfig{
		"client-alpha": {TokenHash: config.HashClientToken(tokAlpha), MaxSessions: 1000},
		"client-beta":  {TokenHash: config.HashClientToken(tokBeta), MaxSessions: 1000},
	}
	cfg.CredentialGroups["aws-auto"] = []string{"aws:assume " + awsTmpl}
	cfg.Access["aws-auto"] = &config.AccessEntry{None: true}
	cfg.Access[config.BuiltinPermSessions] = &config.AccessEntry{Principals: []string{"user:approver-1", "user:viewer-only"}}
	cfg.Access["boxes"] = &config.AccessEntry{Principals: []string{"user:approver-1", "user:boxes-only"}}
	cfg.AWS = aws.Config{
		Region: "us-east-1", STSEndpointURL: stsSrv.URL, AccessKeyID: "fixture-key", SecretAccessKey: secret.New("fixture-secret"),
		Templates: map[string]aws.Template{
			awsTmpl: {
				RoleARN:           awsRoleARN,
				SessionPolicy:     awsSessPol,
				ExternalID:        "ext-fixture",
				SourceIPFromAgent: new(false),
				AllowedRegions:    []string{"us-east-1"},
			},
		},
	}

	log := auditlog.New(io.Discard, 32)
	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithClock(nowFn), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	auth := &stubUIAuth{}
	h := NewHandler(svc, auth, log, "gw1")
	ts, httpClient := newStatusTLSServer(t, h)

	// 1. Real config reload, approval, and revocation in the operator ring.
	log.Info("config_reloaded")
	auth.sub = "approver-1"
	auth.username = "approver-1"
	ownerCookie := signIn(t, httpClient, ts.URL, auth)

	peerBeta, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, tokBeta)
	idBeta, err := svc.Admit(peerBeta)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: idBeta,
		Lifetime: "1h",
		Pairs:    []credservice.PairInput{{Permission: "github:contents:read", Target: "acme/widgets"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approveView, err := svc.ApprovePageView(t.Context(), pending.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	approveCtx := approveCtx(t.Context(), approveView)
	approved, err := svc.ApproveRequest(approveCtx, pending.RequestID, "approver-1", nil)
	if err != nil || approved.GrantID == "" {
		t.Fatalf("ApproveRequest: %v %+v", err, approved)
	}
	approvedGrantID := approved.GrantID

	// Add two AWS resource grants on client-beta so targetless vending uses a
	// synthetic multi-grant gr_union-... ID, and exercise both issued and
	// unavailable union events through credservice + aws.Vendor.
	agentControl := func(peer *http.Request, route, payload string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, enrolled.Origin+route, strings.NewReader(payload))
		req.TLS = peer.TLS
		rec := httptest.NewRecorder()
		svc.AgentHandler().ServeHTTP(rec, req)
		return rec
	}
	for _, resARN := range []string{awsRes1, awsRes2} {
		rec := agentControl(peerBeta, "/gw/v1/requests",
			fmt.Sprintf(`{"pairs":[{"permission":"aws:assume","target":%q,"lifetime":"1h"}]}`, awsTmpl+"@"+resARN))
		if rec.Code != http.StatusOK {
			t.Fatalf("beta AWS grant request failed: %d %s", rec.Code, rec.Body.String())
		}
	}
	if rec := agentControl(peerBeta, "/gw/v1/aws/credentials", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("beta AWS union vend failed: %d %s", rec.Code, rec.Body.String())
	}

	// Second client-beta identity for an unavailable multi-grant union vend.
	peerBetaFail, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, tokBeta)
	for _, resARN := range []string{awsRes1, awsRes2} {
		if rec := agentControl(peerBetaFail, "/gw/v1/requests",
			fmt.Sprintf(`{"pairs":[{"permission":"aws:assume","target":%q,"lifetime":"1h"}]}`, awsTmpl+"@"+resARN)); rec.Code != http.StatusOK {
			t.Fatalf("beta-fail AWS grant request: %d %s", rec.Code, rec.Body.String())
		}
	}
	failSTS.Store(true)
	if rec := agentControl(peerBetaFail, "/gw/v1/aws/credentials", `{}`); rec.Code != http.StatusBadGateway {
		t.Fatalf("beta-fail AWS union vend = %d, want 502: %s", rec.Code, rec.Body.String())
	}
	failSTS.Store(false)

	// Revoke the approved GitHub grant as owner so grant_revoked is in operator ring.
	if err := svc.RevokeGrant(t.Context(), pending.SessionID, approvedGrantID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}

	// Capture client-beta's synthetic gr_union-... IDs from the UI log snapshot
	// once the async provider/revoke audit queue drains.
	var betaIssuedUnionID, betaUnavailUnionID string
	var sawGrantRevoked bool
	waitForCondition(t, "client-beta gr_union and grant_revoked audit records", func() bool {
		betaIssuedUnionID, betaUnavailUnionID, sawGrantRevoked = "", "", false
		for _, e := range h.uiLog.Snapshot() {
			if e.Message == "grant_revoked" {
				sawGrantRevoked = true
			}
			gid := entryAttr(e, "grant")
			if strings.HasPrefix(gid, "gr_union-") {
				switch e.Message {
				case aws.AuditCredentialsIssued:
					betaIssuedUnionID = gid
				case aws.AuditCredentialsUnavailable:
					betaUnavailUnionID = gid
				}
			}
		}
		return betaIssuedUnionID != "" && betaUnavailUnionID != "" && sawGrantRevoked
	})

	// 2. Flood 120 real denied OIDC login callbacks (ui_login_not_authorized)
	// and 120 unauthorized revoke-all attempts (all_revoke_denied).
	attemptDeniedLogin := func(idx int) {
		resp, err := httpClient.Get(ts.URL + "/login")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		csrf := extractCSRF(t, string(body))
		var csrfCookie *http.Cookie
		for _, c := range resp.Cookies() {
			if c.Name == loginCSRFCookieName {
				csrfCookie = c
			}
		}
		reqStart, _ := http.NewRequest(http.MethodPost, ts.URL+"/login", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
		reqStart.AddCookie(csrfCookie)
		reqStart.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqStart.Header.Set("Origin", ts.URL)
		resp, err = httpClient.Do(reqStart)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		var txCookie *http.Cookie
		for _, c := range resp.Cookies() {
			if c.Name == loginTxCookieName {
				txCookie = c
			}
		}
		auth.mu.Lock()
		state := auth.lastState
		auth.sub = fmt.Sprintf("intruder-%d", idx)
		auth.username = auth.sub
		auth.mu.Unlock()

		cbReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?code=ok&state="+url.QueryEscape(state), nil)
		cbReq.AddCookie(txCookie)
		cbResp, err := httpClient.Do(cbReq)
		if err != nil {
			t.Fatal(err)
		}
		cbResp.Body.Close()
		if cbResp.StatusCode != http.StatusForbidden {
			t.Fatalf("denied callback status = %d, want 403", cbResp.StatusCode)
		}
	}
	for i := range 80 {
		attemptDeniedLogin(i)
		_ = svc.RevokeGrant(t.Context(), pending.SessionID, approvedGrantID, "viewer-only", nil)
		_, _ = svc.RevokeAll(t.Context(), "viewer-only", nil)

		// Also exercise successful sign-in and logout by a limited account
		// ("boxes-only", permitted to sign in for boxes approvals without /log
		// access) so routine sign-in/logout traffic cannot rotate operator rows.
		auth.mu.Lock()
		auth.sub = "boxes-only"
		auth.username = "boxes-only"
		auth.mu.Unlock()
		limitedCookie := signIn(t, httpClient, ts.URL, auth)

		// Verify limited account cannot view /log, yet can still log out cleanly.
		deniedLogReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/log", nil)
		deniedLogReq.AddCookie(limitedCookie)
		deniedLogResp, err := httpClient.Do(deniedLogReq)
		if err != nil {
			t.Fatal(err)
		}
		deniedLogBody, _ := io.ReadAll(deniedLogResp.Body)
		deniedLogResp.Body.Close()
		if deniedLogResp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET /log by boxes-only = %d, want 403", deniedLogResp.StatusCode)
		}
		logoutCSRF := extractCSRF(t, string(deniedLogBody))
		logoutReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/logout",
			strings.NewReader(url.Values{"csrf_token": {logoutCSRF}}.Encode()))
		logoutReq.AddCookie(limitedCookie)
		logoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		logoutReq.Header.Set("Origin", ts.URL)
		logoutResp, err := httpClient.Do(logoutReq)
		if err != nil {
			t.Fatal(err)
		}
		logoutResp.Body.Close()
		if logoutResp.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST /logout by boxes-only = %d, want 303", logoutResp.StatusCode)
		}
	}

	// Denied sign-ins come from people Baxter has not authenticated, so
	// they stay out of Baxter log window.
	for _, line := range log.Window().Lines {
		if strings.Contains(string(line), `"msg":"ui_login_not_authorized"`) {
			t.Fatalf("a denied sign-in entered Baxter log window: %s", line)
		}
	}

	// Confirm zero sign-in or logout records entered the operator ring.
	h.uiLog.mu.Lock()
	opEntries := h.uiLog.operator.appendAll(nil)
	h.uiLog.mu.Unlock()
	for _, se := range opEntries {
		if se.entry.Message == "ui_login_succeeded" || se.entry.Message == "ui_logout" {
			t.Fatalf("authentication event %q entered operator ring", se.entry.Message)
		}
	}

	// 3. Flood client-alpha multi-grant AWS union vends & failures + unattributed
	// refusals; if client-beta's gr_union-... rows had landed in unattributed or
	// shared a global ring, this flood would evict them.
	for i := range 20 {
		peerAlpha, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, tokAlpha)
		for _, resARN := range []string{awsRes1, awsRes2} {
			rec := agentControl(peerAlpha, "/gw/v1/requests",
				fmt.Sprintf(`{"pairs":[{"permission":"aws:assume","target":%q,"lifetime":"1h"}]}`, awsTmpl+"@"+resARN))
			if rec.Code != http.StatusOK {
				t.Fatalf("alpha AWS grant: %d %s", rec.Code, rec.Body.String())
			}
		}
		failSTS.Store(i%2 == 1)
		_ = agentControl(peerAlpha, "/gw/v1/aws/credentials", `{}`)
	}
	failSTS.Store(false)
	for range 60 {
		log.Warn("token_proxy_denied", "reason", "invalid_token", "status", 401)
	}

	logReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/log", nil)
	logReq.AddCookie(ownerCookie)
	logResp, err := httpClient.Do(logReq)
	if err != nil {
		t.Fatal(err)
	}
	logBytes, _ := io.ReadAll(logResp.Body)
	logResp.Body.Close()
	if logResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /log = %d", logResp.StatusCode)
	}
	logHTML := string(logBytes)

	for _, want := range []string{
		"Config Reloaded",
		"Grant Approved",
		approvedGrantID,
		"Grant Revoked",
		"AWS Credentials Issued",
		betaIssuedUnionID,
		"AWS Credentials Unavailable",
		betaUnavailUnionID,
	} {
		if !strings.Contains(logHTML, want) {
			t.Errorf("/log missing expected preserved entry %q after login/logout and AWS union floods\n%s", want, logHTML)
		}
	}
}

func TestUILogDistinctClientsDoNotShareRing(t *testing.T) {
	const (
		clientEast = "boroughs_east"
		clientWest = "boroughs_west"
	)
	tokEast := "gwc_east_" + enrolled.Token[len("gwc_east_"):]
	tokWest := "gwc_west_" + enrolled.Token[len("gwc_west_"):]

	cfg := enrolled.Config(t, testStatusConfig(), time.Now())
	cfg.Clients = map[string]config.ClientConfig{
		clientEast: {TokenHash: config.HashClientToken(tokEast), MaxSessions: 1000},
		clientWest: {TokenHash: config.HashClientToken(tokWest), MaxSessions: 1000},
	}
	cfg.Secrets = map[string]secretpolicy.SecretConfig{
		"api": {
			Value:        secret.New("super-secret-upstream-token"),
			Destinations: []string{"https://api.example.internal"},
			Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		},
		"raw-env": {
			Value: secret.New("raw-secret-payload-not-for-log"),
			Raw:   true,
		},
	}
	cfg.CredentialGroups["auto-all"] = []string{"github:contents:read *", "token:use *"}
	cfg.Access["auto-all"] = &config.AccessEntry{None: true}
	maxRaw := int32(1)
	cfg.CredentialGroups["raw-auto"] = []string{"token:raw raw-env"}
	cfg.Access["raw-auto"] = &config.AccessEntry{None: true, MaxRedemptions: &maxRaw}

	log := auditlog.New(io.Discard, 32)
	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	request := renderTestUI(t, svc, log)
	agentControl := func(peer *http.Request, route, payload string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, enrolled.Origin+route, strings.NewReader(payload))
		req.TLS = peer.TLS
		req.RemoteAddr = "198.51.100.10:4242"
		rec := httptest.NewRecorder()
		svc.AgentHandler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Honest client "boroughs_east" enrolls, acquires a token:use grant, and
	// issues a derived bearer.
	peerEast, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, tokEast)
	idEast, err := svc.Admit(peerEast)
	if err != nil {
		t.Fatal(err)
	}
	eastRes, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: idEast,
		Lifetime: "1h",
		Pairs:    []credservice.PairInput{{Permission: "token:use", Target: "api@https://api.example.internal"}},
	})
	if err != nil || eastRes.SessionID == "" || eastRes.GrantID == "" {
		t.Fatalf("east RequestAccess: %v %+v", err, eastRes)
	}

	bearerRec := agentControl(peerEast, "/gw/v1/bearers", `{"audience":"token/api@https://api.example.internal"}`)
	if bearerRec.Code != http.StatusOK {
		t.Fatalf("east bearer issue = %d %s", bearerRec.Code, bearerRec.Body.String())
	}
	var eastBearer struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(bearerRec.Body.Bytes(), &eastBearer); err != nil {
		t.Fatal(err)
	}

	// Exercise both grant-end paths on boroughs_east while its 1h token:use grant
	// keeps the authority open:
	// (a) single-use token:raw grant (max-redemptions: 1) spent via /gw/v1/raw/redeem,
	// (b) short-lived grant expiring on its timer (memoryCore.expireGrantContext).
	oneRedemption := 1
	eastRawRes, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: idEast,
		Lifetime: "1h",
		Pairs: []credservice.PairInput{{
			Permission:     "token:raw",
			Target:         "raw-env",
			MaxRedemptions: &oneRedemption,
		}},
	})
	if err != nil || eastRawRes.GrantID == "" {
		t.Fatalf("east raw RequestAccess: %v %+v", err, eastRawRes)
	}
	rawRedeemRec := agentControl(peerEast, "/gw/v1/raw/redeem",
		`{"available_value_bytes":1024,"items":[{"secret":"raw-env","max_value_bytes":1024}]}`)
	if rawRedeemRec.Code != http.StatusOK {
		t.Fatalf("east raw redeem = %d %s", rawRedeemRec.Code, rawRedeemRec.Body.String())
	}

	eastShortRes, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: idEast,
		Lifetime: "25ms",
		Pairs:    []credservice.PairInput{{Permission: "github:contents:read", Target: "acme/widgets"}},
	})
	if err != nil || eastShortRes.GrantID == "" {
		t.Fatalf("east short-lived RequestAccess: %v %+v", err, eastShortRes)
	}
	tail := attachUILogTail(log)
	deadline := time.Now().Add(2 * time.Second)
	sawTimerExpired := false
	for !sawTimerExpired && time.Now().Before(deadline) {
		for _, e := range tail.Snapshot() {
			if e.Message == "grant_expired" && entryAttr(e, "grant") == eastShortRes.GrantID {
				sawTimerExpired = true
				break
			}
		}
		if !sawTimerExpired {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if !sawTimerExpired {
		t.Fatalf("timed out waiting for timer-driven grant_expired on %s", eastShortRes.GrantID)
	}

	// Exercise real GitHub tool denial (Identity.Client) and real tokenproxy
	// destination mismatch alert (TokenAuthResult.Client) on boroughs_east.
	gh := ghsvc.NewService(svc, log)
	if _, err := gh.IssueCreate(t.Context(), ghsvc.IssueCreateInput{
		Identity: idEast,
		Repo:     "acme/widgets",
		Title:    "ungranted issue create",
	}); !errors.Is(err, credservice.ErrAccessDenied) {
		t.Fatalf("gh.IssueCreate = %v, want ErrAccessDenied", err)
	}
	tp := tokenproxy.NewHandler(svc, log)
	destMismatchReq := httptest.NewRequest(http.MethodGet, enrolled.Origin+"/fwd/https/wrong.example.internal/v1", nil)
	destMismatchReq.TLS = peerEast.TLS
	destMismatchReq.RemoteAddr = "198.51.100.10:4242"
	destMismatchReq.Header.Set("Authorization", "Bearer "+eastBearer.Token)
	destMismatchRec := httptest.NewRecorder()
	if authenticated, ok := svc.AdmitForwarding(destMismatchRec, destMismatchReq); ok {
		tp.ServeHTTP(destMismatchRec, authenticated)
	}
	if destMismatchRec.Code != http.StatusForbidden {
		t.Fatalf("tokenproxy destination mismatch = %d, want 403", destMismatchRec.Code)
	}

	// 2. Real enrollment-only churn + multi-grant RevokeIdentity teardown churn on
	// "boroughs_west".
	for range 25 {
		// Enrollment-only identity that never starts an authority.
		_, _ = enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, tokWest)

		// Active identity with 2 grants torn down via RevokeIdentity (no per-grant audit records).
		peerWest, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, tokWest)
		idWest, err := svc.Admit(peerWest)
		if err != nil {
			t.Fatal(err)
		}
		wRec := agentControl(peerWest, "/gw/v1/requests",
			`{"pairs":[{"permission":"github:contents:read","target":"acme/widgets","lifetime":"1h"},{"permission":"token:use","target":"api@https://api.example.internal","lifetime":"1h"}]}`)
		if wRec.Code != http.StatusOK {
			t.Fatalf("west grant request = %d %s", wRec.Code, wRec.Body.String())
		}
		wBearerRec := agentControl(peerWest, "/gw/v1/bearers", `{"audience":"token/api@https://api.example.internal"}`)
		if wBearerRec.Code != http.StatusOK {
			t.Fatalf("west bearer issue = %d", wBearerRec.Code)
		}
		var westBearer struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(wBearerRec.Body.Bytes(), &westBearer); err != nil {
			t.Fatal(err)
		}
		// Trigger peer mismatch alerts on boroughs_west too so its own alert ring rotates.
		badPeerReq := httptest.NewRequest(http.MethodGet, "https://api.example.internal/v1", nil)
		badPeerReq.TLS = peerWest.TLS
		badPeerReq.RemoteAddr = "203.0.113.77:9000"
		_, _ = svc.AuthorizeToken(bearer.RequestContext(badPeerReq), westBearer.Token, "https://api.example.internal", nil)

		if err := svc.RevokeIdentity(t.Context(), idWest.ID(), "approver-1", nil); err != nil {
			t.Fatalf("RevokeIdentity(west): %v", err)
		}
	}

	// Trigger a real bearer_peer_mismatch alert on boroughs_east from another IP,
	// followed by unattributed refusal noise.
	eastMismatchReq := httptest.NewRequest(http.MethodGet, "https://api.example.internal/v1", nil)
	eastMismatchReq.TLS = peerEast.TLS
	eastMismatchReq.RemoteAddr = "198.51.100.250:9999"
	eastMismatchReq, ok := svc.AdmitForwarding(httptest.NewRecorder(), eastMismatchReq)
	if !ok {
		t.Fatal("admit forwarding client")
	}
	if _, err := svc.AuthorizeToken(bearer.RequestContext(eastMismatchReq), eastBearer.Token, "https://api.example.internal", nil); !errors.Is(err, credservice.ErrInvalidToken) {
		t.Fatalf("AuthorizeToken mismatch = %v, want ErrInvalidToken", err)
	}
	waitForCondition(t, "boroughs_east bearer_peer_mismatch audit record", func() bool {
		for _, e := range tail.Snapshot() {
			if e.Message == "bearer_peer_mismatch" && entryAttr(e, "bearer_id") == eastBearer.ID {
				return true
			}
		}
		return false
	})
	for range 40 {
		log.Warn("token_proxy_denied", "reason", "invalid_token", "status", 401)
	}

	// Verify the two clients occupy distinct rings keyed by ClientKey and east's
	// timer-expired grant, single-use raw redemption, and bearer peer mismatch
	// all survive west's churn and unattributed floods.
	tail.mu.Lock()
	numClientRings := len(tail.clients)
	tail.mu.Unlock()
	if numClientRings != 2 {
		t.Fatalf("client ring count = %d, want 2 distinct rings for %q and %q", numClientRings, clientEast, clientWest)
	}

	page := request(http.MethodGet, "/log", nil)
	expectPage(t, page, http.StatusOK,
		[]string{
			clientEast,
			eastRes.SessionID,
			eastRes.GrantID,
			"Raw Secret Redeemed",
			eastRawRes.GrantID,
			"Grant Expired",
			eastShortRes.GrantID,
			"GitHub Tool Denied",
			"issue_create",
			"Token Destination Mismatch",
			"Bearer Peer Mismatch",
			eastBearer.ID,
		},
		[]string{
			eastBearer.Token,
			"raw-secret-payload-not-for-log",
		},
	)
}

type unprovenCertSigner struct {
	cert  *ssh.Certificate
	wrong ssh.Signer
}

func (s unprovenCertSigner) PublicKey() ssh.PublicKey { return s.cert }

func (s unprovenCertSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return s.wrong.Sign(rand, data)
}

func (s unprovenCertSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	if as, ok := s.wrong.(ssh.AlgorithmSigner); ok {
		if algorithm == ssh.CertAlgoED25519v01 {
			algorithm = ssh.KeyAlgoED25519
		}
		return as.SignWithAlgorithm(rand, data, algorithm)
	}
	return s.wrong.Sign(rand, data)
}

func TestUILogSSHPreProofRejectionsDoNotEnterClientRing(t *testing.T) {
	gwHostPrivPEM, gwHostPubAuth := sshtest.GenerateEd25519KeyPair(t)
	gwHostPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(gwHostPubAuth))
	if err != nil {
		t.Fatal(err)
	}
	gwCAPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	boxAcctPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	_, boxHostPubAuth := sshtest.GenerateEd25519KeyPair(t)

	cfg := enrolled.Config(t, testStatusConfig(), time.Now())
	cfg.SSH = sshpolicy.SSHConfig{
		Addr:    "127.0.0.1:0",
		HostKey: secret.New(gwHostPrivPEM),
		CAKey:   secret.New(gwCAPrivPEM),
	}
	cfg.Boxes = map[string]sshpolicy.BoxConfig{
		"box1": {
			Host:     "127.0.0.1:1",
			HostKey:  boxHostPubAuth,
			Accounts: map[string]sshpolicy.BoxAccountConfig{"agent": {Key: secret.New(boxAcctPrivPEM)}},
		},
	}
	cfg.Access["boxes"] = &config.AccessEntry{None: true}

	log := auditlog.New(io.Discard, 64)
	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	tail := attachUILogTail(log)

	srv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPrivPEM,
		CAKeyPEM:   gwCAPrivPEM,
	}, svc, log)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
		<-serveDone
	})

	// Enroll enrolled.Client, acquire a box grant, and issue a real CA-signed SSH user certificate.
	peerHonest, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	idHonest, err := svc.Admit(peerHonest)
	if err != nil {
		t.Fatal(err)
	}
	honestGrant, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: idHonest,
		Lifetime: "1h",
		Pairs:    []credservice.PairInput{{Permission: "ssh:box1:agent:exec", Target: "box1"}},
	})
	if err != nil || honestGrant.SessionID == "" {
		t.Fatalf("RequestAccess: %v %+v", err, honestGrant)
	}

	agentPrivPEM, agentPubAuth := sshtest.GenerateEd25519KeyPair(t)
	agentPrivSigner, err := ssh.ParsePrivateKey([]byte(agentPrivPEM))
	if err != nil {
		t.Fatal(err)
	}
	certRes, err := svc.IssueSSHCertificate(t.Context(), idHonest, agentPubAuth)
	if err != nil {
		t.Fatalf("IssueSSHCertificate: %v", err)
	}
	parsedPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certRes.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	pubCert, ok := parsedPub.(*ssh.Certificate)
	if !ok {
		t.Fatalf("parsed certificate type = %T, want *ssh.Certificate", parsedPub)
	}
	realCertSigner, err := ssh.NewCertSigner(pubCert, agentPrivSigner)
	if err != nil {
		t.Fatal(err)
	}

	dialSSH := func(user string, signer ssh.Signer) (*ssh.Client, error) {
		rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			return nil, err
		}
		clientCfg := &ssh.ClientConfig{
			Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
			User:            user,
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: ssh.FixedHostKey(gwHostPub),
			Timeout:         5 * time.Second,
		}
		cconn, chans, reqs, err := ssh.NewClientConn(rawConn, ln.Addr().String(), clientCfg)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return ssh.NewClient(cconn, chans, reqs), nil
	}

	// 1. After genuine private-key proof of possession, connection-level SSH
	// events carry the client attribute and enter enrolled.Client's ring.
	authedClient, err := dialSSH("box1+agent", realCertSigner)
	if err != nil {
		t.Fatalf("authenticated SSH dial failed: %v", err)
	}
	sess, err := authedClient.NewSession()
	if err != nil {
		_ = authedClient.Close()
		t.Fatalf("NewSession: %v", err)
	}
	if err := sess.RequestPty("xterm", 24, 80, nil); err == nil {
		t.Fatal("expected pty-req refusal on box session")
	}
	_ = sess.Close()
	_ = authedClient.Close()

	honestKey := auditlog.ClientRingKey(enrolled.Client)
	tail.mu.Lock()
	cr := tail.clients[honestKey]
	var beforeSeq uint64
	var beforeEvents []seqLogEntry
	if cr != nil {
		beforeSeq = cr.lastSeq
		beforeEvents = cr.events.appendAll(nil)
	}
	tail.mu.Unlock()
	if cr == nil || !slices.ContainsFunc(beforeEvents, func(se seqLogEntry) bool { return se.entry.Message == "ssh_request_refused" }) {
		t.Fatalf("expected post-proof ssh_request_refused in client ring, got %+v", beforeEvents)
	}

	// 2. An unauthenticated peer offering enrolled.Client's genuine CA-signed
	// public certificate WITHOUT possessing its private key triggers callback
	// rejections (unknown_box_or_account) and signature failures (box1+agent)
	// before proof of possession. None of these may touch enrolled.Client's ring.
	attackerPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	attackerSigner, err := ssh.ParsePrivateKey([]byte(attackerPrivPEM))
	if err != nil {
		t.Fatal(err)
	}
	stolenCertOffer := unprovenCertSigner{cert: pubCert, wrong: attackerSigner}

	for range 12 {
		if c, err := dialSSH("unknownbox+root", stolenCertOffer); err == nil {
			_ = c.Close()
			t.Fatal("unproven cert offer to unknownbox+root unexpectedly succeeded")
		}
		if c, err := dialSSH("box1+agent", stolenCertOffer); err == nil {
			_ = c.Close()
			t.Fatal("unproven cert offer to box1+agent with wrong private key unexpectedly succeeded")
		}
	}

	tail.mu.Lock()
	afterSeq := tail.clients[honestKey].lastSeq
	afterEvents := tail.clients[honestKey].events.appendAll(nil)
	unattrEvents := tail.unattributed.appendAll(nil)
	tail.mu.Unlock()

	if afterSeq != beforeSeq || !slices.EqualFunc(beforeEvents, afterEvents, func(a, b seqLogEntry) bool { return a.seq == b.seq }) {
		t.Fatalf("pre-proof SSH rejections modified client ring: before(lastSeq=%d, len=%d) after(lastSeq=%d, len=%d)",
			beforeSeq, len(beforeEvents), afterSeq, len(afterEvents))
	}
	if !slices.ContainsFunc(unattrEvents, func(se seqLogEntry) bool {
		return se.entry.Message == "ssh_auth_rejected" && entryAttr(se.entry, "session") == honestGrant.SessionID
	}) {
		t.Fatalf("expected ssh_auth_rejected in unattributed ring, got %+v", unattrEvents)
	}
}
