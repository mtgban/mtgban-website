package ebaylistings

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
)

// exportedAPI is everything the package exports, as "kind Name" and, for a
// method, "method Recv.Name"; and every field of Store, exported or not. The
// root package's guard counts each use of these names outside the package, so
// a new accessor of the listings must be added here and there both.
var exportedAPI = []string{
	"const DefaultMaxAge",
	"const MaxMaxAge",
	"const PerSlab",
	"const Setting",
	"const SkipGrade",
	"const SkipGrader",
	"const SkipImage",
	"const SkipLabel",
	"const SkipLink",
	"const SkipPrice",
	"const SkipProduct",
	"field Store.cur",
	"func Known",
	"func Load",
	"func MaxAge",
	"method Database.Crawl",
	"method Database.Rows",
	"method Store.DropIfStale",
	"method Store.For",
	"method Store.HeldCards",
	"method Store.Publish",
	"type Database",
	"type Group",
	"type Listing",
	"type Row",
	"type Slab",
	"type Snapshot",
	"type Source",
	"type Store",
}

// packageAPI reads the package's non-test files and answers what exportedAPI
// lists, sorted.
func packageAPI(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var api []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				if d.Recv == nil || len(d.Recv.List) == 0 {
					api = append(api, "func "+d.Name.Name)
					continue
				}
				recv := d.Recv.List[0].Type
				if star, ok := recv.(*ast.StarExpr); ok {
					recv = star.X
				}
				if id, ok := recv.(*ast.Ident); ok {
					api = append(api, "method "+id.Name+"."+d.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							api = append(api, "type "+s.Name.Name)
						}
						if st, ok := s.Type.(*ast.StructType); ok && s.Name.Name == "Store" {
							for _, field := range st.Fields.List {
								for _, n := range field.Names {
									api = append(api, "field Store."+n.Name)
								}
								if len(field.Names) == 0 {
									api = append(api, "field Store.(embedded)")
								}
							}
						}
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.IsExported() {
								api = append(api, d.Tok.String()+" "+n.Name)
							}
						}
					}
				}
			}
		}
	}
	slices.Sort(api)
	return api
}

// The package's API is pinned: the listings are reached through Store.For
// alone, so a new exported function, type, value or method, Store's and
// Database's above all, or a field of Store, is a decision for this list and
// for the root package's guard (TestOnlyTheGradedPageReadsEbayListings).
func TestExportedAPIIsPinned(t *testing.T) {
	got := packageAPI(t)
	for _, name := range got {
		if !slices.Contains(exportedAPI, name) {
			t.Errorf("the package now has %s: decide whether it reaches the listings, then list it here and count it in the root package's guard", name)
		}
	}
	for _, name := range exportedAPI {
		if !slices.Contains(got, name) {
			t.Errorf("exportedAPI lists %s, which the package no longer has", name)
		}
	}
}
