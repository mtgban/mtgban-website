package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mtgban/mtgban-website/apiproductlist"
	"github.com/mtgban/mtgban-website/observability"
)

// observedName is one name argument a counting call passes.
type observedName struct {
	file    string
	line    int
	name    string
	literal bool
	badHook bool   // an .Observe( call that is neither hook form
	misuse  string // an emitter reached some other way than a call by name
}

// emitterNameArg is the name argument's index in each root-package emitter.
var emitterNameArg = map[string]int{
	"observe":       1,
	"observeScoped": 2,
	"observeStore":  3,
	"observeJob":    2,
	"newFact":       1,
	"countN":        3,
}

// hookNameArg maps an .Observe( hook's argument count to its name's index.
var hookNameArg = map[int]int{4: 2, 3: 1}

// rootGoFiles lists root's own non-test Go files, not its subpackages'.
func rootGoFiles(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && isSourceFile(e.Name()) {
			files = append(files, filepath.Join(root, e.Name()))
		}
	}
	return files
}

func isSourceFile(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
}

// hookGoFiles lists the non-test Go files under root's internal/ and userstate/.
func hookGoFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	for _, dir := range []string{"internal", "userstate"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			// Skip by entry name: this checkout's absolute path holds .worktrees.
			if d.IsDir() && (d.Name() == ".worktrees" || d.Name() == ".claude") {
				return filepath.SkipDir
			}
			if !d.IsDir() && isSourceFile(d.Name()) {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func parseGoFile(t *testing.T, fset *token.FileSet, path string) *ast.File {
	t.Helper()
	f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// relPos is p's file, relative to root, and line.
func relPos(fset *token.FileSet, root string, p token.Pos) (string, int) {
	pos := fset.Position(p)
	rel, err := filepath.Rel(root, pos.Filename)
	if err != nil {
		rel = pos.Filename
	}
	return filepath.ToSlash(rel), pos.Line
}

// nameArg reads call's argument at i as an observedName.
func nameArg(fset *token.FileSet, root string, call *ast.CallExpr, i int) observedName {
	file, line := relPos(fset, root, call.Pos())
	o := observedName{file: file, line: line}
	if i < 0 || i >= len(call.Args) {
		o.badHook = i < 0
		return o
	}
	lit, ok := call.Args[i].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return o
	}
	name, err := strconv.Unquote(lit.Value)
	if err != nil {
		return o
	}
	o.name, o.literal = name, true
	return o
}

// misused is an observedName for an emitter at n reached other than by a call.
func misused(fset *token.FileSet, root string, n ast.Node, what string) observedName {
	file, line := relPos(fset, root, n.Pos())
	return observedName{file: file, line: line, misuse: what}
}

// observedNames collects every name the code under root counts, and every
// emitter it reaches some other way than a call by name.
func observedNames(t *testing.T, root string) []observedName {
	t.Helper()
	fset := token.NewFileSet()
	var out []observedName
	for _, path := range rootGoFiles(t, root) {
		f := parseGoFile(t, fset, path)
		for _, decl := range f.Decls {
			// observeFacts emits names newFact already showed this test.
			if fd, ok := decl.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == "observeFacts" {
				continue
			}
			named := map[*ast.Ident]bool{} // called by name, a declaration's name, or a selector's
			if fd, ok := decl.(*ast.FuncDecl); ok {
				named[fd.Name] = true
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					named[n.Sel] = true
				case *ast.CallExpr:
					if id, ok := n.Fun.(*ast.Ident); ok {
						if i, ok := emitterNameArg[id.Name]; ok {
							named[id] = true
							out = append(out, nameArg(fset, root, n, i))
						}
					}
				case *ast.Ident:
					if _, ok := emitterNameArg[n.Name]; ok && !named[n] {
						out = append(out, misused(fset, root, n, n.Name+" outside a call"))
					}
				}
				return true
			})
		}
	}
	for _, path := range hookGoFiles(t, root) {
		called := map[*ast.SelectorExpr]bool{}
		guarded := map[*ast.SelectorExpr]bool{} // a nil check, or set to a func literal
		ast.Inspect(parseGoFile(t, fset, path), func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BinaryExpr:
				if n.Op == token.EQL || n.Op == token.NEQ {
					markObserveNilCheck(guarded, n.X, n.Y)
					markObserveNilCheck(guarded, n.Y, n.X)
				}
			case *ast.AssignStmt:
				if len(n.Lhs) == len(n.Rhs) {
					for i, lhs := range n.Lhs {
						sel, ok := lhs.(*ast.SelectorExpr)
						if _, lit := n.Rhs[i].(*ast.FuncLit); ok && lit && sel.Sel.Name == "Observe" {
							guarded[sel] = true
						}
					}
				}
			case *ast.CallExpr:
				sel, ok := n.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				called[sel] = true
				switch sel.Sel.Name {
				case "Observe":
					i, ok := hookNameArg[len(n.Args)]
					if !ok {
						i = -1
					}
					out = append(out, nameArg(fset, root, n, i))
				case "observe":
					out = append(out, misused(fset, root, n, "a lowercase .observe call"))
				}
			case *ast.SelectorExpr:
				if n.Sel.Name == "Observe" && !called[n] && !guarded[n] {
					out = append(out, misused(fset, root, n, ".Observe outside a call"))
				}
			}
			return true
		})
	}
	return out
}

// markObserveNilCheck marks side as guarded when it is an .Observe selector and other is nil.
func markObserveNilCheck(guarded map[*ast.SelectorExpr]bool, side, other ast.Expr) {
	sel, ok := side.(*ast.SelectorExpr)
	if id, isNil := other.(*ast.Ident); ok && isNil && id.Name == "nil" && sel.Sel.Name == "Observe" {
		guarded[sel] = true
	}
}

// counterBypasses lists where root's package reaches FeatureCounter.Add or
// Reject outside metrics.go, past the registry.
func counterBypasses(t *testing.T, root string) []string {
	t.Helper()
	fset := token.NewFileSet()
	var out []string
	for _, path := range rootGoFiles(t, root) {
		if filepath.Base(path) == "metrics.go" {
			continue
		}
		ast.Inspect(parseGoFile(t, fset, path), func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Add" && sel.Sel.Name != "Reject") {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "FeatureCounter" {
				file, line := relPos(fset, root, sel.Pos())
				out = append(out, file+":"+strconv.Itoa(line))
			}
			return true
		})
	}
	return out
}

// isFactType reports whether e is the identifier fact or a pointer to it.
func isFactType(e ast.Expr) bool {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "fact"
}

// factLiterals lists the fact literals built outside newFact in root's package.
func factLiterals(t *testing.T, root string) []string {
	t.Helper()
	fset := token.NewFileSet()
	var out []string
	report := func(n ast.Node) {
		pos := fset.Position(n.Pos())
		rel, err := filepath.Rel(root, pos.Filename)
		if err != nil {
			rel = pos.Filename
		}
		out = append(out, filepath.ToSlash(rel)+":"+strconv.Itoa(pos.Line))
	}
	for _, path := range rootGoFiles(t, root) {
		f := parseGoFile(t, fset, path)
		for _, decl := range f.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == "newFact" {
				continue
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok {
					return true
				}
				if isFactType(lit.Type) {
					report(lit)
					return true
				}
				// An element of a fact slice, array or map may leave its type out.
				var elem ast.Expr
				switch typ := lit.Type.(type) {
				case *ast.ArrayType:
					elem = typ.Elt
				case *ast.MapType:
					elem = typ.Value
				}
				if elem == nil || !isFactType(elem) {
					return true
				}
				for _, el := range lit.Elts {
					if kv, ok := el.(*ast.KeyValueExpr); ok {
						el = kv.Value
					}
					if inner, ok := el.(*ast.CompositeLit); ok && inner.Type == nil {
						report(inner)
					}
				}
				return true
			})
		}
	}
	return out
}

// Every name passed to observe, observeScoped, observeStore, observeJob or
// newFact, or to an Observe hook, is a string literal the registry knows.
func TestEveryObservedNameIsRegistered(t *testing.T) {
	for _, o := range observedNames(t, ".") {
		switch {
		case o.misuse != "":
			t.Errorf("%s:%d: %s; call an emitter by name", o.file, o.line, o.misuse)
		case o.badHook:
			t.Errorf("%s:%d: .Observe call is neither hook form", o.file, o.line)
		case !o.literal:
			t.Errorf("%s:%d: counted name is not a string literal", o.file, o.line)
		default:
			if _, ok := observability.Lookup(o.name); !ok {
				t.Errorf("%s:%d: %q is not registered", o.file, o.line, o.name)
			}
		}
	}
}

// Every Server-family name in the registry is emitted somewhere, so a removed
// emitter takes its entry with it.
func TestEveryServerNameIsObserved(t *testing.T) {
	emitted := map[string]bool{}
	for _, o := range observedNames(t, ".") {
		if o.literal {
			emitted[o.name] = true
		}
	}
	// The counter writes its own metrics.* rows in Add's flush, not observe.
	fset := token.NewFileSet()
	ast.Inspect(parseGoFile(t, fset, filepath.Join("observability", "counter.go")), func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if s, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(s, "metrics.") {
			emitted[s] = true
		}
		return true
	})
	for _, n := range observability.All() {
		if n.Family == observability.FamilyServer && !emitted[n.Name] {
			t.Errorf("registered name %q is never emitted", n.Name)
		}
	}
}

// Only count, in metrics.go, adds to the counter, after the registry's check.
func TestFeatureCounterIsReachedThroughCount(t *testing.T) {
	for _, at := range counterBypasses(t, ".") {
		t.Errorf("%s: FeatureCounter.Add or Reject outside metrics.go; call an emitter", at)
	}
}

// A fact is built with newFact, where its name can be read.
func TestFactsAreBuiltWithNewFact(t *testing.T) {
	for _, at := range factLiterals(t, ".") {
		t.Errorf("%s: fact literal outside newFact; build it with newFact", at)
	}
}

func TestDriftCollectorSeesEveryForm(t *testing.T) {
	root := t.TempDir()
	rootSrc := []string{
		"package main",
		"func handler() {",
		`	observe(r, "a.one", "")`,
		`	observeScoped(r, "s", "a.two", "")`,
		`	observeStore(r, p, "s", "a.three", "CK")`,
		`	observeJob("job", "", "a.four", "")`,
		`	_ = newFact("s", "a.five", "v")`,
		`	observe(r, prefix+name, "")`,
		`	_ = fact{"s", "a.nine", "v"}`,
		`	_ = []fact{{"s", "a.ten", "v"}}`,
		`	_ = map[string]fact{"k": {"s", "a.eleven", "v"}}`,
		`	_ = []fact{newFact("s", "a.twelve", "v")}`,
		"	o := observe",
		`	observe(r, nameConst, "")`,
		`	FeatureCounter.Add(d, "", "a.thirteen", "", 1)`,
		"	reject := FeatureCounter.Reject",
		"}",
		"func observeFacts() {",
		"	observeStore(r, p, f.scope, f.name, f.value)",
		"}",
		"func newFact(scope, name, value string) fact {",
		"	return fact{scope, name, value}",
		"}",
	}
	hookSrc := []string{
		"package x",
		"func h() {",
		`	d.Observe(r, "s", "a.six", "v")`,
		`	d.Observe("s", "a.seven", "v")`,
		`	d.Observe("a.eight", "v")`,
		`	d.Observe("s", name, "v")`,
		`	d.observe("s", "a.fourteen", "v")`,
		"	f := d.Observe",
		"	if d.Observe == nil {",
		"		d.Observe = func(scope, name, value string) {}",
		"	}",
		"	if nil != d.Observe {",
		"	}",
		"	use(d.Observe)",
		"	d.Observe = other",
		"	if d.Observe == other {",
		"	}",
		`	d.observe("s", "a.fifteen", "v")`,
		"}",
		"func (d deps) observe(scope, name, value string) {",
		"	d.Observe(scope, name, value)",
		"}",
	}
	metricsSrc := []string{
		"package main",
		"func count() {",
		"	FeatureCounter.Add(d, scope, name, value, 1)",
		"	FeatureCounter.Reject()",
		"}",
	}
	write := func(path string, lines []string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "main.go"), rootSrc)
	write(filepath.Join(root, "internal", "x", "x.go"), hookSrc)
	write(filepath.Join(root, "metrics.go"), metricsSrc)
	lineOf := func(lines []string, s string) int {
		for i, l := range lines {
			if strings.Contains(l, s) {
				return i + 1
			}
		}
		t.Fatalf("no fixture line holds %q", s)
		return 0
	}

	want := []observedName{
		{file: "main.go", line: lineOf(rootSrc, "a.one"), name: "a.one", literal: true},
		{file: "main.go", line: lineOf(rootSrc, "a.two"), name: "a.two", literal: true},
		{file: "main.go", line: lineOf(rootSrc, "a.three"), name: "a.three", literal: true},
		{file: "main.go", line: lineOf(rootSrc, "a.four"), name: "a.four", literal: true},
		{file: "main.go", line: lineOf(rootSrc, "a.five"), name: "a.five", literal: true},
		{file: "main.go", line: lineOf(rootSrc, "prefix+name")},
		{file: "main.go", line: lineOf(rootSrc, "a.twelve"), name: "a.twelve", literal: true},
		{file: "main.go", line: lineOf(rootSrc, "o := observe"), misuse: "observe outside a call"},
		{file: "main.go", line: lineOf(rootSrc, "nameConst")},
		{file: "internal/x/x.go", line: lineOf(hookSrc, "a.six"), name: "a.six", literal: true},
		{file: "internal/x/x.go", line: lineOf(hookSrc, "a.seven"), name: "a.seven", literal: true},
		{file: "internal/x/x.go", line: lineOf(hookSrc, "a.eight"), badHook: true},
		{file: "internal/x/x.go", line: lineOf(hookSrc, `"s", name,`)},
		{file: "internal/x/x.go", line: lineOf(hookSrc, "a.fourteen"), misuse: "a lowercase .observe call"},
		{file: "internal/x/x.go", line: lineOf(hookSrc, "f := d.Observe"), misuse: ".Observe outside a call"},
		{file: "internal/x/x.go", line: lineOf(hookSrc, "use(d.Observe)"), misuse: ".Observe outside a call"},
		{file: "internal/x/x.go", line: lineOf(hookSrc, "d.Observe = other"), misuse: ".Observe outside a call"},
		{file: "internal/x/x.go", line: lineOf(hookSrc, "d.Observe == other"), misuse: ".Observe outside a call"},
		{file: "internal/x/x.go", line: lineOf(hookSrc, "a.fifteen"), misuse: "a lowercase .observe call"},
		{file: "internal/x/x.go", line: lineOf(hookSrc, "d.Observe(scope, name, value)")},
	}
	got := observedNames(t, root)
	if len(got) != len(want) {
		t.Errorf("collected %d names, want %d: %+v", len(got), len(want), got)
	}
	for i := range min(len(got), len(want)) {
		if got[i] != want[i] {
			t.Errorf("name %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	wantFacts := []string{
		"main.go:" + strconv.Itoa(lineOf(rootSrc, "a.nine")),
		"main.go:" + strconv.Itoa(lineOf(rootSrc, "a.ten")),
		"main.go:" + strconv.Itoa(lineOf(rootSrc, "a.eleven")),
	}
	gotFacts := factLiterals(t, root)
	if strings.Join(gotFacts, " ") != strings.Join(wantFacts, " ") {
		t.Errorf("fact literals = %v, want %v", gotFacts, wantFacts)
	}

	wantBypasses := []string{
		"main.go:" + strconv.Itoa(lineOf(rootSrc, "a.thirteen")),
		"main.go:" + strconv.Itoa(lineOf(rootSrc, "reject :=")),
	}
	if got := counterBypasses(t, root); strings.Join(got, " ") != strings.Join(wantBypasses, " ") {
		t.Errorf("counter bypasses = %v, want %v", got, wantBypasses)
	}
}

// The script's own file: the one place bump is called, and a variable name passes through.
const metricsScript = "js/metrics.js"

// Each pattern's first group is a name a page can send.
var (
	trackedNamePatterns = []*regexp.Regexp{
		regexp.MustCompile(`data-track\s*=\s*\\?["']([^"'\\]*)`),
		regexp.MustCompile(`data-track\s*=\s*([^\s"'\\>]+)`),
		regexp.MustCompile(`BAN\.track\(\s*["']([^"']*)["']`),
		regexp.MustCompile(`setAttribute\(\s*["']data-track["']\s*,\s*["']([^"']*)["']`),
		regexp.MustCompile(`dataset(?:\.track|\[\s*["']track["']\s*\])\s*=\s*["']([^"']*)["']`),
	}
	scriptBumpPattern = regexp.MustCompile(`\bbump\(\s*["']([^"']*)["']`)

	// Uses whose name this test cannot read.
	computedTrackPatterns = []*regexp.Regexp{
		regexp.MustCompile(`BAN\.track\(\s*[^"'\s)]`),
		regexp.MustCompile(`setAttribute\(\s*["']data-track["']\s*,\s*[^"'\s]`),
		regexp.MustCompile(`dataset(?:\.track|\[\s*["']track["']\s*\])\s*=\s*[^"'\s=]`),
		regexp.MustCompile(`dataset\[\s*[^"'\s\]][^\]]*\]\s*=[^=]`),
	}
	pageBumpPattern = regexp.MustCompile(`metrics\.bump\(`)

	// A value or scope mark: in markup (group 1), by setAttribute (group 2) or through dataset (3, 4).
	trackMarkPattern = regexp.MustCompile(`data-track-(value|scope)\s*=|setAttribute\(\s*["']data-track-(value|scope)["']\s*,|dataset(?:\.track(Value|Scope)|\[\s*["']track(Value|Scope)["']\s*\])\s*=`)
	// What follows a markup mark: a quoted value whose closing quote must match its opening one, or a bare one.
	markupQuoted = regexp.MustCompile(`^\s*(\\?["'])([^"'\\]*)(\\?["'])`)
	markupBare   = regexp.MustCompile(`^\s*([^\s"'\\>]+)`)
	// What follows a script mark: one string literal ending the statement or call.
	scriptLiteral = regexp.MustCompile(`^\s*(["'])([^"'\\]*)(["'])\s*(?:[;,)}\r\n]|$)`)
)

// Value and scope marks this test lets through though templated or built, as "file: name: use".
// Each entry needs a comment saying why its value is bounded and never reader text.
var trackValueAllowlist = []string{
	// ui.row.store: a row's scraper shorthand set server side, never reader text; the registry types it a store, so Check folds an unloaded one to other.
	`templates/partials/search-columns.html: ui.row.store: data-track-value="{{or .Shorthand "other"}}" data-track-s`,
	// ui.graded.sale: a graded Line's Source, a SaleSource's label set server side, never reader text; a raw order's Mana Pool line takes the other branch, and each label is a registered value (TestGradedSaleTrackedBySource).
	`templates/partials/sales-pane.html: ui.graded.sale: data-track-value="{{.Line.Source}}">{{end}}{{template "sa`,
	// ui.graded.store: a loaded graded seller's shorthand, never reader text; the server buckets one it doesn't know as other.
	`templates/partials/search-landing.html: ui.graded.store: data-track-value="{{.Shorthand}}">{{.Name}}</a>`,
	// ui.graded.grader: one of mtgban.Graders(), never reader text; each a registered value (TestGraderButtonsTracked).
	`templates/partials/search-landing.html: ui.graded.grader: data-track-value="{{.}}">{{.}}</a>`,
	// ui.graded.grader_filter: a GraderPill's Grader, one of mtgban.Graders(), never reader text; each a registered value (TestGraderButtonsTracked).
	`templates/search.html: ui.graded.grader_filter: data-track-value="{{.Grader}}">{{.Grader}}</a>`,
	`templates/mobile/search.html: ui.graded.grader_filter: data-track-value="{{.Grader}}">{{.Grader}}</a>`,
	// ui.graded.lot: an auction seller's shorthand, set server side from internal/auctionlots.Houses(), never reader text; each a registered value (TestGradedLotTrackedByHouse).
	`templates/partials/search-columns.html: ui.graded.lot: data-track-value="{{.Shorthand}}">{{.ScraperName}}</a>`,
	// ui.settings.tab: . ranges over settingsTabs, keys of settingsTabNames, each a registered value (TestEverySettingsTabIsACountedValue).
	`templates/settings/body.html: ui.settings.tab: data-track-value="{{.}}">`,
	// ui.optimizer.send: the optimizer section's store shorthand, a key of .Optimized set server side, never reader text; the registry types the scope a store, so Check folds an unloaded one to other.
	`templates/upload.html: ui.optimizer.send: data-track-scope="{{$sourceKey}}">Deck builder at {{$sour`,
	`templates/upload.html: ui.optimizer.send: data-track-scope="{{$sourceKey}}">Mass entry at TCGplayer`,
	`templates/upload.html: ui.optimizer.send: data-track-scope="{{$sourceKey}}">Mass entry at Mana Pool`,
	`templates/upload.html: ui.optimizer.send: data-track-scope="{{$sourceKey}}">Load at {{$sourceKey}}<`,
	`templates/upload.html: ui.optimizer.send: data-track-scope="{{$scraperKey}}">Load buylist at {{$scr`,
	`templates/upload.html: ui.optimizer.send: data-track-scope="{{$scraperKey}}">Download {{$scraperKey`,
	`templates/upload.html: ui.optimizer.send: data-track-scope="{{$scraperKey}}">Remove from TCG CSV</a`,
	`templates/upload.html: ui.optimizer.send: data-track-scope="{{$scraperKey}}"><svg aria-hidden="true`,
	// ui.arbit.send: the section's or the page's store shorthand (ScraperShort, an Arbitrage's Key), set server side, never reader text; the registry types the scope a store, so Check folds an unloaded one to other.
	`templates/arbit.html: ui.arbit.send: data-track-scope="{{$sourceKey}}">Deck builder at {{$sour`,
	`templates/arbit.html: ui.arbit.send: data-track-scope="{{$sourceKey}}">Mass entry at TCGplayer`,
	`templates/arbit.html: ui.arbit.send: data-track-scope="{{$sourceKey}}">Mass entry at Mana Pool`,
	`templates/arbit.html: ui.arbit.send: data-track-scope="{{$sourceKey}}">Load at {{$sourceKey}}<`,
	`templates/arbit.html: ui.arbit.send: data-track-scope="{{$scraperKey}}">Load buylist at {{$scr`,
	`templates/arbit.html: ui.arbit.send: data-track-scope="{{$scraperKey}}">Download {{$scraperKey`,
	// ui.news.report: a NewspaperPage's Option from newspaperPagesInitial, options skipped, each a registered value (TestNewspaperPagesAreCountedValues).
	`templates/news.html: ui.news.report: data-track-value="{{$page.Option}}" data-track-scope="car`,
	`templates/news.html: ui.news.report: data-track-value="{{.Option}}" data-track-scope="tab">{{i`,
	`templates/mobile/news.html: ui.news.report: data-track-value="{{$page.Option}}" data-track-scope="car`,
	`templates/mobile/news.html: ui.news.report: data-track-value="{{.Option}}" data-track-scope="pill">{{`,
	// ui.news.sort: a sortable Heading's Field in newspaperPagesInitial, each a registered value (TestNewspaperPagesAreCountedValues).
	`templates/news.html: ui.news.sort: data-track-value="{{$head.Field}}" data-track-scope="desc`,
	`templates/news.html: ui.news.sort: data-track-value="{{$head.Field}}" data-track-scope="asc"`,
	// ui.cart: a cartLoad's Prefix, a cartStores prefix set server side, each a registered scope (TestCartLoadsCarryTheirPrefix).
	`templates/upload.html: ui.cart: data-track-scope="{{$cart.Prefix}}">?</a><a class="opt-bt`,
	`templates/arbit.html: ui.cart: data-track-scope="{{$buyCart.Prefix}}">?</a><a class="arb`,
	`templates/arbit.html: ui.cart: data-track-scope="{{$sellCart.Prefix}}">?</a><a class="ar`,
	// ui.cards.pane: . and .Pane are a pane's name, a literal each call of the m-pane-head and edge button templates passes, each a registered value.
	`templates/partials/card-panes.html: ui.cards.pane: data-track-value="{{.}}" data-track-scope="arrow">{{templ`,
	`templates/partials/card-panes.html: ui.cards.pane: data-track-value="{{.Pane}}" data-track-scope="tap"><span`,
	`templates/partials/card-panes.html: ui.cards.pane: data-track-value="{{.Pane}}" data-track-scope="tap">{{tem`,
	// ui.screener.sort: .Field is a literal each call of the screener-sort template passes (current, prior, pct, abs), each a registered value (tests/metrics-sleepers-screener.test.js).
	`templates/screener.html: ui.screener.sort: data-track-value="{{.Field}}" data-track-scope="desc">&#9`,
	`templates/screener.html: ui.screener.sort: data-track-value="{{.Field}}" data-track-scope="asc">&#96`,
}

// allowKey is a mark's key in trackValueAllowlist.
func (m trackMark) allowKey() string {
	return m.file + ": " + m.name + ": " + m.use
}

// trackScan is what the files hold: names with the files sending them, uses it
// could not read, and every value and scope mark.
type trackScan struct {
	names      map[string][]string
	unreadable []string
	marks      []trackMark
}

// trackMark is one data-track-value or data-track-scope use.
type trackMark struct {
	file, attr, use string
	name            string // the data-track name on the same tag, when markup gives one
	value           string
	literal         bool
}

func newTrackScan() *trackScan {
	return &trackScan{names: map[string][]string{}}
}

// trackedNames reads every name templates/, js/ and the root package's Go
// files can send, with the files using it, and each use it could not read.
func trackedNames(t *testing.T) *trackScan {
	t.Helper()
	files := rootGoFiles(t, ".")
	for _, dir := range []struct{ root, ext string }{{"templates", ".html"}, {"js", ".js"}} {
		err := filepath.WalkDir(dir.root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(path, dir.ext) {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walking %s: %v", dir.root, err)
		}
	}
	if len(files) == 0 {
		t.Fatal("no files to read")
	}

	scan := newTrackScan()
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		scan.read(filepath.ToSlash(path), string(data))
	}
	return scan
}

// unreadableName reports a name this test cannot check as written.
func unreadableName(name string) bool {
	return name == "" || strings.ContainsAny(name, "%+") || strings.Contains(name, "{{") || strings.Contains(name, "${")
}

// read adds one file's uses to the scan.
func (s *trackScan) read(file, text string) {
	isScript := file == metricsScript
	patterns := trackedNamePatterns
	if isScript {
		patterns = append(slices.Clip(patterns), scriptBumpPattern)
	}
	for _, re := range patterns {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			name := m[1]
			if unreadableName(name) {
				s.unreadable = append(s.unreadable, file+": "+m[0])
				continue
			}
			if !slices.Contains(s.names[name], file) {
				s.names[name] = append(s.names[name], file)
			}
		}
	}
	if isScript {
		return
	}
	for _, re := range computedTrackPatterns {
		for _, m := range re.FindAllString(text, -1) {
			s.unreadable = append(s.unreadable, file+": "+m)
		}
	}
	for _, m := range pageBumpPattern.FindAllString(text, -1) {
		s.unreadable = append(s.unreadable, file+": "+m+" outside "+metricsScript+"; page scripts count through BAN.track")
	}
	s.readMarks(file, text)
}

// readMarks adds each value and scope mark, literal or not.
func (s *trackScan) readMarks(file, text string) {
	for _, loc := range trackMarkPattern.FindAllStringSubmatchIndex(text, -1) {
		end := loc[1]
		if end < len(text) && text[end] == '=' {
			continue // a comparison, not a mark
		}
		rest := text[end:]
		if i := strings.IndexAny(rest, "\r\n"); i >= 0 {
			rest = rest[:i]
		}
		mark := trackMark{file: file, use: text[loc[0]:end] + rest[:min(len(rest), 40)]}
		var value string
		ok := false
		switch {
		case loc[2] >= 0:
			mark.attr = "data-track-" + text[loc[2]:loc[3]]
			if m := markupQuoted.FindStringSubmatch(rest); m != nil {
				value, ok = m[2], m[1] == m[3]
			} else if m := markupBare.FindStringSubmatch(rest); m != nil {
				value, ok = m[1], true
			}
			mark.name = tagName(text, loc[0])
		default:
			var kind string
			for g := 2; g <= 4; g++ {
				if loc[2*g] >= 0 {
					kind = text[loc[2*g]:loc[2*g+1]]
				}
			}
			mark.attr = "data-track-" + strings.ToLower(kind)
			if m := scriptLiteral.FindStringSubmatch(rest); m != nil {
				value, ok = m[2], m[1] == m[3]
			}
		}
		built := strings.Contains(value, "{{") || strings.Contains(value, "${") || value != strings.TrimSpace(value)
		mark.value, mark.literal = value, ok && !built
		s.marks = append(s.marks, mark)
	}
}

// tagName returns the readable data-track name on the markup tag holding pos, or "".
func tagName(text string, pos int) string {
	start := strings.LastIndex(text[:pos], "<")
	end := strings.Index(text[pos:], ">")
	if start < 0 || end < 0 || strings.Contains(text[start:pos], ">") {
		return ""
	}
	tag := text[start : pos+end]
	for _, re := range trackedNamePatterns[:2] {
		if m := re.FindStringSubmatch(tag); m != nil && !unreadableName(m[1]) {
			return m[1]
		}
	}
	return ""
}

// problems lists every failure the scan holds against the registry.
func (s *trackScan) problems() []string {
	var out []string
	for _, use := range s.unreadable {
		out = append(out, use+": write the name as a string literal")
	}
	for name, files := range s.names {
		n, found := observability.Lookup(name)
		switch {
		case !found:
			out = append(out, fmt.Sprintf("%s: %q is not in the registry", strings.Join(files, ", "), name))
		case !clientMaySend(n):
			out = append(out, fmt.Sprintf("%s: %q is not a name a browser may send", strings.Join(files, ", "), name))
		}
	}
	for _, m := range s.marks {
		if !m.literal {
			if !slices.Contains(trackValueAllowlist, m.allowKey()) {
				out = append(out, fmt.Sprintf("%s: %s is templated or built (%s): a templated value could send text a reader typed; write a literal, or allowlist it saying why it is bounded", m.file, m.attr, m.use))
			}
			continue
		}
		if p := markProblem(m); p != "" {
			out = append(out, fmt.Sprintf("%s: %s %q %s", m.file, m.attr, m.value, p))
		}
	}
	slices.Sort(out)
	return out
}

// markProblem checks a literal against its name's registered set, where the registry gives one.
func markProblem(m trackMark) string {
	n, found := observability.Lookup(m.name)
	if m.name == "" || !found {
		return ""
	}
	if m.attr == "data-track-scope" {
		switch {
		case n.Scope == observability.ScopeNone && m.value != "":
			return fmt.Sprintf("is set, but %q takes no scope", m.name)
		case n.Scope == observability.ScopeEnum && !slices.Contains(n.Scopes, m.value):
			return fmt.Sprintf("is not one of %q's scopes", m.name)
		}
		return ""
	}
	switch {
	case n.Values == observability.ValueNone && m.value != "":
		return fmt.Sprintf("is set, but %q takes no value", m.name)
	case (n.Values == observability.ValueEnum || n.Values == observability.ValueBucket) && !slices.Contains(n.Enum, m.value):
		return fmt.Sprintf("is not one of %q's values", m.name)
	case n.Values == observability.ValueFlag && m.value != "on" && m.value != "off":
		return fmt.Sprintf("is not on or off, which %q takes", m.name)
	}
	return ""
}

// Every name the pages can send is a ui. or state. name the registry knows,
// and is written as a literal so this test can see it; so is every value and scope.
func TestEveryTrackedNameIsRegistered(t *testing.T) {
	for _, p := range trackedNames(t).problems() {
		t.Error(p)
	}
}

// Every ui. and state. name in the registry has a call site, so a removed
// control takes its entry with it.
func TestEveryClientNameIsTracked(t *testing.T) {
	names := trackedNames(t).names
	for _, n := range observability.All() {
		if clientMaySend(n) && names[n.Name] == nil {
			t.Errorf("%s is registered for the client, but no template, script or Go file sends it", n.Name)
		}
	}
}

// scanFixture reads one made-up file and returns its problems.
func scanFixture(file, text string) (*trackScan, []string) {
	s := newTrackScan()
	s.read(file, text)
	return s, s.problems()
}

// hasProblem reports whether one problem holds every part.
func hasProblem(problems []string, parts ...string) bool {
	return slices.ContainsFunc(problems, func(p string) bool {
		for _, part := range parts {
			if !strings.Contains(p, part) {
				return false
			}
		}
		return true
	})
}

// Every way of writing a mark is either read and checked or flagged.
func TestTrackMarkFormsAreRead(t *testing.T) {
	read := []struct{ file, text, name string }{
		{"templates/a.html", `<b data-track = "ui.ws">`, "ui.ws"},
		{"templates/a.html", `<b data-track=ui.bare>`, "ui.bare"},
		{"templates/a.html", `<b data-track='ui.single'>`, "ui.single"},
		{"js/a.js", `el.dataset.track = 'ui.dot';`, "ui.dot"},
		{"js/a.js", `el.dataset['track'] = "ui.bracket";`, "ui.bracket"},
		{"js/a.js", `el.dataset[ "track" ]='ui.bracket2';`, "ui.bracket2"},
	}
	for _, c := range read {
		s, problems := scanFixture(c.file, c.text)
		if s.names[c.name] == nil {
			t.Errorf("%s: %q not read", c.text, c.name)
		}
		if !hasProblem(problems, c.file, c.name, "not in the registry") {
			t.Errorf("%s: unregistered %q not flagged: %q", c.text, c.name, problems)
		}
	}
	if _, problems := scanFixture("templates/a.html", `<b data-track = 'ui.load'>`); len(problems) != 0 {
		t.Errorf("a registered client name is flagged: %q", problems)
	}

	flagged := []struct{ file, text string }{
		{"templates/a.html", `<b data-track={{.Name}}>`},
		{"js/a.js", `el.dataset.track = name;`},
		{"js/a.js", `el.dataset['track'] = name;`},
		{"js/a.js", `el.dataset[key] = 'ui.x';`},
		{"js/a.js", `el.dataset[k]='ui.x';`},
	}
	for _, c := range flagged {
		if _, problems := scanFixture(c.file, c.text); !hasProblem(problems, c.file, "write the name as a string literal") {
			t.Errorf("%s: not flagged: %q", c.text, problems)
		}
	}
	if _, problems := scanFixture("js/a.js", `if (el.dataset.track === 'ui.load' || el.dataset[k] === v) {}`); len(problems) != 0 {
		t.Errorf("a comparison is read as a mark: %q", problems)
	}
}

// A value or scope that is templated or built is flagged; a literal is checked against the registry.
func TestTrackValuesAreLiterals(t *testing.T) {
	flagged := []struct{ file, text, attr string }{
		{"templates/a.html", `<b data-track="ui.load" data-track-value="{{.Query}}">`, "data-track-value"},
		{"templates/a.html", `<b data-track="ui.load" data-track-scope={{.Page}}>`, "data-track-scope"},
		{"templates/a.html", `<b data-track="ui.load" data-track-value="x{{.Query}}">`, "data-track-value"},
		{"js/a.js", `html = '<b data-track="ui.load" data-track-value="' + q + '">';`, "data-track-value"},
		{"js/a.js", "html = `<b data-track-scope=\"${page}\">`;", "data-track-scope"},
		{"js/a.js", `html = "<b data-track-value=" + q + ">";`, "data-track-value"},
		{"js/a.js", `el.setAttribute('data-track-value', q);`, "data-track-value"},
		{"js/a.js", `el.setAttribute("data-track-scope", 'a' + q);`, "data-track-scope"},
		{"js/a.js", `el.dataset.trackValue = 'a' + q;`, "data-track-value"},
		{"js/a.js", `el.dataset['trackScope'] = q;`, "data-track-scope"},
	}
	for _, c := range flagged {
		_, problems := scanFixture(c.file, c.text)
		if !hasProblem(problems, c.file, c.attr, "text a reader typed") {
			t.Errorf("%s: not flagged: %q", c.text, problems)
		}
	}

	passing := []struct{ file, text string }{
		{"templates/a.html", `<b data-track="ui.load" data-track-scope="search">`},
		{"js/a.js", `html = "<b data-track=\"ui.load\" data-track-scope=\"search\">";`},
		{"js/a.js", `el.setAttribute('data-track-scope', 'search');`},
		{"js/a.js", `el.dataset.trackScope = "search";`},
		{"js/a.js", `if (el.dataset.trackValue === q) {}`},
	}
	for _, c := range passing {
		if _, problems := scanFixture(c.file, c.text); len(problems) != 0 {
			t.Errorf("%s: flagged: %q", c.text, problems)
		}
	}

	// A literal outside its name's registered set fails, naming the file and attribute.
	checked := []struct{ text, attr, why string }{
		{`<b data-track="ui.load" data-track-value="x">`, "data-track-value", "takes no value"},
		{`<b data-track="export.search" data-track-value="bogus" data-track-scope="singles">`, "data-track-value", "is not one of"},
		{`<b data-track="export.search" data-track-value="retail" data-track-scope="bogus">`, "data-track-scope", "is not one of"},
	}
	for _, c := range checked {
		_, problems := scanFixture("templates/a.html", c.text)
		if !hasProblem(problems, "templates/a.html", c.attr, c.why) {
			t.Errorf("%s: not flagged: %q", c.text, problems)
		}
	}
	_, problems := scanFixture("templates/a.html", `<b data-track="export.search" data-track-value="retail" data-track-scope="singles">`)
	if hasProblem(problems, "data-track-") {
		t.Errorf("a literal in its name's sets is flagged: %q", problems)
	}
}

// An allowlist entry covers its own name only, not the same text under another.
func TestTrackValueAllowlistIsKeyedOnTheName(t *testing.T) {
	const use = ` data-track-value="{{or .Shorthand "other"}}" data-track-scope="seller">`
	if _, problems := scanFixture("templates/partials/search-columns.html", `<a data-track="ui.row.store"`+use); len(problems) != 0 {
		t.Errorf("the allowlisted mark is flagged: %q", problems)
	}
	_, problems := scanFixture("templates/partials/search-columns.html", `<a data-track="ui.result.image"`+use)
	if !hasProblem(problems, "templates/partials/search-columns.html", "data-track-value", "text a reader typed") {
		t.Errorf("the allowlisted text under another name is not flagged: %q", problems)
	}
}

// cookieArg is where a helper takes its cookie name, and whether it must be a literal.
type cookieArg struct {
	index    int
	required bool
	exempt   []string // functions that pass a name through
}

// readCookieExempt are the plain functions that pass a cookie name through to readCookie.
var readCookieExempt = []string{"readSetFlag", "getUploadSetting", "tickedStores", "chartInitialRange", "readSearchRun", "SettingsValues", "arbit", "expireCookie"}

var cookieHelpers = map[string]cookieArg{
	"setForeverCookie":   {index: 2, required: true, exempt: []string{"readSetFlag"}},
	"readSetFlag":        {index: 3, required: true},
	"readCookie":         {index: 1, required: true, exempt: readCookieExempt},
	"getUploadSetting":   {index: 2, required: true, exempt: []string{"getUploadSetting", "uploadFloatSetting", "uploadIntSetting"}},
	"uploadFloatSetting": {index: 2, required: true, exempt: []string{"getUploadSetting", "uploadFloatSetting", "uploadIntSetting"}},
	"uploadIntSetting":   {index: 2, required: true, exempt: []string{"getUploadSetting", "uploadFloatSetting", "uploadIntSetting"}},
	"tickedStores":       {index: 1, required: true, exempt: []string{"tickedStores"}},
	"setCookie":          {index: 2, required: true, exempt: []string{"setForeverCookie", "expireCookie"}},
	"expireCookie":       {index: 2, required: true},
}

// Methods that read a cookie through a variable, each with the names it reads.
var methodCookieReaders = map[string]string{
	"site.Global":         "GlobalVendorsList, held in a local",
	"site.scraperCompare": "ArbitFilters or GlobalFilters, from arbitSavedCookie",
}

// Cookies the server names that hold no reader choice, each with why.
var notSettingCookies = map[string]string{
	"BAN_SIG":     "the signed access cookie",
	"BAN_SESSION": "the Patreon session handle",
	"BAN_HANDOFF": "the API handoff token",
	"BAN_LOGIN":   "the nonce of a site login under way",
}

// stringLit returns the value of a string literal.
func stringLit(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}

// cookieNameOf reads a string literal or a package constant holding one.
func cookieNameOf(e ast.Expr, consts map[string]string) (string, bool) {
	if id, ok := e.(*ast.Ident); ok {
		s, ok := consts[id.Name]
		return s, ok
	}
	return stringLit(e)
}

// serverCookieNames walks the root package's non-test files for cookie names.
func serverCookieNames(t *testing.T) (map[string]string, []string) {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	consts := map[string]string{}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, id := range vs.Names {
					if i < len(vs.Values) {
						if s, ok := stringLit(vs.Values[i]); ok {
							consts[id.Name] = s
						}
					}
				}
			}
		}
	}
	names := map[string]string{}
	var bad []string
	for _, f := range files {
		for _, decl := range f.Decls {
			enclosing := ""
			if fn, ok := decl.(*ast.FuncDecl); ok {
				enclosing = fn.Name.Name
				if fn.Recv != nil {
					enclosing = recvName(fn.Recv) + "." + enclosing
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					collectCookieCall(fset, x, enclosing, consts, names, &bad)
				case *ast.CompositeLit:
					sel, ok := x.Type.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "Cookie" {
						return true
					}
					if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "http" {
						return true
					}
					for _, el := range x.Elts {
						kv, ok := el.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						if key, ok := kv.Key.(*ast.Ident); !ok || key.Name != "Name" {
							continue
						}
						if name, ok := cookieNameOf(kv.Value, consts); ok {
							names[name] = fset.Position(kv.Pos()).String()
						}
					}
				}
				return true
			})
		}
	}
	return names, bad
}

// recvName is a method receiver's type name, pointer or not.
func recvName(fl *ast.FieldList) string {
	e := fl.List[0].Type
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func collectCookieCall(fset *token.FileSet, call *ast.CallExpr, enclosing string, consts, names map[string]string, bad *[]string) {
	var arg ast.Expr
	required := false
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		h, ok := cookieHelpers[fun.Name]
		if !ok || len(call.Args) <= h.index {
			return
		}
		arg = call.Args[h.index]
		method := fun.Name == "readCookie" && methodCookieReaders[enclosing] != ""
		required = h.required && !slices.Contains(h.exempt, enclosing) && !method
	case *ast.SelectorExpr:
		if fun.Sel.Name != "Cookie" || len(call.Args) != 1 {
			return
		}
		arg = call.Args[0]
	default:
		return
	}
	pos := fset.Position(arg.Pos()).String()
	if name, ok := cookieNameOf(arg, consts); ok {
		names[name] = pos
	} else if required {
		*bad = append(*bad, pos)
	}
}

// knownSetting is a registered name, a mirror, or a cookie that packs registered flags.
func knownSetting(name string) bool {
	if _, ok := observability.LookupSetting(name); ok {
		return true
	}
	for _, s := range observability.Settings() {
		if s.Mirror == name || strings.HasPrefix(s.Name, name+".") {
			return true
		}
	}
	return false
}

// Every cookie the server sets as a preference, or reads by name, is in the
// settings registry.
func TestEveryServerCookieIsARegisteredSetting(t *testing.T) {
	names, bad := serverCookieNames(t)
	for _, pos := range bad {
		t.Errorf("%s: a cookie name the test cannot read; pass a string literal", pos)
	}
	if len(names) < 30 {
		t.Fatalf("found %d cookie names, the walk is missing calls", len(names))
	}
	for name, pos := range names {
		if !knownSetting(name) && notSettingCookies[name] == "" {
			t.Errorf("%s: cookie %q is not in observability.Settings()", pos, name)
		}
	}
	for name := range notSettingCookies {
		if names[name] == "" || knownSetting(name) {
			t.Errorf("%s is listed as not a setting but the server does not name it, or it is registered", name)
		}
	}
}

// A cookie the server writes by name on a run, changed or not, is not snapshotted.
func TestCookiesTheServerWritesAreNotSnapshotted(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "setForeverCookie" || len(call.Args) < 3 {
				return true
			}
			name, ok := stringLit(call.Args[2])
			if !ok {
				return true
			}
			found++
			if observability.IsSetting(name) {
				t.Errorf("%s: %s is written on every run but snapshotted as a preference", fset.Position(call.Pos()), name)
			}
			return true
		})
	}
	if found == 0 {
		t.Fatal("found no setForeverCookie call with a literal name")
	}
}

// Cookies written at / whatever page writes them, each with where.
var rootWrittenCookies = map[string]string{
	"ArbitFilters":      "js/arbit-filters.js writes it at /",
	"GlobalFilters":     "js/arbit-filters.js writes it at /",
	"ArbitFiltersOpen":  "js/arbit-filters.js writes it at /",
	"MobileView":        "mobile.go sets Path /",
	"MobileChartHidden": "js/mobile-chart.js writes path=/",
	"BAN_JS":            "auth.go's browserCheckPage writes path=/",
}

// serverStrings is every string literal in the root package's non-test files.
func serverStrings(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	out := map[string]bool{}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok {
				if s, ok := stringLit(lit); ok {
					out[s] = true
				}
			}
			return true
		})
	}
	return out
}

// A cookie setting's Path is where its cookie is written, so it is read against that page's readers.
func TestSettingPathsMatchTheCookiePaths(t *testing.T) {
	known := serverStrings(t)
	page := httptest.NewRequest(http.MethodGet, "/upload", nil)
	for _, s := range observability.Settings() {
		if s.Storage != "cookie" && s.Storage != "both" {
			continue
		}
		base, _, _ := strings.Cut(s.Name, ".")
		if s.Storage == "both" && !known[base] && s.Mirror != "" {
			if !known[s.Mirror] {
				t.Errorf("%s: neither %s nor %s is a cookie the server names", s.Name, base, s.Mirror)
				continue
			}
			base = s.Mirror
		}
		_, listed := rootWrittenCookies[base]
		root := listed || cookiePath(page, base) == "/"
		want := "root"
		if !root {
			want = "the page it is written on"
		}
		if (s.Path == "root") != root {
			t.Errorf("%s: registered at %s, cookie %s is written at %s", s.Name, s.Path, base, want)
		}
	}
}

// The defaults the registry records are the ones the Go readers apply.
func TestSettingDefaultsMatchTheCode(t *testing.T) {
	def := func(name string) string {
		s, ok := observability.LookupSetting(name)
		if !ok {
			t.Fatalf("%s is not registered", name)
		}
		return s.Default
	}
	for _, flag := range []string{"lowval", "highval", "lowvalabs", "highvalabs", "minmargin", "nocond", "noprice", "customperc", "unpack", "noresults"} {
		want := "off"
		if slices.Contains(defaultUploadOpts, flag) {
			want = "on"
		}
		if got := def("UploadOptimizerOpts." + flag); got != want {
			t.Errorf("UploadOptimizerOpts.%s defaults to %s in the registry, %s in defaultUploadOpts", flag, got, want)
		}
	}
	for name, want := range map[string]float64{
		"UploadPercSpread":    MinLowValueSpread,
		"UploadPercSpreadMax": MaxHighValueSpread,
		"UploadMinVal":        MinLowValueAbs,
		"UploadMaxVal":        MaxHighValueAbs,
		"UploadCustomPercMax": VisualPercSpread,
		"UploadMargin":        defaultUploadMargin,
		"chartDateRange":      defaultChartRange,
		"chartMultiDateRange": 0,
	} {
		got, err := strconv.ParseFloat(def(name), 64)
		if err != nil || got != want {
			t.Errorf("%s defaults to %q in the registry, %v in the code", name, def(name), want)
		}
	}
	if def("SearchSealedContents") != ContentsAll {
		t.Errorf("SearchSealedContents defaults to %q, sealedContentsPref to %q", def("SearchSealedContents"), ContentsAll)
	}
	if def("UploadAltPrice") != UploadIndexKeys[0] || def("UploadAltPrice") != UploadIndexComparePriceList[0] {
		t.Errorf("UploadAltPrice defaults to %q, the code to %q", def("UploadAltPrice"), UploadIndexKeys[0])
	}
}

// A setting's server fact is a name the registry knows.
func TestSettingFactsAreRegistered(t *testing.T) {
	v := metricValidators(nil)
	facts := 0
	for _, s := range observability.Settings() {
		if s.Fact == "" {
			if s.FactScope != "" || s.FactValue != "" {
				t.Errorf("%s has a fact scope or value and no fact", s.Name)
			}
			continue
		}
		facts++
		n, ok := observability.Lookup(s.Fact)
		if !ok || n.Family != observability.FamilyServer {
			t.Errorf("%s: fact %s is not a registered server name", s.Name, s.Fact)
			continue
		}
		scope := s.FactScope
		if scope != "" {
			if n.Scope != observability.ScopeEnum || !slices.Contains(n.Scopes, scope) {
				t.Errorf("%s: %s has no scope %q", s.Name, s.Fact, scope)
				continue
			}
		} else if n.Scope != observability.ScopeNone && len(n.Scopes) > 0 {
			scope = n.Scopes[0]
		}
		var values []string
		switch {
		case s.FactValue != "":
			values = []string{s.FactValue}
		case s.Kind == "enum":
			for _, e := range s.Enum {
				if e != s.Default {
					values = append(values, e)
				}
			}
		}
		for _, value := range values {
			if _, _, ok := n.Check(scope, value, v); !ok {
				t.Errorf("%s: %s refuses scope %q value %q", s.Name, s.Fact, scope, value)
			}
		}
	}
	if facts == 0 {
		t.Fatal("no setting names a fact")
	}
}

var (
	settingsQuoted   = regexp.MustCompile(`'((?:Search|Upload|Sleepers|Newspaper)[A-Za-z]*)'`)
	settingsCookie   = regexp.MustCompile(`data-cookie="([A-Za-z]+)"`)
	settingsCallSite = regexp.MustCompile(`"CookieName" "([^"]+)"`)
	settingsMisc     = regexp.MustCompile(`data-misc="([^"]+)"`)
	settingsDiv      = regexp.MustCompile(`<div\b|</div>`)
	settingsDrawer   = regexp.MustCompile(`(?s)var DRAWER = \[(.*?)\];`)
	settingsLiteral  = regexp.MustCompile(`'([^']+)'`)
)

// readSettingsFile reads a repo file with LF line endings.
func readSettingsFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// packedFlags returns each packed cookie's flags: the data-misc inputs inside a div carrying data-cookie.
func packedFlags(text string) map[string][]string {
	out := map[string][]string{}
	for _, m := range settingsCookie.FindAllStringSubmatchIndex(text, -1) {
		start := strings.LastIndex(text[:m[0]], "<")
		if start < 0 || !strings.HasPrefix(text[start:], "<div") {
			continue
		}
		end, depth := len(text), 0
		for _, d := range settingsDiv.FindAllStringIndex(text[start:], -1) {
			if text[start+d[0]+1] == '/' {
				depth--
			} else {
				depth++
			}
			if depth == 0 {
				end = start + d[1]
				break
			}
		}
		for _, f := range settingsMisc.FindAllStringSubmatch(text[start:end], -1) {
			name := text[m[2]:m[3]]
			if !slices.Contains(out[name], f[1]) {
				out[name] = append(out[name], f[1])
			}
		}
	}
	return out
}

// boundSettings returns the plain cookies and the packed ones' flags the modal and the drawer save.
func boundSettings(t *testing.T) ([]string, map[string][]string) {
	t.Helper()
	var plain []string
	add := func(name string) {
		if !slices.Contains(plain, name) {
			plain = append(plain, name)
		}
	}

	js := readSettingsFile(t, "js/settings.js")
	start := strings.Index(js, "const BINDINGS = {")
	end := strings.Index(js[start:], "\n    };")
	if start < 0 || end < 0 {
		t.Fatal("no BINDINGS literal in js/settings.js")
	}
	for _, m := range settingsQuoted.FindAllStringSubmatch(js[start:start+end], -1) {
		add(m[1])
	}

	files, err := filepath.Glob("templates/settings/*.html")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, "templates/partials/settings-stores-grouped.html")
	packed := map[string][]string{}
	for _, f := range files {
		text := readSettingsFile(t, f)
		for _, m := range settingsCookie.FindAllStringSubmatch(text, -1) {
			add(m[1])
		}
		for _, m := range settingsCallSite.FindAllStringSubmatch(text, -1) {
			add(m[1])
		}
		for name, flags := range packedFlags(text) {
			packed[name] = append(packed[name], flags...)
		}
	}

	drawer := settingsDrawer.FindStringSubmatch(readSettingsFile(t, "js/settings-changes.js"))
	if drawer == nil {
		t.Fatal("no DRAWER literal in js/settings-changes.js")
	}
	for _, m := range settingsLiteral.FindAllStringSubmatch(drawer[1], -1) {
		add(m[1])
	}

	plain = slices.DeleteFunc(plain, func(name string) bool { return packed[name] != nil })
	if len(plain) == 0 || len(packed) == 0 {
		t.Fatalf("read %d plain and %d packed cookies; the files changed shape", len(plain), len(packed))
	}
	return plain, packed
}

// Every cookie the modal binds, and every flag it packs, is a scope
// ui.settings.change accepts, so a new setting cannot ship uncounted.
func TestEveryBoundSettingIsCounted(t *testing.T) {
	n, ok := observability.Lookup("ui.settings.change")
	if !ok {
		t.Fatal("ui.settings.change is not registered")
	}
	v := metricValidators(nil)
	accepted := func(scope string) bool {
		s, _, ok := n.Check(scope, "set", v)
		return ok && s == scope
	}
	plain, packed := boundSettings(t)
	for _, name := range plain {
		if !accepted(name) {
			t.Errorf("%s is saved by the settings but is no scope ui.settings.change accepts", name)
		}
	}
	for cookie, flags := range packed {
		for _, f := range flags {
			if !accepted(cookie + "." + f) {
				t.Errorf("%s.%s is saved by the settings but is no scope ui.settings.change accepts", cookie, f)
			}
		}
	}
}

// Every scope ui.settings.change lists is spelled as the settings registry
// spells it.
func TestSettingsChangeScopesAreSettings(t *testing.T) {
	if len(observability.Settings()) == 0 {
		t.Fatal("the settings registry is empty")
	}
	n, _ := observability.Lookup("ui.settings.change")
	for _, scope := range n.Scopes {
		found := false
		for _, s := range observability.Settings() {
			if s.Name == scope {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("ui.settings.change lists %q, which is no setting", scope)
		}
	}
}

var (
	settingsTable  = regexp.MustCompile(`(?m)^\s*(\w+): \[([^\]]*)\],?$`)
	settingsOthers = regexp.MustCompile(`(?s)var OTHERS = \[(.*?)\];`)
)

// jsTable reads a {Name: ['a', ...]} literal from js/settings-changes.js.
func jsTable(t *testing.T, js, name string) map[string][]string {
	t.Helper()
	m := regexp.MustCompile(`(?s)var ` + name + ` = \{(.*?)\n    \};`).FindStringSubmatch(js)
	if m == nil {
		t.Fatalf("no %s literal in js/settings-changes.js", name)
	}
	out := map[string][]string{}
	for _, row := range settingsTable.FindAllStringSubmatch(m[1], -1) {
		for _, w := range settingsLiteral.FindAllStringSubmatch(row[2], -1) {
			out[row[1]] = append(out[row[1]], w[1])
		}
	}
	if len(out) == 0 {
		t.Fatalf("read nothing from %s", name)
	}
	return out
}

// The closed tables settings-changes.js sends from are the settings registry's, both ways.
func TestSettingsChangesTablesAreTheRegistry(t *testing.T) {
	js := readSettingsFile(t, "js/settings-changes.js")
	flags := jsTable(t, js, "KNOWN_FLAGS")
	enums := jsTable(t, js, "ENUM_VALUES")
	om := settingsOthers.FindStringSubmatch(js)
	if om == nil {
		t.Fatal("no OTHERS literal in js/settings-changes.js")
	}
	var others []string
	for _, w := range settingsLiteral.FindAllStringSubmatch(om[1], -1) {
		others = append(others, w[1])
	}

	registered := map[string][]string{}
	for _, s := range observability.Settings() {
		cookie, flag, ok := strings.Cut(s.Name, ".")
		if ok && s.Class == "preference" && s.Kind == "flag" {
			registered[cookie] = append(registered[cookie], flag)
		}
	}
	for cookie, want := range registered {
		if !slices.Equal(flags[cookie], want) {
			t.Errorf("KNOWN_FLAGS[%s] = %v, the registry has %v", cookie, flags[cookie], want)
		}
	}
	for cookie := range flags {
		if registered[cookie] == nil {
			t.Errorf("KNOWN_FLAGS has %s, which the registry packs no flag into", cookie)
		}
	}

	for name, words := range enums {
		s, ok := observability.LookupSetting(name)
		if !ok || s.Class != "preference" || s.Kind != "enum" || !slices.Equal(s.Enum, words) {
			t.Errorf("ENUM_VALUES[%s] = %v is not the registry's enum preference", name, words)
		}
	}
	for _, name := range others {
		s, ok := observability.LookupSetting(name)
		if !ok || s.Class != "preference" || s.Kind == "enum" || s.Kind == "flag" {
			t.Errorf("OTHERS has %s, which is no registered preference that is set or cleared", name)
		}
	}

	// Every cookie a save writes is in a table, and every table entry is one a save writes.
	plain, packed := boundSettings(t)
	// Saved by the editors settings.js wires but does not list
	plain = append(plain, "SearchStoreFactors", "UploadCustomRules", "UploadCustomSealedRules", "UploadCustomEditions", "UploadCustomSealedEditions")
	for _, name := range plain {
		if enums[name] == nil && !slices.Contains(others, name) {
			t.Errorf("%s is saved but in no closed table, so its change is never counted", name)
		}
	}
	for cookie := range packed {
		if flags[cookie] == nil {
			t.Errorf("%s packs flags but is not in KNOWN_FLAGS", cookie)
		}
	}
	for _, name := range append(slices.Collect(maps.Keys(enums)), others...) {
		if !slices.Contains(plain, name) {
			t.Errorf("%s is in a closed table but nothing saves it", name)
		}
	}
}

// The class, bucket and script lists in js/metrics.js are the registry's.
func TestMetricsScriptMatchesTheRegistry(t *testing.T) {
	src, err := os.ReadFile("js/metrics.js")
	if err != nil {
		t.Fatal(err)
	}
	list := func(name string) []string {
		m := regexp.MustCompile(`(?s)var ` + name + ` = \[(.*?)\];`).FindSubmatch(src)
		if m == nil {
			t.Fatalf("js/metrics.js has no %s array", name)
		}
		var out []string
		for _, q := range regexp.MustCompile(`'([^']*)'`).FindAllSubmatch(m[1], -1) {
			out = append(out, string(q[1]))
		}
		return out
	}
	for _, c := range []struct{ js, name string }{
		{"ERROR_CLASSES", "ui.js.error"},
		{"ERROR_CLASSES", "ui.js.rejection"},
		{"TTFB_BUCKETS", "ui.perf.ttfb"},
		{"LCP_BUCKETS", "ui.perf.lcp"},
		{"DOM_READY_BUCKETS", "ui.perf.dom_ready"},
	} {
		n, _ := observability.Lookup(c.name)
		if got := list(c.js); !slices.Equal(got, n.Enum) {
			t.Errorf("%s = %v, but %s allows %v", c.js, got, c.name, n.Enum)
		}
	}
	if got, want := list("SCRIPTS"), observability.Scripts(); !slices.Equal(got, want) {
		t.Errorf("SCRIPTS = %v, but observability.Scripts() is %v", got, want)
	}
}

// The script list and js/ agree both ways, and no two files share a basename.
func TestScriptListMatchesTheJSDirectory(t *testing.T) {
	var onDisk []string
	err := filepath.WalkDir("js", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".js") {
			onDisk = append(onDisk, filepath.Base(p))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(onDisk)
	if dup := slices.Compact(slices.Clone(onDisk)); len(dup) != len(onDisk) {
		t.Fatal("two files under js/ share a basename; an error row could not tell them apart")
	}
	if got := observability.Scripts(); !slices.Equal(got, onDisk) {
		t.Errorf("observability.Scripts() is out of step with js/:\n got  %v\n want %v", got, onDisk)
	}
}

// Every package on the price list is a value ui.apiplans.choose accepts.
func TestEveryAPIPackageIsACountedValue(t *testing.T) {
	n, _ := observability.Lookup("ui.apiplans.choose")
	list := apiproductlist.MustLoad()
	for _, p := range list.Packages {
		if !slices.Contains(n.Enum, p.Key) {
			t.Errorf("package %s is not a ui.apiplans.choose value", p.Key)
		}
	}
	if len(n.Enum) != len(list.Packages) {
		t.Errorf("ui.apiplans.choose has %d values for %d packages", len(n.Enum), len(list.Packages))
	}
}

// Every report and every sortable column the newspaper has is a value the
// client counters accept, so a new report cannot ship uncounted.
func TestNewspaperPagesAreCountedValues(t *testing.T) {
	report, _ := observability.Lookup("ui.news.report")
	sort, _ := observability.Lookup("ui.news.sort")
	for _, p := range newspaperPagesInitial {
		if p.Option == "options" || p.Option == "syp" {
			continue
		}
		if !slices.Contains(report.Enum, p.Option) {
			t.Errorf("report %s is not a ui.news.report value", p.Option)
		}
		for _, h := range p.Head {
			if h.CanSort && !slices.Contains(sort.Enum, h.Field) {
				t.Errorf("%s: column %s is not a ui.news.sort value", p.Option, h.Field)
			}
		}
	}
}
