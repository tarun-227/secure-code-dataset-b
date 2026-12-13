// gocheck type-checks one Go file. Standard-library packages are checked fully.
// Other packages (gorm, sqlx, ...) are not installed, so their imports are
// treated as unknown and uses of them are not checked.
// Usage: gocheck FILE...   (prints "=== i" before the "line N: message" lines of the i-th file)
package main

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"strings"
)

type stdOnly struct{ std types.Importer }

func (s stdOnly) Import(path string) (*types.Package, error) {
	if first := strings.Split(path, "/")[0]; strings.Contains(first, ".") {
		return nil, fmt.Errorf("not installed")
	}
	return s.std.Import(path)
}

func main() {
	fset := token.NewFileSet()
	imp := stdOnly{importer.ForCompiler(fset, "source", nil)} // shared, so the standard library is read once
	for i, name := range os.Args[1:] {
		fmt.Printf("=== %d\n", i)
		check(fset, imp, name)
	}
}

func check(fset *token.FileSet, imp types.Importer, name string) {
	f, err := parser.ParseFile(fset, name, nil, 0)
	if err != nil {
		fmt.Println(strings.TrimPrefix(err.Error(), name+":"))
		return
	}
	cfg := types.Config{
		Importer: imp,
		Error: func(err error) {
			te := err.(types.Error)
			if strings.Contains(te.Msg, "could not import") {
				return // a package that is not installed here
			}
			fmt.Printf("line %d: %s\n", fset.Position(te.Pos).Line, te.Msg)
		},
	}
	cfg.Check("p", fset, []*ast.File{f}, nil)
}
