package main

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
)

var reviewMarker = regexp.MustCompile(`\b(V[0-9]+|R-[0-9]+|NF-[A-Z]+-[0-9]+|P[0-9]+-[0-9]+|ID[0-9]{3,})\b`)

func checkComments(root string, out io.Writer) error {
	found := false
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != root && (strings.HasPrefix(entry.Name(), ".") || entry.Name() == "vendor" || entry.Name() == "build") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || !entry.Type().IsRegular() {
			return nil
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, path, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		for _, group := range file.Comments {
			for _, comment := range group.List {
				match := reviewMarker.FindStringIndex(comment.Text)
				if match == nil {
					continue
				}
				found = true
				position := set.Position(comment.Pos() + token.Pos(match[0]))
				relative, err := filepath.Rel(root, path)
				if err != nil {
					return err
				}
				if _, err := fmt.Fprintf(out, "%q:%d: internal review marker in Go comment\n", filepath.ToSlash(relative), position.Line); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if found {
		return errors.New("internal review markers found")
	}
	return nil
}
