// Command gen writes the Phase 0 detection fixtures (benign payloads only) into a
// directory, for use with `ugctl scan`.
//
//	go run ./eval/corpus/gen <out-dir>
package main

import (
	"fmt"
	"os"
	"path/filepath"

	tf "github.com/ampere207/uploadguard/internal/testfixtures"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: gen <out-dir>")
		os.Exit(1)
	}
	dir := os.Args[1]
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	png := tf.PNG()
	files := map[string][]byte{
		"valid.png":        png,
		"valid.jpg":        tf.JPEG(),
		"valid.gif":        tf.GIF(3),
		"trailing.png":     append(append([]byte{}, png...), "trailing-bytes"...),
		"appended-zip.png": tf.AppendZIP(png),
		"text-renamed.jpg": tf.Text(),
		"valid.pdf":        tf.PDF(),
		"valid.docx":       tf.DOCX(),
		"valid.svg":        tf.SVG(),
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	fmt.Printf("wrote %d fixtures to %s\n", len(files), dir)
}
