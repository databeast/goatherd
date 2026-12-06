// Command synthetic generates reproducible captures and ground-truth manifests.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/databeast/goatherd/internal/synthetic"
)

func run() error {
	out := flag.String("out", "", "existing directory for new pcap and truth files (required)")
	scenario := flag.String("scenario", "", "generate one named scenario (full-occupancy scenario requires explicit selection)")
	flag.Parse()
	if *out == "" || flag.NArg() != 0 {
		return fmt.Errorf("specify an existing output directory with -out")
	}
	names := synthetic.Scenarios()
	if *scenario != "" {
		names = []string{*scenario}
	} else {
		filtered := names[:0]
		for _, name := range names {
			if name != "hierarchy-traffic-full" {
				filtered = append(filtered, name)
			}
		}
		names = filtered
	}
	for _, name := range names {
		truth, err := synthetic.Dataset(name)
		if err != nil {
			return err
		}
		for _, file := range []struct {
			extension string
			write     func(*os.File) error
		}{
			{".pcap", func(f *os.File) error { return synthetic.WritePCAP(f, truth) }},
			{".truth.json", func(f *os.File) error {
				encoder := json.NewEncoder(f)
				encoder.SetIndent("", "  ")
				return encoder.Encode(truth)
			}},
		} {
			path := filepath.Join(*out, name+file.extension)
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
			if err != nil {
				return fmt.Errorf("create %s: %w", path, err)
			}
			writeErr := file.write(f)
			closeErr := f.Close()
			if writeErr != nil {
				return fmt.Errorf("write %s: %w", path, writeErr)
			}
			if closeErr != nil {
				return fmt.Errorf("close %s: %w", path, closeErr)
			}
			fmt.Println(path)
		}
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
