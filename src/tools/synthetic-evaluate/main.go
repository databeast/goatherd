// Command synthetic-evaluate compares a generated capture with its truth manifest.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/databeast/goatherd/collector"
	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/synthetic"
)

func run() error {
	pcap := flag.String("pcap", "", "generated Ethernet pcap")
	manifest := flag.String("truth", "", "matching ground-truth JSON")
	maxHops := flag.Uint("max-hops", 6, "maximum prior hops for a TTL estimate")
	flag.Parse()
	if *pcap == "" || *manifest == "" || flag.NArg() != 0 {
		return fmt.Errorf("specify -pcap and -truth")
	}
	file, err := os.Open(*manifest)
	if err != nil {
		return err
	}
	var truth synthetic.Truth
	err = json.NewDecoder(file).Decode(&truth)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if *maxHops > 255 {
		return fmt.Errorf("-max-hops must not exceed 255")
	}
	analyzer := discovery.New(uint8(*maxHops))
	if err := collector.Observe(context.Background(), *pcap, "", analyzer); err != nil {
		return err
	}
	report, err := analyzer.Report(nil)
	if err != nil {
		return err
	}
	evaluation, err := synthetic.Evaluate(truth, report)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(evaluation)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
