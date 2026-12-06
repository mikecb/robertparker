package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mikecb/robertparker"
)

const brandHeader = "SEEN\tBRAND\tKIND\tSUSPICION\tNAME\tASCII\tSOURCE\tREASONS"

// hunt is what -watch and -match need.
type hunt struct {
	match, owned, format, dnsServer string
	resume                          string // A file to keep how far -watch got in each log, to start from next time.
	rank, suspicious                bool
	rate                            float64
	workers                         int
	stdin                           io.Reader
	stdout, stderr                  io.Writer
}

// collect gathers everything from readDomains.
func collect(domains <-chan string, readErr <-chan error) ([]string, error) {
	var all []string
	for d := range domains {
		all = append(all, d)
	}
	return all, <-readErr
}

// readBrands returns the brands, and the domains they also own.
func (h *hunt) readBrands(ctx context.Context, domains <-chan string, readErr <-chan error) ([]string, []string, error) {
	brands, err := collect(domains, readErr)
	if err != nil || h.owned == "" {
		return brands, nil, err
	}
	f, err := os.Open(h.owned)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	owned, err := collect(readDomains(ctx, nil, f))
	return brands, owned, err
}

// resumeSave is how often -resume saves how far each log got, while matches are being found.
const resumeSave = 10 * time.Second

// positions is how far each log has been dealt with, by its URL, for -resume. Each is the index of the first entry
// that might still have a name to report.
type positions struct {
	path  string
	mu    sync.Mutex
	next  map[string]int64
	dirty bool // Whether next has changed since it was last saved.
}

// loadPositions reads the positions saved in path. A file that doesn't exist yet has none.
func loadPositions(path string) (*positions, error) {
	p := &positions{path: path, next: map[string]int64{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &p.next); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

func (p *positions) get(log robertparker.CTLog) (int64, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	next, ok := p.next[log.URL]
	return next, ok
}

func (p *positions) set(log robertparker.CTLog, next int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next[log.URL], p.dirty = next, true
}

// save writes the positions if they've changed. It must only be called between results, once everything received has
// been written out, since a log's position moves past a name as soon as its matches are received.
func (p *positions) save() error {
	p.mu.Lock()
	if !p.dirty {
		p.mu.Unlock()
		return nil
	}
	data, err := json.MarshalIndent(p.next, "", "  ")
	p.dirty = false
	p.mu.Unlock()
	if err != nil {
		return err
	}
	// Written to another file and renamed over it, so being stopped part way through never leaves half a file.
	f, err := os.CreateTemp(filepath.Dir(p.path), filepath.Base(p.path)+".*")
	if err != nil {
		return err
	}
	_, err = f.Write(append(data, '\n'))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), p.path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// source returns where names come from.
func (h *hunt) source(client *http.Client, saved *positions) (robertparker.NameSource, func(), error) {
	switch h.match {
	case "":
		reader := certificates
		if client != nil {
			reader.Client = client
		}
		reader.Started = func(log robertparker.CTLog) { fmt.Fprintf(h.stderr, "robertparker: following %s\n", log.Name) }
		reader.Report = func(log string, err error) { fmt.Fprintf(h.stderr, "robertparker: %s: %v\n", log, err) }
		if saved != nil {
			reader.Resume = func(log robertparker.CTLog) (int64, bool) {
				next, ok := saved.get(log)
				if ok {
					fmt.Fprintf(h.stderr, "robertparker: resuming %s at entry %d\n", log.Name, next)
				}
				return next, ok
			}
			reader.Checkpoint = saved.set
		}
		return reader.Names, func() {}, nil
	case "-":
		return robertparker.NamesFrom(h.stdin), func() {}, nil
	}
	f, err := os.Open(h.match)
	if err != nil {
		return nil, nil, err
	}
	return robertparker.NamesFrom(f), func() { f.Close() }, nil
}

// run reports matches as they're found. Each one is written straight away, since a watch can run for days.
func (h *hunt) run(ctx context.Context, domains <-chan string, readErr <-chan error) int {
	brands, owned, err := h.readBrands(ctx, domains, readErr)
	if err != nil {
		fmt.Fprintf(h.stderr, "robertparker: %v\n", err)
		return 1
	}
	matcher := robertparker.NewBrandMatcher(brands, owned)

	names, registry := lookalikes, registrations
	var client *http.Client
	if h.dnsServer != "" {
		custom := newResolver(h.dnsServer)
		names = custom
		client = &http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{Resolver: custom}).DialContext}}
		if _, real := registry.(*robertparker.RDAP); real {
			registry = &robertparker.RDAP{Client: client}
		}
	}
	var saved *positions
	if h.resume != "" {
		if saved, err = loadPositions(h.resume); err != nil {
			fmt.Fprintf(h.stderr, "robertparker: %v\n", err)
			return 1
		}
	}
	source, done, err := h.source(client, saved)
	if err != nil {
		fmt.Fprintf(h.stderr, "robertparker: %v\n", err)
		return 1
	}
	defer done()
	var rank func(context.Context, *robertparker.BrandMatch) error
	if h.rank {
		limiter := robertparker.NewLimiter(limiterConcurrency, h.rate)
		rank = robertparker.NewBrandRanker(names, registry, limiter, nil).Rank
	}

	w := bufio.NewWriter(h.stdout)
	defer w.Flush()
	enc := json.NewEncoder(w)
	switch h.format {
	case "pretty":
		enc.SetIndent("", "  ")
	case "text":
		fmt.Fprintln(w, brandHeader)
		w.Flush()
	}

	code := 0
	save := func() bool {
		if saved == nil {
			return true
		}
		if err := saved.save(); err != nil {
			fmt.Fprintf(h.stderr, "robertparker: %v\n", err)
			return false
		}
		return true
	}
	var tick <-chan time.Time
	if saved != nil {
		ticker := time.NewTicker(resumeSave)
		defer ticker.Stop()
		tick = ticker.C
	}
	results := matcher.Find(ctx, source, rank, h.workers)
	for {
		var r robertparker.BrandResult
		var ok bool
		select {
		case r, ok = <-results:
		case <-tick:
			if !save() {
				return 1
			}
			continue
		}
		if !ok {
			break
		}
		if r.Err != nil {
			fmt.Fprintf(h.stderr, "robertparker: %v\n", r.Err)
			code = 1
		}
		m := r.Match
		if m.ASCII == "" || h.suspicious && m.Suspicion != robertparker.SuspicionHigh && m.Suspicion != robertparker.SuspicionMedium {
			continue
		}
		if h.format == "text" {
			writeBrandMatch(w, &m)
		} else if err := enc.Encode(&m); err != nil {
			fmt.Fprintf(h.stderr, "robertparker: %v\n", err)
			return 1
		}
		if err := w.Flush(); err != nil {
			fmt.Fprintf(h.stderr, "robertparker: %v\n", err)
			return 1
		}
	}
	if !save() {
		return 1
	}
	if ctx.Err() != nil && h.match != "" {
		fmt.Fprintln(h.stderr, "robertparker: interrupted")
		return 130
	}
	return code
}

// writeBrandMatch writes a match as a row of tab-separated columns. They aren't aligned, since that would mean waiting.
func writeBrandMatch(w io.Writer, m *robertparker.BrandMatch) {
	seen := ""
	if !m.Seen.IsZero() {
		seen = m.Seen.Format(time.DateTime)
	}
	fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", orDash(seen), m.Brand, m.Fuzzer, orDash(string(m.Suspicion)), m.Domain, m.ASCII, orDash(m.Source), orDash(strings.Join(m.Reasons, ", ")))
}
