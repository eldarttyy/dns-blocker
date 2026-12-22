package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Blocklist struct {
	blocked map[string]struct{}
	allowed map[string]struct{}
}

// LoadBlocklist downloads (or reads cached copies of) blocklist_urls,
// reads blocklist_files, and builds the combined block/allow sets.
func LoadBlocklist(cfg *Config, refresh bool) (*Blocklist, error) {
	if err := os.MkdirAll(cfg.CacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("creating cache dir: %w", err)
	}

	bl := &Blocklist{
		blocked: make(map[string]struct{}),
		allowed: make(map[string]struct{}),
	}

	for _, url := range cfg.BlocklistURLs {
		path, err := cachedListPath(cfg.CacheDir, url, refresh)
		if err != nil {
			log.Printf("blocklist %s: %v (skipping)", url, err)
			continue
		}
		n, err := bl.loadFile(path)
		if err != nil {
			log.Printf("blocklist %s: %v (skipping)", url, err)
			continue
		}
		log.Printf("loaded %d domains from %s", n, url)
	}

	for _, path := range cfg.BlocklistFiles {
		n, err := bl.loadFile(path)
		if err != nil {
			log.Printf("blocklist file %s: %v (skipping)", path, err)
			continue
		}
		log.Printf("loaded %d domains from %s", n, path)
	}

	for _, domain := range cfg.Whitelist {
		bl.allowed[normalize(domain)] = struct{}{}
	}

	log.Printf("blocklist ready: %d domains blocked, %d whitelisted", len(bl.blocked), len(bl.allowed))
	return bl, nil
}

// cachedListPath returns a local path with the contents of url, downloading
// it if it's not already cached or refresh is true.
func cachedListPath(cacheDir, url string, refresh bool) (string, error) {
	sum := sha1.Sum([]byte(url))
	fname := hex.EncodeToString(sum[:]) + ".list"
	path := filepath.Join(cacheDir, fname)

	if !refresh {
		if info, err := os.Stat(path); err == nil && info.Size() > 0 {
			return path, nil
		}
	}

	log.Printf("downloading blocklist: %s", url)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return "", fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}

	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return "", fmt.Errorf("writing cache: %w", err)
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", fmt.Errorf("writing cache: %w", err)
	}
	f.Close()

	if err := os.Rename(tmp, path); err != nil {
		return "", fmt.Errorf("writing cache: %w", err)
	}

	return path, nil
}

// loadFile parses a hosts-format or plain-domain-list file into bl.blocked,
// returning the number of domains added.
func (bl *Blocklist) loadFile(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	count := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}

		fields := strings.Fields(line)
		var domain string
		switch len(fields) {
		case 1:
			domain = fields[0]
		case 2:
			if net.ParseIP(fields[0]) != nil {
				domain = fields[1]
			} else {
				continue
			}
		default:
			continue
		}

		domain = normalize(domain)
		if domain == "" || domain == "localhost" || domain == "localhost.localdomain" {
			continue
		}

		if _, exists := bl.blocked[domain]; !exists {
			bl.blocked[domain] = struct{}{}
			count++
		}
	}
	return count, scanner.Err()
}

func normalize(domain string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
}

// IsBlocked reports whether qname (a DNS question name, possibly with a
// trailing dot) should be blocked. A match on any parent domain blocks all
// of its subdomains, unless a whitelist entry matches first.
func (bl *Blocklist) IsBlocked(qname string) bool {
	name := normalize(qname)
	if name == "" {
		return false
	}

	labels := strings.Split(name, ".")
	for i := 0; i < len(labels); i++ {
		candidate := strings.Join(labels[i:], ".")
		if _, ok := bl.allowed[candidate]; ok {
			return false
		}
	}
	for i := 0; i < len(labels); i++ {
		candidate := strings.Join(labels[i:], ".")
		if _, ok := bl.blocked[candidate]; ok {
			return true
		}
	}
	return false
}
