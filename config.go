package main

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Listen         string   `yaml:"listen"`
	Upstreams      []string `yaml:"upstreams"`
	BlocklistURLs  []string `yaml:"blocklist_urls"`
	BlocklistFiles []string `yaml:"blocklist_files"`
	Whitelist      []string `yaml:"whitelist"`
	CacheDir       string   `yaml:"cache_dir"`
	BlockMode      string   `yaml:"block_mode"`
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}

	cfg := &Config{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:5300"
	}
	if len(cfg.Upstreams) == 0 {
		cfg.Upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	if cfg.CacheDir == "" {
		cfg.CacheDir = "./cache"
	}
	if cfg.BlockMode != "nxdomain" {
		cfg.BlockMode = "null"
	}

	return cfg, nil
}
