package main

import (
	"flag"
	"log"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to config file")
	refresh := flag.Bool("refresh", false, "force re-download of blocklists")
	flag.Parse()

	cfg, err := LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	bl, err := LoadBlocklist(cfg, *refresh)
	if err != nil {
		log.Fatalf("blocklist: %v", err)
	}

	srv := NewServer(cfg, bl)
	if err := srv.Run(); err != nil {
		log.Fatalf("server: %v", err)
	}
}
