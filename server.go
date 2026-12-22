package main

import (
	"fmt"
	"log"
	"time"

	"github.com/miekg/dns"
)

type Server struct {
	cfg       *Config
	blocklist *Blocklist
	client    *dns.Client
}

func NewServer(cfg *Config, bl *Blocklist) *Server {
	return &Server{
		cfg:       cfg,
		blocklist: bl,
		client:    &dns.Client{Timeout: 5 * time.Second},
	}
}

// Run starts UDP and TCP DNS listeners and blocks until either fails.
func (s *Server) Run() error {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.handleRequest)

	errCh := make(chan error, 2)

	udpServer := &dns.Server{Addr: s.cfg.Listen, Net: "udp", Handler: mux}
	tcpServer := &dns.Server{Addr: s.cfg.Listen, Net: "tcp", Handler: mux}

	go func() {
		log.Printf("listening on %s (udp)", s.cfg.Listen)
		errCh <- udpServer.ListenAndServe()
	}()
	go func() {
		log.Printf("listening on %s (tcp)", s.cfg.Listen)
		errCh <- tcpServer.ListenAndServe()
	}()

	return <-errCh
}

func (s *Server) handleRequest(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) == 0 {
		dns.HandleFailed(w, r)
		return
	}
	q := r.Question[0]

	if s.blocklist.IsBlocked(q.Name) {
		log.Printf("BLOCK  %s %s", dns.TypeToString[q.Qtype], q.Name)
		w.WriteMsg(s.blockedResponse(r, q))
		return
	}

	resp, err := s.forward(r)
	if err != nil {
		log.Printf("ERROR  %s %s: %v", dns.TypeToString[q.Qtype], q.Name, err)
		dns.HandleFailed(w, r)
		return
	}
	log.Printf("ALLOW  %s %s", dns.TypeToString[q.Qtype], q.Name)
	w.WriteMsg(resp)
}

func (s *Server) blockedResponse(r *dns.Msg, q dns.Question) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true

	if s.cfg.BlockMode == "nxdomain" {
		m.Rcode = dns.RcodeNameError
		return m
	}

	switch q.Qtype {
	case dns.TypeA:
		if rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN A 0.0.0.0", q.Name)); err == nil {
			m.Answer = append(m.Answer, rr)
		}
	case dns.TypeAAAA:
		if rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN AAAA ::", q.Name)); err == nil {
			m.Answer = append(m.Answer, rr)
		}
	default:
		// No safe null-route for other record types; empty NOERROR answer.
	}
	return m
}

func (s *Server) forward(r *dns.Msg) (*dns.Msg, error) {
	var lastErr error
	for _, upstream := range s.cfg.Upstreams {
		resp, _, err := s.client.Exchange(r, upstream)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("all upstreams failed: %w", lastErr)
}
