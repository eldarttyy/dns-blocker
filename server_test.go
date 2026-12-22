package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testList(t *testing.T, lines string, allow ...string) *Blocklist {
	t.Helper()
	bl := &Blocklist{blocked: map[string]struct{}{}, allowed: map[string]struct{}{}}
	path := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := bl.loadFile(path); err != nil {
		t.Fatal(err)
	}
	for _, d := range allow {
		bl.allowed[normalize(d)] = struct{}{}
	}
	return bl
}

func TestLoadFileFormats(t *testing.T) {
	bl := testList(t, "# comment\n\n0.0.0.0 Ads.Example.com # inline\nplain.example.net\n127.0.0.1 localhost\nnot-an-ip junk.example.org\n0.0.0.0 ads.example.com\n")
	if len(bl.blocked) != 2 {
		t.Fatalf("blocked %v, want exactly ads.example.com and plain.example.net", bl.blocked)
	}
	for _, d := range []string{"ads.example.com", "plain.example.net"} {
		if _, ok := bl.blocked[d]; !ok {
			t.Errorf("%s not loaded", d)
		}
	}
}

func TestIsBlocked(t *testing.T) {
	bl := testList(t, "tracker.com\nshop.example.com\n", "login.tracker.com")
	for name, want := range map[string]bool{
		"tracker.com.":            true,
		"metrics.eu.TRACKER.com.": true,  // any subdomain, any case
		"nottracker.com.":         false, // whole labels only, not a suffix match
		"com.":                    false,
		"example.com.":            false, // a blocked child does not block its parent
		"login.tracker.com.":      false, // whitelist wins over a blocked parent
		"a.login.tracker.com.":    false,
		".":                       false,
	} {
		if got := bl.IsBlocked(name); got != want {
			t.Errorf("IsBlocked(%q) = %v, want %v", name, got, want)
		}
	}
}

// serve starts a DNS server on a free loopback port over UDP and TCP.
func serve(t *testing.T, h dns.Handler) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: l, Handler: h}} {
		s := s
		ready := make(chan struct{})
		s.NotifyStartedFunc = func() { close(ready) }
		go s.ActivateAndServe()
		<-ready
		t.Cleanup(func() { s.Shutdown() })
	}
	return pc.LocalAddr().String()
}

func ask(t *testing.T, network, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	r, _, err := (&dns.Client{Net: network, Timeout: 2 * time.Second}).Exchange(m, addr)
	if err != nil {
		t.Fatalf("%s %s: %v", network, name, err)
	}
	return r
}

func TestServerBlocksAndForwards(t *testing.T) {
	upstream := serve(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.7")
		m.Answer = append(m.Answer, rr)
		w.WriteMsg(m)
	}))
	// The first upstream refuses connections, so a reply also proves the fallback works.
	cfg := &Config{Upstreams: []string{"127.0.0.1:1", upstream}, BlockMode: "null"}
	srv := NewServer(cfg, testList(t, "ads.example.com\n"))
	addr := serve(t, dns.HandlerFunc(srv.handleRequest))

	for _, network := range []string{"udp", "tcp"} {
		r := ask(t, network, addr, "x.ads.example.com.", dns.TypeA)
		if len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
			t.Errorf("%s blocked A = %v, want 0.0.0.0", network, r.Answer)
		}
		r = ask(t, network, addr, "ads.example.com.", dns.TypeAAAA)
		if len(r.Answer) != 1 || r.Answer[0].(*dns.AAAA).AAAA.String() != "::" {
			t.Errorf("%s blocked AAAA = %v, want ::", network, r.Answer)
		}
		r = ask(t, network, addr, "example.org.", dns.TypeA)
		if len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "192.0.2.7" {
			t.Errorf("%s forwarded A = %v, want the upstream's answer", network, r.Answer)
		}
	}
}

func TestNXDomainMode(t *testing.T) {
	srv := NewServer(&Config{BlockMode: "nxdomain"}, testList(t, "ads.example.com\n"))
	addr := serve(t, dns.HandlerFunc(srv.handleRequest))
	if r := ask(t, "udp", addr, "ads.example.com.", dns.TypeA); r.Rcode != dns.RcodeNameError {
		t.Errorf("rcode = %s, want NXDOMAIN", dns.RcodeToString[r.Rcode])
	}
}

func TestAllUpstreamsDown(t *testing.T) {
	srv := NewServer(&Config{Upstreams: []string{"127.0.0.1:1"}}, testList(t, ""))
	addr := serve(t, dns.HandlerFunc(srv.handleRequest))
	if r := ask(t, "udp", addr, "example.org.", dns.TypeA); r.Rcode != dns.RcodeServerFailure {
		t.Errorf("rcode = %s, want SERVFAIL", dns.RcodeToString[r.Rcode])
	}
}
