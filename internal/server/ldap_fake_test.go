package server

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// A minimal LDAP server for the tests: simple bind, search (with the filter evaluated:
// and, or, not, equality, substrings, presence), StartTLS and unbind, over entries in
// memory. Written on asn1-ber, which go-ldap itself uses, rather than taking a server
// library as a dependency: the ones there are are unmaintained forks of an old go-ldap, and
// this is all the client exercises. Paged-results controls are ignored (every entry comes in
// one page, which the client accepts).

type fakeEntry struct {
	DN       string
	Attrs    map[string][]string
	Password string
}

type fakeLDAP struct {
	t        *testing.T
	ln       net.Listener
	mu       sync.Mutex
	entries  []*fakeEntry
	filters  []string // the filters searched for, as received (decompiled)
	binds    []string // the DNs bound as
	tls      *tls.Config
	caFile   string
	conns    int
	failNext bool // close the next connection's search without answering
}

const (
	fakeBase      = "dc=example,dc=com"
	fakeServiceDN = "cn=gatehouse,ou=services,dc=example,dc=com"
	fakeServicePW = "service-password"
)

func newFakeLDAP(t *testing.T) *fakeLDAP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeLDAP{t: t, ln: ln}
	f.makeCert()
	go f.serve()
	t.Cleanup(func() { ln.Close() })
	return f
}

// makeCert makes a self-signed certificate for 127.0.0.1 and localhost, for StartTLS; the
// certificate is written to caFile, for ca_file.
func (f *fakeLDAP) makeCert() {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake ldap"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		f.t.Fatal(err)
	}
	f.tls = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	f.caFile = filepath.Join(f.t.TempDir(), "ldap-ca.pem")
	os.WriteFile(f.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
}

func (f *fakeLDAP) addr() string { return f.ln.Addr().String() }

func (f *fakeLDAP) add(e *fakeEntry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries = append(f.entries, e)
}

func (f *fakeLDAP) remove(dn string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, e := range f.entries {
		if strings.EqualFold(e.DN, dn) {
			f.entries = append(f.entries[:i], f.entries[i+1:]...)
			return
		}
	}
}

func (f *fakeLDAP) set(dn, attr string, values ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.entries {
		if strings.EqualFold(e.DN, dn) {
			e.Attrs[attr] = values
		}
	}
}

func (f *fakeLDAP) lastFilter() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.filters) == 0 {
		return ""
	}
	return f.filters[len(f.filters)-1]
}

func (f *fakeLDAP) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		f.conns++
		f.mu.Unlock()
		go f.conn(c)
	}
}

const (
	appBindRequest     = 0
	appBindResponse    = 1
	appUnbindRequest   = 2
	appSearchRequest   = 3
	appSearchEntry     = 4
	appSearchDone      = 5
	appExtendedRequest = 23
	appExtendedResp    = 24
)

func (f *fakeLDAP) conn(c net.Conn) {
	defer func() { c.Close() }()
	r := bufio.NewReader(c)
	bound := ""
	for {
		p, err := ber.ReadPacket(r)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id := p.Children[0].Value.(int64)
		op := p.Children[1]
		switch op.Tag {
		case appBindRequest:
			dn := str(op.Children[1])
			pw := str(op.Children[2])
			code := ldapInvalidCredentials
			if dn == "" && pw == "" {
				code, bound = 0, ""
			} else if pw != "" && f.password(dn) == pw {
				code, bound = 0, dn
			}
			f.mu.Lock()
			f.binds = append(f.binds, dn)
			f.mu.Unlock()
			write(c, id, result(appBindResponse, code, ""))
		case appUnbindRequest:
			return
		case appExtendedRequest:
			// StartTLS: answer, then the rest of the conversation is over TLS.
			if str(op.Children[0]) != "1.3.6.1.4.1.1466.20037" {
				write(c, id, result(appExtendedResp, 2, "unsupported"))
				continue
			}
			write(c, id, result(appExtendedResp, 0, ""))
			tc := tls.Server(c, f.tls)
			if err := tc.Handshake(); err != nil {
				return
			}
			c = tc
			r = bufio.NewReader(c)
		case appSearchRequest:
			f.mu.Lock()
			fail := f.failNext
			f.failNext = false
			f.mu.Unlock()
			if fail {
				return
			}
			if bound != fakeServiceDN && bound != "" {
				// Only the service account searches (a user's bind is for the password).
				write(c, id, result(appSearchDone, 50, "insufficient access"))
				continue
			}
			f.search(c, id, op, bound)
		default:
			write(c, id, result(appExtendedResp, 2, "unsupported"))
		}
	}
}

const ldapInvalidCredentials = 49

func (f *fakeLDAP) password(dn string) string {
	if strings.EqualFold(dn, fakeServiceDN) {
		return fakeServicePW
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.entries {
		if strings.EqualFold(e.DN, dn) {
			return e.Password
		}
	}
	return ""
}

func (f *fakeLDAP) search(c net.Conn, id int64, op *ber.Packet, bound string) {
	base := strings.ToLower(str(op.Children[0]))
	scope := op.Children[1].Value.(int64)
	sizeLimit := op.Children[3].Value.(int64)
	filter := op.Children[6]
	var want []string
	for _, a := range op.Children[7].Children {
		want = append(want, strings.ToLower(str(a)))
	}
	f.mu.Lock()
	f.filters = append(f.filters, describe(filter))
	var out []*fakeEntry
	for _, e := range f.entries {
		dn := strings.ToLower(e.DN)
		if !strings.HasSuffix(dn, ","+base) && dn != base {
			continue
		}
		if scope == 1 && strings.Count(dn, ",") != strings.Count(base, ",")+1 {
			continue
		}
		if match(filter, e) {
			out = append(out, e)
		}
	}
	f.mu.Unlock()
	for i, e := range out {
		if sizeLimit > 0 && int64(i) >= sizeLimit {
			write(c, id, result(appSearchDone, 4, "size limit exceeded"))
			return
		}
		entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, appSearchEntry, nil, "entry")
		entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, "dn"))
		attrs := ber.NewSequence("attributes")
		for name, values := range e.Attrs {
			if !wanted(want, name) {
				continue
			}
			a := ber.NewSequence("attribute")
			a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "type"))
			set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
			for _, v := range values {
				set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "value"))
			}
			a.AppendChild(set)
			attrs.AppendChild(a)
		}
		entry.AppendChild(attrs)
		write(c, id, entry)
	}
	write(c, id, result(appSearchDone, 0, ""))
}

func wanted(want []string, name string) bool {
	if len(want) == 0 {
		return true
	}
	for _, w := range want {
		if w == "*" || w == strings.ToLower(name) {
			return true
		}
	}
	return false
}

func values(e *fakeEntry, attr string) []string {
	for name, v := range e.Attrs {
		if strings.EqualFold(name, attr) {
			return v
		}
	}
	return nil
}

// match evaluates a search filter (RFC 4511 §4.5.1) against an entry; values compare
// case-insensitively, as most directory attributes do.
func match(f *ber.Packet, e *fakeEntry) bool {
	switch f.Tag {
	case 0: // and
		for _, c := range f.Children {
			if !match(c, e) {
				return false
			}
		}
		return true
	case 1: // or
		for _, c := range f.Children {
			if match(c, e) {
				return true
			}
		}
		return false
	case 2: // not
		return !match(f.Children[0], e)
	case 3: // equalityMatch
		want := str(f.Children[1])
		for _, v := range values(e, str(f.Children[0])) {
			if strings.EqualFold(v, want) {
				return true
			}
		}
		return false
	case 4: // substrings
		for _, v := range values(e, str(f.Children[0])) {
			if substrings(strings.ToLower(v), f.Children[1].Children) {
				return true
			}
		}
		return false
	case 7: // present
		name := str(f)
		return strings.EqualFold(name, "objectClass") || len(values(e, name)) > 0
	}
	return false
}

func substrings(v string, parts []*ber.Packet) bool {
	for _, p := range parts {
		s := strings.ToLower(str(p))
		switch p.Tag {
		case 0:
			if !strings.HasPrefix(v, s) {
				return false
			}
			v = v[len(s):]
		case 1:
			i := strings.Index(v, s)
			if i < 0 {
				return false
			}
			v = v[i+len(s):]
		case 2:
			if !strings.HasSuffix(v, s) {
				return false
			}
		}
	}
	return true
}

// describe writes a filter back as text, values as received (what a test checks for
// injection: a typed "*" must arrive as a value, not as a wildcard).
func describe(f *ber.Packet) string {
	switch f.Tag {
	case 0, 1, 2:
		s := "(" + string("&|!"[f.Tag])
		for _, c := range f.Children {
			s += describe(c)
		}
		return s + ")"
	case 3:
		return "(" + str(f.Children[0]) + "=" + str(f.Children[1]) + ")"
	case 4:
		s := "(" + str(f.Children[0]) + "~sub"
		for _, p := range f.Children[1].Children {
			s += ":" + str(p)
		}
		return s + ")"
	case 7:
		return "(" + str(f) + ":present)"
	}
	return "(?)"
}

func str(p *ber.Packet) string {
	if s, ok := p.Value.(string); ok {
		return s
	}
	if p.Data != nil {
		return p.Data.String()
	}
	return string(p.ByteValue)
}

func result(tag ber.Tag, code int, msg string) *ber.Packet {
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "result")
	r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "code"))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, msg, "message"))
	return r
}

func write(c net.Conn, id int64, op *ber.Packet) {
	p := ber.NewSequence("message")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	p.AppendChild(op)
	c.Write(p.Bytes())
}
