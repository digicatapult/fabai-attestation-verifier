package seal

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// replica is a TLS test server and the SPKI pin of its leaf.
type replica struct {
	server   *httptest.Server
	pin      []byte
	requests atomic.Int32
}

// replicaOptions shape a test replica. The zero value is a replica in
// tls-mode self-signed whose certificate expired an hour after "boot".
type replicaOptions struct {
	// signer signs the handshake. Nil means the leaf's own key.
	signer crypto.Signer
	// caIssued has a CA, not the leaf's key, sign the leaf, as in tls-mode
	// acme or cert-proxy.
	caIssued bool
	// tls adjusts the server's TLS config.
	tls func(*tls.Config)
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newReplica(t *testing.T, opts replicaOptions) *replica {
	t.Helper()
	key := newKey(t)
	boot := time.Now().Add(-48 * time.Hour)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    boot,
		NotAfter:     boot.Add(time.Hour),
		DNSNames:     []string{"replica.example"},
	}
	parent, parentKey := leaf, crypto.Signer(key)
	if opts.caIssued {
		parentKey = newKey(t)
		parent = &x509.Certificate{
			SerialNumber:          big.NewInt(2),
			Subject:               pkix.Name{CommonName: "Test CA"},
			NotBefore:             boot,
			NotAfter:              boot.Add(90 * 24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	signer := opts.signer
	if signer == nil {
		signer = key
	}
	r := &replica{}
	r.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r.requests.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	r.server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: signer}}}
	if opts.tls != nil {
		opts.tls(r.server.TLS)
	}
	r.server.StartTLS()
	t.Cleanup(r.server.Close)
	pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	r.pin = pin[:]
	return r
}

// get makes one request to r with a config pinned to pin, and returns the
// connection state of the response.
func (r *replica) get(t *testing.T, pin []byte) (*tls.ConnectionState, error) {
	t.Helper()
	config, err := PinnedTLSConfig(pin, "replica.example")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: config}}
	resp, err := client.Get(r.server.URL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return resp.TLS, nil
}

// refused requires the handshake to fail with an error containing why, and
// no request to reach r.
func (r *replica) refused(t *testing.T, pin []byte, why string) {
	t.Helper()
	_, err := r.get(t, pin)
	if err == nil {
		t.Fatal("the connection was accepted")
	}
	if !strings.Contains(err.Error(), why) {
		t.Errorf("refused with %q, want %q", err, why)
	}
	if n := r.requests.Load(); n != 0 {
		t.Errorf("server saw %d requests", n)
	}
}

func TestPinnedTLSAcceptsExpiredCertificate(t *testing.T) {
	r := newReplica(t, replicaOptions{})
	state, err := r.get(t, r.pin)
	if err != nil {
		t.Fatalf("matching pin refused: %v", err)
	}
	if r.requests.Load() != 1 {
		t.Errorf("server saw %d requests", r.requests.Load())
	}
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		t.Errorf("negotiated %s with %s", tls.VersionName(state.Version), state.CurveID)
	}
}

func TestPinnedTLSAcceptsCAIssuedCertificate(t *testing.T) {
	r := newReplica(t, replicaOptions{caIssued: true})
	if _, err := r.get(t, r.pin); err != nil {
		t.Fatalf("a CA-issued leaf with the attested key was refused: %v", err)
	}
}

func TestPinnedTLSMismatchSendsNothing(t *testing.T) {
	r := newReplica(t, replicaOptions{})
	wrong := append([]byte(nil), r.pin...)
	wrong[0] ^= 1
	r.refused(t, wrong, "isn't the attested one")
}

// TestPinnedTLSRefusesKeyMismatch serves the pinned key's certificate but
// signs the handshake with another key: a server that copied the replica's
// certificate without holding its private key.
func TestPinnedTLSRefusesKeyMismatch(t *testing.T) {
	r := newReplica(t, replicaOptions{signer: newKey(t)})
	r.refused(t, r.pin, "invalid signature by the server certificate")
}

func TestPinnedTLSRefusesClassicalKeyExchange(t *testing.T) {
	r := newReplica(t, replicaOptions{tls: func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP384}
	}})
	r.refused(t, r.pin, "handshake failure")
}

func TestPinnedTLSRefusesTLS12(t *testing.T) {
	r := newReplica(t, replicaOptions{tls: func(c *tls.Config) {
		c.MaxVersion = tls.VersionTLS12
	}})
	r.refused(t, r.pin, "protocol version not supported")
}

func TestPinnedTLSRejectsBadPin(t *testing.T) {
	if _, err := PinnedTLSConfig(make([]byte, 31), "x"); err == nil {
		t.Error("a 31-byte pin was accepted")
	}
}
