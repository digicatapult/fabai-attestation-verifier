package seal

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
)

// PinnedTLSConfig returns a TLS client config for a native client connecting
// directly to a replica. It accepts the connection only over TLS 1.3 with the
// hybrid post-quantum key exchange X25519MLKEM768, and only if the SHA-256 of
// the presented leaf's DER SubjectPublicKeyInfo equals the pin, the "tls" key
// from a check made with ChannelTLS. A refusal fails the handshake, before
// any request is written.
//
// The leaf's chain, issuer and validity period are ignored. In tls-mode
// self-signed, cvmimage issues the replica's certificate once at boot, valid
// for an hour and never renewed, while its key lasts until reboot; in the
// acme and cert-proxy modes a CA issues it for the same key. The pin, checked
// against a fresh attestation before every send, takes their place.
// Possession of the pinned key is proven by the TLS 1.3 CertificateVerify
// signature over the handshake, which crypto/tls checks against the leaf's
// key whatever InsecureSkipVerify says.
//
// Go doesn't let either end choose TLS 1.3 cipher suites, and a Go server
// with AES hardware picks TLS_AES_128_GCM_SHA256. The negotiated suite and
// group are in the connection state, such as http.Response.TLS, for callers
// to record.
func PinnedTLSConfig(pin []byte, serverName string) (*tls.Config, error) {
	if len(pin) != sha256.Size {
		return nil, fmt.Errorf("TLS pin must be %d bytes, got %d", sha256.Size, len(pin))
	}
	want := append([]byte(nil), pin...)
	return &tls.Config{
		ServerName:       serverName,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		// Certificate validation is replaced by the attested SPKI pin.
		InsecureSkipVerify: true, //nolint:gosec // VerifyConnection checks the pin.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
				return fmt.Errorf("negotiated %s with %s, want TLS 1.3 with %s", tls.VersionName(cs.Version), cs.CurveID, tls.X25519MLKEM768)
			}
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server presented no certificate")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(got[:], want) != 1 {
				return errors.New("server's TLS key isn't the attested one")
			}
			return nil
		},
	}, nil
}
