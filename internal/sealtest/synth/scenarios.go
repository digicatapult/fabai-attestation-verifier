//go:build sealtest && !js

package synth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strings"
	"time"

	"github.com/tinfoilsh/go-sev-guest/abi"
	"github.com/tinfoilsh/go-sev-guest/kds"
	sevtest "github.com/tinfoilsh/go-sev-guest/testing"

	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"

	"github.com/digicatapult/fabai-attestation-verifier/internal/sealtest"
)

// Fixed inputs, so a regenerated vector expects the same outcome.
var (
	CheckTime    = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	chainCreated = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	crlThis      = CheckTime.Add(-24 * time.Hour)
	crlNext      = CheckTime.Add(6 * 24 * time.Hour)

	// goodTCB is the synthetic platform's TCB: at the entry minimum.
	goodTCB = kds.TCBVersionV1{FmcSpl: 1, BlSpl: 1, TeeSpl: 1, SnpSpl: 4, UcodeSpl: 72}
	// betweenTCB meets the platform minimum but not the entry's.
	betweenTCB = kds.TCBVersionV1{FmcSpl: 1, BlSpl: 1, TeeSpl: 1, SnpSpl: 3, UcodeSpl: 72}
	// lowTCB is below the platform minimum.
	lowTCB = kds.TCBVersionV1{FmcSpl: 1, BlSpl: 1, TeeSpl: 1, SnpSpl: 2, UcodeSpl: 72}

	protectedMeasurement = sha512.Sum384([]byte("fabai sealtest: protected image"))
	modifiedMeasurement  = sha512.Sum384([]byte("fabai sealtest: modified image"))
	revokedMeasurement   = sha512.Sum384([]byte("fabai sealtest: revoked image"))
	hostData             = sha256.Sum256([]byte("fabai sealtest: host data"))
	tlsFingerprint       = sha256.Sum256([]byte("fabai sealtest: tls spki"))
	hpkeKey              = sha256.Sum256([]byte("fabai sealtest: hpke key"))
	approvedPolicy       = abi.SnpPolicy{SMT: true}
)

// EntryID is the synthetic allowlist's active entry.
const EntryID = "protected-turin-8cpu"

func hwid(first byte) [abi.ChipIDSize]byte {
	var id [abi.ChipIDSize]byte
	for i := range abi.TurinSiliconIDSize {
		id[i] = first + byte(i)
	}
	return id
}

func nonceFor(name string) []byte {
	sum := sha256.Sum256([]byte("fabai sealtest nonce: " + name))
	return sum[:]
}

func u8(v uint8) *uint8 { return &v }

func tcbJSON(bl, tee, snp, ucode, fmc uint8) map[string]*uint8 {
	return map[string]*uint8{"bootloader": u8(bl), "tee": u8(tee), "snp": u8(snp), "microcode": u8(ucode), "fmc": u8(fmc)}
}

// Allowlist is the synthetic allowlist: one active entry for the protected
// measurement, one revoked entry, a platform minimum at SNP 3 and an entry
// minimum at SNP 4.
func Allowlist() jsontext.Value {
	entry := func(id, status string, measurement [48]byte) map[string]any {
		gpus := 1
		return map[string]any{
			"id":          id,
			"status":      status,
			"measurement": hex.EncodeToString(measurement[:]),
			"firmware":    map[string]string{"tag": "ovmf-edk2-stable202608-r1", "sha256": strings.Repeat("a", 64)},
			"runtimeImage": map[string]string{
				"version": "0.14.19", "manifestSha256": strings.Repeat("b", 64),
				"kernelSha256": strings.Repeat("c", 64), "initrdSha256": strings.Repeat("d", 64),
			},
			"cmdline":       "console=ttyS0 roothash=" + strings.Repeat("e", 64),
			"configSha256":  strings.Repeat("f", 64),
			"vmShape":       map[string]any{"cpus": 8, "vcpuSignature": "0x800f12", "memory": 65536, "gpus": gpus, "gpuArchitecture": "BLACKWELL"},
			"guestFeatures": "0x1",
			"hostData":      hex.EncodeToString(hostData[:]),
			"guestPolicy":   map[string]any{"abiMajor": 0, "abiMinor": 0, "smt": true, "migrateMA": false, "debug": false, "singleSocket": false, "cxlAllowed": false, "memAes256Xts": false, "raplDisabled": false, "ciphertextHidingDram": false, "pageSwapDisabled": false},
			"minimumTcb":    tcbJSON(1, 1, 4, 72, 1),
			"provenance":    map[string]any{"signerWorkflow": "https://github.com/digicatapult/fabai-deploy/.github/workflows/release.yml", "sourceRef": "refs/tags/v1.0.0", "bundle": map[string]string{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"}},
		}
	}
	list := map[string]any{
		"version":            1,
		"platformMinimumTcb": tcbJSON(1, 1, 3, 70, 1),
		"entries": []any{
			entry(EntryID, "active", protectedMeasurement),
			entry("old-turin-8cpu", "revoked", revokedMeasurement),
		},
	}
	raw, err := json.Marshal(list, json.Deterministic(true))
	if err != nil {
		panic(err)
	}
	return raw
}

func keys() []document.CryptoMaterialItem { return keysWith(hpkeKey) }

func keysWith(hpke [32]byte) []document.CryptoMaterialItem {
	return []document.CryptoMaterialItem{
		{ID: document.CryptoMaterialIDTLS, Format: document.KeySPKIFPSHA256V1Format, Data: hex.EncodeToString(tlsFingerprint[:])},
		{ID: document.CryptoMaterialIDHPKE, Format: document.KeyX25519HPKEV1Format, Data: hex.EncodeToString(hpke[:])},
	}
}

// scenario describes one synthetic vector.
type scenario struct {
	name, description string
	// chain signs the report (default: the good chain). The VCEK entry
	// comes from input.
	chain  *Chain
	report Report
	input  func(nonce []byte) document.BuildInput
	quote  QuoteOptions
	// docNonce, if set, is the nonce the document was built for.
	docNonce []byte
	// edit rewrites the finished document.
	edit       func([]byte) ([]byte, error)
	pinnedOnly bool
	unverified bool
	channel    string
	expect     sealtest.Outcome
}

func pass() sealtest.TickOutcome { return sealtest.TickOutcome{Status: "pass"} }
func fail(reason string) sealtest.TickOutcome {
	return sealtest.TickOutcome{Status: "fail", Reason: reason}
}
func notChecked() sealtest.TickOutcome { return sealtest.TickOutcome{Status: "not_checked"} }
func hardwareFail(reason string) sealtest.Outcome {
	return sealtest.Outcome{Hardware: fail(reason), Software: notChecked(), GPU: notChecked()}
}
func softwareFail(reason string) sealtest.Outcome {
	return sealtest.Outcome{Hardware: pass(), Software: fail(reason), GPU: notChecked()}
}
func gpuFail(reason string) sealtest.Outcome {
	return sealtest.Outcome{Hardware: pass(), Software: pass(), GPU: fail(reason), EntryID: EntryID}
}

var approved = sealtest.Outcome{Hardware: pass(), Software: pass(), GPU: pass(), Permitted: true, EntryID: EntryID}

// fixtures are the chains, CRLs and document inputs the scenarios share.
type fixtures struct {
	good, between, low, otherChip, otherVCEK, unknownRoot *Chain
	crl, expiredCRL, askRevokedCRL                        []byte
	// standard is the approved document's input: the good chain, its CRL,
	// one BLACKWELL GPU and both keys.
	standard func(nonce []byte) document.BuildInput
}

func newFixtures() (*fixtures, error) {
	f := &fixtures{}
	var err error
	chain := func(tcb kds.TCBVersionV1, first byte, amdKeys *sevtest.AmdKeys) *Chain {
		if err != nil {
			return nil
		}
		var c *Chain
		c, err = NewChain(ChainOptions{TCB: tcb, HWID: hwid(first), Created: chainCreated, Keys: amdKeys})
		return c
	}
	otherVCEKKeys := sevtest.DefaultAmdKeys()
	if otherVCEKKeys.Vcek, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
		return nil, err
	}
	unknownRootKeys, err := NewARKKeys()
	if err != nil {
		return nil, err
	}
	f.good = chain(goodTCB, 1, nil)
	f.between = chain(betweenTCB, 1, nil)
	f.low = chain(lowTCB, 1, nil)
	f.otherChip = chain(goodTCB, 0x41, nil)
	f.otherVCEK = chain(goodTCB, 1, otherVCEKKeys)
	f.unknownRoot = chain(goodTCB, 1, unknownRootKeys)
	if err != nil {
		return nil, err
	}
	if f.crl, err = f.good.CRL(crlThis, crlNext); err != nil {
		return nil, err
	}
	if f.expiredCRL, err = f.good.CRL(crlThis.Add(-30*24*time.Hour), CheckTime.Add(-time.Hour)); err != nil {
		return nil, err
	}
	if f.askRevokedCRL, err = f.good.CRL(crlThis, crlNext, f.good.ASKSerial()); err != nil {
		return nil, err
	}
	f.standard = f.input(f.good, f.crl, oneGPU, keys())
	return f, nil
}

// report is the Protected VM's report at tcb.
func (f *fixtures) report(tcb kds.TCBVersionV1) Report {
	return Report{Measurement: protectedMeasurement, HostData: hostData, Policy: approvedPolicy, ReportedTCB: tcb.Uint64(), ChipID: hwid(1)}
}

// input builds documents whose collateral is c's VCEK and, if crlDER isn't
// nil, that CRL.
func (f *fixtures) input(c *Chain, crlDER []byte, items func([]byte) []document.DeviceEvidenceItem, material []document.CryptoMaterialItem) func([]byte) document.BuildInput {
	return func(nonce []byte) document.BuildInput {
		entries := []collateral.Entry{c.VCEKEntry()}
		if crlDER != nil {
			entries = append(entries, CRLEntry(crlDER))
		}
		return document.BuildInput{Nonce: nonce, CryptoMaterial: material, DeviceEvidence: items(nonce), Collateral: entries}
	}
}

// Synthetic builds every synthetic vector.
func Synthetic() ([]*sealtest.Vector, error) {
	f, err := newFixtures()
	if err != nil {
		return nil, err
	}
	var scenarios []scenario
	scenarios = append(scenarios, allowlistScenarios(f)...)
	scenarios = append(scenarios, hardwareScenarios(f)...)
	scenarios = append(scenarios, gpuScenarios(f)...)

	roots := map[string]string{Product: f.good.ARKPEM()}
	vectors := make([]*sealtest.Vector, 0, len(scenarios))
	for _, s := range scenarios {
		v, err := s.build(f.good, roots)
		if err != nil {
			return nil, fmt.Errorf("scenario %s: %w", s.name, err)
		}
		vectors = append(vectors, v)
	}
	return vectors, nil
}

func mustCRL(c *Chain) []byte {
	crl, err := c.CRL(crlThis, crlNext)
	if err != nil {
		panic(err)
	}
	return crl
}

func (s scenario) build(good *Chain, roots map[string]string) (*sealtest.Vector, error) {
	signer := s.chain
	if signer == nil {
		signer = good
	}
	nonce := nonceFor(s.name)
	docNonce := nonce
	if s.docNonce != nil {
		docNonce = s.docNonce
	}
	doc, err := signer.Document(s.input(docNonce), s.report, s.quote)
	if err != nil {
		return nil, err
	}
	if s.edit != nil {
		if doc, err = s.edit(doc); err != nil {
			return nil, err
		}
	}
	v := &sealtest.Vector{
		Name:              "synthetic-" + s.name,
		Description:       s.description,
		Source:            "synthetic",
		Roots:             roots,
		Document:          doc,
		Nonce:             hex.EncodeToString(nonce),
		Allowlist:         Allowlist(),
		AllowlistVerified: !s.unverified,
		CheckTime:         CheckTime,
		Channel:           s.channel,
		Expect:            s.expect,
	}
	if s.pinnedOnly {
		v.Roots = nil
	}
	return v, nil
}
