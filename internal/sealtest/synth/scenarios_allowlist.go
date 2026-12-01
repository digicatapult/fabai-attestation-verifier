//go:build sealtest && !js

package synth

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/tinfoilsh/go-sev-guest/abi"
	"github.com/tinfoilsh/tinfoil-go/verify/document"

	"github.com/digicatapult/fabai-attestation-verifier/internal/sealtest"
)

// allowlistScenarios cover steps 4 and 5: the platform minimum, the
// allowlist match and the channel key.
func allowlistScenarios(f *fixtures) []scenario {
	withLaunchTCB := func(launch uint64) Report {
		r := f.report(goodTCB)
		r.LaunchTCB = launch
		return r
	}
	return []scenario{
		{name: "approved", description: "The Protected VM on an active entry, with one BLACKWELL GPU",
			report: f.report(goodTCB), input: f.standard, expect: approved},
		{name: "approved-tls-channel", description: "A native client asking for the TLS pin gets it from the same document",
			report: f.report(goodTCB), input: f.standard, channel: "tls", expect: approved},
		{name: "approved-with-tinfoil-sigstore", description: "Tinfoil's Sigstore reference-values entries are ignored",
			report: f.report(goodTCB),
			input: func(nonce []byte) document.BuildInput {
				in := f.standard(nonce)
				in.Collateral = append(in.Collateral, SigstoreEntries()...)
				return in
			},
			expect: approved},
		{name: "modified-server", description: "A genuine SNP VM whose measurement is on no entry, with no GPU",
			report: Report{Measurement: modifiedMeasurement, HostData: hostData, Policy: approvedPolicy, ReportedTCB: goodTCB.Uint64(), ChipID: hwid(1)},
			input:  f.input(f.good, f.crl, noGPU, keys()),
			expect: softwareFail("measurement_unknown")},
		{name: "revoked-entry", description: "The measurement is only on a revoked entry",
			report: Report{Measurement: revokedMeasurement, HostData: hostData, Policy: approvedPolicy, ReportedTCB: goodTCB.Uint64(), ChipID: hwid(1)},
			input:  f.standard, expect: softwareFail("measurement_revoked")},
		{name: "host-data-mismatch", description: "HOST_DATA isn't the entry's",
			report: Report{Measurement: protectedMeasurement, HostData: sha256.Sum256([]byte("other")), Policy: approvedPolicy, ReportedTCB: goodTCB.Uint64(), ChipID: hwid(1)},
			input:  f.standard, expect: softwareFail("host_data_mismatch")},
		{name: "debug-policy", description: "The Protected image launched with DEBUG=1",
			report: Report{Measurement: protectedMeasurement, HostData: hostData, Policy: abi.SnpPolicy{SMT: true, Debug: true}, ReportedTCB: goodTCB.Uint64(), ChipID: hwid(1)},
			input:  f.standard, expect: softwareFail("policy_rejected")},
		{name: "migration-agent-policy", description: "The guest policy allows a migration agent",
			report: Report{Measurement: protectedMeasurement, HostData: hostData, Policy: abi.SnpPolicy{SMT: true, MigrateMA: true}, ReportedTCB: goodTCB.Uint64(), ChipID: hwid(1)},
			input:  f.standard, expect: softwareFail("policy_rejected")},
		{name: "tcb-below-platform", description: "REPORTED_TCB's SNP component is below the platform minimum, on an active entry",
			chain: f.low, report: f.report(lowTCB), input: f.input(f.low, mustCRL(f.low), oneGPU, keys()),
			expect: sealtest.Outcome{Hardware: fail("tcb_below_platform"), Software: fail("tcb_below_entry"), GPU: notChecked()}},
		{name: "tcb-between-minimums", description: "REPORTED_TCB meets the platform minimum but not the entry's",
			chain: f.between, report: f.report(betweenTCB), input: f.input(f.between, mustCRL(f.between), oneGPU, keys()),
			expect: softwareFail("tcb_below_entry")},
		{name: "launch-tcb-below-platform", description: "The guest launched below the platform minimum; a firmware update since raised REPORTED_TCB to meet both minimums",
			report: withLaunchTCB(lowTCB.Uint64()), input: f.standard,
			expect: sealtest.Outcome{Hardware: fail("tcb_below_platform"), Software: fail("tcb_below_entry"), GPU: notChecked()}},
		{name: "launch-tcb-between-minimums", description: "LAUNCH_TCB meets the platform minimum but not the entry's; REPORTED_TCB meets both",
			report: withLaunchTCB(betweenTCB.Uint64()), input: f.standard, expect: softwareFail("tcb_below_entry")},
		{name: "allowlist-unverified", description: "The allowlist failed its signature check",
			report: f.report(goodTCB), input: f.standard, unverified: true, expect: hardwareFail("allowlist_unverified")},

		{name: "hpke-key-missing", description: "The verified document has no hpke item",
			report: f.report(goodTCB), input: f.input(f.good, f.crl, oneGPU, keys()[:1]),
			expect: softwareFail("channel_key_missing")},
		{name: "hpke-key-wrong-format", description: "The hpke item has the SPKI fingerprint format",
			report: f.report(goodTCB),
			input: f.input(f.good, f.crl, oneGPU, []document.CryptoMaterialItem{
				keys()[0], {ID: document.CryptoMaterialIDHPKE, Format: document.KeySPKIFPSHA256V1Format, Data: hex.EncodeToString(hpkeKey[:])},
			}),
			expect: softwareFail("channel_key_missing")},
		{name: "tls-key-missing", description: "A native client needs the tls item, and the document has none",
			report: f.report(goodTCB), input: f.input(f.good, f.crl, oneGPU, keys()[1:]), channel: "tls",
			expect: softwareFail("channel_key_missing")},
	}
}
