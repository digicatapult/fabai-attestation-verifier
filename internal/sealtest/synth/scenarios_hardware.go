//go:build sealtest && !js

package synth

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strings"

	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

// hardwareScenarios cover steps 2 and 3: parsing and binding the document,
// and authenticating the report.
func hardwareScenarios(f *fixtures) []scenario {
	goodWith := func(edit func(*Report)) Report {
		r := f.report(goodTCB)
		edit(&r)
		return r
	}
	return []scenario{
		{name: "corrupted-report", description: "One measurement byte of the signed report is flipped",
			report: f.report(goodTCB), input: f.standard,
			quote:  QuoteOptions{AfterSigning: func(raw []byte) { raw[0x90] ^= 0x01 }},
			expect: hardwareFail("signature_invalid")},
		{name: "unknown-root", description: "VCEK and ASK chain to a self-made root, and the report is validly signed by that VCEK",
			chain: f.unknownRoot, report: f.report(goodTCB), input: f.input(f.unknownRoot, mustCRL(f.unknownRoot), oneGPU, keys()),
			pinnedOnly: true, expect: hardwareFail("chain_invalid")},
		{name: "wrong-vcek", description: "The collateral's VCEK chains to the root but didn't sign the report",
			report: f.report(goodTCB), input: f.input(f.otherVCEK, f.crl, oneGPU, keys()),
			expect: hardwareFail("signature_invalid")},
		{name: "vcek-other-chip", description: "The VCEK's hardware ID differs from the report's CHIP_ID",
			report: f.report(goodTCB), input: f.input(f.otherChip, f.crl, oneGPU, keys()),
			expect: hardwareFail("vcek_mismatch")},
		{name: "vlek-signed", description: "The report is signed by a VLEK",
			report: goodWith(func(r *Report) { r.VLEK = true }), input: f.standard, expect: hardwareFail("vlek_refused")},
		{name: "missing-vcek", description: "The collateral has no amd-vcek/v1 entry",
			report: f.report(goodTCB),
			input: func(nonce []byte) document.BuildInput {
				in := f.standard(nonce)
				in.Collateral = []collateral.Entry{CRLEntry(f.crl)}
				return in
			},
			expect: hardwareFail("collateral_missing")},
		{name: "missing-crl", description: "The collateral has no amd-crl/v1 entry",
			report: f.report(goodTCB), input: f.input(f.good, nil, oneGPU, keys()), expect: hardwareFail("crl_missing")},
		{name: "expired-crl", description: "The check time is after the CRL's nextUpdate",
			report: f.report(goodTCB), input: f.input(f.good, f.expiredCRL, oneGPU, keys()), expect: hardwareFail("crl_expired")},
		{name: "revoked-ask", description: "The CRL lists the ASK's serial number",
			report: f.report(goodTCB), input: f.input(f.good, f.askRevokedCRL, oneGPU, keys()), expect: hardwareFail("revoked")},
		{name: "vmpl-1", description: "The report was requested at VMPL 1, so its REPORT_DATA is the requester's choice",
			report: goodWith(func(r *Report) { r.VMPL = 1 }), input: f.standard, expect: hardwareFail("vmpl_rejected")},
		{name: "provisional-firmware", description: "COMMITTED_TCB is below CURRENT_TCB, so the host can roll the firmware back",
			report: goodWith(func(r *Report) { r.CommittedTCB = betweenTCB.Uint64() }), input: f.standard, expect: hardwareFail("provisional_firmware")},
		{name: "no-alias-check", description: "PLATFORM_INFO doesn't report the BadRAM memory alias check as complete",
			report: goodWith(func(r *Report) { r.NoAliasCheck = true }), input: f.standard, expect: hardwareFail("platform_info_rejected")},

		{name: "replayed-document", description: "A document valid for an earlier check's nonce",
			report: f.report(goodTCB), input: f.standard, docNonce: nonceFor("an earlier check"), expect: hardwareFail("nonce_mismatch")},
		{name: "tdx-evidence", description: "cpu_evidence.format is the TDX quote format",
			report: f.report(goodTCB), input: f.standard, quote: QuoteOptions{Format: document.TDXQuoteV1Format}, expect: hardwareFail("parse_failed")},
		{name: "unknown-member", description: "The document has a member the format doesn't define",
			report: f.report(goodTCB), input: f.standard, edit: addUnknownMember, expect: hardwareFail("parse_failed")},
		{name: "uppercase-hex", description: "challenge.report_data is valid but written in uppercase hex",
			report: f.report(goodTCB), input: f.standard, edit: uppercaseReportData, expect: hardwareFail("parse_failed")},
		{name: "collateral-format-v3", description: "collateral_format is v3, which this verifier doesn't accept",
			report: f.report(goodTCB),
			input: func(nonce []byte) document.BuildInput {
				in := f.standard(nonce)
				in.CollateralFormat = collateral.FormatV3
				return in
			},
			expect: hardwareFail("parse_failed")},
		{name: "tampered-crypto-material", description: "One byte of the decoded crypto_material differs from what the report was built over",
			report: f.report(goodTCB), input: f.standard, edit: tamperCryptoMaterial, expect: hardwareFail("report_data_mismatch")},
		{name: "different-report-data", description: "The document is self-consistent, but the report carries a different REPORT_DATA",
			report: f.report(goodTCB), input: f.standard,
			quote:  QuoteOptions{ReportData: func([64]byte) [64]byte { var rd [64]byte; copy(rd[:], hpkeKey[:]); return rd }},
			expect: hardwareFail("report_data_mismatch")},
		{name: "nonzero-upper-report-data", description: "REPORT_DATA bytes 32-63 aren't all zero",
			report: f.report(goodTCB), input: f.standard,
			quote:  QuoteOptions{ReportData: func(rd [64]byte) [64]byte { rd[40] = 1; return rd }},
			expect: hardwareFail("report_data_mismatch")},
	}
}

// editDocument decodes doc as a JSON object, applies edit, and re-encodes it.
func editDocument(doc []byte, edit func(map[string]jsontext.Value) error) ([]byte, error) {
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(doc, &fields); err != nil {
		return nil, err
	}
	if err := edit(fields); err != nil {
		return nil, err
	}
	return json.Marshal(fields, json.Deterministic(true))
}

func addUnknownMember(doc []byte) ([]byte, error) {
	return editDocument(doc, func(f map[string]jsontext.Value) error {
		f["comment"] = jsontext.Value(`"not part of the v3 format"`)
		return nil
	})
}

func uppercaseReportData(doc []byte) ([]byte, error) {
	return editDocument(doc, func(f map[string]jsontext.Value) error {
		var challenge map[string]string
		if err := json.Unmarshal(f["challenge"], &challenge); err != nil {
			return err
		}
		challenge["report_data"] = strings.ToUpper(challenge["report_data"])
		raw, err := json.Marshal(challenge, json.Deterministic(true))
		f["challenge"] = raw
		return err
	})
}

func tamperCryptoMaterial(doc []byte) ([]byte, error) {
	return editDocument(doc, func(f map[string]jsontext.Value) error {
		var encoded string
		if err := json.Unmarshal(f["crypto_material"], &encoded); err != nil {
			return err
		}
		section, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return err
		}
		// Change one hex digit of the hpke key: the section stays valid JSON.
		i := strings.Index(string(section), hex.EncodeToString(hpkeKey[:]))
		if i < 0 {
			return fmt.Errorf("hpke key not found in crypto_material")
		}
		if section[i] == '0' {
			section[i] = '1'
		} else {
			section[i] = '0'
		}
		raw, err := json.Marshal(base64.StdEncoding.EncodeToString(section))
		f["crypto_material"] = raw
		return err
	})
}
