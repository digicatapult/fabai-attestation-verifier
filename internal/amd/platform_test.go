package amd

import (
	"testing"

	spb "github.com/tinfoilsh/go-sev-guest/proto/sevsnp"

	"github.com/digicatapult/fabai-attestation-verifier/reason"
)

const aliasCheckComplete = 1 << 5

func platformReport() *spb.Report {
	return &spb.Report{
		CurrentTcb: 0x581b00000000000a, CommittedTcb: 0x581b00000000000a,
		CurrentMajor: 1, CurrentMinor: 55, CurrentBuild: 49,
		CommittedMajor: 1, CommittedMinor: 55, CommittedBuild: 49,
		PlatformInfo: 0x26,
	}
}

func TestCheckPlatform(t *testing.T) {
	tests := []struct {
		name string
		edit func(*spb.Report)
		want reason.Code
	}{
		{"accepted", func(*spb.Report) {}, ""},
		{"vmpl 1", func(p *spb.Report) { p.Vmpl = 1 }, reason.VMPLRejected},
		{"vmpl 3", func(p *spb.Report) { p.Vmpl = 3 }, reason.VMPLRejected},
		{"committed tcb below current", func(p *spb.Report) { p.CommittedTcb = 0x581a00000000000a }, reason.ProvisionalFirmware},
		{"committed build below current", func(p *spb.Report) { p.CommittedBuild = 48 }, reason.ProvisionalFirmware},
		{"committed minor below current", func(p *spb.Report) { p.CommittedMinor = 54 }, reason.ProvisionalFirmware},
		{"no alias check", func(p *spb.Report) { p.PlatformInfo &^= aliasCheckComplete }, reason.PlatformInfoRejected},
		{"reserved platform info bit", func(p *spb.Report) { p.PlatformInfo |= 1 << 40 }, reason.PlatformInfoRejected},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := platformReport()
			tt.edit(p)
			err := checkPlatform(p)
			switch {
			case tt.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case tt.want != "" && reason.CodeOf(err) != tt.want:
				t.Errorf("got %v, want %s", err, tt.want)
			}
		})
	}
}

func TestAtLeastChecksLaunchTCB(t *testing.T) {
	good, err := DecodeTCB(Turin, 0x4800000004010101)
	if err != nil {
		t.Fatal(err)
	}
	low, err := DecodeTCB(Turin, 0x4800000003010101)
	if err != nil {
		t.Fatal(err)
	}
	minimum := TCB{SNP: 4}
	if err := (&Report{Product: Turin, ReportedTCB: &good, LaunchTCB: &good}).AtLeast(minimum, reason.TCBBelowPlatform, "minimum"); err != nil {
		t.Errorf("refused: %v", err)
	}
	err = (&Report{Product: Turin, ReportedTCB: &good, LaunchTCB: &low}).AtLeast(minimum, reason.TCBBelowPlatform, "minimum")
	if reason.CodeOf(err) != reason.TCBBelowPlatform {
		t.Errorf("a launch TCB below the minimum gave %v", err)
	}
	err = (&Report{Product: Turin, ReportedTCB: &good}).AtLeast(minimum, reason.TCBBelowEntry, "minimum")
	if reason.CodeOf(err) != reason.TCBBelowEntry {
		t.Errorf("an unknown launch TCB layout gave %v", err)
	}
}
