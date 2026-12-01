package amd

import (
	"github.com/tinfoilsh/go-sev-guest/abi"
	spb "github.com/tinfoilsh/go-sev-guest/proto/sevsnp"

	"github.com/digicatapult/fabai-attestation-verifier/reason"
)

// requiredVMPL is the only VMPL accepted. cvmimage runs the whole guest at
// VMPL 0; a report requested at a less privileged VMPL carries whatever
// REPORT_DATA its requester chose.
const requiredVMPL = 0

// checkPlatform applies the report-field checks go-sev-guest's validate
// package makes and verify doesn't: the VMPL, firmware that can't be rolled
// back (committed equals current, as with PermitProvisionalFirmware unset),
// and the BadRAM alias check (AMD-SB-3015).
func checkPlatform(proto *spb.Report) error {
	if proto.GetVmpl() != requiredVMPL {
		return reason.Errorf(reason.VMPLRejected, "the report was requested at VMPL %d, not %d", proto.GetVmpl(), requiredVMPL)
	}
	if proto.GetCommittedTcb() != proto.GetCurrentTcb() {
		return reason.Errorf(reason.ProvisionalFirmware, "COMMITTED_TCB %#016x isn't CURRENT_TCB %#016x", proto.GetCommittedTcb(), proto.GetCurrentTcb())
	}
	if proto.GetCommittedMajor() != proto.GetCurrentMajor() || proto.GetCommittedMinor() != proto.GetCurrentMinor() || proto.GetCommittedBuild() != proto.GetCurrentBuild() {
		return reason.Errorf(reason.ProvisionalFirmware, "committed firmware %d.%d build %d isn't the current %d.%d build %d",
			proto.GetCommittedMajor(), proto.GetCommittedMinor(), proto.GetCommittedBuild(),
			proto.GetCurrentMajor(), proto.GetCurrentMinor(), proto.GetCurrentBuild())
	}
	info, err := abi.ParseSnpPlatformInfo(proto.GetPlatformInfo())
	if err != nil {
		return reason.Errorf(reason.PlatformInfoRejected, "PLATFORM_INFO: %v", err)
	}
	if !info.AliasCheckComplete {
		return reason.Errorf(reason.PlatformInfoRejected, "PLATFORM_INFO doesn't report a completed memory alias check (BadRAM, AMD-SB-3015)")
	}
	return nil
}
