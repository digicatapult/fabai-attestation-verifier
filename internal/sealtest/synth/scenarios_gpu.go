//go:build sealtest && !js

package synth

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"

	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

func gpuItem(id, arch string, nonce []byte) document.DeviceEvidenceItem {
	evidence, err := json.Marshal(map[string]string{
		"arch":        arch,
		"certificate": base64.StdEncoding.EncodeToString([]byte("synthetic NVIDIA certificate chain")),
		"evidence":    base64.StdEncoding.EncodeToString([]byte("synthetic SPDM measurement report")),
		"nonce":       hex.EncodeToString(nonce),
	}, json.Deterministic(true))
	if err != nil {
		panic(err)
	}
	return document.DeviceEvidenceItem{ID: id, Kind: "gpu", Vendor: "nvidia", Format: document.NvidiaGPUEvidenceV1Format, Evidence: evidence}
}

func oneGPU(nonce []byte) []document.DeviceEvidenceItem {
	return []document.DeviceEvidenceItem{gpuItem("gpu0", "BLACKWELL", nonce)}
}

func noGPU([]byte) []document.DeviceEvidenceItem { return []document.DeviceEvidenceItem{} }

// gpuScenarios cover step 6: the GPU evidence against the entry's
// expectation of one BLACKWELL GPU.
func gpuScenarios(f *fixtures) []scenario {
	withItems := func(items func([]byte) []document.DeviceEvidenceItem) func([]byte) document.BuildInput {
		return f.input(f.good, f.crl, items, keys())
	}
	return []scenario{
		{name: "gpu-hopper", description: "The GPU item's arch is HOPPER; the entry expects BLACKWELL",
			report: f.report(goodTCB),
			input: withItems(func(nonce []byte) []document.DeviceEvidenceItem {
				return []document.DeviceEvidenceItem{gpuItem("gpu0", "HOPPER", nonce)}
			}),
			expect: gpuFail("gpu_arch")},
		{name: "gpu-nonce-differs", description: "The GPU item's nonce differs from challenge.nonce",
			report: f.report(goodTCB),
			input: withItems(func([]byte) []document.DeviceEvidenceItem {
				return []document.DeviceEvidenceItem{gpuItem("gpu0", "BLACKWELL", nonceFor("another nonce"))}
			}),
			expect: gpuFail("gpu_nonce")},
		{name: "gpu-none", description: "The entry expects 1 GPU and the document has none",
			report: f.report(goodTCB), input: withItems(noGPU), expect: gpuFail("gpu_count")},
		{name: "gpu-two", description: "The entry expects 1 GPU and the document has 2",
			report: f.report(goodTCB),
			input: withItems(func(nonce []byte) []document.DeviceEvidenceItem {
				return []document.DeviceEvidenceItem{gpuItem("gpu0", "BLACKWELL", nonce), gpuItem("gpu1", "BLACKWELL", nonce)}
			}),
			expect: gpuFail("gpu_count")},
		{name: "gpu-nvswitch", description: "The document carries an NVSwitch item besides the GPU",
			report: f.report(goodTCB),
			input: withItems(func(nonce []byte) []document.DeviceEvidenceItem {
				nvswitch := gpuItem("nvswitch0", "BLACKWELL", nonce)
				nvswitch.Kind, nvswitch.Format = "nvswitch", "https://tinfoil.sh/format/nvidia-nvswitch-evidence/v1"
				return []document.DeviceEvidenceItem{gpuItem("gpu0", "BLACKWELL", nonce), nvswitch}
			}),
			expect: gpuFail("gpu_item")},
		{name: "gpu-empty-certificate", description: "The GPU item's certificate is empty",
			report: f.report(goodTCB),
			input: withItems(func(nonce []byte) []document.DeviceEvidenceItem {
				item := gpuItem("gpu0", "BLACKWELL", nonce)
				item.Evidence = []byte(`{"arch":"BLACKWELL","certificate":"","evidence":"c3BkbQ==","nonce":"` + hex.EncodeToString(nonce) + `"}`)
				return []document.DeviceEvidenceItem{item}
			}),
			expect: gpuFail("gpu_item")},
	}
}
