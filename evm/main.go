// Command evm serves the C-Chain EVM to a Lux node, with every precompile
// linked in.
//
// Every precompile is explicitly imported. No umbrella packages. Genesis
// determines which are active at which block/timestamp.
//
// The binary's FILENAME must be the CB58 of constants.ContractVMID
// (mgj786NP7uDwBCcq6YwThhaN8FLyybkCa4zBWTQbNgmK6k9A6) — that is how the node's
// plugin registry resolves a vmID from a CreateChainTx to an implementation.
// A binary installed under any other name is invisible and the chain silently
// never starts, which is why `version` prints the id it must be installed as:
// the fact an operator needs is in the place an operator already looks.
package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"lux.network/constants"
	"lux.network/evm/plugin/evm"
	"lux.network/log"
	"lux.network/sys/ulimit"
	"lux.network/version"
	"lux.network/vm/rpc"

	// ── Curves ───────────────────────────────────────────
	_ "lux.network/precompile/bls12381"  // 0x000B-0x0011 BLS12-381 (EIP-2537)
	_ "lux.network/precompile/ed25519"   // 0x3211 Ed25519 verify
	_ "lux.network/precompile/secp256r1" // 0x0100 P-256 verify (EIP-7212)
	_ "lux.network/precompile/sr25519"   // 0x0A00 Substrate SR25519 verify

	// ── VRF ──────────────────────────────────────────────
	_ "lux.network/precompile/vrf" // 0x3213 ECVRF verify (RFC 9381)

	// ── Post-Quantum (FIPS 203/204/205) — LP-4200 unified block ──────────
	_ "lux.network/precompile/corona" // 0x012206 Corona   (Module-LWE threshold)
	_ "lux.network/precompile/mldsa"  // 0x012202 ML-DSA   (FIPS 204 — Module-LWE signature)
	_ "lux.network/precompile/mlkem"  // 0x012201 ML-KEM   (FIPS 203 — Module-LWE KEM)
	_ "lux.network/precompile/p3q"    // 0x012205 P3Q      (kind-byte PQ threshold-sig dispatch)
	_ "lux.network/precompile/pulsar" // 0x012204 Pulsar   (Module-LWE threshold FIPS 204)
	_ "lux.network/precompile/slhdsa" // 0x012203 SLH-DSA  (FIPS 205 — hash-based signature)
	_ "lux.network/precompile/xwing"  // 0x2221   X-Wing hybrid KEM (X25519+ML-KEM)

	// ── Hashing / ZK Curves ─────────────────────────────
	_ "lux.network/precompile/babyjubjub" // 0x0500..07 Baby Jubjub (BN254 twisted Edwards)
	_ "lux.network/precompile/blake3"     // 0x0500..04 Blake3 hash
	_ "lux.network/precompile/pasta"      // 0x0500..08 Pallas + Vesta (Halo2)
	_ "lux.network/precompile/pedersen"   // 0x0500..06 Pedersen commitment (BN254)
	_ "lux.network/precompile/poseidon"   // 0x0500..05 Poseidon2 ZK-friendly hash

	// ── Threshold Signatures ─────────────────────────────
	_ "lux.network/precompile/cggmp21" // 0x0800..03 CGGMP21 ECDSA threshold
	_ "lux.network/precompile/frost"   // 0x0800..02 FROST EdDSA threshold

	// ── AI ────────────────────────────────────────────────
	_ "lux.network/precompile/ai"          // 0x0300 AI mining / inference
	_ "lux.network/precompile/attestation" // 0x0300..01 TEE attestation (NVTrust/SGX/SEV-SNP/TDX)
	_ "lux.network/precompile/compute"     // 0x0300..10 AI compute marketplace

	// Pre-LP-4200 quasar precompiles retired — they shipped a forgeable
	// Verkle stub (any (commitment, proof) with first-17-byte match
	// returned 1). The canonical PQ verifiers live in the LP-4200
	// 0x012200 block: ML-KEM/ML-DSA/SLH-DSA/Pulsar/P3Q/Corona.

	// ── Bridge ───────────────────────────────────────────
	_ "lux.network/precompile/bridge" // 0x0440-0443 Gateway + Router + Verifier + Liquidity

	// ── FHE ──────────────────────────────────────────────
	_ "lux.network/precompile/fhe" // 0x0700 Fully homomorphic encryption

	// ── ZK Proofs ────────────────────────────────────────
	_ "lux.network/precompile/zk" // 0x0900 Groth16 + PLONK + fflonk + Halo2

	// ── Encryption / Privacy ─────────────────────────────
	_ "lux.network/precompile/curve25519" // 0x9204 Edwards25519 point ops
	_ "lux.network/precompile/hpke"       // 0x9200 HPKE seal (public-key encrypt only)
	_ "lux.network/precompile/ring"       // 0x9202 Ring signature verify only
	_ "lux.network/precompile/x25519"     // 0x9203 X25519 Diffie-Hellman

	// ── DEX (LX Suite 0x9010-0x9080) ─────────────────────
	_ "lux.network/precompile/dex"        // Pool + Oracle + Router + Hooks + Flash + Book + Vault + Price + Lend + Repayer + Liquidator + Transmuter
	_ "lux.network/precompile/stableswap" // 0x0400..60 Curve StableSwap AMM invariant

	// ── Graph ────────────────────────────────────────────
	_ "lux.network/precompile/graph" // 0x0500 On-chain GraphQL

	// ── Blob ─────────────────────────────────────────────
	_ "lux.network/precompile/kzg4844" // 0xB002 EIP-4844 KZG commitments

	// ── Registry ─────────────────────────────────────────
	_ "lux.network/precompile/registry" // Precompile registry + BLS12-381 curves
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// run is main with the exit lifted out, so what the plugin does is reachable
// from a test and only the exit itself is not.
func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) > 0 && args[0] == "version" {
		// Every number here is read from the package that declares it. The EVM
		// version is lux.network/evm's own — this line used to carry a literal
		// "1.0.0" beside it, and two declarations of one version disagree the
		// first time either is bumped, with the one an operator reads being
		// this one. The rpcchainvm protocol comes from the same place the node
		// reads it, because a plugin whose protocol differs from the node's is
		// refused at the handshake and this line is where that is diagnosed.
		fmt.Fprintf(out, "evm/%s %s [node=%s, rpcchainvm=%d]\n",
			evm.Version, constants.ContractVMID, version.Current, version.RPCChainVMProtocol)
		return 0
	}

	if err := ulimit.Set(ulimit.DefaultFDLimit, log.Root()); err != nil {
		return fail(errOut, err)
	}

	// Say what this binary linked before it serves, so an operator reading
	// the log knows which library answered.
	reportCevm(log.Root())

	if err := rpc.Serve(ctx, log.Root(), &evm.VM{}); err != nil {
		return fail(errOut, err)
	}
	return 0
}

// fail reports why the plugin is not serving and gives the node a non-zero
// exit. A plugin that dies quietly presents as a chain that never starts.
func fail(w io.Writer, err error) int {
	fmt.Fprintf(w, "evm plugin: %s\n", err)
	return 1
}
