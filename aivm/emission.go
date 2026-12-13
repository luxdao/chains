// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package aivm

// emission.go is the A-Chain's Proof-of-AI emission ledger: the one place the
// global era cap is accounted. Every chain that mints $AI does so against a
// poai.Record this ledger issued, so the sum of all mints on all chains is
// bounded by the cap here and nowhere else.
//
// Emission is epoch-budgeted (HIP-0001): an era's cap is split into EraEpochs
// equal budgets, and each epoch's budget is shared pro-rata by verified work.
// A claim is REGISTERED while its epoch is open (OpAttest adds its Work to the
// epoch) and ISSUED as a Record only after the epoch closes (OpIssue), when the
// epoch's total work is final. Budget not paid out is not minted and not
// carried. There is no emission burn; protocol fees burn.
//
// Supply: AI is 100% fair-mined, 1T total, no premine. The historic replay is
// mined work, attested epoch by epoch before a chain's anchor exists (OpReplay)
// and charged to era 0; the anchor's Cumulative must equal that sum. So total
// supply at genesis is the replay and everything emitted afterwards is at most
// Pool minus the replay.
//
// The ledger is a state machine over QuorumState (the engine's slot store), so
// its state commits with the block that changed it, restarts with the VM, and
// is replayed identically by every validator. It holds no clock, no key and no
// I/O: time arrives as a block timestamp and authority arrives as an ML-DSA-65
// signature over the operation.
//
// Invariants (all enforced before any write; Apply is atomic):
//   - a ClaimID is registered at most once, for exactly one destination chain;
//   - epoch cumulative never exceeds the epoch budget, and the era total
//     (replay plus records) never exceeds poai.EraCap(era);
//   - Seq is gapless;
//   - one anchor per chain id, and its Cumulative equals the chain's replay sum;
//   - EraSeconds and EraEpochs are snapshotted when an era starts, so a vote
//     moves only eras that have not begun.

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/holiman/uint256"
	"github.com/luxfi/crypto"
	"github.com/luxfi/crypto/pq/mldsa/mldsa65"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/ids"
	"github.com/luxfi/precompile/poai"
	"github.com/luxfi/warp"
)

// MainnetNetworkID is the Lux primary network.
const MainnetNetworkID uint32 = 1

// mainnetNetworks are the canonical mainnet network ids (a sovereign chain's
// network id is its chain id). An A-chain whose own network id is in this set
// never supersedes an anchor: mainnet anchors underlie the supply cap.
var mainnetNetworks = map[uint32]bool{
	MainnetNetworkID: true, // Lux primary
	36963:            true, // Hanzo
	200200:           true, // Zoo
}

// IsMainnetNetwork reports whether id is a canonical mainnet network id.
func IsMainnetNetwork(id uint32) bool { return mainnetNetworks[id] }

var (
	ErrEmissionUninit    = errors.New("poai: ledger not initialised")
	ErrEmissionInit      = errors.New("poai: ledger already initialised")
	ErrEmissionAuth      = errors.New("poai: operation not authorised")
	ErrEmissionNonce     = errors.New("poai: stale or future nonce")
	ErrEmissionOp        = errors.New("poai: malformed operation")
	ErrClaimSpent        = errors.New("poai: claim already registered")
	ErrEraCapExhausted   = errors.New("poai: era cap exhausted")
	ErrEpochOpen         = errors.New("poai: epoch has not closed")
	ErrNotRegistered     = errors.New("poai: claim is not registered")
	ErrNoPayout          = errors.New("poai: claim earns nothing this epoch")
	ErrReplayOrder       = errors.New("poai: replay epochs are strictly sequential, once each")
	ErrReplayClosed      = errors.New("poai: chain is anchored; no back-dated attestation")
	ErrEpochReplayed     = errors.New("poai: epoch is replayed and closed to live work")
	ErrReplayFuture      = errors.New("poai: replay epoch has not closed")
	ErrAnchorMismatch    = errors.New("poai: anchor cumulative differs from the attested replay")
	ErrNoAnchor          = errors.New("poai: destination chain has no anchor")
	ErrAnchorExists      = errors.New("poai: chain already anchored")
	ErrAnchorUnknown     = errors.New("poai: chain has no anchor")
	ErrWrongNetwork      = errors.New("poai: anchor network id is not its chain id")
	ErrChainNotAllowed   = errors.New("poai: chain is not admitted to this A-chain")
	ErrSupersedeMainnet  = errors.New("poai: mainnet anchors are immutable")
	ErrParamsEpoch       = errors.New("poai: params epoch must increase")
	ErrParamsLate        = errors.New("poai: an era-shape change must land earlier before the era boundary")
	ErrTaskNotSettled    = errors.New("poai: task is not settled")
	ErrEmissionTime      = errors.New("poai: block time precedes the current era")
	ErrRecordVoid        = errors.New("poai: record voided by a superseding anchor")
	ErrEmissionCorrupt   = errors.New("poai: ledger state inconsistent")
	ErrEmissionUnknownID = errors.New("poai: unknown record")
	ErrReplayPin         = errors.New("poai: replay does not match the chain's pin")
	ErrModelNotAllowed   = errors.New("poai: model spec not approved for emission")
	ErrSelfDealt         = errors.New("poai: requester is the provider")
	ErrFeeBelowMin       = errors.New("poai: the task holds less emission escrow than one ceiling per request")
	ErrAlreadyBurned     = errors.New("poai: the claim's fee was already burned")
	ErrNothingToReclaim  = errors.New("poai: the task holds no escrow to reclaim")
	ErrReclaimEarly      = errors.New("poai: the task's claim window is still open")
	ErrEmissionQueueFull = errors.New("poai: write queue full")
	ErrEmissionExpired   = errors.New("poai: operation expired")
	ErrDuplicateVote     = errors.New("poai: attester already voted on this tuple")
	ErrBadRole           = errors.New("poai: role grant refused")
	ErrTaskTooOld        = errors.New("poai: task's settlement epoch has closed")
	ErrNoSettleTime      = errors.New("poai: task has no settlement time")
	ErrClaimVoided       = errors.New("poai: claim voided by a superseding anchor")
)

// Op kinds.
const (
	OpSubmitAnchor    uint8 = 1
	OpSupersedeAnchor uint8 = 2
	OpUpdateParams    uint8 = 3
	OpSetRole         uint8 = 4
	OpAttest          uint8 = 5  // register a settled task's work in its open epoch
	OpAllowChain      uint8 = 6  // governor: admit a chain id to this A-chain's ledger
	OpIssue           uint8 = 7  // issue the Record of a registered claim once its epoch closed
	OpReplay          uint8 = 8  // back-dated epoch of historic work, before the chain's anchor
	OpAllowModel      uint8 = 9  // governor: approve a model spec for emission (default deny)
	OpReclaim         uint8 = 10 // any role holder: return the escrow of a settled task that never earned a claim
)

// Roles an authority key may hold. The governor is singular and set at Init;
// it grants the others.
const (
	RoleSubmitter uint8 = 1 // may submit anchors
	RoleAttester  uint8 = 2 // may attest work and issue records (supplies quality and destination)
)

const opDomain = "lux/poai/op/v1"

var (
	nsEmitMeta    = []byte("av/poai.meta")
	nsEmitParam   = []byte("av/poai.param")   // params blob by epoch
	nsEmitEra     = []byte("av/poai.era")     // per-era (start, seconds, epochs) snapshot
	nsEmitEpoch   = []byte("av/poai.epoch")   // per-(era,epoch) work total and cumulative
	nsEmitPend    = []byte("av/poai.pending") // registered claim blob
	nsEmitReplay  = []byte("av/poai.replay")  // per-chain replay cursor and sum
	nsEmitEraCum  = []byte("av/poai.era.cum")
	nsEmitClaim   = []byte("av/poai.claim") // issued: claim -> seq
	nsEmitRec     = []byte("av/poai.rec")
	nsEmitFloor   = []byte("av/poai.floor")
	nsEmitAnchor  = []byte("av/poai.anchor")
	nsEmitGen     = []byte("av/poai.gen")
	nsEmitRole    = []byte("av/poai.role")
	nsEmitAllow   = []byte("av/poai.allow")
	nsEmitNonce   = []byte("av/poai.nonce")
	nsEmitParamAt = []byte("av/poai.param.at") // activation time by params epoch
	nsEmitVote    = []byte("av/poai.vote")     // (tuple digest, attester) -> voted
	nsEmitTally   = []byte("av/poai.tally")    // tuple digest -> distinct votes
	nsEmitVoid    = []byte("av/poai.void")     // claim voided by a superseding anchor
	nsEmitBurn    = []byte("av/poai.burn")     // fee burned for a claim (uint256), final when written: one entry per ClaimID
	nsEmitSet     = []byte("av/poai.set")      // generation -> concatenated attester public keys
	nsEmitPub     = []byte("av/poai.pub")      // attester key id -> public key
	nsEmitPin     = []byte("av/poai.pin")      // chain -> replay pin (epochs | cumulative)
	nsEmitModel   = []byte("av/poai.model")    // approved model spec -> on
	nsTaskTime    = []byte("av/task.time")     // per-task settlement block time (unix s)
)

// meta indices
const (
	mInit uint32 = iota
	mGovernor
	mRoot
	mSeq
	mEra
	mParamsEpoch
	mReplaySpan // epochs 0..span-1 of era 0 are replayed and closed to live work
	mThreshold  // distinct attesters that must agree on a tuple
	mAttesters  // size of the attester set
	mAttGen     // attester-set generation: 1 at genesis, +1 per change
	mBurned     // sum of every claim's burned fee: the emission's own burn, apart from the engine's request fees
)

// Emission is a handle on the ledger. It carries no state of its own.
type Emission struct {
	st      QuorumState
	netID   uint32
	chainID ids.ID // this A-chain, the source of its warp messages
}

// NewEmission binds the ledger to a state view, the network id of this A-chain
// and its chain id.
func NewEmission(st QuorumState, networkID uint32, chainID ids.ID) *Emission {
	return &Emission{st: st, netID: networkID, chainID: chainID}
}

// KeyID names an authority: keccak256 of its ML-DSA-65 public key.
func KeyID(pub []byte) common.Hash { return common.BytesToHash(crypto.Keccak256(pub)) }

// ---- storage ---------------------------------------------------------------

func u64h(x uint64) common.Hash { return common.BytesToHash(u64be(x)) }

func (e *Emission) meta(i uint32) common.Hash       { return e.st.GetState(slotNSIdx(nsEmitMeta, i)) }
func (e *Emission) setMeta(i uint32, v common.Hash) { e.st.SetState(slotNSIdx(nsEmitMeta, i), v) }
func (e *Emission) meta64(i uint32) uint64 {
	return new(uint256.Int).SetBytes(e.meta(i).Bytes()).Uint64()
}
func (e *Emission) setMeta64(i uint32, v uint64) { e.setMeta(i, u64h(v)) }

func putBlob(st QuorumState, ns []byte, key common.Hash, b []byte) {
	st.SetState(slotHashIdx(ns, key, 0), u64h(uint64(len(b))))
	for i := 0; i*32 < len(b); i++ {
		end := min((i+1)*32, len(b))
		var w common.Hash // right-padded: getBlob trims to the stored length
		copy(w[:], b[i*32:end])
		st.SetState(slotHashIdx(ns, key, uint32(i+1)), w)
	}
}

func getBlob(st QuorumState, ns []byte, key common.Hash) []byte {
	n := int(new(uint256.Int).SetBytes(st.GetState(slotHashIdx(ns, key, 0)).Bytes()).Uint64())
	if n == 0 {
		return nil
	}
	out := make([]byte, 0, n+32)
	for i := 0; len(out) < n; i++ {
		out = append(out, st.GetState(slotHashIdx(ns, key, uint32(i+1))).Bytes()...)
	}
	return out[:n]
}

func (e *Emission) paramsAt(epoch uint64) (poai.Params, error) {
	b := getBlob(e.st, nsEmitParam, u64h(epoch))
	if b == nil {
		return poai.Params{}, ErrEmissionCorrupt
	}
	return poai.UnmarshalParams(b)
}

func (e *Emission) params() poai.Params {
	p, _ := e.paramsAt(e.meta64(mParamsEpoch))
	return p
}

func (e *Emission) putParams(p *poai.Params, activeAt uint64) {
	putBlob(e.st, nsEmitParam, u64h(p.Epoch), p.Marshal())
	e.st.SetState(slotHash(nsEmitParamAt, u64h(p.Epoch)), u64h(activeAt))
	e.setMeta64(mParamsEpoch, p.Epoch)
}

// ParamsAt returns the parameter set of a historic epoch and the time it
// became active. Every epoch from 1 to the live one exists, with none skipped.
func (e *Emission) ParamsAt(epoch uint64) (poai.Params, uint64, error) {
	if err := e.ready(); err != nil {
		return poai.Params{}, 0, err
	}
	if epoch == 0 || epoch > e.meta64(mParamsEpoch) {
		return poai.Params{}, 0, ErrEmissionUnknownID
	}
	p, err := e.paramsAt(epoch)
	return p, readUint64(e.st, slotHash(nsEmitParamAt, u64h(epoch))), err
}

// paramsActiveAt is the parameter set in force at time ts: the newest epoch
// whose activation is not after ts.
func (e *Emission) paramsActiveAt(ts uint64) poai.Params {
	for ep := e.meta64(mParamsEpoch); ep > 1; ep-- {
		if readUint64(e.st, slotHash(nsEmitParamAt, u64h(ep))) <= ts {
			p, _ := e.paramsAt(ep)
			return p
		}
	}
	p, _ := e.paramsAt(1)
	return p
}

// eraInfo is an era's snapshot, fixed when the era began.
type eraInfo struct{ start, seconds, epochs uint64 }

func (e *Emission) eraInfo(k uint32) eraInfo {
	r := func(i uint32) uint64 {
		return new(uint256.Int).SetBytes(e.st.GetState(slotHashIdx(nsEmitEra, u64h(uint64(k)), i)).Bytes()).Uint64()
	}
	return eraInfo{r(0), r(1), r(2)}
}

func (e *Emission) setEraInfo(k uint32, i eraInfo) {
	w := func(n uint32, v uint64) { e.st.SetState(slotHashIdx(nsEmitEra, u64h(uint64(k)), n), u64h(v)) }
	w(0, i.start)
	w(1, i.seconds)
	w(2, i.epochs)
}

// epochOf is the epoch of era k that contains ts, clamped to the last.
func (i eraInfo) epochOf(ts uint64) uint32 {
	idx := (ts - i.start) * i.epochs / i.seconds
	return uint32(min(idx, i.epochs-1))
}

// epochEnd is the first second after epoch idx.
func (i eraInfo) epochEnd(idx uint32) uint64 {
	if uint64(idx)+1 >= i.epochs {
		return i.start + i.seconds
	}
	return i.start + (uint64(idx)+1)*i.seconds/i.epochs
}

func epochKey(k, i uint32) common.Hash { return u64h(uint64(k)<<32 | uint64(i)) }

func (e *Emission) epochWork(k, i uint32) uint64 {
	return readUint64(e.st, slotHashIdx(nsEmitEpoch, epochKey(k, i), 0))
}
func (e *Emission) epochCum(k, i uint32) *uint256.Int {
	return readUint(e.st, slotHashIdx(nsEmitEpoch, epochKey(k, i), 1))
}
func (e *Emission) setEpoch(k, i uint32, work uint64, cum *uint256.Int) {
	e.st.SetState(slotHashIdx(nsEmitEpoch, epochKey(k, i), 0), u64h(work))
	e.st.SetState(slotHashIdx(nsEmitEpoch, epochKey(k, i), 1), h32(cum))
}

func (e *Emission) eraCum(k uint32) *uint256.Int {
	return readUint(e.st, slotNSIdx(nsEmitEraCum, k))
}
func (e *Emission) setEraCum(k uint32, v *uint256.Int) {
	e.st.SetState(slotNSIdx(nsEmitEraCum, k), h32(v))
}

func (e *Emission) role(r uint8, k common.Hash) bool {
	return isSet(e.st.GetState(slotHashAddr(nsEmitRole, k, common.BytesToAddress([]byte{r}))))
}

// seqFloor is the first record seq valid under the chain's current anchor
// generation. Records below it were issued under a superseded anchor.
func (e *Emission) seqFloor(chain uint64) uint64 {
	return readUint64(e.st, slotHash(nsEmitFloor, u64h(chain)))
}

func (e *Emission) generation(chain uint64) uint64 {
	return readUint64(e.st, slotHash(nsEmitGen, u64h(chain)))
}

// replay returns a chain's next replay epoch and the sum paid so far.
func (e *Emission) replay(chain uint64) (next uint32, sum *uint256.Int) {
	return uint32(readUint64(e.st, slotHashIdx(nsEmitReplay, u64h(chain), 0))), readUint(e.st, slotHashIdx(nsEmitReplay, u64h(chain), 1))
}

// ---- initialisation and reads ----------------------------------------------

// Init seeds the ledger once, at genesis. governor is the KeyID of the
// authority that the DAO's governance bridge acts through. p.GenesisStart is
// the start of era 0. attesters is the genesis attester set and threshold how many of them
// must sign the same tuple before work is registered; the threshold is fixed at
// genesis and the set changes only by a vote of the set itself.
func (e *Emission) Init(governor common.Hash, p poai.Params, attesters [][]byte, threshold uint32) error {
	if isSet(e.meta(mInit)) {
		return ErrEmissionInit
	}
	if err := p.Validate(); err != nil {
		return err
	}
	// The quorum is a supermajority of the set (above two thirds, the rule every
	// destination applies to the same set) and at least two keys, and the
	// governor is not in it: no one key, and not the key that sets the rules,
	// can register work alone.
	n := uint64(len(attesters))
	if !isSet(governor) || n < MinAttesterSet || n > MaxAttesterSet || uint64(threshold) != QuorumOf(n) {
		return ErrBadRole
	}
	seen := map[common.Hash]bool{}
	for _, pub := range attesters {
		if len(pub) != poai.MLDSA65PublicKeySize {
			return ErrBadRole
		}
		a := KeyID(pub)
		if a == governor || seen[a] {
			return ErrBadRole
		}
		seen[a] = true
		e.st.SetState(slotHashAddr(nsEmitRole, a, common.BytesToAddress([]byte{RoleAttester})), oneHash())
		putBlob(e.st, nsEmitPub, a, pub)
	}
	e.putSet(1, uint32(threshold), attesters)
	e.setMeta64(mAttGen, 1)
	e.setMeta64(mAttesters, n)
	e.setMeta64(mThreshold, uint64(threshold))
	e.setMeta(mInit, oneHash())
	e.setMeta(mGovernor, governor)
	e.putParams(&p, p.GenesisStart)
	e.setMeta64(mEra, 0)
	e.setEraInfo(0, eraInfo{p.GenesisStart, p.EraSeconds, uint64(p.EraEpochs)})
	return nil
}

// putSet stores generation gen's quorum and keys.
func (e *Emission) putSet(gen uint64, thr uint32, keys [][]byte) {
	putBlob(e.st, nsEmitSet, u64h(gen), append(binary.BigEndian.AppendUint32(nil, thr), bytes.Join(keys, nil)...))
}

func (e *Emission) getSet(gen uint64) (uint32, [][]byte) {
	b := getBlob(e.st, nsEmitSet, u64h(gen))
	if len(b) < 4 {
		return 0, nil
	}
	thr := binary.BigEndian.Uint32(b)
	b = b[4:]
	var out [][]byte
	for len(b) >= poai.MLDSA65PublicKeySize {
		out = append(out, b[:poai.MLDSA65PublicKeySize])
		b = b[poai.MLDSA65PublicKeySize:]
	}
	return thr, out
}

// HandoffSigner is the generation whose set must sign the handoff to gen.
func HandoffSigner(gen uint64) uint64 { return gen - 1 }

// AttesterGeneration is the current attester-set generation: 1 at genesis and
// one more for each admission or removal.
func (e *Emission) AttesterGeneration() uint64 { return e.meta64(mAttGen) }

// AttesterHandoffMessage is the unsigned warp message that moves a destination
// chain's pinned signer set to generation gen (>= 2). The generation gen-1 set
// signs it, and it binds the destination's chain id, so one handoff exists per
// destination per generation and a destination applies them in order. The
// signing is the node warp backend's job, as for records. KeyEra is the
// generation; the Corona group key is empty until a Corona DKG supplies one.
func (e *Emission) AttesterHandoffMessage(chain, gen uint64) (*warp.Message, error) {
	if err := e.ready(); err != nil {
		return nil, err
	}
	if _, g, err := e.Anchor(chain); err != nil || g == 0 {
		return nil, ErrNoAnchor
	}
	if gen < 2 || gen > e.meta64(mAttGen) {
		return nil, ErrEmissionUnknownID
	}
	thr, keys := e.getSet(gen)
	h := poai.AttesterHandoff{ChainID: chain, Generation: gen, Threshold: thr, KeyEra: gen, Attesters: keys}
	if err := h.Validate(); err != nil {
		return nil, err
	}
	// The set it replaces signs it, and the message says so: SourceGeneration is
	// gen-1. A destination that is behind needs each handoff in turn, signed by
	// the set of that generation, so those sets' keys must outlive the rotation.
	return e.messageSignedBy(HandoffSigner(gen), h.Marshal())
}

func (e *Emission) ready() error {
	if !isSet(e.meta(mInit)) {
		return ErrEmissionUninit
	}
	return nil
}

// Params returns the live parameter set.
func (e *Emission) Params() (poai.Params, error) {
	if err := e.ready(); err != nil {
		return poai.Params{}, err
	}
	return e.params(), nil
}

// EraState is the running era.
type EraState struct {
	Index      uint32      `json:"index"`
	Start      uint64      `json:"start"`
	Seconds    uint64      `json:"seconds"`
	Epochs     uint64      `json:"epochs"`
	Cumulative uint256.Int `json:"-"` // replay plus issued records
	Cap        uint256.Int `json:"-"`
	Seq        uint64      `json:"seq"`
}

// Era returns the running era as of its last advance (reads never write).
func (e *Emission) Era() (EraState, error) {
	if err := e.ready(); err != nil {
		return EraState{}, err
	}
	k := uint32(e.meta64(mEra))
	i := e.eraInfo(k)
	return EraState{Index: k, Start: i.start, Seconds: i.seconds, Epochs: i.epochs,
		Cumulative: *e.eraCum(k), Cap: poai.EraCap(k), Seq: e.meta64(mSeq)}, nil
}

// advance moves the era forward to ts. Each new era snapshots the EraSeconds
// and EraEpochs in force when it begins, so a vote never reaches back.
func (e *Emission) advance(ts uint64) (uint32, error) {
	k := uint32(e.meta64(mEra))
	cur := e.eraInfo(k)
	if ts < cur.start {
		return 0, ErrEmissionTime
	}
	for ts >= cur.start+cur.seconds {
		if k >= 255 {
			return 0, ErrEraCapExhausted
		}
		// The era takes the parameters in force at the instant it begins, not
		// those in force when the ledger first notices.
		boundary := cur.start + cur.seconds
		p := e.paramsActiveAt(boundary)
		cur = eraInfo{boundary, p.EraSeconds, uint64(p.EraEpochs)}
		k++
		e.setEraInfo(k, cur)
	}
	e.setMeta64(mEra, uint64(k))
	return k, nil
}

// Anchor reads a chain's anchor and generation.
func (e *Emission) Anchor(chain uint64) (poai.Anchor, uint64, error) {
	if err := e.ready(); err != nil {
		return poai.Anchor{}, 0, err
	}
	raw := getBlob(e.st, nsEmitAnchor, u64h(chain))
	if raw == nil {
		return poai.Anchor{}, 0, ErrAnchorUnknown
	}
	a, err := poai.UnmarshalAnchor(raw)
	return a, e.generation(chain), err
}

// Replay reports a chain's replay progress: epochs attested and the sum paid.
func (e *Emission) Replay(chain uint64) (epochs uint32, sum uint256.Int) {
	n, s := e.replay(chain)
	return n, *s
}

// IssuedRecord is a record with its standing.
type IssuedRecord struct {
	Record poai.Record
	Void   bool // Seq is below the destination chain's seqFloor: a superseded anchor generation
}

// Record reads an issued record by claim id.
func (e *Emission) Record(claim [32]byte) (IssuedRecord, error) {
	if err := e.ready(); err != nil {
		return IssuedRecord{}, err
	}
	seq := readUint64(e.st, slotHash(nsEmitClaim, common.Hash(claim)))
	if seq == 0 {
		return IssuedRecord{}, ErrEmissionUnknownID
	}
	r, err := poai.Unmarshal(getBlob(e.st, nsEmitRec, u64h(seq)))
	if err != nil {
		return IssuedRecord{}, ErrEmissionCorrupt
	}
	return IssuedRecord{Record: r, Void: r.Seq < e.seqFloor(r.DestChain)}, nil
}

// ---- signed operations -----------------------------------------------------

// Op is a signed ledger operation. Nonce is per authority key; Expiry is a
// unix time after which the op is void.
type Op struct {
	Kind    uint8
	Nonce   uint64
	Expiry  uint64
	Payload []byte
	Pub     []byte
	Sig     []byte
}

// opDigest binds an op to the A-chain it is for: its network id AND its chain
// id (a sovereign chain's anchor is a different thing and carries its own id in
// the payload). An op signed for one A-chain cannot run on another, and it
// cannot run after Expiry.
func opDigest(netID uint32, chain ids.ID, kind uint8, nonce, expiry uint64, payload []byte) []byte {
	return crypto.Keccak256([]byte(opDomain), u32be(netID), chain[:], []byte{kind}, u64be(nonce), u64be(expiry), payload)
}

// SignOp builds a signed Op for the A-chain (networkID, chainID).
func SignOp(sk *mldsa65.PrivateKey, pub []byte, netID uint32, chain ids.ID, kind uint8, nonce, expiry uint64, payload []byte) ([]byte, error) {
	sig, err := mldsa65.Sign(sk, opDigest(netID, chain, kind, nonce, expiry, payload), nil, false)
	if err != nil {
		return nil, err
	}
	return (&Op{Kind: kind, Nonce: nonce, Expiry: expiry, Payload: payload, Pub: pub, Sig: sig}).Marshal(), nil
}

// MaxOpSize bounds an operation before it is decoded.
const MaxOpSize = 16 * 1024

// MaxPendingEmission caps the buffered write queue.
const MaxPendingEmission = 256

// The attester set is 4 to MaxAttesterSet keys. 31 keeps the largest signed
// handoff (60 KB of keys plus 21 ML-DSA signatures) under a destination's
// 128 KiB envelope cap; 4 is the least set whose quorum tolerates a lost key.
const (
	MinAttesterSet = 4
	MaxAttesterSet = 31
)

// QuorumOf is the quorum of an n-key set: the least count above two thirds.
func QuorumOf(n uint64) uint64 { return 2*n/3 + 1 }

// MaxOpWindow bounds how far ahead an op may be dated.
const MaxOpWindow = 3600

// A block carries at most this many emission ops and bytes of them, far under
// the block size cap, so no queue can make a block unbuildable.
const (
	MaxEmissionOpsPerBlock   = 64
	MaxEmissionBytesPerBlock = 256 * 1024
)

// Marshal: kind(1) nonce(8) expiry(8) | len(4) payload | len(2) pub | len(2) sig.
func (o *Op) Marshal() []byte {
	b := []byte{o.Kind}
	b = binary.BigEndian.AppendUint64(b, o.Nonce)
	b = binary.BigEndian.AppendUint64(b, o.Expiry)
	b = binary.BigEndian.AppendUint32(b, uint32(len(o.Payload)))
	b = append(b, o.Payload...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(o.Pub)))
	b = append(b, o.Pub...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(o.Sig)))
	return append(b, o.Sig...)
}

// ParseOp is strict: exact length, nothing trailing.
func ParseOp(b []byte) (Op, error) {
	var o Op
	if len(b) < 1+8+8+4+2+2 || len(b) > MaxOpSize {
		return o, ErrEmissionOp
	}
	o.Kind = b[0]
	o.Nonce = binary.BigEndian.Uint64(b[1:])
	o.Expiry = binary.BigEndian.Uint64(b[9:])
	n := int(binary.BigEndian.Uint32(b[17:]))
	off := 21
	if n < 0 || off+n+2 > len(b) {
		return o, ErrEmissionOp
	}
	o.Payload = b[off : off+n]
	off += n
	pn := int(binary.BigEndian.Uint16(b[off:]))
	off += 2
	if off+pn+2 > len(b) {
		return o, ErrEmissionOp
	}
	o.Pub = b[off : off+pn]
	off += pn
	sn := int(binary.BigEndian.Uint16(b[off:]))
	off += 2
	if off+sn != len(b) {
		return o, ErrEmissionOp
	}
	o.Sig = b[off:]
	return o, nil
}

// VerifySignature is the stateless half of authentication: sizes and the
// ML-DSA-65 signature over the digest bound to (netID, chain). It is what the
// write queue runs before it keeps an op.
func (o *Op) VerifySignature(netID uint32, chain ids.ID) error {
	if len(o.Pub) != mldsa65.PublicKeySize || len(o.Sig) != mldsa65.SignatureSize {
		return ErrEmissionAuth
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(o.Pub); err != nil {
		return ErrEmissionAuth
	}
	if !mldsa65.Verify(&pk, opDigest(netID, chain, o.Kind, o.Nonce, o.Expiry, o.Payload), nil, o.Sig) {
		return ErrEmissionAuth
	}
	return nil
}

func (e *Emission) authenticate(ts uint64, o *Op) (common.Hash, error) {
	if err := o.VerifySignature(e.netID, e.chainID); err != nil {
		return common.Hash{}, err
	}
	return e.admit(ts, o)
}

// admit is the stateful half of authentication: expiry and the exact nonce.
func (e *Emission) admit(ts uint64, o *Op) (common.Hash, error) {
	if ts > o.Expiry {
		return common.Hash{}, ErrEmissionExpired
	}
	id := KeyID(o.Pub)
	if o.Nonce != readUint64(e.st, slotHash(nsEmitNonce, id)) {
		return common.Hash{}, ErrEmissionNonce
	}
	return id, nil
}

// Nonce is the next nonce an authority key must sign.
func (e *Emission) Nonce(key common.Hash) uint64 {
	return readUint64(e.st, slotHash(nsEmitNonce, key))
}

// Apply verifies and executes one signed operation at block time ts. It is
// atomic: on error the ledger is exactly as it was.
func (e *Emission) Apply(ts uint64, raw []byte) error {
	if err := e.ready(); err != nil {
		return err
	}
	o, err := ParseOp(raw)
	if err != nil {
		return err
	}
	ov := newOverlay(e.st)
	x := &Emission{st: ov, netID: e.netID, chainID: e.chainID}
	if err := x.apply(ts, &o); err != nil {
		return err
	}
	for k, v := range ov.dirty {
		e.st.SetState(k, v)
	}
	return nil
}

// authorize is the one place that says which key may sign which op.
func (e *Emission) authorize(id common.Hash, o *Op) error {
	governor := id == e.meta(mGovernor)
	switch o.Kind {
	case OpSubmitAnchor:
		if !governor && !e.role(RoleSubmitter, id) {
			return ErrEmissionAuth
		}
	case OpSupersedeAnchor, OpUpdateParams, OpAllowChain, OpAllowModel:
		if !governor {
			return ErrEmissionAuth
		}
	case OpSetRole:
		// Attesters are admitted and removed by the attesters; the governor
		// manages only submitters.
		if len(o.Payload) > 0 && o.Payload[0] == RoleAttester {
			if !e.role(RoleAttester, id) {
				return ErrEmissionAuth
			}
		} else if !governor {
			return ErrEmissionAuth
		}
	case OpReclaim:
		if !governor && !e.role(RoleSubmitter, id) && !e.role(RoleAttester, id) {
			return ErrEmissionAuth
		}
	case OpAttest, OpIssue, OpReplay:
		if !e.role(RoleAttester, id) {
			return ErrEmissionAuth
		}
	default:
		return ErrEmissionOp
	}
	return nil
}

// Precheck is what the write queue runs once the caller has verified the
// signature (VerifySignature): expiry, the EXACT next nonce, and the key's
// authority for the op. An op that fails it can never
// apply, so it is never kept.
func (e *Emission) Precheck(ts uint64, o *Op) (common.Hash, error) {
	if err := e.ready(); err != nil {
		return common.Hash{}, err
	}
	id, err := e.admit(ts, o)
	if err != nil {
		return common.Hash{}, err
	}
	return id, e.authorize(id, o)
}

func (e *Emission) apply(ts uint64, o *Op) error {
	// Mainnet immutability is decided before anything about the caller is read.
	if o.Kind == OpSupersedeAnchor && IsMainnetNetwork(e.netID) {
		return ErrSupersedeMainnet
	}
	id, err := e.authenticate(ts, o)
	if err != nil {
		return err
	}
	if err := e.authorize(id, o); err != nil {
		return err
	}
	switch o.Kind {
	case OpSubmitAnchor:
		err = e.submitAnchor(o.Payload, false)
	case OpSupersedeAnchor:
		err = e.submitAnchor(o.Payload, true)
	case OpUpdateParams:
		err = e.updateParams(ts, o.Payload)
	case OpSetRole:
		err = e.setRole(id, o.Payload)
	case OpAllowChain:
		err = e.allowChain(o.Payload)
	case OpAllowModel:
		err = e.allowModel(o.Payload)
	case OpAttest:
		err = e.attest(ts, id, o.Payload)
	case OpIssue:
		err = e.issue(ts, o.Payload)
	case OpReplay:
		err = e.replayEpoch(ts, id, o.Payload)
	case OpReclaim:
		err = e.reclaim(ts, o.Payload)
	default:
		return ErrEmissionOp
	}
	if err != nil {
		return err
	}
	e.st.SetState(slotHash(nsEmitNonce, id), u64h(o.Nonce+1))
	e.setMeta(mRoot, common.BytesToHash(crypto.Keccak256(e.meta(mRoot).Bytes(), opDigest(e.netID, e.chainID, o.Kind, o.Nonce, o.Expiry, o.Payload))))
	return nil
}

// ReplayPin is the historic replay a chain is admitted with: the number of
// day epochs and the total emission they carry. It is fixed when the chain is
// admitted and can never change, so the replay of a chain is not whatever a
// quorum asserts later but the figure its admission named.
type ReplayPin struct {
	Epochs     uint32
	Cumulative uint256.Int
	ClaimsRoot [32]byte // the root of the replay claims; the anchor must carry it
}

// canonicalPins are the replays that are known and cannot be admitted any other
// way. Hanzo (36963) replays its 85 recorded day epochs, 64,353.8 AI to users
// and 16,960.2 AI to the provider, 81,314 AI in all (the start_proposed ledger
// of emission-replay, ledger/summary.json).
var canonicalPins = map[uint64]ReplayPin{
	36962: hanzoPin,
	36963: hanzoPin,
	36964: hanzoPin,
}

// hanzoPin is the one replay every Hanzo chain carries. Its claims root is the
// one leaf keccak256(pad32(GenesisClaim) || CAP) of GenesisClaim
// 0xA9936CB5a71838a2F1f4291434Be2d088E7aBD02; the chain binding lives in the
// attestation, which names the chain, and in each chain's own anchor state.
var hanzoPin = ReplayPin{
	Epochs:     85,
	Cumulative: *uint256.MustFromDecimal("81314000000000000000000"),
	ClaimsRoot: [32]byte{0x38, 0x8a, 0x77, 0xf7, 0x1d, 0x91, 0x41, 0x21, 0xd2, 0x17, 0x9a, 0xa9, 0x89, 0x0f, 0x74, 0x1d, 0x9f, 0x13, 0x7a, 0x48, 0x52, 0xac, 0x08, 0xf4, 0x13, 0x01, 0xde, 0xd6, 0xc1, 0x4c, 0x89, 0xf4},
}

// allowChain admits (or withdraws) a chain id with its replay pin. The A-chain
// of each network admits only its own chains, so an anchor is accepted only on
// the ledger of the network it belongs to. Payload: chainId(8) | on(1) |
// replayEpochs(4) | cumulative(32) | claimsRoot(32). A pin, once recorded for a chain, is never
// changed; a chain with a canonical pin is admitted with exactly that pin.
func (e *Emission) allowChain(p []byte) error {
	if len(p) != allowChainSize || p[8] > 1 {
		return ErrEmissionOp
	}
	chain := binary.BigEndian.Uint64(p)
	pin := ReplayPin{Epochs: binary.BigEndian.Uint32(p[9:])}
	pin.Cumulative.SetBytes(p[13:45])
	copy(pin.ClaimsRoot[:], p[45:])
	if p[8] == 0 {
		if pin.Epochs != 0 || !pin.Cumulative.IsZero() || pin.ClaimsRoot != [32]byte{} {
			return ErrEmissionOp
		}
		e.st.SetState(slotHash(nsEmitAllow, u64h(chain)), common.Hash{})
		return nil
	}
	if want, ok := canonicalPins[chain]; ok && (want.Epochs != pin.Epochs || !want.Cumulative.Eq(&pin.Cumulative) || want.ClaimsRoot != pin.ClaimsRoot) {
		return ErrReplayPin
	}
	if old := getBlob(e.st, nsEmitPin, u64h(chain)); old != nil {
		if !bytes.Equal(old, p[9:]) {
			return ErrReplayPin
		}
	} else {
		if uint64(pin.Epochs) > e.eraInfo(0).epochs {
			return ErrReplayPin
		}
		putBlob(e.st, nsEmitPin, u64h(chain), p[9:])
	}
	e.st.SetState(slotHash(nsEmitAllow, u64h(chain)), oneHash())
	return nil
}

const allowChainSize = 8 + 1 + 4 + 32 + 32

// Pin is the replay pin a chain was admitted with.
func (e *Emission) Pin(chain uint64) (ReplayPin, bool) {
	b := getBlob(e.st, nsEmitPin, u64h(chain))
	if len(b) != 68 {
		return ReplayPin{}, false
	}
	pin := ReplayPin{Epochs: binary.BigEndian.Uint32(b)}
	pin.Cumulative.SetBytes(b[4:36])
	copy(pin.ClaimsRoot[:], b[36:])
	return pin, true
}

// AllowChainPayload admits chain with no historic replay.
func AllowChainPayload(chain uint64, on bool) []byte {
	return AllowChainPinPayload(chain, on, ReplayPin{})
}

// AllowChainPinPayload is the OpAllowChain payload. A withdrawal carries a zero pin.
func AllowChainPinPayload(chain uint64, on bool, pin ReplayPin) []byte {
	b := binary.BigEndian.AppendUint64(nil, chain)
	if !on {
		return append(append(b, 0), make([]byte, 68)...)
	}
	b = append(b, 1)
	b = binary.BigEndian.AppendUint32(b, pin.Epochs)
	c := pin.Cumulative.Bytes32()
	return append(append(b, c[:]...), pin.ClaimsRoot[:]...)
}

func (e *Emission) setRole(voter common.Hash, p []byte) error {
	if len(p) < 1+32+1 || (p[0] != RoleSubmitter && p[0] != RoleAttester) || p[33] > 1 {
		return ErrEmissionOp
	}
	key := common.BytesToHash(p[1:33])
	slot := slotHashAddr(nsEmitRole, key, common.BytesToAddress([]byte{p[0]}))
	held := isSet(e.st.GetState(slot))
	on := p[33] == 1
	if p[0] == RoleSubmitter {
		if len(p) != 34 || held == on {
			return ErrBadRole
		}
		e.st.SetState(slot, boolHash(on))
		return nil
	}
	// An admission carries the key itself (it is pinned by every destination);
	// a removal names it. Either takes the same threshold of the current set that
	// registering work takes.
	var pub []byte
	if on {
		pub = p[34:]
		if len(p) != 34+poai.MLDSA65PublicKeySize || KeyID(pub) != key {
			return ErrEmissionOp
		}
	} else if len(p) != 34 {
		return ErrEmissionOp
	}
	if held == on || key == e.meta(mGovernor) {
		return ErrBadRole
	}
	if reached, err := e.vote(OpSetRole, p[:34], p, voter); err != nil || !reached {
		return err
	}
	n := e.meta64(mAttesters)
	gen := e.meta64(mAttGen)
	_, keys := e.getSet(gen)
	if on {
		if n+1 > MaxAttesterSet {
			return ErrBadRole
		}
		n++
		keys = append(append([][]byte{}, keys...), pub)
		putBlob(e.st, nsEmitPub, key, pub)
	} else {
		if n-1 < MinAttesterSet {
			return ErrBadRole // fewer than four keys tolerate no lost key
		}
		n--
		old := getBlob(e.st, nsEmitPub, key)
		var kept [][]byte
		for _, k := range keys {
			if !bytes.Equal(k, old) {
				kept = append(kept, k)
			}
		}
		keys = kept
	}
	thr := QuorumOf(n)
	e.st.SetState(slot, boolHash(on))
	e.setMeta64(mAttesters, n)
	e.setMeta64(mThreshold, thr)
	e.setMeta64(mAttGen, gen+1)
	e.putSet(gen+1, uint32(thr), keys)
	return nil
}

// AttesterAddPayload is the OpSetRole payload that admits an attester.
func AttesterAddPayload(pub []byte) []byte {
	k := KeyID(pub)
	return append(append([]byte{RoleAttester}, append(k[:], 1)...), pub...)
}

// AttesterRemovePayload is the OpSetRole payload that removes an attester.
func AttesterRemovePayload(pub []byte) []byte {
	k := KeyID(pub)
	return append(append([]byte{RoleAttester}, k[:]...), 0)
}

func boolHash(b bool) common.Hash {
	if b {
		return oneHash()
	}
	return common.Hash{}
}

// allowModel approves (or withdraws) a model spec for emission. Default deny:
// a spec nobody governs earns nothing. Payload: spec(32) | on(1).
//
// There is no fee floor: a settled task keeps no fee record (escrow is zeroed at
// settlement) and Params has no minimum fee per $AI of ceiling, so an approved
// spec with a near-zero fee still earns up to the ceiling. Closing it needs the
// intent fee persisted per task and a governed minimum fee in Params.
func (e *Emission) allowModel(p []byte) error {
	if len(p) != 33 || p[32] > 1 {
		return ErrEmissionOp
	}
	e.st.SetState(slotHash(nsEmitModel, common.BytesToHash(p[:32])), boolHash(p[32] == 1))
	return nil
}

// AllowModelPayload is the OpAllowModel payload.
func AllowModelPayload(spec common.Hash, on bool) []byte {
	return append(append([]byte{}, spec[:]...), map[bool]byte{true: 1}[on])
}

// updateParams installs a new parameter set (OpUpdateParams carries
// poai.Params.Marshal). The epoch strictly increases and era 0's start never
// moves. A new EraSeconds or EraEpochs is picked up at the next era boundary
// (advance snapshots it then); everything else governs claims registered from
// this block on.
func (e *Emission) updateParams(ts uint64, b []byte) error {
	p, err := poai.UnmarshalParams(b)
	if err != nil {
		return err
	}
	cur := e.params()
	if p.Epoch != cur.Epoch+1 {
		return ErrParamsEpoch // exactly +1: every chain applies epochs in order
	}
	if p.GenesisStart != cur.GenesisStart {
		return poai.ErrParams
	}
	if err := p.Validate(); err != nil {
		return err
	}
	// A destination chain applies a vote when it hears of it, so it derives an
	// era's schedule from the params it had applied at the era's start, which
	// can be later than this chain's activation. A change to the era shape must
	// therefore land at least ParamsEraLead before the next boundary, or a
	// record this chain signs could name a schedule the destination refuses.
	if p.EraSeconds != cur.EraSeconds || p.EraEpochs != cur.EraEpochs {
		k, err := e.advance(ts)
		if err != nil {
			return err
		}
		if info := e.eraInfo(k); info.start+info.seconds-ts < ParamsEraLead {
			return ErrParamsLate
		}
	}
	e.putParams(&p, ts)
	return nil
}

// ParamsEraLead is the least time before an era boundary at which a vote that
// changes the era's length or epoch count may take effect: the time every
// destination has to apply it first.
const ParamsEraLead = 30 * 24 * 3600

// ---- anchors ---------------------------------------------------------------

// AnchorPayload is the submit/supersede payload: subjectNetworkID(4) | anchor(237).
//
// Two network ids are in play and they are different things. The OP is bound
// (opDigest) to the A-chain's own network id, so an op signed for one A-chain
// cannot run on another. The ANCHOR is about a sovereign chain whose network id
// IS its chain id (Hanzo 36963/36962/36964), so the payload carries that id and
// it must equal anchor.ChainID. A chain id that does not fit 32 bits cannot be
// a sovereign network id and is refused.
func AnchorPayload(a *poai.Anchor) []byte {
	return append(u32be(uint32(a.ChainID)), a.Marshal()...)
}

// submitAnchor accepts a chain's anchor. Its Cumulative must equal the replay
// sum already charged to era 0, so the genesis supply is exactly the attested
// replay; nothing is added to the era total here. After it, back-dated
// attestation for the chain is closed.
func (e *Emission) submitAnchor(p []byte, supersede bool) error {
	if len(p) != 4+poai.AnchorSize {
		return ErrEmissionOp
	}
	a, err := poai.UnmarshalAnchor(p[4:])
	if err != nil {
		return err
	}
	if a.ChainID > 0xFFFFFFFF || uint64(binary.BigEndian.Uint32(p)) != a.ChainID {
		return ErrWrongNetwork
	}
	if !isSet(e.st.GetState(slotHash(nsEmitAllow, u64h(a.ChainID)))) {
		return ErrChainNotAllowed
	}
	// The anchor names exactly the epochs and the sum the chain replayed. A
	// supersede can neither shrink the replayed span nor change the supply.
	n, sum := e.replay(a.ChainID)
	if !sum.Eq(&a.Cumulative) || a.ReplayEpochs != n {
		return ErrAnchorMismatch
	}
	if pin, _ := e.Pin(a.ChainID); a.ReplayEpochs != pin.Epochs || !a.Cumulative.Eq(&pin.Cumulative) || a.ClaimsRoot != pin.ClaimsRoot {
		return ErrReplayPin
	}
	info := e.eraInfo(0)
	if err := a.Admissible(uint32(info.epochs)); err != nil {
		return err
	}
	if a.Era != 0 {
		return poai.ErrAnchor
	}
	key := u64h(a.ChainID)
	old := getBlob(e.st, nsEmitAnchor, key)
	switch {
	case supersede && old == nil:
		return ErrAnchorUnknown
	case !supersede && old != nil:
		return ErrAnchorExists
	}
	if old != nil {
		if oa, err := poai.UnmarshalAnchor(old); err != nil || oa.Era != a.Era || a.ReplayEpochs < oa.ReplayEpochs {
			return poai.ErrAnchor // an anchor never moves to another era
		}
	}
	putBlob(e.st, nsEmitAnchor, key, a.Marshal())
	e.st.SetState(slotHash(nsEmitGen, key), u64h(e.generation(a.ChainID)+1))
	e.st.SetState(slotHash(nsEmitFloor, key), u64h(e.meta64(mSeq)+1))
	return nil
}

// vote records key's vote on a tuple and reports whether it is the vote that
// reaches the threshold. One key votes once per tuple; the threshold is fixed
// at genesis, so no single key, and not the governor alone, can register work.
// markVoted records key's single vote on subject under the current attester
// generation, and refuses a second.
func (e *Emission) markVoted(kind uint8, subject []byte, key common.Hash) (common.Hash, error) {
	gen := u64be(e.meta64(mAttGen))
	vslot := common.BytesToHash(crypto.Keccak256(nsEmitVote, gen, []byte{kind}, subject, key.Bytes()))
	if isSet(e.st.GetState(vslot)) {
		return vslot, ErrDuplicateVote
	}
	e.st.SetState(vslot, oneHash())
	return vslot, nil
}

func (e *Emission) vote(kind uint8, subject, tuple []byte, key common.Hash) (bool, error) {
	// Votes are scoped to the attester-set generation: a change of the set
	// voids every open tally, so a removed key's vote never counts and a key
	// voted in or out may vote again under the set that follows.
	gen := u64be(e.meta64(mAttGen))
	// A key has ONE live vote per subject, whatever tuple it names, and may move it
	// once, so a single key can never fan one subject out into many valid ops. A key may move its
	// vote to another tuple once, while none has reached the threshold: a wrong
	// vote below the threshold must not lock an honest voter out of the right one.
	vslot := common.BytesToHash(crypto.Keccak256(nsEmitVote, gen, []byte{kind}, subject, key.Bytes()))
	d := common.BytesToHash(crypto.Keccak256(gen, []byte{kind}, tuple))
	if prev := e.st.GetState(vslot); prev != (common.Hash{}) {
		moved := common.BytesToHash(crypto.Keccak256(vslot.Bytes(), []byte("moved")))
		if prev == d || isSet(e.st.GetState(moved)) {
			return false, ErrDuplicateVote
		}
		e.st.SetState(moved, oneHash())
		pn := readUint64(e.st, slotHash(nsEmitTally, prev))
		if pn > 0 {
			e.st.SetState(slotHash(nsEmitTally, prev), u64h(pn-1))
		}
	}
	e.st.SetState(vslot, d)
	n := readUint64(e.st, slotHash(nsEmitTally, d)) + 1
	e.st.SetState(slotHash(nsEmitTally, d), u64h(n))
	return n == e.meta64(mThreshold), nil
}

// ---- replay: back-dated work -----------------------------------------------

// Replay payload: chainId(8) epoch(4) requests(4) work(8).
const replayPayloadSize = 8 + 4 + 4 + 8

// ReplayPayload is the OpReplay payload: one closed era-0 epoch of historic
// work for a chain, as the totals its payout is computed from.
func ReplayPayload(chain uint64, epoch, requests uint32, work uint64) []byte {
	b := binary.BigEndian.AppendUint64(nil, chain)
	b = binary.BigEndian.AppendUint32(b, epoch)
	b = binary.BigEndian.AppendUint32(b, requests)
	return binary.BigEndian.AppendUint64(b, work)
}

// replayEpoch attests one era-0 epoch of historic compute, strictly in order
// and once, before the chain's anchor exists. The whole epoch is one claim, so
// its payout is min(EpochBudget, Ceiling x Requests) under the same rules as
// live emission, and it counts against era 0.
func (e *Emission) replayEpoch(ts uint64, voter common.Hash, b []byte) error {
	if len(b) != replayPayloadSize {
		return ErrEmissionOp
	}
	chain := binary.BigEndian.Uint64(b)
	epoch := binary.BigEndian.Uint32(b[8:])
	requests := binary.BigEndian.Uint32(b[12:])
	work := binary.BigEndian.Uint64(b[16:])

	if !isSet(e.st.GetState(slotHash(nsEmitAllow, u64h(chain)))) {
		return ErrChainNotAllowed
	}
	if e.generation(chain) != 0 {
		return ErrReplayClosed
	}
	next, sum := e.replay(chain)
	if epoch != next {
		return ErrReplayOrder
	}
	pin, _ := e.Pin(chain)
	if epoch >= pin.Epochs {
		return ErrReplayPin
	}
	info := e.eraInfo(0)
	if uint64(epoch) >= info.epochs {
		return ErrReplayOrder
	}
	if ts < info.epochEnd(epoch) {
		return ErrReplayFuture
	}
	// An epoch with no work is a fact: zero requests and zero work consume the
	// epoch in order and mint nothing. Any other zero is refused.
	empty := requests == 0 && work == 0
	if !empty && (requests == 0 || work == 0 || work > uint64(requests)*100) {
		return ErrNoPayout
	}
	if e.epochWork(0, epoch) != 0 {
		return ErrEpochReplayed // live work already registered there
	}
	if reached, err := e.vote(OpReplay, b[:12], b, voter); err != nil || !reached {
		return err
	}
	p := e.params()
	budget := poai.EpochBudget(0, uint32(info.epochs))
	var pay uint256.Int
	if !empty {
		pay = poai.Payout(&budget, &p.Ceiling, requests, work, work)
		if pay.IsZero() {
			return ErrNoPayout
		}
	}
	era := new(uint256.Int).Set(e.eraCum(0))
	if _, over := era.AddOverflow(era, &pay); over {
		return ErrEraCapExhausted
	}
	if c := poai.EraCap(0); era.Gt(&c) {
		return ErrEraCapExhausted
	}
	// Chains replay into the same epochs; their sum stays under the epoch budget.
	ecum := new(uint256.Int).Set(e.epochCum(0, epoch))
	if _, over := ecum.AddOverflow(ecum, &pay); over || ecum.Gt(&budget) {
		return ErrEraCapExhausted
	}
	newSum := new(uint256.Int).Add(sum, &pay)
	// The replay never passes its pin and ends exactly on it.
	if newSum.Gt(&pin.Cumulative) || (epoch+1 == pin.Epochs && !newSum.Eq(&pin.Cumulative)) {
		return ErrReplayPin
	}
	e.setEpoch(0, epoch, 0, ecum)
	if uint64(epoch)+1 > e.meta64(mReplaySpan) {
		e.setMeta64(mReplaySpan, uint64(epoch)+1)
	}
	e.setEraCum(0, era)
	e.st.SetState(slotHashIdx(nsEmitReplay, u64h(chain), 0), u64h(uint64(next)+1))
	e.st.SetState(slotHashIdx(nsEmitReplay, u64h(chain), 1), h32(newSum))
	return nil
}

// ---- live attestation and issuance -----------------------------------------

// Attest payload: task(32) dest(8) quality(1). Who earns and how much work it
// was come from the settled task, never from the attester: the user is the
// task's requester, the provider is its first winning operator, and a settled
// task is one request. Only the destination and the quality are attested, and
// they take a threshold of distinct attesters agreeing on the same tuple.
const attestPayloadSize = 32 + 8 + 1

// AttestPayload is the OpAttest payload.
func AttestPayload(task common.Hash, dest uint64, quality uint8) []byte {
	b := append([]byte{}, task[:]...)
	b = binary.BigEndian.AppendUint64(b, dest)
	return append(b, quality)
}

// IssuePayload is the OpIssue payload: the claim id.
func IssuePayload(claim [32]byte) []byte { return append([]byte{}, claim[:]...) }

// ClaimOf is the claim id the ledger derives for a settled task.
func (e *Emission) ClaimOf(task common.Hash) [32]byte {
	return poai.ClaimID(task, e.st.GetState(slotHash(nsTaskIntent, task)))
}

// A registered claim: dest(8) user(20) provider(20) quality(1) requests(4)
// era(4) epoch(4) paramsEpoch(8) generation(8).
const pendingSize = 8 + 20 + 20 + 1 + 4 + 4 + 4 + 8 + 8 + 32

// eraOfTime is the era containing t, searching back from the running era.
func (e *Emission) eraOfTime(t uint64, running uint32) (uint32, bool) {
	for k := running; ; k-- {
		if info := e.eraInfo(k); info.start <= t {
			return k, t < info.start+info.seconds
		}
		if k == 0 {
			return 0, false
		}
	}
}

// winner is the first operator whose reveal matched the canonical output.
func (e *Emission) winner(task common.Hash) (common.Address, bool) {
	canon := e.st.GetState(slotHash(nsCanonical, task))
	revealers, hashes := tally(e.st, task)
	// Among the operators that matched the canonical output, the provider is the
	// one with the least keccak(task, operator): independent of reveal order, so
	// a proposer that orders reveals cannot choose it.
	var best common.Address
	var bestH common.Hash
	found := false
	for i := range revealers {
		if hashes[i] != canon {
			continue
		}
		h := common.BytesToHash(crypto.Keccak256(task.Bytes(), revealers[i].Bytes()))
		if !found || bytes.Compare(h[:], bestH[:]) < 0 {
			best, bestH, found = revealers[i], h, true
		}
	}
	return best, found
}

// attest registers one settled task's work in the epoch the task SETTLED in,
// once a threshold of distinct attesters has voted the same (task, dest,
// quality). The claim id is derived from the task and the C-chain intent that
// created it, never from calldata, and is bound to exactly one destination.
// The epoch must still be open: an old settled task cannot be carried into a
// quiet epoch. Nothing is paid here; the payout is fixed when the epoch closes.
func (e *Emission) attest(ts uint64, voter common.Hash, b []byte) error {
	if len(b) != attestPayloadSize {
		return ErrEmissionOp
	}
	task := common.BytesToHash(b[:32])
	dest := binary.BigEndian.Uint64(b[32:])
	quality := b[40]

	t := readTask(e.st, task)
	if t.Status != TaskSettled || !isSet(e.st.GetState(slotHash(nsSettled, task))) {
		return ErrTaskNotSettled
	}
	claim := e.ClaimOf(task)
	if pend := getBlob(e.st, nsEmitPend, common.Hash(claim)); pend != nil {
		// A vote that lands after the quorum, for the destination the claim
		// is bound to, is recorded and consumes its nonce, so a late attester
		// is never left on a nonce that cannot apply. Anything else is a
		// second registration.
		if len(pend) == pendingSize && binary.BigEndian.Uint64(pend) == dest && quality != 0 {
			if _, err := e.markVoted(OpAttest, b[:32], voter); err != nil {
				return ErrClaimSpent // this key already voted on the claim
			}
			return nil
		}
		return ErrClaimSpent
	}
	gen := e.generation(dest)
	if gen == 0 {
		return ErrNoAnchor
	}
	p := e.params()
	if quality == 0 || quality > 100 || quality < p.QualityMin {
		return ErrNoPayout
	}
	settled := readUint64(e.st, slotHash(nsTaskTime, task))
	if settled == 0 {
		return ErrNoSettleTime
	}
	running, err := e.advance(ts)
	if err != nil {
		return err
	}
	k, inEra := e.eraOfTime(settled, running)
	info := e.eraInfo(k)
	if !inEra || settled < info.start {
		return ErrTaskTooOld
	}
	idx := info.epochOf(settled)
	if ts >= info.epochEnd(idx) {
		return ErrTaskTooOld
	}
	if k == 0 && uint64(idx) < e.meta64(mReplaySpan) {
		return ErrEpochReplayed
	}
	provider, ok := e.winner(task)
	if !ok {
		return ErrTaskNotSettled
	}
	if !isSet(e.st.GetState(slotHash(nsEmitModel, t.ModelSpecHash))) {
		return ErrModelNotAllowed
	}
	if provider == t.Requester {
		return ErrSelfDealt
	}
	// The task escrowed one ceiling per request under the params that will pay
	// it, so its claim's fee can always cover its gross emission.
	if esc := readUint(e.st, slotHash(nsTaskEmit, task)); esc.Lt(&p.Ceiling) {
		return ErrFeeBelowMin
	}
	if reached, err := e.vote(OpAttest, b[:32], b, voter); err != nil || !reached {
		return err
	}
	const requests = 1
	work := uint64(requests) * uint64(quality)
	total := e.epochWork(k, idx)
	e.setEpoch(k, idx, total+work, e.epochCum(k, idx))

	rec := make([]byte, 0, pendingSize)
	rec = binary.BigEndian.AppendUint64(rec, dest)
	rec = append(rec, t.Requester[:]...)
	rec = append(rec, provider[:]...)
	rec = append(rec, quality)
	rec = binary.BigEndian.AppendUint32(rec, requests)
	rec = binary.BigEndian.AppendUint32(rec, k)
	rec = binary.BigEndian.AppendUint32(rec, idx)
	rec = binary.BigEndian.AppendUint64(rec, p.Epoch)
	rec = binary.BigEndian.AppendUint64(rec, gen)
	rec = append(rec, task[:]...)
	putBlob(e.st, nsEmitPend, common.Hash(claim), rec)
	return nil
}

// issue turns a registered claim into a Record once its epoch has closed and
// the epoch's work total is final. The payout is the claim's pro-rata share of
// the epoch budget, capped at Ceiling x Requests; the epoch's cumulative can
// never pass the budget and the era total can never pass the era cap.
func (e *Emission) issue(ts uint64, b []byte) error {
	if len(b) != 32 {
		return ErrEmissionOp
	}
	claim := common.BytesToHash(b)
	pend := getBlob(e.st, nsEmitPend, claim)
	if len(pend) != pendingSize {
		return ErrNotRegistered
	}
	if isSet(e.st.GetState(slotHash(nsEmitVoid, claim))) {
		return ErrClaimVoided
	}
	if readUint64(e.st, slotHash(nsEmitClaim, claim)) != 0 {
		return ErrClaimSpent
	}
	dest := binary.BigEndian.Uint64(pend)
	var user, provider [20]byte
	copy(user[:], pend[8:28])
	copy(provider[:], pend[28:48])
	quality := pend[48]
	requests := binary.BigEndian.Uint32(pend[49:])
	era := binary.BigEndian.Uint32(pend[53:])
	epoch := binary.BigEndian.Uint32(pend[57:])
	pe := binary.BigEndian.Uint64(pend[61:])
	gen := binary.BigEndian.Uint64(pend[69:])
	task := common.BytesToHash(pend[77:109])

	info := e.eraInfo(era)
	if ts < info.epochEnd(epoch) {
		return ErrEpochOpen
	}
	if e.generation(dest) != gen {
		// Superseded since registration: void the claim cleanly. The op
		// succeeds, so the claim is consumed once and issues nothing.
		e.st.SetState(slotHash(nsEmitVoid, claim), oneHash())
		return e.refundEscrow(task, common.BytesToAddress(user[:]), new(uint256.Int))
	}
	p, err := e.paramsAt(pe)
	if err != nil {
		return err
	}
	budget := poai.EpochBudget(era, uint32(info.epochs))
	work := uint64(requests) * uint64(quality)
	epochWork := e.epochWork(era, epoch)
	gross := poai.Payout(&budget, &p.Ceiling, requests, work, epochWork)
	if gross.IsZero() {
		return ErrNoPayout
	}
	cum := new(uint256.Int).Set(e.epochCum(era, epoch))
	if _, over := cum.AddOverflow(cum, &gross); over || cum.Gt(&budget) {
		return ErrEraCapExhausted
	}
	eraTotal := new(uint256.Int).Set(e.eraCum(era))
	if _, over := eraTotal.AddOverflow(eraTotal, &gross); over {
		return ErrEraCapExhausted
	}
	if c := poai.EraCap(era); eraTotal.Gt(&c) {
		return ErrEraCapExhausted
	}
	// The fee is the emission the claim earns, burned from the task's escrow
	// and final before the record exists; the rest of the escrow goes back to
	// the requester. One burn per ClaimID.
	fee := gross
	if isSet(e.st.GetState(slotHash(nsEmitBurn, claim))) {
		return ErrAlreadyBurned
	}
	if err := e.burnFee(task, common.BytesToAddress(user[:]), &fee); err != nil {
		return err
	}
	e.st.SetState(slotHash(nsEmitBurn, claim), h32(&fee))
	burned := new(uint256.Int).Add(e.burned(), &fee)
	e.setMeta(mBurned, common.Hash(h32(burned)))
	seq := e.meta64(mSeq) + 1
	r := poai.Record{
		ClaimID: claim, DestChain: dest, User: user, Provider: provider,
		Quality: quality, Requests: requests, Era: era, Epoch: epoch, EraEpochs: uint32(info.epochs),
		Work: work, EpochWork: epochWork, EpochBudget: budget, Gross: gross, Fee: fee, CumulativeAfter: *cum,
		ParamsEpoch: pe, Seq: seq, Issued: ts, Expiry: ts + p.ClaimTTL,
	}
	if err := r.Check(&p); err != nil {
		return err
	}
	e.setEpoch(era, epoch, epochWork, cum)
	e.setEraCum(era, eraTotal)
	e.setMeta64(mSeq, seq)
	e.st.SetState(slotHash(nsEmitClaim, claim), u64h(seq))
	putBlob(e.st, nsEmitRec, u64h(seq), r.Marshal())
	return nil
}

// burned is the sum of every claim's burned fee.
func (e *Emission) burned() *uint256.Int {
	return new(uint256.Int).SetBytes(e.meta(mBurned).Bytes())
}

// Burned reports what the emission has burned in all: the sum of the Fee of
// every record it issued, kept apart from the engine's request fees so a
// monitor can compare the two.
func (e *Emission) Burned() (burned uint256.Int, claims uint64) {
	return *e.burned(), e.meta64(mSeq)
}

// ReclaimPayload is the OpReclaim payload: the task whose escrow is returned.
func ReclaimPayload(task common.Hash) []byte { return append([]byte(nil), task[:]...) }

// reclaim returns the escrow of a settled task that never earned a claim. It
// waits for the attestation window to close (the task's epoch has ended and the
// claim TTL has passed), so a late attest can no longer find the escrow gone
// and it cannot register once the escrow is back with the requester: the
// attest check needs a full ceiling in escrow. Once, and only while no claim
// exists for the task.
func (e *Emission) reclaim(ts uint64, b []byte) error {
	if len(b) != 32 {
		return ErrEmissionOp
	}
	task := common.BytesToHash(b)
	t := readTask(e.st, task)
	if t.Status != TaskSettled || !isSet(e.st.GetState(slotHash(nsSettled, task))) {
		return ErrTaskNotSettled
	}
	claim := e.ClaimOf(task)
	if getBlob(e.st, nsEmitPend, common.Hash(claim)) != nil || readUint64(e.st, slotHash(nsEmitClaim, common.Hash(claim))) != 0 {
		return ErrClaimSpent
	}
	if readUint(e.st, slotHash(nsTaskEmit, task)).IsZero() {
		return ErrNothingToReclaim
	}
	settled := readUint64(e.st, slotHash(nsTaskTime, task))
	if settled == 0 {
		return ErrNoSettleTime
	}
	open := settled + e.paramsActiveAt(settled).ClaimTTL
	running, err := e.advance(ts)
	if err != nil {
		return err
	}
	if k, inEra := e.eraOfTime(settled, running); inEra {
		info := e.eraInfo(k)
		if end := info.epochEnd(info.epochOf(settled)); end > open {
			open = end
		}
	}
	if ts < open {
		return ErrReclaimEarly
	}
	return e.refundEscrow(task, t.Requester, new(uint256.Int))
}

// burnFee burns fee from the task's emission escrow and credits the rest back to
// the requester. The escrow must cover the fee: a fee the escrow cannot cover is
// never burned, so no record is signed for it.
func (e *Emission) burnFee(task common.Hash, requester common.Address, fee *uint256.Int) error {
	esc := readUint(e.st, slotHash(nsTaskEmit, task))
	if esc.Lt(fee) {
		return ErrFeeBelowMin
	}
	if err := newStateLedger(e.st).Pay(BurnAddress, fee); err != nil {
		return err
	}
	return e.refundEscrow(task, requester, fee)
}

// refundEscrow credits what the task's escrow holds beyond burned back to the
// requester and empties the escrow slot, so it can never be paid twice.
func (e *Emission) refundEscrow(task common.Hash, requester common.Address, burned *uint256.Int) error {
	esc := readUint(e.st, slotHash(nsTaskEmit, task))
	e.st.SetState(slotHash(nsTaskEmit, task), h32(new(uint256.Int)))
	back := new(uint256.Int).Sub(esc, burned)
	if back.IsZero() {
		return nil
	}
	return addCredit(e.st, requester, back)
}

// ---- warp messages ---------------------------------------------------------

// message is the unsigned warp message for payload. Its SourceGeneration is the
// attester generation that must sign it, and a destination accepts an envelope
// only when that equals the generation it has pinned, so it is stamped here
// rather than left to the signer: the current generation for everything the
// current set signs, and the previous one for a handoff (see
// AttesterHandoffMessage).
func (e *Emission) message(payload []byte) (*warp.Message, error) {
	return e.messageSignedBy(e.meta64(mAttGen), payload)
}

func (e *Emission) messageSignedBy(gen uint64, payload []byte) (*warp.Message, error) {
	m, err := warp.NewMessage(e.netID, e.chainID, payload)
	if err != nil {
		return nil, err
	}
	m.SourceGeneration = gen
	return m, nil
}

// RecordMessage is the unsigned warp message for an issued, unvoided record:
// its payload is the record encoding. The validators sign it through the
// node's warp backend (Corona threshold lane, ML-DSA-65 set as fallback); the
// ledger only fixes the bytes they sign.
func (e *Emission) RecordMessage(claim [32]byte) (*warp.Message, error) {
	ir, err := e.Record(claim)
	if err != nil {
		return nil, err
	}
	if ir.Void {
		return nil, ErrRecordVoid
	}
	return e.message(ir.Record.Marshal())
}

// Attestation reads a chain's current AnchorAttestation.
func (e *Emission) Attestation(chain uint64) (poai.AnchorAttestation, error) {
	a, gen, err := e.Anchor(chain)
	if err != nil {
		return poai.AnchorAttestation{}, err
	}
	return poai.AnchorAttestation{ChainID: chain, Generation: uint32(gen), AnchorDigest: a.Digest(), SeqFloor: e.seqFloor(chain), Era: a.Era, ReplayEpochs: a.ReplayEpochs, ClaimsRoot: a.ClaimsRoot, Cumulative: a.Cumulative}, nil
}

// AnchorMessage is the unsigned warp message for a chain's AnchorAttestation.
// It is emitted on submit and again on supersede.
func (e *Emission) AnchorMessage(chain uint64) (*warp.Message, error) {
	at, err := e.Attestation(chain)
	if err != nil {
		return nil, err
	}
	return e.message(at.Marshal())
}

// ParamsMessage is the unsigned warp message for the live parameter record.
func (e *Emission) ParamsMessage() (*warp.Message, error) {
	p, err := e.Params()
	if err != nil {
		return nil, err
	}
	return e.message(p.Marshal())
}

// ParamsMessageAt is the message for a historic params epoch, so a destination
// that is behind can be served every epoch in order.
func (e *Emission) ParamsMessageAt(epoch uint64) (*warp.Message, error) {
	p, _, err := e.ParamsAt(epoch)
	if err != nil {
		return nil, err
	}
	return e.message(p.Marshal())
}

// Root is the ledger's commitment: a hash chain over every applied operation.
func (e *Emission) Root() common.Hash { return e.meta(mRoot) }

// foldEmissionRoot binds the ledger into the block's receipt root. A chain that
// never used the ledger keeps its receipt root unchanged.
func foldEmissionRoot(st QuorumState, receipt common.Hash) common.Hash {
	r := st.GetState(slotNSIdx(nsEmitMeta, mRoot))
	if !isSet(r) {
		return receipt
	}
	return common.BytesToHash(crypto.Keccak256([]byte("av/poai.fold"), receipt.Bytes(), r.Bytes()))
}
