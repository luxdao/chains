// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package aivm

// emission.go is the A-Chain's Proof-of-AI emission ledger: the one place the
// global era cap is accounted. Every chain that mints $AI does so against a
// poai.Record this ledger issued, so the sum of all mints on all chains is
// bounded by the cap here and nowhere else.
//
// It is a state machine over QuorumState (the engine's slot store), so its
// state commits with the block that changed it, restarts with the VM, and is
// replayed identically by every validator. It holds no clock, no key and no
// I/O: time arrives as a block timestamp and authority arrives as an ML-DSA-65
// signature over the operation.
//
// Invariants (all enforced before any write; Apply is atomic):
//   - a ClaimID is attested at most once, for exactly one destination chain;
//   - era cumulative never exceeds poai.EraCap(era);
//   - Seq is gapless;
//   - one anchor per chain id; a mainnet anchor is never replaced;
//   - era length is snapshotted when an era starts, so a vote moves only
//     eras that have not begun.

import (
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

// MainnetNetworkID is the Lux primary network. Its anchors are immutable.
const MainnetNetworkID uint32 = 1

var (
	ErrEmissionUninit    = errors.New("poai: ledger not initialised")
	ErrEmissionInit      = errors.New("poai: ledger already initialised")
	ErrEmissionAuth      = errors.New("poai: operation not authorised")
	ErrEmissionNonce     = errors.New("poai: stale or future nonce")
	ErrEmissionOp        = errors.New("poai: malformed operation")
	ErrClaimSpent        = errors.New("poai: claim already attested")
	ErrEraCapExhausted   = errors.New("poai: era cap exhausted")
	ErrNoAnchor          = errors.New("poai: destination chain has no anchor")
	ErrAnchorExists      = errors.New("poai: chain already anchored")
	ErrAnchorUnknown     = errors.New("poai: chain has no anchor")
	ErrWrongNetwork      = errors.New("poai: anchor is for another network")
	ErrSupersedeMainnet  = errors.New("poai: mainnet anchors are immutable")
	ErrParamsEpoch       = errors.New("poai: params epoch must increase")
	ErrTaskNotSettled    = errors.New("poai: task is not settled")
	ErrEmissionTime      = errors.New("poai: block time precedes the current era")
	ErrRecordVoid        = errors.New("poai: record voided by a superseding anchor")
	ErrEmissionCorrupt   = errors.New("poai: ledger state inconsistent")
	ErrEmissionUnknownID = errors.New("poai: unknown record")
)

// Op kinds.
const (
	OpSubmitAnchor    uint8 = 1
	OpSupersedeAnchor uint8 = 2
	OpUpdateParams    uint8 = 3
	OpSetRole         uint8 = 4
	OpAttest          uint8 = 5
)

// Roles an authority key may hold. The governor is singular and set at Init;
// it grants the others.
const (
	RoleSubmitter uint8 = 1 // may submit anchors
	RoleAttester  uint8 = 2 // may attest settled work (supplies quality and destination)
)

const (
	opDomain = "lux/poai/op/v1"
)

var (
	nsEmitMeta   = []byte("av/poai.meta")
	nsEmitParam  = []byte("av/poai.param")
	nsEmitEraCum = []byte("av/poai.era.cum")
	nsEmitClaim  = []byte("av/poai.claim")
	nsEmitRec    = []byte("av/poai.rec")
	nsEmitFloor  = []byte("av/poai.floor")
	nsEmitAnchor = []byte("av/poai.anchor")
	nsEmitGen    = []byte("av/poai.gen")
	nsEmitRole   = []byte("av/poai.role")
	nsEmitNonce  = []byte("av/poai.nonce")
)

// meta indices
const (
	mInit uint32 = iota
	mGovernor
	mRoot
	mSeq
	mEra
	mEraStart
	mEraSeconds
)

// Emission is a handle on the ledger. It carries no state of its own.
type Emission struct {
	st      QuorumState
	netID   uint32
	chainID ids.ID // this A-chain, the source of its warp messages
}

// NewEmission binds the ledger to a state view, the network class of this
// A-chain and its chain id.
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
		w := st.GetState(slotHashIdx(ns, key, uint32(i+1)))
		out = append(out, w.Bytes()...)
	}
	return out[:n]
}

func (e *Emission) params() poai.Params {
	var p poai.Params
	rd := func(i uint32) common.Hash { return e.st.GetState(slotNSIdx(nsEmitParam, i)) }
	u := func(i uint32) uint64 { return new(uint256.Int).SetBytes(rd(i).Bytes()).Uint64() }
	p.Epoch = u(0)
	p.Rate.SetBytes(rd(1).Bytes())
	p.QualityMin = uint8(u(2))
	p.UserBps = uint16(u(3))
	p.ProviderBps = uint16(u(4))
	p.BurnBps = uint16(u(5))
	p.EraSeconds = u(6)
	p.ClaimTTL = u(7)
	p.GenesisStart = u(8)
	return p
}

func (e *Emission) setParams(p *poai.Params) {
	w := func(i uint32, v common.Hash) { e.st.SetState(slotNSIdx(nsEmitParam, i), v) }
	w(0, u64h(p.Epoch))
	w(1, h32(&p.Rate))
	w(2, u64h(uint64(p.QualityMin)))
	w(3, u64h(uint64(p.UserBps)))
	w(4, u64h(uint64(p.ProviderBps)))
	w(5, u64h(uint64(p.BurnBps)))
	w(6, u64h(p.EraSeconds))
	w(7, u64h(p.ClaimTTL))
	w(8, u64h(p.GenesisStart))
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

// ---- initialisation and reads ----------------------------------------------

// Init seeds the ledger once, at genesis. governor is the KeyID of the
// authority that the DAO's governance bridge acts through.
func (e *Emission) Init(governor common.Hash, p poai.Params) error {
	if isSet(e.meta(mInit)) {
		return ErrEmissionInit
	}
	if err := p.Validate(); err != nil {
		return err
	}
	if !isSet(governor) {
		return ErrEmissionAuth
	}
	e.setMeta(mInit, oneHash())
	e.setMeta(mGovernor, governor)
	e.setParams(&p)
	e.setMeta64(mEra, 0)
	e.setMeta64(mEraStart, p.GenesisStart)
	e.setMeta64(mEraSeconds, p.EraSeconds)
	return nil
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
	Cumulative uint256.Int `json:"-"`
	Cap        uint256.Int `json:"-"`
	Seq        uint64      `json:"seq"`
}

// Era returns the running era as of its last advance (reads never write).
func (e *Emission) Era() (EraState, error) {
	if err := e.ready(); err != nil {
		return EraState{}, err
	}
	k := uint32(e.meta64(mEra))
	return EraState{Index: k, Start: e.meta64(mEraStart), Seconds: e.meta64(mEraSeconds),
		Cumulative: *e.eraCum(k), Cap: poai.EraCap(k), Seq: e.meta64(mSeq)}, nil
}

// advance moves the era forward to ts. The length of each new era is the
// parameter in force when that era begins, so a vote never reaches back.
func (e *Emission) advance(ts uint64) (uint32, error) {
	k := uint32(e.meta64(mEra))
	start, sec := e.meta64(mEraStart), e.meta64(mEraSeconds)
	if ts < start {
		return 0, ErrEmissionTime
	}
	cur := e.params()
	for ts >= start+sec {
		if k >= 255 {
			return 0, ErrEraCapExhausted
		}
		start += sec
		sec = cur.EraSeconds
		k++
	}
	e.setMeta64(mEra, uint64(k))
	e.setMeta64(mEraStart, start)
	e.setMeta64(mEraSeconds, sec)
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

// Op is a signed ledger operation. Nonce is per authority key.
type Op struct {
	Kind    uint8
	Nonce   uint64
	Payload []byte
	Pub     []byte
	Sig     []byte
}

func opDigest(netID uint32, kind uint8, nonce uint64, payload []byte) []byte {
	return crypto.Keccak256([]byte(opDomain), u32be(netID), []byte{kind}, u64be(nonce), payload)
}

// Sign builds a signed Op for a network class.
func SignOp(sk *mldsa65.PrivateKey, pub []byte, netID uint32, kind uint8, nonce uint64, payload []byte) ([]byte, error) {
	sig, err := mldsa65.Sign(sk, opDigest(netID, kind, nonce, payload), nil, false)
	if err != nil {
		return nil, err
	}
	return (&Op{Kind: kind, Nonce: nonce, Payload: payload, Pub: pub, Sig: sig}).Marshal(), nil
}

// MaxOpSize bounds an operation before it is decoded.
const MaxOpSize = 16 * 1024

// Marshal: kind(1) nonce(8) | len(4) payload | len(2) pub | len(2) sig.
func (o *Op) Marshal() []byte {
	b := []byte{o.Kind}
	b = binary.BigEndian.AppendUint64(b, o.Nonce)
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
	if len(b) < 1+8+4+2+2 || len(b) > MaxOpSize {
		return o, ErrEmissionOp
	}
	o.Kind = b[0]
	o.Nonce = binary.BigEndian.Uint64(b[1:])
	n := int(binary.BigEndian.Uint32(b[9:]))
	off := 13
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

func (e *Emission) authenticate(o *Op) (common.Hash, error) {
	if len(o.Pub) != mldsa65.PublicKeySize || len(o.Sig) != mldsa65.SignatureSize {
		return common.Hash{}, ErrEmissionAuth
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(o.Pub); err != nil {
		return common.Hash{}, ErrEmissionAuth
	}
	if !mldsa65.Verify(&pk, opDigest(e.netID, o.Kind, o.Nonce, o.Payload), nil, o.Sig) {
		return common.Hash{}, ErrEmissionAuth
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

func (e *Emission) apply(ts uint64, o *Op) error {
	// Mainnet immutability is decided before anything about the caller is read.
	if o.Kind == OpSupersedeAnchor && e.netID == MainnetNetworkID {
		return ErrSupersedeMainnet
	}
	id, err := e.authenticate(o)
	if err != nil {
		return err
	}
	governor := id == e.meta(mGovernor)
	switch o.Kind {
	case OpSubmitAnchor:
		if !governor && !e.role(RoleSubmitter, id) {
			return ErrEmissionAuth
		}
		err = e.submitAnchor(ts, o.Payload, false)
	case OpSupersedeAnchor:
		if !governor {
			return ErrEmissionAuth
		}
		err = e.submitAnchor(ts, o.Payload, true)
	case OpUpdateParams:
		if !governor {
			return ErrEmissionAuth
		}
		err = e.updateParams(o.Payload)
	case OpSetRole:
		if !governor {
			return ErrEmissionAuth
		}
		err = e.setRole(o.Payload)
	case OpAttest:
		if !e.role(RoleAttester, id) {
			return ErrEmissionAuth
		}
		err = e.attest(ts, o.Payload)
	default:
		return ErrEmissionOp
	}
	if err != nil {
		return err
	}
	e.st.SetState(slotHash(nsEmitNonce, id), u64h(o.Nonce+1))
	e.setMeta(mRoot, common.BytesToHash(crypto.Keccak256(e.meta(mRoot).Bytes(), opDigest(e.netID, o.Kind, o.Nonce, o.Payload))))
	return nil
}

func (e *Emission) setRole(p []byte) error {
	if len(p) != 1+32+1 || (p[0] != RoleSubmitter && p[0] != RoleAttester) || p[33] > 1 {
		return ErrEmissionOp
	}
	v := common.Hash{}
	if p[33] == 1 {
		v = oneHash()
	}
	e.st.SetState(slotHashAddr(nsEmitRole, common.BytesToHash(p[1:33]), common.BytesToAddress([]byte{p[0]})), v)
	return nil
}

// Params payload: epoch(8) rate(32) qmin(1) user(2) prov(2) burn(2) era(8) ttl(8) genesis(8).
const paramsPayloadSize = 8 + 32 + 1 + 2 + 2 + 2 + 8 + 8 + 8

// EncodeParams is the OpUpdateParams payload.
func EncodeParams(p *poai.Params) []byte {
	b := binary.BigEndian.AppendUint64(nil, p.Epoch)
	r := p.Rate.Bytes32()
	b = append(b, r[:]...)
	b = append(b, p.QualityMin)
	b = binary.BigEndian.AppendUint16(b, p.UserBps)
	b = binary.BigEndian.AppendUint16(b, p.ProviderBps)
	b = binary.BigEndian.AppendUint16(b, p.BurnBps)
	b = binary.BigEndian.AppendUint64(b, p.EraSeconds)
	b = binary.BigEndian.AppendUint64(b, p.ClaimTTL)
	return binary.BigEndian.AppendUint64(b, p.GenesisStart)
}

func decodeParams(b []byte) (p poai.Params, err error) {
	if len(b) != paramsPayloadSize {
		return p, ErrEmissionOp
	}
	p.Epoch = binary.BigEndian.Uint64(b)
	p.Rate.SetBytes(b[8:40])
	p.QualityMin = b[40]
	p.UserBps = binary.BigEndian.Uint16(b[41:])
	p.ProviderBps = binary.BigEndian.Uint16(b[43:])
	p.BurnBps = binary.BigEndian.Uint16(b[45:])
	p.EraSeconds = binary.BigEndian.Uint64(b[47:])
	p.ClaimTTL = binary.BigEndian.Uint64(b[55:])
	p.GenesisStart = binary.BigEndian.Uint64(b[63:])
	return p, nil
}

// updateParams installs a new parameter set. The epoch strictly increases and
// the era-0 anchor of the schedule never moves. A new EraSeconds is only
// picked up at the next era boundary (advance snapshots it then); everything
// else governs records issued from this block on.
func (e *Emission) updateParams(b []byte) error {
	p, err := decodeParams(b)
	if err != nil {
		return err
	}
	cur := e.params()
	if p.Epoch <= cur.Epoch {
		return ErrParamsEpoch
	}
	if p.GenesisStart != cur.GenesisStart {
		return poai.ErrParams
	}
	if err := p.Validate(); err != nil {
		return err
	}
	e.setParams(&p)
	return nil
}

// ---- anchors ---------------------------------------------------------------

// AnchorPayload is the submit/supersede payload: netID(4) | anchor(237).
func AnchorPayload(netID uint32, a *poai.Anchor) []byte {
	return append(u32be(netID), a.Marshal()...)
}

func (e *Emission) submitAnchor(ts uint64, p []byte, supersede bool) error {
	if len(p) != 4+poai.AnchorSize {
		return ErrEmissionOp
	}
	if binary.BigEndian.Uint32(p) != e.netID {
		return ErrWrongNetwork
	}
	a, err := poai.UnmarshalAnchor(p[4:])
	if err != nil {
		return err
	}
	if err := a.Admissible(); err != nil {
		return err
	}
	k, err := e.advance(ts)
	if err != nil {
		return err
	}
	if a.Era > k {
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

	// Re-account: the old anchor's emission leaves its era, the new one joins
	// its own, and the result must sit under that era's cap.
	cum := map[uint32]*uint256.Int{}
	get := func(era uint32) *uint256.Int {
		if v, ok := cum[era]; ok {
			return v
		}
		v := new(uint256.Int).Set(e.eraCum(era))
		cum[era] = v
		return v
	}
	if old != nil {
		oa, err := poai.UnmarshalAnchor(old)
		if err != nil {
			return ErrEmissionCorrupt
		}
		t := get(oa.Era)
		if t.Lt(&oa.Cumulative) {
			return ErrEmissionCorrupt
		}
		t.Sub(t, &oa.Cumulative)
	}
	t := get(a.Era)
	if _, over := t.AddOverflow(t, &a.Cumulative); over {
		return ErrEraCapExhausted
	}
	if c := poai.EraCap(a.Era); t.Gt(&c) {
		return ErrEraCapExhausted
	}
	for era, v := range cum {
		e.setEraCum(era, v)
	}
	putBlob(e.st, nsEmitAnchor, key, a.Marshal())
	e.st.SetState(slotHash(nsEmitGen, key), u64h(e.generation(a.ChainID)+1))
	e.st.SetState(slotHash(nsEmitFloor, key), u64h(e.meta64(mSeq)+1))
	return nil
}

// ---- attestation -----------------------------------------------------------

// Attest payload: task(32) dest(8) user(20) provider(20) quality(1).
const attestPayloadSize = 32 + 8 + 20 + 20 + 1

// AttestPayload is the OpAttest payload.
func AttestPayload(task common.Hash, dest uint64, user, provider common.Address, quality uint8) []byte {
	b := append([]byte{}, task[:]...)
	b = binary.BigEndian.AppendUint64(b, dest)
	b = append(b, user[:]...)
	b = append(b, provider[:]...)
	return append(b, quality)
}

// attest issues the record for one settled task. The claim id is derived from
// the task and the C-chain intent that created it, never from calldata, and is
// bound to exactly one destination: a second attestation of the same task is
// refused whatever destination it names.
func (e *Emission) attest(ts uint64, b []byte) error {
	if len(b) != attestPayloadSize {
		return ErrEmissionOp
	}
	task := common.BytesToHash(b[:32])
	dest := binary.BigEndian.Uint64(b[32:])
	var user, provider [20]byte
	copy(user[:], b[40:60])
	copy(provider[:], b[60:80])
	quality := b[80]

	t := readTask(e.st, task)
	if t.Status != TaskSettled || !isSet(e.st.GetState(slotHash(nsSettled, task))) {
		return ErrTaskNotSettled
	}
	claim := poai.ClaimID(task, e.st.GetState(slotHash(nsTaskIntent, task)))
	if readUint64(e.st, slotHash(nsEmitClaim, common.Hash(claim))) != 0 {
		return ErrClaimSpent
	}
	if e.generation(dest) == 0 {
		return ErrNoAnchor
	}
	k, err := e.advance(ts)
	if err != nil {
		return err
	}
	p := e.params()
	gross := poai.Gross(&p.Rate, quality)
	cum := new(uint256.Int).Set(e.eraCum(k))
	if _, over := cum.AddOverflow(cum, &gross); over {
		return ErrEraCapExhausted
	}
	if c := poai.EraCap(k); cum.Gt(&c) {
		return ErrEraCapExhausted
	}
	seq := e.meta64(mSeq) + 1
	r := poai.Record{
		ClaimID: claim, DestChain: dest, User: user, Provider: provider,
		Quality: quality, Era: k, Gross: gross, CumulativeAfter: *cum,
		ParamsEpoch: p.Epoch, Seq: seq, Issued: ts, Expiry: ts + p.ClaimTTL,
	}
	if err := r.Check(&p); err != nil {
		return err
	}
	e.setEraCum(k, cum)
	e.setMeta64(mSeq, seq)
	e.st.SetState(slotHash(nsEmitClaim, common.Hash(claim)), u64h(seq))
	putBlob(e.st, nsEmitRec, u64h(seq), r.Marshal())
	return nil
}

// ---- warp messages ---------------------------------------------------------

// AnchorAttestationSize is the encoded length of an AnchorAttestation.
const AnchorAttestationSize = 8 + 4 + 32 + 8

// AnchorAttestation is what the A-chain tells a chain about its anchor
// (HIP-1479): chainId(8) | generation(4) | anchorDigest(32) | seqFloor(8). A
// chain rejects any record whose seq is below seqFloor.
type AnchorAttestation struct {
	ChainID      uint64
	Generation   uint32
	AnchorDigest [32]byte
	SeqFloor     uint64
}

// Marshal is the canonical big-endian encoding.
func (a *AnchorAttestation) Marshal() []byte {
	b := binary.BigEndian.AppendUint64(make([]byte, 0, AnchorAttestationSize), a.ChainID)
	b = binary.BigEndian.AppendUint32(b, a.Generation)
	b = append(b, a.AnchorDigest[:]...)
	return binary.BigEndian.AppendUint64(b, a.SeqFloor)
}

// UnmarshalAnchorAttestation is strict: exact length.
func UnmarshalAnchorAttestation(b []byte) (AnchorAttestation, error) {
	var a AnchorAttestation
	if len(b) != AnchorAttestationSize {
		return a, ErrEmissionOp
	}
	a.ChainID = binary.BigEndian.Uint64(b)
	a.Generation = binary.BigEndian.Uint32(b[8:])
	copy(a.AnchorDigest[:], b[12:44])
	a.SeqFloor = binary.BigEndian.Uint64(b[44:])
	return a, nil
}

func (e *Emission) message(payload []byte) (*warp.Message, error) {
	return warp.NewMessage(e.netID, e.chainID, payload)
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
func (e *Emission) Attestation(chain uint64) (AnchorAttestation, error) {
	a, gen, err := e.Anchor(chain)
	if err != nil {
		return AnchorAttestation{}, err
	}
	return AnchorAttestation{ChainID: chain, Generation: uint32(gen), AnchorDigest: a.Digest(), SeqFloor: e.seqFloor(chain)}, nil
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
