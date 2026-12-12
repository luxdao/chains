// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package aivm

import (
	"bytes"
	"errors"
	"testing"

	"github.com/holiman/uint256"
	"github.com/luxfi/crypto/pq/mldsa/mldsa65"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/ids"
	"github.com/luxfi/precompile/poai"
)

const (
	netDev  = uint32(1337)
	t0      = uint64(1_000_000)
	devAddr = uint64(36963)
)

type actor struct {
	sk  *mldsa65.PrivateKey
	pub []byte
	id  common.Hash
}

func newActor(t testing.TB, seed byte) actor {
	t.Helper()
	pk, sk, err := mldsa65.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pk.MarshalBinary()
	return actor{sk, b, KeyID(b)}
}

type rig struct {
	t    testing.TB
	st   *MemState
	em   *Emission
	gov  actor
	att  actor
	sub  actor
	nonc map[common.Hash]uint64
}

func newRig(t testing.TB, net uint32) *rig {
	st := NewMemState()
	r := &rig{t: t, st: st, em: NewEmission(st, net, ids.ID{9}), gov: newActor(t, 1), att: newActor(t, 2), sub: newActor(t, 3), nonc: map[common.Hash]uint64{}}
	if err := r.em.Init(r.gov.id, poai.Default(t0)); err != nil {
		t.Fatal(err)
	}
	r.do(t0, r.gov, OpSetRole, append(append([]byte{RoleAttester}, r.att.id[:]...), 1))
	r.do(t0, r.gov, OpSetRole, append(append([]byte{RoleSubmitter}, r.sub.id[:]...), 1))
	return r
}

func (r *rig) sign(a actor, kind uint8, payload []byte) []byte {
	op, err := SignOp(a.sk, a.pub, r.em.netID, kind, r.em.Nonce(a.id), payload)
	if err != nil {
		r.t.Fatal(err)
	}
	return op
}

func (r *rig) do(ts uint64, a actor, kind uint8, payload []byte) error {
	return r.em.Apply(ts, r.sign(a, kind, payload))
}

func anchorFor(chain uint64, cum uint64, era uint32) poai.Anchor {
	a := poai.Anchor{ChainID: chain, GenesisHash: [32]byte{1}, StateRoot: [32]byte{2}, ClaimsRoot: [32]byte{3},
		ReplayLedger: [32]byte{4}, SupplyTable: [32]byte{5}, Era: era}
	a.Cumulative.SetUint64(cum)
	return a
}

func (r *rig) anchor(chain, cum uint64) {
	a := anchorFor(chain, cum, 0)
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(r.em.netID, &a)); err != nil {
		r.t.Fatal(err)
	}
}

// settle fabricates a settled task, the one precondition attestation reads.
func (r *rig) settle(n byte) common.Hash {
	id := common.Hash{0xAA, n}
	writeTask(r.st, id, taskRecord{Status: TaskSettled})
	r.st.SetState(slotHash(nsSettled, id), oneHash())
	return id
}

func (r *rig) attest(ts uint64, task common.Hash, dest uint64, q uint8) error {
	return r.do(ts, r.att, OpAttest, AttestPayload(task, dest, common.Address{1}, common.Address{2}, q))
}

func claimOf(r *rig, task common.Hash) [32]byte {
	return poai.ClaimID(task, r.st.GetState(slotHash(nsTaskIntent, task)))
}

func TestAttestIssuesCheckedRecordWithGaplessSeq(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr, 0)
	for i := byte(1); i <= 3; i++ {
		if err := r.attest(t0+10, r.settle(i), devAddr, 80); err != nil {
			t.Fatal(err)
		}
		ir, err := r.em.Record(claimOf(r, common.Hash{0xAA, i}))
		if err != nil || ir.Record.Seq != uint64(i) || ir.Void {
			t.Fatalf("seq %d: %+v %v", i, ir, err)
		}
		p := poai.Default(t0)
		if err := ir.Record.Check(&p); err != nil {
			t.Fatal(err)
		}
	}
	if e, _ := r.em.Era(); e.Seq != 3 || e.Cumulative.Uint64() != 3*8_000_000_000_000_000 {
		t.Fatalf("era %+v", e)
	}
}

func TestDoubleAttestationRefusedAnyDestination(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr, 0)
	r.anchor(96369, 0)
	task := r.settle(1)
	if err := r.attest(t0, task, devAddr, 100); err != nil {
		t.Fatal(err)
	}
	for _, dest := range []uint64{devAddr, 96369} {
		if err := r.attest(t0+1, task, dest, 100); !errors.Is(err, ErrClaimSpent) {
			t.Fatalf("dest %d: %v", dest, err)
		}
	}
	if e, _ := r.em.Era(); e.Seq != 1 {
		t.Fatal("refused attestation moved the ledger")
	}
}

func TestAttestRefusals(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr, 0)
	if err := r.attest(t0, r.settle(1), 7, 50); !errors.Is(err, ErrNoAnchor) {
		t.Fatalf("unanchored dest: %v", err)
	}
	unsettled := common.Hash{0xBB}
	if err := r.attest(t0, unsettled, devAddr, 50); !errors.Is(err, ErrTaskNotSettled) {
		t.Fatalf("unsettled: %v", err)
	}
	if err := r.do(t0, r.sub, OpAttest, AttestPayload(r.settle(2), devAddr, common.Address{}, common.Address{}, 50)); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("submitter attested: %v", err)
	}
	if err := r.attest(t0, r.settle(3), devAddr, 0); err == nil {
		t.Fatal("zero-reward record issued")
	}
	if err := r.attest(t0, r.settle(4), devAddr, 101); err == nil {
		t.Fatal("quality>100 issued")
	}
}

func TestBadSignatureAndNonceReplay(t *testing.T) {
	r := newRig(t, netDev)
	a := anchorFor(devAddr, 0, 0)
	op := r.sign(r.sub, OpSubmitAnchor, AnchorPayload(netDev, &a))
	bad := append([]byte(nil), op...)
	bad[len(bad)-1] ^= 1
	if err := r.em.Apply(t0, bad); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("flipped sig: %v", err)
	}
	if err := r.em.Apply(t0, op); err != nil {
		t.Fatal(err)
	}
	if err := r.em.Apply(t0, op); !errors.Is(err, ErrEmissionNonce) {
		t.Fatalf("replayed op: %v", err)
	}
	// An op signed for another network class does not verify here.
	x := newRig(t, 2)
	foreign := x.sign(x.sub, OpUpdateParams, EncodeParams(&poai.Params{}))
	if err := r.em.Apply(t0, foreign); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("cross-network op: %v", err)
	}
}

func TestEraCapExhaustionAtBoundary(t *testing.T) {
	r := newRig(t, netDev)
	// Anchor takes all but one reward of era 0's cap.
	capk := poai.EraCap(0)
	dp := poai.Default(t0)
	g := poai.Gross(&dp.Rate, 100)
	a := anchorFor(devAddr, 0, 0)
	a.Cumulative.Sub(&capk, &g)
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(netDev, &a)); err != nil {
		t.Fatal(err)
	}
	if err := r.attest(t0, r.settle(1), devAddr, 100); err != nil {
		t.Fatalf("last unit of era 0: %v", err)
	}
	if e, _ := r.em.Era(); !e.Cumulative.Eq(&capk) {
		t.Fatal("era 0 not exactly full")
	}
	if err := r.attest(t0, r.settle(2), devAddr, 1); !errors.Is(err, ErrEraCapExhausted) {
		t.Fatalf("past the cap: %v", err)
	}
	// The next era opens with its own, halved, cap.
	next := t0 + poai.Default(t0).EraSeconds
	if err := r.attest(next, r.settle(2), devAddr, 100); err != nil {
		t.Fatalf("era 1: %v", err)
	}
	if e, _ := r.em.Era(); e.Index != 1 || e.Cumulative.Uint64() != g.Uint64() || !e.Cap.Eq(new(uint256.Int).Rsh(poai.Pool, 2)) {
		t.Fatalf("era 1 %+v", e)
	}
}

func TestAnchorDuplicateOverCapWrongNetwork(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr, 5)
	a := anchorFor(devAddr, 6, 0)
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(netDev, &a)); !errors.Is(err, ErrAnchorExists) {
		t.Fatalf("duplicate: %v", err)
	}
	over := anchorFor(100, 0, 0)
	c := poai.EraCap(0)
	over.Cumulative.AddUint64(&c, 1)
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(netDev, &over)); err == nil {
		t.Fatal("single anchor over cap accepted")
	}
	// Two anchors that each fit but together exceed the era.
	half := anchorFor(101, 0, 0)
	half.Cumulative.Rsh(&c, 0)
	half.Cumulative.SetUint64(0)
	half.Cumulative.Sub(&c, uint256.NewInt(4))
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(netDev, &half)); !errors.Is(err, ErrEraCapExhausted) {
		t.Fatalf("aggregate over cap: %v", err)
	}
	wrong := anchorFor(102, 0, 0)
	if err := r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(1, &wrong)); !errors.Is(err, ErrWrongNetwork) {
		t.Fatalf("wrong network: %v", err)
	}
	if _, _, err := r.em.Anchor(102); !errors.Is(err, ErrAnchorUnknown) {
		t.Fatal("rejected anchor stored")
	}
}

func TestMainnetSupersedeRefusedUnconditionally(t *testing.T) {
	r := newRig(t, MainnetNetworkID)
	r.anchor(96369, 10)
	b := anchorFor(96369, 20, 0)
	if err := r.do(t0, r.gov, OpSupersedeAnchor, AnchorPayload(MainnetNetworkID, &b)); !errors.Is(err, ErrSupersedeMainnet) {
		t.Fatalf("mainnet supersede: %v", err)
	}
	// Even an unsigned, garbage op names the refusal before anything else.
	junk := (&Op{Kind: OpSupersedeAnchor}).Marshal()
	if err := r.em.Apply(t0, junk); err == nil {
		t.Fatal("junk accepted")
	}
	a, _, _ := r.em.Anchor(96369)
	if a.Cumulative.Uint64() != 10 {
		t.Fatal("mainnet anchor moved")
	}
}

func TestDevnetSupersedeReaccountsAndVoids(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr, 100)
	if err := r.attest(t0, r.settle(1), devAddr, 100); err != nil {
		t.Fatal(err)
	}
	claim := claimOf(r, common.Hash{0xAA, 1})
	e0, _ := r.em.Era()
	dp := poai.Default(t0)
	g := poai.Gross(&dp.Rate, 100)
	if e0.Cumulative.Uint64() != 100+g.Uint64() {
		t.Fatalf("pre %v", e0.Cumulative.Uint64())
	}
	// Submitter cannot supersede; the governor can.
	n := anchorFor(devAddr, 40, 0)
	if err := r.do(t0, r.sub, OpSupersedeAnchor, AnchorPayload(netDev, &n)); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("submitter supersede: %v", err)
	}
	if err := r.do(t0, r.gov, OpSupersedeAnchor, AnchorPayload(netDev, &n)); err != nil {
		t.Fatal(err)
	}
	e1, _ := r.em.Era()
	if e1.Cumulative.Uint64() != 40+g.Uint64() {
		t.Fatalf("re-accounted %v", e1.Cumulative.Uint64())
	}
	if _, gen, _ := r.em.Anchor(devAddr); gen != 2 {
		t.Fatalf("generation %d", gen)
	}
	ir, _ := r.em.Record(claim)
	if !ir.Void {
		t.Fatal("old record not voided")
	}
	if _, err := r.em.RecordMessage(claim); !errors.Is(err, ErrRecordVoid) {
		t.Fatal("void record still has a message")
	}
	// Its claim stays spent: a reset cannot re-mint the same work.
	if err := r.attest(t0, r.settle(1), devAddr, 100); !errors.Is(err, ErrClaimSpent) {
		t.Fatalf("voided claim re-attested: %v", err)
	}
	// Supersede an unknown chain; over-cap replacement refused and state unchanged.
	u := anchorFor(5, 1, 0)
	if err := r.do(t0, r.gov, OpSupersedeAnchor, AnchorPayload(netDev, &u)); !errors.Is(err, ErrAnchorUnknown) {
		t.Fatalf("unknown: %v", err)
	}
	c := poai.EraCap(0)
	big := anchorFor(devAddr, 0, 0)
	big.Cumulative.Set(&c)
	if err := r.do(t0, r.gov, OpSupersedeAnchor, AnchorPayload(netDev, &big)); !errors.Is(err, ErrEraCapExhausted) {
		t.Fatalf("over-cap supersede: %v", err)
	}
	if e2, _ := r.em.Era(); !e2.Cumulative.Eq(&e1.Cumulative) {
		t.Fatal("refused supersede moved totals")
	}
	// A message for the new anchor exists.
	m, err := r.em.AnchorMessage(devAddr)
	if err != nil || len(m.Payload) != AnchorAttestationSize {
		t.Fatalf("anchor message %v", err)
	}
	at, _ := UnmarshalAnchorAttestation(m.Payload)
	if at.ChainID != devAddr || at.Generation != 2 || at.SeqFloor != 2 {
		t.Fatalf("attestation %+v", at)
	}
	// A record issued under the new generation clears the floor; the old one did not.
	if err := r.attest(t0, r.settle(9), devAddr, 100); err != nil {
		t.Fatal(err)
	}
	if nr, _ := r.em.Record(claimOf(r, common.Hash{0xAA, 9})); nr.Void || nr.Record.Seq < at.SeqFloor {
		t.Fatal("record under the new generation is void")
	}
}

func TestParamsGovernedMonotonicForwardOnly(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr, 0)
	p := poai.Default(t0)
	p.Epoch = 2
	p.EraSeconds = 6 * 365 * 24 * 3600
	p.Rate = *uint256.NewInt(20_000_000_000_000_000)
	// Only the governor.
	if err := r.do(t0, r.sub, OpUpdateParams, EncodeParams(&p)); !errors.Is(err, ErrEmissionAuth) {
		t.Fatalf("submitter set params: %v", err)
	}
	if err := r.do(t0, r.gov, OpUpdateParams, EncodeParams(&p)); err != nil {
		t.Fatal(err)
	}
	// Running era keeps its length; new rate applies to new records at once.
	if e, _ := r.em.Era(); e.Seconds != poai.Default(t0).EraSeconds {
		t.Fatalf("running era length changed: %d", e.Seconds)
	}
	if err := r.attest(t0, r.settle(1), devAddr, 100); err != nil {
		t.Fatal(err)
	}
	ir, _ := r.em.Record(claimOf(r, common.Hash{0xAA, 1}))
	if ir.Record.ParamsEpoch != 2 || ir.Record.Gross.Uint64() != 20_000_000_000_000_000 {
		t.Fatalf("record %+v", ir.Record)
	}
	// Era 1 starts at the OLD boundary with the NEW length.
	if err := r.attest(t0+poai.Default(t0).EraSeconds, r.settle(2), devAddr, 100); err != nil {
		t.Fatal(err)
	}
	if e, _ := r.em.Era(); e.Index != 1 || e.Seconds != p.EraSeconds {
		t.Fatalf("era 1 %+v", e)
	}
	// Epoch must increase; bounds and genesis anchor are enforced.
	same := p
	if err := r.do(t0, r.gov, OpUpdateParams, EncodeParams(&same)); !errors.Is(err, ErrParamsEpoch) {
		t.Fatalf("same epoch: %v", err)
	}
	for name, f := range map[string]func(*poai.Params){
		"burn":    func(q *poai.Params) { q.BurnBps = 9000 },
		"split":   func(q *poai.Params) { q.UserBps = 1 },
		"genesis": func(q *poai.Params) { q.GenesisStart++ },
		"rate":    func(q *poai.Params) { q.Rate = *uint256.NewInt(1) },
	} {
		q := p
		q.Epoch = 3
		f(&q)
		if err := r.do(t0, r.gov, OpUpdateParams, EncodeParams(&q)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// Quality threshold is enforced from the new epoch.
	q := p
	q.Epoch = 3
	q.QualityMin = 90
	if err := r.do(t0, r.gov, OpUpdateParams, EncodeParams(&q)); err != nil {
		t.Fatal(err)
	}
	if err := r.attest(t0+poai.Default(t0).EraSeconds, r.settle(3), devAddr, 50); err == nil {
		t.Fatal("below-threshold quality attested")
	}
}

func TestRestartPersistence(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr, 7)
	if err := r.attest(t0, r.settle(1), devAddr, 60); err != nil {
		t.Fatal(err)
	}
	root := r.em.Root()
	// A fresh handle over the same state — a restarted VM — sees everything.
	em2 := NewEmission(r.st, netDev, ids.ID{9})
	a, gen, err := em2.Anchor(devAddr)
	if err != nil || gen != 1 || a.Cumulative.Uint64() != 7 || em2.Root() != root {
		t.Fatalf("restart lost anchor/root: %v", err)
	}
	if _, err := em2.Record(claimOf(r, common.Hash{0xAA, 1})); err != nil {
		t.Fatal(err)
	}
	if err := em2.Init(r.gov.id, poai.Default(t0)); !errors.Is(err, ErrEmissionInit) {
		t.Fatal("re-init allowed")
	}
	m, err := em2.RecordMessage(claimOf(r, common.Hash{0xAA, 1}))
	if err != nil || len(m.Payload) != poai.RecordSize {
		t.Fatalf("message %v", err)
	}
}

func TestApplyIsAtomic(t *testing.T) {
	r := newRig(t, netDev)
	r.anchor(devAddr, 0)
	before := len(r.st.m)
	root := r.em.Root()
	// Passes authentication and most checks, fails at the era cap: nothing may stick.
	a := anchorFor(55, 0, 0)
	c := poai.EraCap(0)
	a.Cumulative.AddUint64(&c, 1)
	_ = r.do(t0, r.sub, OpSubmitAnchor, AnchorPayload(netDev, &a))
	if len(r.st.m) != before || r.em.Root() != root {
		t.Fatal("failed op left state behind")
	}
}

func TestOpDecoderFuzzSeeds(t *testing.T) {
	r := newRig(t, netDev)
	good := r.sign(r.sub, OpSubmitAnchor, make([]byte, 4+poai.AnchorSize))
	for i := range good {
		_, _ = ParseOp(good[:i])
	}
	if _, err := ParseOp(append(good, 0)); err == nil {
		t.Fatal("trailing byte accepted")
	}
}

func FuzzParseOp(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		o, err := ParseOp(b)
		if err == nil && !bytes.Equal(o.Marshal(), b) {
			t.Fatal("non-canonical op accepted")
		}
	})
}

func FuzzApply(f *testing.F) {
	st := NewMemState()
	em := NewEmission(st, netDev, ids.ID{9})
	_ = em.Init(common.Hash{1}, poai.Default(t0))
	f.Add([]byte{OpAttest, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		before := em.Root()
		if err := em.Apply(t0, b); err == nil && em.Root() == before {
			t.Fatal("op applied without moving the root")
		}
	})
}

func TestBlockWireCarriesEmissionOps(t *testing.T) {
	r := newRig(t, netDev)
	a := anchorFor(devAddr, 1, 0)
	op := r.sign(r.sub, OpSubmitAnchor, AnchorPayload(netDev, &a))
	blk := &Block{Height_: 7, EmissionOps: [][]byte{op, op[:10]}}
	wire, err := blk.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var got Block
	if err := parseBlock(wire, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.EmissionOps) != 2 || !bytes.Equal(got.EmissionOps[0], op) || !bytes.Equal(got.EmissionOps[1], op[:10]) {
		t.Fatal("emission ops did not round-trip")
	}
	if again, _ := got.Marshal(); !bytes.Equal(again, wire) {
		t.Fatal("block encoding not stable")
	}
}

func TestEmissionRootFoldsIntoReceiptRoot(t *testing.T) {
	r := newRig(t, netDev)
	rr := common.Hash{7}
	// the rig's role ops already moved the ledger root
	if foldEmissionRoot(r.st, rr) == rr {
		t.Fatal("ledger state not bound into the block root")
	}
	if foldEmissionRoot(NewMemState(), rr) != rr {
		t.Fatal("an unused ledger must leave the receipt root untouched")
	}
}
