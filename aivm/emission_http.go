// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package aivm

// emission_http.go is the A-Chain's Proof-of-AI RPC. Reads see COMMITTED state
// only. Writes carry a signed Op and only enqueue it; nothing changes until a
// block carries the op under consensus (see EnqueueEmissionOp).
//
//	GET  /poai/getHandoff?chain=&generation=   the signer-set handoff to that generation
//	GET  /poai/getParams
//	GET  /poai/getEra
//	GET  /poai/getAnchor?chain=<uint64>
//	GET  /poai/getRecord?claim=0x<32B>
//	GET  /poai/getNonce?key=0x<32B keyId>
//	POST /poai/submitAnchor     {"op":"0x<signed OpSubmitAnchor>"}
//	POST /poai/supersedeAnchor  {"op":"0x<signed OpSupersedeAnchor>"}   (non-mainnet only)
//	POST /poai/updateParams     {"op":"0x<signed OpUpdateParams>"}
//	POST /poai/attest           {"op":"0x<signed OpAttest or OpReplay>"}
//	POST /poai/issue            {"op":"0x<signed OpIssue>"}
//	POST /poai/allowChain       {"op":"0x<signed OpAllowChain>"}
//	POST /poai/allowModel       {"op":"0x<signed OpAllowModel>"}
//	POST /poai/setRole          {"op":"0x<signed OpSetRole>"}
//	POST /poai/reclaim          {"op":"0x<signed OpReclaim>"}
//	GET  /poai/getBurned

//
// The kind inside the signed op, not the route, decides what runs; a route that
// receives an op of another kind refuses it, so the names cannot lie.

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/luxfi/geth/common"
)

func emissionRoutes(vm *VM) map[string]http.Handler {
	s := &emissionService{vm: vm}
	return map[string]http.Handler{
		"/poai/getParams":       http.HandlerFunc(s.getParams),
		"/poai/getHandoff":      http.HandlerFunc(s.getHandoff),
		"/poai/getEra":          http.HandlerFunc(s.getEra),
		"/poai/getAnchor":       http.HandlerFunc(s.getAnchor),
		"/poai/getRecord":       http.HandlerFunc(s.getRecord),
		"/poai/getNonce":        http.HandlerFunc(s.getNonce),
		"/poai/getBurned":       http.HandlerFunc(s.getBurned),
		"/poai/reclaim":         s.write(OpReclaim),
		"/poai/submitAnchor":    s.write(OpSubmitAnchor),
		"/poai/supersedeAnchor": s.write(OpSupersedeAnchor),
		"/poai/updateParams":    s.write(OpUpdateParams),
		"/poai/attest":          s.write(OpAttest, OpReplay),
		"/poai/issue":           s.write(OpIssue),
		"/poai/allowChain":      s.write(OpAllowChain),
		"/poai/allowModel":      s.write(OpAllowModel),
		"/poai/setRole":         s.write(OpSetRole),
	}
}

type emissionService struct {
	vm       *VM
	handoffs sync.Map // [2]uint64{chain, generation} -> served reply
}

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(v)
}

func (s *emissionService) view(w http.ResponseWriter, r *http.Request) (*Emission, bool) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, false
	}
	if s.vm.qstate == nil {
		http.Error(w, "ledger not ready", http.StatusServiceUnavailable)
		return nil, false
	}
	return s.vm.Emission(), true
}

func (s *emissionService) getParams(w http.ResponseWriter, r *http.Request) {
	em, ok := s.view(w, r)
	if !ok {
		return
	}
	s.vm.mu.Lock()
	defer s.vm.mu.Unlock()
	if q := r.URL.Query().Get("epoch"); q != "" {
		ep, perr := strconv.ParseUint(q, 10, 64)
		if perr != nil {
			reply(w, nil, ErrEmissionOp)
			return
		}
		p, _, err := em.ParamsAt(ep)
		out := map[string]any{"epoch": ep}
		if err == nil {
			if m, merr := em.ParamsMessageAt(ep); merr == nil {
				out["message"] = "0x" + hex.EncodeToString(m.Bytes())
			}
			out["params"] = "0x" + hex.EncodeToString(p.Marshal())
		}
		reply(w, out, err)
		return
	}
	p, err := em.Params()
	reply(w, map[string]any{
		"epoch": p.Epoch, "ceiling": p.Ceiling.Dec(), "qualityMin": p.QualityMin,
		"userBps": p.UserBps, "providerBps": p.ProviderBps,
		"eraSeconds": p.EraSeconds, "eraEpochs": p.EraEpochs, "claimTTL": p.ClaimTTL, "genesisStart": p.GenesisStart,
		"message": paramsMessageHex(em),
	}, err)
}

func (s *emissionService) getHandoff(w http.ResponseWriter, r *http.Request) {
	chain, e1 := strconv.ParseUint(r.URL.Query().Get("chain"), 10, 64)
	gen, e2 := strconv.ParseUint(r.URL.Query().Get("generation"), 10, 64)
	if e1 != nil || e2 != nil {
		reply(w, nil, ErrEmissionOp)
		return
	}
	// A handoff to (chain, generation) never changes once that generation
	// exists, so it is cached and served without the VM lock.
	k := [2]uint64{chain, gen}
	if v, ok := s.handoffs.Load(k); ok {
		reply(w, v, nil)
		return
	}
	em, ok := s.view(w, r)
	if !ok {
		return
	}
	s.vm.mu.Lock()
	m, err := em.AttesterHandoffMessage(chain, gen)
	s.vm.mu.Unlock()
	if err != nil {
		reply(w, nil, err)
		return
	}
	out := map[string]any{
		"generation": gen, "signerGeneration": HandoffSigner(gen),
		"message": "0x" + hex.EncodeToString(m.Bytes()),
	}
	s.handoffs.Store(k, out)
	reply(w, out, nil)
}

func (s *emissionService) getEra(w http.ResponseWriter, r *http.Request) {
	em, ok := s.view(w, r)
	if !ok {
		return
	}
	s.vm.mu.Lock()
	defer s.vm.mu.Unlock()
	e, err := em.Era()
	reply(w, map[string]any{
		"index": e.Index, "start": e.Start, "seconds": e.Seconds, "epochs": e.Epochs,
		"cumulative": e.Cumulative.Dec(), "cap": e.Cap.Dec(), "seq": e.Seq,
		"root": em.Root().Hex(),
	}, err)
}

func (s *emissionService) getBurned(w http.ResponseWriter, r *http.Request) {
	em, ok := s.view(w, r)
	if !ok {
		return
	}
	s.vm.mu.Lock()
	defer s.vm.mu.Unlock()
	b, n := em.Burned()
	reply(w, map[string]any{"burned": b.Dec(), "claims": n}, nil)
}

func (s *emissionService) getAnchor(w http.ResponseWriter, r *http.Request) {
	em, ok := s.view(w, r)
	if !ok {
		return
	}
	chain, err := strconv.ParseUint(r.URL.Query().Get("chain"), 10, 64)
	if err != nil {
		reply(w, nil, err)
		return
	}
	s.vm.mu.Lock()
	defer s.vm.mu.Unlock()
	a, gen, err := em.Anchor(chain)
	if err != nil {
		reply(w, nil, err)
		return
	}
	msg, err := em.AnchorMessage(chain)
	if err != nil {
		reply(w, nil, err)
		return
	}
	reply(w, map[string]any{
		"anchor": "0x" + hex.EncodeToString(a.Marshal()), "generation": gen,
		"seqFloor": em.seqFloor(chain),
		"digest":   common.Hash(a.Digest()).Hex(), "message": "0x" + hex.EncodeToString(msg.Bytes()),
	}, nil)
}

func (s *emissionService) getRecord(w http.ResponseWriter, r *http.Request) {
	em, ok := s.view(w, r)
	if !ok {
		return
	}
	claim, err := hex.DecodeString(strings.TrimPrefix(r.URL.Query().Get("claim"), "0x"))
	if err != nil || len(claim) != 32 {
		reply(w, nil, ErrEmissionOp)
		return
	}
	s.vm.mu.Lock()
	defer s.vm.mu.Unlock()
	ir, err := em.Record([32]byte(claim))
	if err != nil {
		reply(w, nil, err)
		return
	}
	out := map[string]any{
		"record": "0x" + hex.EncodeToString(ir.Record.Marshal()),
		"void":   ir.Void, "digest": common.Hash(ir.Record.Digest()).Hex(),
	}
	if msg, err := em.RecordMessage([32]byte(claim)); err == nil {
		out["message"] = "0x" + hex.EncodeToString(msg.Bytes())
	}
	reply(w, out, nil)
}

func (s *emissionService) getNonce(w http.ResponseWriter, r *http.Request) {
	em, ok := s.view(w, r)
	if !ok {
		return
	}
	k, err := hex.DecodeString(strings.TrimPrefix(r.URL.Query().Get("key"), "0x"))
	if err != nil || len(k) != 32 {
		reply(w, nil, ErrEmissionOp)
		return
	}
	s.vm.mu.Lock()
	defer s.vm.mu.Unlock()
	reply(w, map[string]uint64{"nonce": em.Nonce(common.BytesToHash(k))}, nil)
}

func (s *emissionService) write(kinds ...uint8) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Op string `json:"op"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*MaxOpSize)).Decode(&req); err != nil {
			reply(w, nil, err)
			return
		}
		raw, err := hex.DecodeString(strings.TrimPrefix(req.Op, "0x"))
		if err != nil {
			reply(w, nil, err)
			return
		}
		op, err := ParseOp(raw)
		if err != nil || !slices.Contains(kinds, op.Kind) {
			reply(w, nil, ErrEmissionOp)
			return
		}
		if err := s.vm.EnqueueEmissionOp(raw); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, map[string]string{"queued": common.BytesToHash(opDigest(s.vm.networkID, s.vm.chainID, op.Kind, op.Nonce, op.Expiry, op.Payload)).Hex()}, nil)
	})
}

func paramsMessageHex(em *Emission) string {
	m, err := em.ParamsMessage()
	if err != nil {
		return ""
	}
	return "0x" + hex.EncodeToString(m.Bytes())
}
