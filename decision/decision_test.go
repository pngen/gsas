package decision

import (
	"encoding/json"
	"math"
	"net"
	"strings"
	"testing"

	"gsas/agioswire"
	"gsas/core"
)

const testToken = "pilot-token-0123456789abcdefghijkl"

// budgetPrimitive stands in for a client's compiled primitive: valid while
// the context's spend stays within its limit. Numbers from the wire arrive
// as json.Number; one it cannot read counts as over any limit.
type budgetPrimitive struct{ limit float64 }

func (p budgetPrimitive) Name() string    { return "budget" }
func (p budgetPrimitive) Version() string { return "1.0.0" }
func (p budgetPrimitive) Evaluate(context interface{}) map[string]interface{} {
	spend := 0.0
	if ctx, ok := context.(*core.DeterministicContext); ok {
		switch v := ctx.Get("spend", 0.0).(type) {
		case float64:
			spend = v
		case json.Number:
			f, err := v.Float64()
			if err != nil {
				f = math.Inf(1)
			}
			spend = f
		default:
			spend = math.Inf(1)
		}
	}
	return map[string]interface{}{
		"valid":    spend <= p.limit,
		"metadata": map[string]interface{}{"limit": p.limit},
		"evidence": []interface{}{},
	}
}

func state(t *testing.T, registrations ...Registration) *State {
	t.Helper()
	s, err := NewState(registrations...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func decide(t *testing.T, s *State, request string) *core.GovernanceDecision {
	t.Helper()
	out, err := s.Handle("evaluate", json.RawMessage(request))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	return out.(*core.GovernanceDecision)
}

func TestStockBuildDeniesEveryEvaluation(t *testing.T) {
	s := state(t)
	decision := decide(t, s, `{"data":{"spend":1},"logical_time":1}`)
	if decision.Permitted || len(decision.FailureReasons) == 0 ||
		!strings.Contains(decision.FailureReasons[0], "at least one governance primitive is required") {
		t.Fatalf("stock build decision: %+v", decision)
	}
	ids, _ := s.Handle("primitives", json.RawMessage(`null`))
	if out, _ := json.Marshal(ids); string(out) != `[]` {
		t.Fatalf("primitives: %s", out)
	}
}

func TestCompiledPrimitivesDecideAndProofsVerify(t *testing.T) {
	s := state(t, Registration{ID: "budget", Primitive: budgetPrimitive{limit: 100}})
	allowed := decide(t, s, `{"data":{"spend":40},"logical_time":7}`)
	if !allowed.Permitted || allowed.Proof == nil {
		t.Fatalf("within budget: %+v", allowed)
	}
	denied := decide(t, s, `{"data":{"spend":400},"logical_time":8}`)
	if denied.Permitted {
		t.Fatalf("over budget permitted: %+v", denied)
	}

	// The proof survives the wire and still verifies; a tampered one does not.
	proof, _ := json.Marshal(allowed.Proof)
	if ok, err := s.Handle("verify_proof", proof); err != nil || ok != true {
		t.Fatalf("verify: %v, %v", ok, err)
	}
	tampered := strings.Replace(string(proof), `"decision":true`, `"decision":false`, 1)
	if ok, err := s.Handle("verify_proof", json.RawMessage(tampered)); err == nil && ok == true {
		t.Fatal("tampered proof verified")
	}
}

func TestEvaluateKeepsExactIntegers(t *testing.T) {
	s := state(t, Registration{ID: "budget", Primitive: budgetPrimitive{limit: 100}})
	allowed := decide(t, s, `{"data":{"spend":40,"id":18446744073709551615,"near":9007199254740993},"logical_time":7}`)
	if !allowed.Permitted || allowed.Proof == nil {
		t.Fatalf("within budget: %+v", allowed)
	}
	// The committed context holds the integers exactly, as json.Number, not
	// their float64 neighbours (18446744073709551616 and 9007199254740992).
	for key, want := range map[string]string{"id": "18446744073709551615", "near": "9007199254740993"} {
		got, _ := allowed.Proof.ContextSnapshot[key].(map[string]interface{})
		if got["$gsas_type"] != "encoding/json.Number" || got["$gsas_value"] != want {
			t.Fatalf("context %s = %#v, want json.Number %s", key, allowed.Proof.ContextSnapshot[key], want)
		}
	}
	direct, err := core.NewDeterministicContextChecked(map[string]interface{}{
		"spend": json.Number("40"), "id": json.Number("18446744073709551615"), "near": json.Number("9007199254740993"),
	}, 7)
	if err != nil {
		t.Fatal(err)
	}
	if want := s.engine.Evaluate(direct).Proof.ContextCommitment; allowed.Proof.ContextCommitment != want {
		t.Fatalf("context commitment %s, direct %s", allowed.Proof.ContextCommitment, want)
	}
	// The proof comes back exactly and still verifies.
	proof, _ := json.Marshal(allowed.Proof)
	if ok, err := s.Handle("verify_proof", proof); err != nil || ok != true {
		t.Fatalf("verify: %v, %v", ok, err)
	}
}

func TestMalformedRequestsAreRefused(t *testing.T) {
	s := state(t)
	if _, err := s.Handle("evaluate", json.RawMessage(`{"data":{},"logical_time":1,"override":true}`)); err == nil ||
		!strings.Contains(err.Error(), "unknown field `override`") {
		t.Fatalf("unknown field: %v", err)
	}
	if _, err := s.Handle("evaluate", json.RawMessage(`{"data":{}}`)); err == nil ||
		!strings.Contains(err.Error(), "missing field `logical_time`") {
		t.Fatalf("missing field: %v", err)
	}
	if _, err := s.Handle("permit_all", json.RawMessage(`null`)); err == nil || !strings.Contains(err.Error(), "unknown op") {
		t.Fatalf("unknown op: %v", err)
	}
	if _, err := NewState(Registration{ID: "", Primitive: budgetPrimitive{}}); err == nil {
		t.Fatal("blank primitive id registered")
	}
}

func TestFailedRegistrationRegistersNoneAndRefusesEvaluations(t *testing.T) {
	// The second primitive cannot register, so the first must not run alone.
	s, err := NewState(
		Registration{ID: "budget", Primitive: budgetPrimitive{limit: 100}},
		Registration{ID: "", Primitive: budgetPrimitive{limit: 1}},
	)
	if err == nil || s == nil {
		t.Fatalf("NewState: %v, %v", s, err)
	}
	if _, err := s.Handle("evaluate", json.RawMessage(`{"data":{"spend":5},"logical_time":1}`)); err == nil ||
		!strings.Contains(err.Error(), "governance unavailable: register primitive") {
		t.Fatalf("evaluate after a failed registration: %v", err)
	}
	proof, _ := json.Marshal(decide(t, state(t, Registration{ID: "budget", Primitive: budgetPrimitive{limit: 100}}),
		`{"data":{"spend":5},"logical_time":1}`).Proof)
	if _, err := s.Handle("verify_proof", proof); err == nil || !strings.Contains(err.Error(), "governance unavailable") {
		t.Fatalf("verify_proof after a failed registration: %v", err)
	}
	ids, _ := s.Handle("primitives", json.RawMessage(`null`))
	if out, _ := json.Marshal(ids); string(out) != `[]` {
		t.Fatalf("a partial registration was kept: %s", out)
	}
	if _, err := s.Handle("describe", json.RawMessage(`null`)); err != nil {
		t.Fatalf("the layer stopped serving: %v", err)
	}
}

func TestDescribeListsOpsAndTypes(t *testing.T) {
	out, _ := state(t).Handle("describe", json.RawMessage(`null`))
	text, _ := json.Marshal(out)
	for _, want := range []string{`"layer":"gsas"`, `"op":"verify_proof"`, "struct core.GovernanceDecision {", "struct decision.EvaluateRequest {"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("describe missing %q", want)
		}
	}
}

func TestNetworkRoundTripThroughTheDecisionInterface(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	st := state(t, Registration{ID: "budget", Primitive: budgetPrimitive{limit: 100}})
	go func() { _ = agioswire.ServeOn(ln, Layer, []byte(testToken), "test", st.Handle) }()
	addr := ln.Addr().String()
	reply, err := agioswire.Call(addr, Layer, []byte(testToken), "evaluate", json.RawMessage(`{"data":{"spend":5},"logical_time":3}`))
	if err != nil || !strings.HasPrefix(string(reply.Result), `{"permitted":true`) {
		t.Fatalf("evaluate: %s, %v", reply.Result, err)
	}
	if _, err := agioswire.Call(addr, Layer, []byte("wrong-token-wrong-token-wrong-token!"), "primitives", json.RawMessage(`null`)); err == nil ||
		!strings.Contains(err.Error(), "unauthenticated") {
		t.Fatalf("forged: %v", err)
	}
}
