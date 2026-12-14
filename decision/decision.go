// Package decision is the GSAS layer's decision interface: the ops a gate
// may call over the AGIOS wire protocol, and the layer process's main.
//
// Governance primitives are Go code compiled into the layer. The stock build
// registers none, so every evaluation is denied with "at least one
// governance primitive is required". A client build passes its primitives
// to RunWith, in evaluation order. If any of them fails to register, the
// layer still runs but refuses every evaluation: Core layers stay up, and
// governance fails closed rather than running with part of it missing.
package decision

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"gsas/agioswire"
	"gsas/core"
)

// Layer is the name announced in the hello and in describe.
const Layer = "gsas"

// Registration is one primitive compiled into a client build.
type Registration struct {
	ID        string
	Primitive core.GovernancePrimitive
}

// EvaluateRequest is the request body for evaluate: the context data and
// its logical time.
type EvaluateRequest struct {
	Data        map[string]interface{} `json:"data"`
	LogicalTime int                    `json:"logical_time"`
}

var ops = []agioswire.Op{
	{Op: "describe", Request: "null", Response: "description"},
	{Op: "evaluate", Request: "EvaluateRequest", Response: "core.GovernanceDecision"},
	{Op: "verify_proof", Request: "core.GovernanceProof", Response: "bool"},
	{Op: "primitives", Request: "null", Response: "[]string (primitive ids in evaluation order)"},
}

// State is the layer state the ops act on.
type State struct {
	engine     *core.GovernanceEngine
	ids        []string
	primitives map[string]core.GovernancePrimitive
	startupErr error // set when a primitive failed to register
}

func emptyState() *State {
	return &State{engine: core.NewGovernanceEngine(), ids: []string{}, primitives: map[string]core.GovernancePrimitive{}}
}

// NewState registers the given primitives, in order, with a new engine. If
// one fails, it registers none and returns, with the error, a state that
// refuses every evaluation and proof check.
func NewState(registrations ...Registration) (*State, error) {
	s := emptyState()
	for _, r := range registrations {
		if err := s.engine.RegisterPrimitive(r.ID, r.Primitive); err != nil {
			failed := emptyState()
			failed.startupErr = fmt.Errorf("register primitive %s: %w", r.ID, err)
			return failed, failed.startupErr
		}
		s.ids = append(s.ids, r.ID)
		s.primitives[r.ID] = r.Primitive
	}
	return s, nil
}

// Handle serves one op.
func (s *State) Handle(op string, request json.RawMessage) (any, error) {
	switch op {
	case "describe":
		if err := agioswire.NoRequest(op, request); err != nil {
			return nil, err
		}
		types := agioswire.Schemas(EvaluateRequest{}, core.GovernanceDecision{}, core.GovernanceProof{})
		return agioswire.Describe(Layer, ops, types), nil
	case "evaluate":
		var r EvaluateRequest
		if err := agioswire.Decode(op, request, &r); err != nil {
			return nil, err
		}
		r = EvaluateRequest{}
		if err := decodeExact(op, request, &r); err != nil {
			return nil, err
		}
		if s.startupErr != nil {
			return nil, fmt.Errorf("governance unavailable: %v", s.startupErr)
		}
		ctx, err := core.NewDeterministicContextChecked(r.Data, r.LogicalTime)
		if err != nil {
			return nil, err
		}
		return s.engine.Evaluate(ctx), nil
	case "verify_proof":
		var proof core.GovernanceProof
		if err := agioswire.Decode(op, request, &proof); err != nil {
			return nil, err
		}
		// The proof's context snapshot is the evaluated data: its numbers
		// must come back exactly as they were committed.
		proof = core.GovernanceProof{}
		if err := decodeExact(op, request, &proof); err != nil {
			return nil, err
		}
		if s.startupErr != nil {
			return nil, fmt.Errorf("governance unavailable: %v", s.startupErr)
		}
		return proof.Verify(s.primitives)
	case "primitives":
		if err := agioswire.NoRequest(op, request); err != nil {
			return nil, err
		}
		return append([]string{}, s.ids...), nil
	}
	return nil, fmt.Errorf("unknown op `%s`", op)
}

// decodeExact decodes a request that agioswire.Decode has already checked
// again, keeping every JSON number held in an interface{} value as a
// json.Number. The context checks and commitments take json.Number, so an
// integer past 2^53 keeps its exact value; the plain decoder would round it
// to the nearest float64.
func decodeExact(op string, request json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(request))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("bad `%s` request: %v", op, err)
	}
	return nil
}

// Rules is what the protocol enforces for this layer. Each decision op's
// verdict: where it sits in the result, and the one value that approves.
// The layer keeps state between calls, so every request must name the
// epoch it was made for.
var Rules = agioswire.Rules{
	Verdicts: []agioswire.VerdictRule{
		{Op: "evaluate", Path: "permitted", Approve: `true`},
	},
	EpochBound: true,
}

// Run is the stock layer process's main, with no primitives compiled in.
func Run() {
	RunWith()
}

// RunWith is a client build's main: the given primitives, then the startup
// line, the decision interface when AGIOS_GATE_TOKEN is set, and the
// supervised wait. A primitive that fails registration does not stop the
// process: a Core exit would restart the whole mesh in a loop. The layer
// stays up and refuses every evaluation until the build is fixed.
func RunWith(registrations ...Registration) {
	state, err := NewState(registrations...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s governance disabled, every evaluation is refused: %v\n", Layer, err)
	}
	agioswire.RunRules(Layer, Rules, state.Handle)
}
