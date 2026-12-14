package decision

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"

	"gsas/agioswire"
)

func TestTheProtocolAppliesThisLayersRules(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	token := []byte("pilot-token-0123456789abcdefghijkl")
	handler := func(op string, request json.RawMessage) (any, error) {
		if op == "describe" {
			return agioswire.Describe(Layer, nil, nil), nil
		}
		return nil, errors.New("unknown op `" + op + "`")
	}
	go func() { _ = agioswire.ServeOnRules(ln, Layer, token, "epoch-a", Rules, handler) }()
	addr := ln.Addr().String()

	described, err := agioswire.Call(addr, Layer, token, "describe", json.RawMessage(`null`))
	if err != nil {
		t.Fatal(err)
	}
	// describe lists every decision op.
	for _, rule := range Rules.Verdicts {
		if !strings.Contains(string(described.Result), `"`+rule.Op+`":[{"path":`) {
			t.Errorf("describe omits %s: %s", rule.Op, described.Result)
		}
	}
	// The layer keeps state between calls: a request must name the epoch
	// it was made for, and one made for an earlier instance is refused.
	if !strings.HasSuffix(string(described.Result), `"epoch_bound":true}`) {
		t.Errorf("describe does not say the layer is epoch-bound: %s", described.Result)
	}
	if _, err := agioswire.Call(addr, Layer, token, "no_such_op", json.RawMessage(`null`)); err == nil ||
		!strings.HasPrefix(err.Error(), "epoch required") {
		t.Errorf("a request that names no epoch: %v", err)
	}
	var restarted *agioswire.RestartedError
	if _, err := agioswire.CallIn(addr, Layer, token, "no_such_op", json.RawMessage(`null`), "epoch-0"); !errors.As(err, &restarted) {
		t.Errorf("a request made for an earlier instance: %v", err)
	}
	if _, err := agioswire.CallIn(addr, Layer, token, "no_such_op", json.RawMessage(`null`), "epoch-a"); err == nil ||
		!strings.Contains(err.Error(), "unknown op") {
		t.Errorf("a request made for this instance: %v", err)
	}
}
