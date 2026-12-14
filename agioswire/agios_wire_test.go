package agioswire

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

const testToken = "pilot-token-0123456789abcdefghijkl"

// Vectors computed with Python's hmac module from the protocol definition,
// the same layout agios_wire.rs signs.
func TestMACVectorsMatchTheProtocol(t *testing.T) {
	nonce := "00112233445566778899aabbccddeeff"
	clientNonce := "ffeeddccbbaa99887766554433221100"
	body := []byte(`{"op":"describe","request":null,"client_nonce":"ffeeddccbbaa99887766554433221100"}`)
	if got := requestMAC([]byte(testToken), "icae", nonce, body); got != "f6b3724ae9954eaaee704fb87daebeefb3037491a45b79507564e93e5151be8b" {
		t.Fatalf("request MAC %s", got)
	}
	reply := []byte(`{"ok":true,"result":null}`)
	if got := responseMAC([]byte(testToken), "icae", nonce, clientNonce, reply); got != "645e5a0338b89f644f7b0ecf2fda5b800f7775449fb82d051ff0794611051ded" {
		t.Fatalf("response MAC %s", got)
	}
}

func TestStrictJSONMatchesTheRustParser(t *testing.T) {
	good := []string{
		`null`, ` {"a":[1,-2.5e3,true,false,null,"xé😀\n"]} `, `[]`, `{}`, `0`, `-0.0`,
		strings.Repeat("[", MaxJSONDepth) + strings.Repeat("]", MaxJSONDepth),
	}
	for _, doc := range good {
		if _, err := parseStrict([]byte(doc)); err != nil {
			t.Errorf("rejected %q: %v", doc, err)
		}
	}
	bad := []string{
		`{"a":1,"a":2}`, `{} x`, `[1,]`, `{"a":1,}`, `"\ud800"`, `"\udc00"`, `"\ud800A"`,
		"\"tab\there\"", `01`, `1.`, `-`, `.5`, `1e`, `tru`, `nul`, `{a:1}`, `"\x"`, `[1 2]`, ``,
		strings.Repeat("[", MaxJSONDepth+1) + strings.Repeat("]", MaxJSONDepth+1), "\"\xff\"",
	}
	for _, doc := range bad {
		if _, err := parseStrict([]byte(doc)); err == nil {
			t.Errorf("accepted %q", doc)
		}
	}
	n, err := parseStrict([]byte(`{"k":"v\"q","n":1.50}`))
	if err != nil || n.field("k").text != `v"q` || n.field("n").text != "1.50" {
		t.Fatalf("parsed %+v, %v", n, err)
	}
}

type Base struct {
	Kind string `json:"kind"`
}

type sample struct {
	Base
	Name     string            `json:"name"`
	Count    int               `json:"count"`
	Note     *string           `json:"note"`
	Tags     []string          `json:"tags,omitempty"`
	Labels   map[string]string `json:"labels"`
	At       time.Time         `json:"at"`
	Data     []byte            `json:"data"`
	internal int
}

func TestDecodeIsStrict(t *testing.T) {
	ok := `{"kind":"k","name":"n","count":2,"note":null,"labels":{"a":"b"},"at":"2026-11-28T12:00:00Z","data":"AQI="}`
	var s sample
	if err := Decode("put", json.RawMessage(ok), &s); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if s.Kind != "k" || s.Count != 2 || s.Note != nil || s.Labels["a"] != "b" || !bytes.Equal(s.Data, []byte{1, 2}) || s.At.Year() != 2026 {
		t.Fatalf("decoded %+v", s)
	}
	cases := map[string]string{
		`unknown field ` + "`extra`":  strings.Replace(ok, `"count":2`, `"count":2,"extra":1`, 1),
		`missing field ` + "`labels`": strings.Replace(ok, `,"labels":{"a":"b"}`, ``, 1),
		`unknown field ` + "`Name`":   strings.Replace(ok, `"name"`, `"Name"`, 1),
		`found null`:                  strings.Replace(ok, `"count":2`, `"count":null`, 1),
		`expected number`:             strings.Replace(ok, `"count":2`, `"count":"2"`, 1),
		`duplicate key`:               strings.Replace(ok, `"count":2`, `"count":2,"count":3`, 1),
		`bad ` + "`put`" + ` request`: strings.Replace(ok, `"count":2`, `"count":2.5`, 1),
	}
	for want, doc := range cases {
		var s sample
		err := Decode("put", json.RawMessage(doc), &s)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
	if err := NoRequest("list", json.RawMessage(`null`)); err != nil {
		t.Fatal(err)
	}
	if err := NoRequest("list", json.RawMessage(`{}`)); err == nil {
		t.Fatal("NoRequest accepted an object")
	}
}

func TestFramesRoundTripAndRejectOversize(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(&buf)
	if err != nil || string(got) != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
	if got, err := ReadFrame(&buf); got != nil || err != nil {
		t.Fatalf("closed stream gave %q, %v", got, err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0})); err == nil {
		t.Fatal("truncated header accepted")
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff})); err == nil {
		t.Fatal("oversized frame accepted")
	}
	if err := WriteFrame(&buf, make([]byte, MaxFrameBytes+1)); err == nil {
		t.Fatal("oversized write accepted")
	}
}

type echoRequest struct {
	Text string `json:"text"`
}

func TestNetworkRoundTripAuthenticationAndPoisoning(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	handler := func(op string, request json.RawMessage) (any, error) {
		switch op {
		case "echo":
			var r echoRequest
			if err := Decode(op, request, &r); err != nil {
				return nil, err
			}
			return map[string]string{"text": r.Text + "<ok>"}, nil
		case "fail":
			return nil, errors.New("denied by policy")
		case "boom":
			panic("handler bug")
		}
		return nil, errors.New("unknown op `" + op + "`")
	}
	go func() { _ = ServeOn(ln, "testlayer", []byte(testToken), "inst-1", handler) }()
	addr := ln.Addr().String()

	reply, err := Call(addr, "testlayer", []byte(testToken), "echo", json.RawMessage(`{"text":"hi"}`))
	if err != nil || string(reply.Result) != `{"text":"hi<ok>"}` || reply.Instance != "inst-1" {
		t.Fatalf("echo: %+v, %v", reply, err)
	}
	if _, err := Call(addr, "testlayer", []byte(testToken), "echo", json.RawMessage(`{"text":"hi","x":1}`)); err == nil ||
		!strings.Contains(err.Error(), "unknown field `x`") {
		t.Fatalf("strict decode over the wire: %v", err)
	}
	if _, err := Call(addr, "testlayer", []byte(testToken), "fail", json.RawMessage(`null`)); err == nil || err.Error() != "denied by policy" {
		t.Fatalf("fail: %v", err)
	}
	if _, err := Call(addr, "testlayer", []byte("wrong-token-wrong-token-wrong-token!"), "echo", json.RawMessage(`{"text":"hi"}`)); err == nil ||
		!strings.Contains(err.Error(), "unauthenticated") {
		t.Fatalf("forged: %v", err)
	}
	if _, err := Call(addr, "otherlayer", []byte(testToken), "echo", json.RawMessage(`{"text":"hi"}`)); err == nil ||
		!strings.Contains(err.Error(), "endpoint is not layer otherlayer") {
		t.Fatalf("impersonation: %v", err)
	}
	if _, err := Call("192.0.2.1:9", "testlayer", []byte(testToken), "echo", json.RawMessage(`null`)); err == nil ||
		!strings.Contains(err.Error(), "not a loopback address") {
		t.Fatalf("non-loopback: %v", err)
	}
	if _, err := Call(addr, "testlayer", []byte(testToken), "boom", json.RawMessage(`null`)); err == nil || err.Error() != stateUnavailable {
		t.Fatalf("boom: %v", err)
	}
	if _, err := Call(addr, "testlayer", []byte(testToken), "echo", json.RawMessage(`{"text":"hi"}`)); err == nil || err.Error() != stateUnavailable {
		t.Fatalf("after a panic every request must be refused: %v", err)
	}
}

func TestDescribeAndSchemas(t *testing.T) {
	types := Schemas(sample{})
	joined := strings.Join(types, "\n")
	for _, want := range []string{
		"struct agioswire.sample { kind: string, name: string, count: int, note: *string, tags?: []string, labels: map[string]string, at: time.Time, data: []uint8 }",
		"type time.Time = string (RFC 3339)",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("schemas missing %q in\n%s", want, joined)
		}
	}
	out, err := marshal(Describe("testlayer", []Op{{Op: "describe", Request: "null", Response: "description"}}, types))
	if err != nil || !strings.HasPrefix(string(out), `{"layer":"testlayer","protocol":1,"ops":[{"op":"describe","request":"null","response":"description"}],"types":[`) {
		t.Fatalf("describe: %s, %v", out, err)
	}
}

func TestAListenerThatCannotStartIsRetriedNotFatal(t *testing.T) {
	attempts, reported := 0, 0
	value := retryForever(func() (int, error) {
		attempts++
		if attempts < 3 {
			return 0, errors.New("no port")
		}
		return attempts, nil
	}, time.Millisecond, func(error) { reported++ })
	if value != 3 || reported != 2 {
		t.Fatalf("value %d after %d reported failures", value, reported)
	}
}

func rulesServer(t *testing.T, rules Rules) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	handler := func(op string, request json.RawMessage) (any, error) {
		switch op {
		case "describe":
			return Describe("testlayer", []Op{{Op: "describe", Request: "null", Response: "description"}}, nil), nil
		case "judge":
			return map[string]json.RawMessage{"status": request}, nil
		case "spend":
			if string(request) == "null" {
				return nil, nil
			}
			return nil, errors.New("already spent")
		case "peek", "weigh":
			return request, nil
		}
		return nil, errors.New("unknown op `" + op + "`")
	}
	go func() { _ = ServeOnRules(ln, "testlayer", []byte(testToken), "epoch-1", rules, handler) }()
	return ln.Addr().String()
}

var judgeRules = Rules{Verdicts: []VerdictRule{
	{"judge", "status", `"Approved"`},
	{"spend", "", AnyReply},
	// Two values approve the decision, and nothing may block it.
	{"weigh", "decision", `"Allow"`},
	{"weigh", "decision", `"AllowWithWarnings"`},
	{"weigh", "blocked", `false`},
}}

func TestTheEpochIs128BitsFromTheOperatingSystem(t *testing.T) {
	a, errA := FreshEpoch()
	b, errB := FreshEpoch()
	if errA != nil || errB != nil || a == b {
		t.Fatalf("epochs %q %q: %v %v", a, b, errA, errB)
	}
	for _, epoch := range []string{a, b, InstanceEpoch()} {
		if len(epoch) != 32 || strings.Trim(epoch, "0123456789abcdef") != "" {
			t.Fatalf("epoch %q is not 128 bits of lowercase hex", epoch)
		}
	}
	// One epoch for the life of the process.
	if InstanceEpoch() != InstanceEpoch() {
		t.Fatal("the instance epoch changed")
	}
}

func TestARequestMadeForAnotherEpochIsRefused(t *testing.T) {
	token := []byte(testToken)
	addr := rulesServer(t, Rules{EpochBound: true})
	// A layer with used-once state needs the epoch on every op but describe.
	described, err := Call(addr, "testlayer", token, "describe", json.RawMessage(`null`))
	if err != nil || described.Instance != "epoch-1" || !strings.HasSuffix(string(described.Result), `,"epoch_bound":true}`) {
		t.Fatalf("describe: %+v, %v", described, err)
	}
	if _, err := Call(addr, "testlayer", token, "peek", json.RawMessage(`null`)); err == nil || !strings.HasPrefix(err.Error(), "epoch required") {
		t.Fatalf("unnamed: %v", err)
	}
	if pinned, err := CallIn(addr, "testlayer", token, "peek", json.RawMessage(`"x"`), "epoch-1"); err != nil || string(pinned.Result) != `"x"` {
		t.Fatalf("pinned: %+v, %v", pinned, err)
	}
	// A request made for an earlier instance is not sent to this one.
	var restarted *RestartedError
	if _, err := CallIn(addr, "testlayer", token, "peek", json.RawMessage(`null`), "epoch-0"); !errors.As(err, &restarted) || restarted.Instance != "epoch-1" {
		t.Fatalf("stale call: %v", err)
	}
	if approval, err := Decide(addr, "testlayer", token, "peek", json.RawMessage(`null`), "epoch-0"); !errors.As(err, &restarted) || approval.Approved() {
		t.Fatalf("stale decide: %+v, %v", approval, err)
	}
	// A client that sends it anyway is refused by the layer, and so is one
	// that names an earlier epoch to a layer that does not require one.
	stale := "epoch-0"
	open := rulesServer(t, judgeRules)
	for _, server := range []string{addr, open} {
		if _, _, err := exchange(server, "testlayer", token, "peek", json.RawMessage(`null`), &stale, false); err == nil ||
			!strings.HasPrefix(err.Error(), "wrong epoch") {
			t.Fatalf("forced stale epoch at %s: %v", server, err)
		}
	}
	if _, err := Call(open, "testlayer", token, "peek", json.RawMessage(`null`)); err != nil {
		t.Fatalf("a layer without used-once state needs no epoch: %v", err)
	}
}

func TestOnlyAnExplicitApprovalIsASuccessfulDecision(t *testing.T) {
	token := []byte(testToken)
	addr := rulesServer(t, judgeRules)
	approved, err := Call(addr, "testlayer", token, "judge", json.RawMessage(`"Approved"`))
	if err != nil || approved.Verdict != Approved {
		t.Fatalf("approved: %+v, %v", approved, err)
	}
	// A denial is an error for the caller and carries the layer's result.
	var denied *DeniedError
	if _, err := Call(addr, "testlayer", token, "judge", json.RawMessage(`"Denied"`)); !errors.As(err, &denied) ||
		err.Error() != `denied: {"status":"Denied"}` {
		t.Fatalf("denied: %v", err)
	}
	for _, other := range []string{`"Escalated"`, `{"Denied":["NoAuthority"]}`, `null`, `true`, `"approved"`} {
		if _, err := Call(addr, "testlayer", token, "judge", json.RawMessage(other)); !errors.As(err, &denied) {
			t.Fatalf("%s: %v", other, err)
		}
	}
	// An op with several conditions: one of the values approves each path,
	// and every path must be approved.
	for result, approves := range map[string]bool{
		`{"decision":"Allow","blocked":false}`:             true,
		`{"decision":"AllowWithWarnings","blocked":false}`: true,
		`{"decision":"Allow","blocked":true}`:              false,
		`{"decision":"AllowWithReview","blocked":false}`:   false,
		`{"decision":"Allow"}`:                             false,
	} {
		if _, err := Call(addr, "testlayer", token, "weigh", json.RawMessage(result)); (err == nil) != approves {
			t.Fatalf("weigh %s: %v", result, err)
		}
	}
	// A lookup has no verdict: Call returns it, Decide refuses it.
	if lookup, err := Call(addr, "testlayer", token, "peek", json.RawMessage(`"Denied"`)); err != nil || lookup.Verdict != NoVerdict {
		t.Fatalf("lookup: %+v, %v", lookup, err)
	}
	if approval, err := Decide(addr, "testlayer", token, "peek", json.RawMessage(`null`), "epoch-1"); err == nil ||
		!strings.Contains(err.Error(), "no verdict") || approval.Approved() {
		t.Fatalf("decide on a lookup: %+v, %v", approval, err)
	}
	// Decide hands out an approval only for the verdict "approved".
	approval, err := Decide(addr, "testlayer", token, "judge", json.RawMessage(`"Approved"`), "epoch-1")
	if err != nil || !approval.Approved() || approval.Layer() != "testlayer" || approval.Op() != "judge" ||
		approval.Instance() != "epoch-1" || string(approval.Result()) != `{"status":"Approved"}` {
		t.Fatalf("decide: %+v, %v", approval, err)
	}
	if approval, err := Decide(addr, "testlayer", token, "judge", json.RawMessage(`"Denied"`), "epoch-1"); !errors.As(err, &denied) ||
		approval.Approved() || string(denied.Result) != `{"status":"Denied"}` {
		t.Fatalf("decide denied: %+v, %v", approval, err)
	}
	if (Approval{}).Approved() {
		t.Fatal("the zero approval approves")
	}
	// An op that refuses by error approves with any reply.
	if approval, err := Decide(addr, "testlayer", token, "spend", json.RawMessage(`null`), "epoch-1"); err != nil || !approval.Approved() {
		t.Fatalf("spend: %+v, %v", approval, err)
	}
	if approval, err := Decide(addr, "testlayer", token, "spend", json.RawMessage(`true`), "epoch-1"); err == nil ||
		err.Error() != "already spent" || approval.Approved() {
		t.Fatalf("spent: %+v, %v", approval, err)
	}
	// A wrong token and a closed endpoint are errors, never approvals.
	if approval, err := Decide(addr, "testlayer", []byte("wrong-token-wrong-token-wrong-token!"), "judge", json.RawMessage(`"Approved"`), "epoch-1"); err == nil ||
		!strings.Contains(err.Error(), "unauthenticated") || approval.Approved() {
		t.Fatalf("forged: %+v, %v", approval, err)
	}
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := closed.Addr().String()
	closed.Close()
	if approval, err := Decide(gone, "testlayer", token, "judge", json.RawMessage(`"Approved"`), "epoch-1"); err == nil || approval.Approved() {
		t.Fatalf("closed endpoint: %+v, %v", approval, err)
	}
	// describe lists the decision ops and what approves.
	described, err := Call(addr, "testlayer", token, "describe", json.RawMessage(`null`))
	want := `,"verdicts":{"judge":[{"path":"status","approve":["Approved"]}],"spend":[{"path":"","any_reply":true}],` +
		`"weigh":[{"path":"decision","approve":["Allow","AllowWithWarnings"]},{"path":"blocked","approve":[false]}]}}`
	if err != nil || !strings.HasSuffix(string(described.Result), want) {
		t.Fatalf("describe: %s, %v", described.Result, err)
	}
}

func TestVerdictRulesReadEveryResultShape(t *testing.T) {
	for _, c := range []struct {
		result, path, approve string
		want                  Verdict
	}{
		{`"Approved"`, "", `"Approved"`, Approved},
		{`{"Approved":{"until":5}}`, "", `"Approved"`, Approved},
		{`{"Denied":["x"]}`, "", `"Approved"`, Denied},
		{`"approved"`, "", `"Approved"`, Denied},
		{`{"decision":{"status":"Allow"}}`, "decision.status", `"Allow"`, Approved},
		{`{"decision":{"status":"Deny"}}`, "decision.status", `"Allow"`, Denied},
		{`{"decision":null}`, "decision.status", `"Allow"`, Denied},
		{`{"allowed":true}`, "allowed", `true`, Approved},
		{`{"allowed":false}`, "allowed", `true`, Denied},
		{`{"allowed":"true"}`, "allowed", `true`, Denied},
		{`{"other":true}`, "allowed", `true`, Denied},
		{`[]`, "", `[]`, Approved},
		{`["violation"]`, "", `[]`, Denied},
		{`null`, "", `null`, Approved},
		{`"Denied"`, "", AnyReply, Approved},
		{`not json`, "", `true`, Denied},
		// A position in an array.
		{`["Approved",{"n":1}]`, "0", `"Approved"`, Approved},
		{`[{"decision":"Denied"},7]`, "0.decision", `"Approved"`, Denied},
		{`["Approved"]`, "1", `"Approved"`, Denied},
		{`{"0":"Approved"}`, "0", `"Approved"`, Approved},
	} {
		if got := VerdictAt(json.RawMessage(c.result), c.path, c.approve); got != c.want {
			t.Errorf("VerdictAt(%s, %q, %s) = %q, want %q", c.result, c.path, c.approve, got, c.want)
		}
	}
}
