// Package agioswire is the Go twin of agios_wire.rs: the AGIOS decision
// interface wire format, framing, authentication and transport.
//
// Vendored verbatim into every Go AGIOS layer as agioswire/agios_wire.go,
// with agios_wire_test.go beside it. Standard library only. Do not edit a
// vendored copy; change the canonical file and re-vendor it.
//
// Protocol (one request per connection, loopback TCP only):
//
//	1. server -> client  hello    {"agios":1,"layer":L,"nonce":N,"instance":I}
//	2. client -> server  request  MAC "\n" {"op":O,"request":R,"client_nonce":C}
//	3. server -> client  response MAC "\n" {"ok":true,"result":X} | {"ok":false,"error":E}
//
// Frames are a 4-byte big-endian length followed by the payload.
// `instance` is the layer's epoch: 128 random bits drawn from the operating
// system each time the layer starts. A request may add "epoch":I to name the
// instance it was made for; a layer refuses a request made for another one,
// and a layer that keeps used-once state requires the epoch. The reply of a
// decision op adds "verdict":"approved" or "verdict":"denied".
// Request MAC  = HMAC-SHA256(token, "AGIOS-REQ\n"  L "\n" N "\n" body)
// Response MAC = HMAC-SHA256(token, "AGIOS-RESP\n" L "\n" N "\n" C "\n" body)
// The shared token never crosses the wire, the response is bound to the
// request, and a captured request cannot be replayed on a new connection.
//
// Requests decode as strictly as on the Rust side: strict RFC 8259 JSON (no
// duplicate keys, no unpaired surrogates, no trailing data, nesting at most
// 64 deep), exact field names, no unknown fields, no null for a field that
// cannot hold it, and every field present unless its json tag says
// omitempty. Values travel in encoding/json's form for the layer's types.
package agioswire

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	ProtocolVersion = 1
	TokenEnv        = "AGIOS_GATE_TOKEN"
	MinTokenBytes   = 32
	MaxFrameBytes   = 1 << 20
	MaxJSONDepth    = 64
	MaxConnections  = 64
	IOTimeout       = 10 * time.Second
	EndpointPrefix  = "AGIOS-ENDPOINT "
)

const stateUnavailable = "layer state unavailable after an internal failure"

// ------------------------------------------------------------ strict JSON

// node is one parsed JSON value. Objects keep their keys in order.
type node struct {
	kind       byte   // 'o' object, 'a' array, 's' string, 'n' number, 'b' boolean, 'z' null
	text       string // string value, number text, or "true"/"false"
	start, end int    // the value's bytes in the parsed document
	keys       []string
	fields     map[string]*node
	items      []*node
}

func (n *node) field(key string) *node {
	if n == nil || n.kind != 'o' {
		return nil
	}
	return n.fields[key]
}

func kindName(kind byte) string {
	switch kind {
	case 'o':
		return "object"
	case 'a':
		return "array"
	case 's':
		return "string"
	case 'n':
		return "number"
	case 'b':
		return "boolean"
	}
	return "null"
}

type parser struct {
	b     []byte
	i     int
	depth int
}

// parseStrict parses one strict RFC 8259 JSON document. Invalid UTF-8,
// duplicate keys, unpaired surrogates, unescaped control characters,
// trailing data and nesting deeper than MaxJSONDepth are rejected.
func parseStrict(data []byte) (*node, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8")
	}
	p := &parser{b: data}
	p.ws()
	n, err := p.value()
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.b) {
		return nil, fmt.Errorf("trailing data at byte %d", p.i)
	}
	return n, nil
}

func (p *parser) ws() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) at(c byte) bool {
	return p.i < len(p.b) && p.b[p.i] == c
}

func (p *parser) value() (*node, error) {
	if p.i >= len(p.b) {
		return nil, errors.New("unexpected end of input")
	}
	start := p.i
	var n *node
	var err error
	switch c := p.b[p.i]; {
	case c == '{':
		n, err = p.object()
	case c == '[':
		n, err = p.array()
	case c == '"':
		var s string
		s, err = p.str()
		n = &node{kind: 's', text: s}
	case c == 't':
		n, err = p.literal("true", 'b')
	case c == 'f':
		n, err = p.literal("false", 'b')
	case c == 'n':
		n, err = p.literal("null", 'z')
	case c == '-' || (c >= '0' && c <= '9'):
		err = p.number()
		n = &node{kind: 'n', text: string(p.b[start:p.i])}
	default:
		return nil, fmt.Errorf("unexpected byte at %d", p.i)
	}
	if err != nil {
		return nil, err
	}
	n.start, n.end = start, p.i
	return n, nil
}

func (p *parser) literal(word string, kind byte) (*node, error) {
	if !bytes.HasPrefix(p.b[p.i:], []byte(word)) {
		return nil, fmt.Errorf("invalid literal at byte %d", p.i)
	}
	p.i += len(word)
	return &node{kind: kind, text: word}, nil
}

func (p *parser) enter() error {
	p.depth++
	if p.depth > MaxJSONDepth {
		return fmt.Errorf("nesting deeper than %d", MaxJSONDepth)
	}
	return nil
}

func (p *parser) array() (*node, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	p.i++ // '['
	n := &node{kind: 'a'}
	p.ws()
	if p.at(']') {
		p.i++
		p.depth--
		return n, nil
	}
	for {
		p.ws()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		n.items = append(n.items, v)
		p.ws()
		switch {
		case p.at(','):
			p.i++
		case p.at(']'):
			p.i++
			p.depth--
			return n, nil
		default:
			return nil, fmt.Errorf("expected ',' or ']' at byte %d", p.i)
		}
	}
}

func (p *parser) object() (*node, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	p.i++ // '{'
	n := &node{kind: 'o', fields: map[string]*node{}}
	p.ws()
	if p.at('}') {
		p.i++
		p.depth--
		return n, nil
	}
	for {
		p.ws()
		if !p.at('"') {
			return nil, fmt.Errorf("expected a string key at byte %d", p.i)
		}
		key, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, dup := n.fields[key]; dup {
			return nil, fmt.Errorf("duplicate key `%s`", key)
		}
		p.ws()
		if !p.at(':') {
			return nil, fmt.Errorf("expected ':' at byte %d", p.i)
		}
		p.i++
		p.ws()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		n.keys = append(n.keys, key)
		n.fields[key] = v
		p.ws()
		switch {
		case p.at(','):
			p.i++
		case p.at('}'):
			p.i++
			p.depth--
			return n, nil
		default:
			return nil, fmt.Errorf("expected ',' or '}' at byte %d", p.i)
		}
	}
}

func (p *parser) hex4() (uint32, error) {
	if p.i+4 > len(p.b) {
		return 0, errors.New(`truncated \u escape`)
	}
	v, err := strconv.ParseUint(string(p.b[p.i:p.i+4]), 16, 32)
	if err != nil {
		return 0, errors.New(`invalid \u escape`)
	}
	p.i += 4
	return uint32(v), nil
}

func (p *parser) str() (string, error) {
	p.i++ // opening quote
	var out strings.Builder
	for {
		start := p.i
		for p.i < len(p.b) {
			c := p.b[p.i]
			if c == '"' || c == '\\' || c < 0x20 {
				break
			}
			p.i++
		}
		out.Write(p.b[start:p.i])
		if p.i >= len(p.b) {
			return "", errors.New("unterminated string")
		}
		switch c := p.b[p.i]; {
		case c == '"':
			p.i++
			return out.String(), nil
		case c == '\\':
			p.i++
			if p.i >= len(p.b) {
				return "", errors.New("unterminated escape")
			}
			esc := p.b[p.i]
			p.i++
			switch esc {
			case '"', '\\', '/':
				out.WriteByte(esc)
			case 'b':
				out.WriteByte('\b')
			case 'f':
				out.WriteByte('\f')
			case 'n':
				out.WriteByte('\n')
			case 'r':
				out.WriteByte('\r')
			case 't':
				out.WriteByte('\t')
			case 'u':
				hi, err := p.hex4()
				if err != nil {
					return "", err
				}
				code := hi
				if hi >= 0xD800 && hi < 0xDC00 {
					if !bytes.HasPrefix(p.b[p.i:], []byte(`\u`)) {
						return "", errors.New("unpaired surrogate")
					}
					p.i += 2
					lo, err := p.hex4()
					if err != nil {
						return "", err
					}
					if lo < 0xDC00 || lo >= 0xE000 {
						return "", errors.New("unpaired surrogate")
					}
					code = 0x10000 + (hi-0xD800)<<10 + (lo - 0xDC00)
				} else if hi >= 0xDC00 && hi < 0xE000 {
					return "", errors.New("unpaired surrogate")
				}
				out.WriteRune(rune(code))
			default:
				return "", fmt.Errorf("invalid escape at byte %d", p.i-1)
			}
		default:
			return "", fmt.Errorf("unescaped control character at byte %d", p.i)
		}
	}
}

func (p *parser) digits() int {
	start := p.i
	for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
		p.i++
	}
	return p.i - start
}

func (p *parser) number() error {
	start := p.i
	if p.at('-') {
		p.i++
	}
	if p.at('0') {
		p.i++
	} else if p.digits() == 0 {
		return fmt.Errorf("invalid number at byte %d", start)
	}
	if p.at('.') {
		p.i++
		if p.digits() == 0 {
			return fmt.Errorf("invalid number at byte %d", start)
		}
	}
	if p.at('e') || p.at('E') {
		p.i++
		if p.at('+') || p.at('-') {
			p.i++
		}
		if p.digits() == 0 {
			return fmt.Errorf("invalid number at byte %d", start)
		}
	}
	return nil
}

// ------------------------------------------------------ typed decoding

type wireField struct {
	name     string
	typ      reflect.Type
	optional bool // omitempty / omitzero: the field may be left out
	quoted   bool // the ",string" option: the value travels as a JSON string
	tagged   bool
	depth    int
}

var (
	fieldCache      sync.Map // reflect.Type -> []wireField
	jsonUnmarshaler = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()
	textUnmarshaler = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
	timeType        = reflect.TypeOf(time.Time{})
)

func hasOption(opts, want string) bool {
	for _, o := range strings.Split(opts, ",") {
		if o == want {
			return true
		}
	}
	return false
}

// structFields lists a struct's JSON fields the way encoding/json selects
// them: exported fields under their json tag names, "-" skipped, untagged
// embedded structs flattened. The shallowest field wins a name; a tie at the
// same depth goes to the only tagged field, or drops the name.
func structFields(t reflect.Type) []wireField {
	if cached, ok := fieldCache.Load(t); ok {
		return cached.([]wireField)
	}
	var candidates []wireField
	collectFields(t, 0, map[reflect.Type]bool{}, &candidates)
	byName := map[string][]wireField{}
	var order []string
	for _, f := range candidates {
		if _, seen := byName[f.name]; !seen {
			order = append(order, f.name)
		}
		byName[f.name] = append(byName[f.name], f)
	}
	var fields []wireField
	for _, name := range order {
		if f, ok := dominantField(byName[name]); ok {
			fields = append(fields, f)
		}
	}
	fieldCache.Store(t, fields)
	return fields
}

func dominantField(fs []wireField) (wireField, bool) {
	least := fs[0].depth
	for _, f := range fs {
		if f.depth < least {
			least = f.depth
		}
	}
	var top, tagged []wireField
	for _, f := range fs {
		if f.depth == least {
			top = append(top, f)
			if f.tagged {
				tagged = append(tagged, f)
			}
		}
	}
	if len(top) == 1 {
		return top[0], true
	}
	if len(tagged) == 1 {
		return tagged[0], true
	}
	return wireField{}, false
}

func collectFields(t reflect.Type, depth int, visiting map[reflect.Type]bool, out *[]wireField) {
	if visiting[t] {
		return
	}
	visiting[t] = true
	defer delete(visiting, t)
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts := tag, ""
		if j := strings.IndexByte(tag, ','); j >= 0 {
			name, opts = tag[:j], tag[j+1:]
		}
		if f.Anonymous {
			et := f.Type
			if et.Kind() == reflect.Ptr {
				et = et.Elem()
			}
			if !f.IsExported() && et.Kind() != reflect.Struct {
				continue
			}
			if name == "" && et.Kind() == reflect.Struct {
				collectFields(et, depth+1, visiting, out)
				continue
			}
		} else if !f.IsExported() {
			continue
		}
		tagged := name != ""
		if name == "" {
			name = f.Name
		}
		*out = append(*out, wireField{
			name:     name,
			typ:      f.Type,
			optional: hasOption(opts, "omitempty") || hasOption(opts, "omitzero"),
			quoted:   hasOption(opts, "string"),
			tagged:   tagged,
			depth:    depth,
		})
	}
}

// parsesItself reports a type with its own JSON or text decoding
// (time.Time, json.RawMessage, custom types): its contents are its business.
func parsesItself(t reflect.Type) bool {
	pt := reflect.PointerTo(t)
	return t.Implements(jsonUnmarshaler) || pt.Implements(jsonUnmarshaler) ||
		t.Implements(textUnmarshaler) || pt.Implements(textUnmarshaler)
}

func mismatch(at, expected string, n *node) error {
	return fmt.Errorf("%s: expected %s, found %s", at, expected, kindName(n.kind))
}

func checkShape(n *node, t reflect.Type, at string) error {
	if t.Kind() == reflect.Interface || parsesItself(t) {
		return nil
	}
	if n.kind == 'z' {
		switch t.Kind() {
		case reflect.Ptr, reflect.Slice, reflect.Map:
			return nil
		}
		return fmt.Errorf("%s: expected %s, found null", at, t)
	}
	switch t.Kind() {
	case reflect.Ptr:
		return checkShape(n, t.Elem(), at)
	case reflect.Struct:
		if n.kind != 'o' {
			return mismatch(at, "object", n)
		}
		fields := structFields(t)
		known := make(map[string]wireField, len(fields))
		for _, f := range fields {
			known[f.name] = f
		}
		for _, k := range n.keys {
			f, ok := known[k]
			if !ok {
				return fmt.Errorf("%s: unknown field `%s`", at, k)
			}
			if f.quoted && n.fields[k].kind == 's' {
				continue
			}
			if err := checkShape(n.fields[k], f.typ, at+"."+k); err != nil {
				return err
			}
		}
		for _, f := range fields {
			if _, ok := n.fields[f.name]; !ok && !f.optional {
				return fmt.Errorf("%s: missing field `%s`", at, f.name)
			}
		}
		return nil
	case reflect.Slice, reflect.Array:
		if t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 && !parsesItself(t.Elem()) {
			if n.kind != 's' {
				return mismatch(at, "base64 string", n)
			}
			return nil
		}
		if n.kind != 'a' {
			return mismatch(at, "array", n)
		}
		if t.Kind() == reflect.Array && len(n.items) != t.Len() {
			return fmt.Errorf("%s: expected %d elements, found %d", at, t.Len(), len(n.items))
		}
		for i, item := range n.items {
			if err := checkShape(item, t.Elem(), fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		if n.kind != 'o' {
			return mismatch(at, "object", n)
		}
		for _, k := range n.keys {
			if err := checkShape(n.fields[k], t.Elem(), at+"."+k); err != nil {
				return err
			}
		}
		return nil
	case reflect.String:
		if n.kind != 's' {
			return mismatch(at, "string", n)
		}
	case reflect.Bool:
		if n.kind != 'b' {
			return mismatch(at, "boolean", n)
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64:
		if n.kind != 'n' {
			return mismatch(at, "number", n)
		}
	}
	return nil
}

func typeLabel(t reflect.Type) string {
	if t.Name() != "" {
		return t.Name()
	}
	return t.String()
}

// Decode strictly decodes an op's request into v, which must be a non-nil
// pointer. The error names the op, the type and the offending field.
func Decode(op string, request json.RawMessage, v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Ptr || rv.IsNil() {
		return fmt.Errorf("bad `%s` request: decode target is not a pointer", op)
	}
	t := rv.Type().Elem()
	n, err := parseStrict(request)
	if err == nil {
		err = checkShape(n, t, typeLabel(t))
	}
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(request))
		dec.DisallowUnknownFields()
		err = dec.Decode(v)
	}
	if err != nil {
		return fmt.Errorf("bad `%s` request: %v", op, err)
	}
	return nil
}

// NoRequest checks that an op which takes no request was sent null.
func NoRequest(op string, request json.RawMessage) error {
	n, err := parseStrict(request)
	if err == nil && n.kind != 'z' {
		err = fmt.Errorf("expected null, found %s", kindName(n.kind))
	}
	if err != nil {
		return fmt.Errorf("bad `%s` request: %v", op, err)
	}
	return nil
}

// ------------------------------------------------------------- describe

// Op is one entry of the describe reply's op table.
type Op struct {
	Op       string `json:"op"`
	Request  string `json:"request"`
	Response string `json:"response"`
}

type description struct {
	Layer    string   `json:"layer"`
	Protocol int      `json:"protocol"`
	Ops      []Op     `json:"ops"`
	Types    []string `json:"types"`
}

// Describe builds the standard describe reply: the layer, its ops and the
// shapes of its wire types.
func Describe(layer string, ops []Op, types []string) any {
	return description{Layer: layer, Protocol: ProtocolVersion, Ops: ops, Types: types}
}

func underlying(t reflect.Type) string {
	switch t.Kind() {
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return "string (base64)"
		}
		return "[]" + t.Elem().String()
	case reflect.Array:
		return fmt.Sprintf("[%d]%s", t.Len(), t.Elem())
	case reflect.Map:
		return "map[" + t.Key().String() + "]" + t.Elem().String()
	}
	return t.Kind().String()
}

// Schemas lists the shapes of the given values' types and of every named
// type they reach, for the describe op. Optional fields are marked "?".
func Schemas(values ...any) []string {
	var out []string
	seen := map[reflect.Type]bool{}
	var visit func(t reflect.Type)
	visit = func(t reflect.Type) {
		if t == nil || seen[t] {
			return
		}
		seen[t] = true
		named := t.Name() != "" && t.PkgPath() != ""
		switch {
		case t == timeType:
			out = append(out, "type time.Time = string (RFC 3339)")
		case named && parsesItself(t):
			out = append(out, fmt.Sprintf("type %s = JSON in the type's own encoding", t))
		case t.Kind() == reflect.Struct:
			fields := structFields(t)
			parts := make([]string, 0, len(fields))
			for _, f := range fields {
				mark := ""
				if f.optional {
					mark = "?"
				}
				parts = append(parts, fmt.Sprintf("%s%s: %s", f.name, mark, f.typ))
			}
			if named {
				out = append(out, fmt.Sprintf("struct %s { %s }", t, strings.Join(parts, ", ")))
			}
			for _, f := range fields {
				visit(f.typ)
			}
		case t.Kind() == reflect.Ptr:
			visit(t.Elem())
		case t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Map:
			if named {
				out = append(out, fmt.Sprintf("type %s = %s", t, underlying(t)))
			}
			if t.Kind() == reflect.Map {
				visit(t.Key())
			}
			visit(t.Elem())
		case named && t.Kind() != reflect.Interface:
			out = append(out, fmt.Sprintf("type %s = %s", t, t.Kind()))
		}
	}
	for _, v := range values {
		visit(reflect.TypeOf(v))
	}
	return out
}

// ------------------------------------------------- nonces, tokens, MACs

// FreshNonce returns 128 random bits as lowercase hex.
func FreshNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("agioswire: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// TokenFromEnv reads the shared gate token from AGIOS_GATE_TOKEN. It reports
// false when the token is missing or shorter than MinTokenBytes, in which
// case no interface starts.
func TokenFromEnv() ([]byte, bool) {
	token := os.Getenv(TokenEnv)
	if len(token) < MinTokenBytes {
		return nil, false
	}
	return []byte(token), true
}

func requestMAC(token []byte, layer, nonce string, body []byte) string {
	m := hmac.New(sha256.New, token)
	m.Write([]byte("AGIOS-REQ\n" + layer + "\n" + nonce + "\n"))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

func responseMAC(token []byte, layer, nonce, clientNonce string, body []byte) string {
	m := hmac.New(sha256.New, token)
	m.Write([]byte("AGIOS-RESP\n" + layer + "\n" + nonce + "\n" + clientNonce + "\n"))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

func splitMAC(frame []byte) (mac, body []byte, ok bool) {
	nl := bytes.IndexByte(frame, '\n')
	if nl < 0 {
		return nil, nil, false
	}
	mac = frame[:nl]
	if string(mac) != "-" {
		if len(mac) != 64 {
			return nil, nil, false
		}
		for _, c := range mac {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return nil, nil, false
			}
		}
	}
	return mac, frame[nl+1:], true
}

// ---------------------------------------------------------------- framing

// WriteFrame writes one length-prefixed frame.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) > MaxFrameBytes {
		return errors.New("frame too large")
	}
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf, uint32(len(payload)))
	copy(buf[4:], payload)
	_, err := w.Write(buf)
	return err
}

// ReadFrame reads one frame. A nil frame with a nil error means the peer
// closed before sending anything.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		if n == 0 && err == io.EOF {
			return nil, nil
		}
		if err == io.ErrUnexpectedEOF {
			return nil, errors.New("truncated frame header")
		}
		return nil, err
	}
	size := binary.BigEndian.Uint32(hdr[:])
	if size > MaxFrameBytes {
		return nil, errors.New("frame too large")
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// ------------------------------------------------------------------ epoch

// EpochBytes is the size of an epoch: 128 bits.
const EpochBytes = 16

// FreshEpoch returns a new epoch: EpochBytes from the operating system's
// cryptographic random generator, as lowercase hex. Nothing else goes into
// it: no counter, no clock and no stored value.
func FreshEpoch() (string, error) {
	var b [EpochBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

var (
	epochOnce  sync.Once
	epochValue string
)

// InstanceEpoch returns this process's epoch, drawn once when first asked
// for and never stored. It is the `instance` of every hello. A restarted
// layer has a new epoch, so anything bound to the old one is refused. If the
// random generator fails, the draw is retried every ListenRetry: a layer
// never serves under a weak epoch and never exits for want of one.
func InstanceEpoch() string {
	epochOnce.Do(func() {
		epochValue = retryForever(FreshEpoch, ListenRetry, func(err error) {
			fmt.Fprintf(os.Stderr, "instance epoch unavailable, retrying in %s: %v\n", ListenRetry, err)
		})
	})
	return epochValue
}

// ------------------------------------------------------------------ rules

// Verdict is what a decision op decided. Only Approved lets an action run.
type Verdict string

const (
	// NoVerdict marks a lookup or a registration, which approves nothing.
	NoVerdict Verdict = ""
	Approved  Verdict = "approved"
	Denied    Verdict = "denied"
)

// AnyReply is the approve value of an op that refuses by error: any reply
// approves.
const AnyReply = "*"

// VerdictRule names one decision op. Path names the members to follow from
// the result to the verdict, joined by dots: a field name, or a position in
// an array; "" is the result itself. Approve is a JSON value that approves,
// or AnyReply. An op may have several rules: rules with the same path are
// alternatives (any one approves that path), and every path must be
// approved. Any other value, and a missing member, is a denial.
type VerdictRule struct {
	Op      string
	Path    string
	Approve string
}

// Rules is what the protocol enforces for one layer on top of
// authentication.
type Rules struct {
	// Verdicts lists the layer's decision ops.
	Verdicts []VerdictRule
	// EpochBound says the layer keeps used-once state in memory, so every
	// op but describe must name the epoch it was made for.
	EpochBound bool
}

// VerdictAt reads the verdict in a decision op's result: approved only when
// the value at path is the approve value. An object with one member,
// {"Name": payload}, approves by that name.
func VerdictAt(result json.RawMessage, path, approve string) Verdict {
	if approve == AnyReply {
		return Approved
	}
	at, err := parseStrict(result)
	if err != nil {
		return Denied
	}
	for _, member := range strings.Split(path, ".") {
		if member == "" {
			continue
		}
		if at.kind == 'a' {
			position, err := strconv.Atoi(member)
			if err != nil || position < 0 || position >= len(at.items) {
				return Denied
			}
			at = at.items[position]
			continue
		}
		if at = at.field(member); at == nil {
			return Denied
		}
	}
	if string(result[at.start:at.end]) == approve {
		return Approved
	}
	if at.kind == 'o' && len(at.keys) == 1 {
		if name, err := marshal(at.keys[0]); err == nil && string(name) == approve {
			return Approved
		}
	}
	return Denied
}

// rulesFor returns the rules of one op, in order.
func (r Rules) rulesFor(op string) []VerdictRule {
	var rules []VerdictRule
	for _, rule := range r.Verdicts {
		if rule.Op == op {
			rules = append(rules, rule)
		}
	}
	return rules
}

// pathApproved reports whether one of the rules for path approves result.
func pathApproved(rules []VerdictRule, path string, result json.RawMessage) bool {
	for _, rule := range rules {
		if rule.Path == path && VerdictAt(result, rule.Path, rule.Approve) == Approved {
			return true
		}
	}
	return false
}

// verdict is the verdict of a decision op: approved only when every path of
// its rules holds one of that path's approve values. NoVerdict for an op
// with no rule.
func (r Rules) verdict(op string, result json.RawMessage) Verdict {
	rules := r.rulesFor(op)
	if len(rules) == 0 {
		return NoVerdict
	}
	for _, rule := range rules {
		if !pathApproved(rules, rule.Path, result) {
			return Denied
		}
	}
	return Approved
}

// addedTo adds the rules to the layer's describe reply, so a gate can read
// which ops decide and what approves: for each decision op, its conditions,
// each a path and the values that approve it.
func (r Rules) addedTo(description []byte) []byte {
	if len(description) < 2 || description[0] != '{' || description[len(description)-1] != '}' {
		return description
	}
	var extra []byte
	if len(r.Verdicts) > 0 {
		extra = append(extra, `"verdicts":{`...)
		listed := map[string]bool{}
		for _, first := range r.Verdicts {
			if listed[first.Op] {
				continue
			}
			if len(listed) > 0 {
				extra = append(extra, ',')
			}
			listed[first.Op] = true
			op, _ := marshal(first.Op)
			extra = append(append(extra, op...), `:[`...)
			rules := r.rulesFor(first.Op)
			paths := map[string]bool{}
			for _, rule := range rules {
				if paths[rule.Path] {
					continue
				}
				if len(paths) > 0 {
					extra = append(extra, ',')
				}
				paths[rule.Path] = true
				path, _ := marshal(rule.Path)
				extra = append(append(extra, `{"path":`...), path...)
				var values [][]byte
				any := false
				for _, other := range rules {
					if other.Path != rule.Path {
						continue
					}
					if other.Approve == AnyReply {
						any = true
						continue
					}
					value := []byte(other.Approve)
					if !json.Valid(value) {
						value, _ = marshal(other.Approve)
					}
					values = append(values, value)
				}
				if any {
					extra = append(extra, `,"any_reply":true}`...)
				} else {
					extra = append(append(append(extra, `,"approve":[`...), bytes.Join(values, []byte(","))...), `]}`...)
				}
			}
			extra = append(extra, ']')
		}
		extra = append(extra, '}')
	}
	if r.EpochBound {
		if len(extra) > 0 {
			extra = append(extra, ',')
		}
		extra = append(extra, `"epoch_bound":true`...)
	}
	if len(extra) == 0 {
		return description
	}
	out := append([]byte{}, description[:len(description)-1]...)
	if len(description) > 2 {
		out = append(out, ',')
	}
	return append(append(out, extra...), '}')
}

// ----------------------------------------------------------------- server

// Handler serves one op. Its result is sent in encoding/json's form; an
// error is sent as {"ok":false,"error":...} and is a denial for the gate.
type Handler func(op string, request json.RawMessage) (any, error)

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func errorBody(message string) []byte {
	text, _ := marshal(message)
	return append(append([]byte(`{"ok":false,"error":`), text...), '}')
}

type helloMessage struct {
	Agios    int    `json:"agios"`
	Layer    string `json:"layer"`
	Nonce    string `json:"nonce"`
	Instance string `json:"instance"`
}

// ListenRetry is the delay between attempts to start the decision listener.
const ListenRetry = 5 * time.Second

// retryForever calls attempt until it succeeds, reporting each failure and
// waiting delay between tries.
func retryForever[T any](attempt func() (T, error), delay time.Duration, report func(error)) T {
	for {
		value, err := attempt()
		if err == nil {
			return value
		}
		report(err)
		time.Sleep(delay)
	}
}

func listenAndAnnounce() (net.Listener, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(os.Stdout, "%s%s\n", EndpointPrefix, ln.Addr()); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// Serve binds 127.0.0.1 on an ephemeral port, announces it on stdout as
// `AGIOS-ENDPOINT 127.0.0.1:<port>` for the supervisor, and serves forever.
// A listener that cannot start is retried every ListenRetry, never fatal:
// a layer process does not exit for want of its listener, so a Core layer
// never makes aigosd restart the whole mesh. Until it starts, the layer has
// no endpoint and the gate's calls fail closed.
func Serve(layer string, token []byte, handler Handler) error {
	return ServeRules(layer, token, Rules{}, handler)
}

// ServeRules is Serve for a layer with decision ops or used-once state: the
// protocol adds each decision op's verdict to its reply and enforces the
// epoch.
func ServeRules(layer string, token []byte, rules Rules, handler Handler) error {
	// The epoch comes first: no endpoint is announced without one.
	instance := InstanceEpoch()
	ln := retryForever(listenAndAnnounce, ListenRetry, func(err error) {
		fmt.Fprintf(os.Stderr, "%s decision listener unavailable, retrying in %s: %v\n", layer, ListenRetry, err)
	})
	return ServeOnRules(ln, layer, token, instance, rules, handler)
}

func invoke(handler Handler, op string, request json.RawMessage) (result any, panicked bool, err error) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	result, err = handler(op, request)
	return result, false, err
}

// ServeOn serves an already-bound listener. Requests run one at a time
// against the layer's state, so ledgers and limits stay consistent. A panic
// in the handler may have left that state half-updated, so every later
// request is refused, as a poisoned lock does on the Rust side.
func ServeOn(ln net.Listener, layer string, token []byte, instance string, handler Handler) error {
	return ServeOnRules(ln, layer, token, instance, Rules{}, handler)
}

// ServeOnRules is ServeOn with the layer's rules. instance is the epoch the
// hello announces and every named epoch is checked against.
func ServeOnRules(ln net.Listener, layer string, token []byte, instance string, rules Rules, handler Handler) error {
	var mu sync.Mutex
	poisoned := false
	dispatch := func(op string, request json.RawMessage) []byte {
		mu.Lock()
		defer mu.Unlock()
		if poisoned {
			return errorBody(stateUnavailable)
		}
		result, panicked, err := invoke(handler, op, request)
		if panicked {
			poisoned = true
			return errorBody(stateUnavailable)
		}
		if err != nil {
			return errorBody(err.Error())
		}
		out, err := marshal(result)
		if err != nil {
			return errorBody("result is not representable as JSON: " + err.Error())
		}
		if op == "describe" {
			out = rules.addedTo(out)
		}
		reply := append([]byte(`{"ok":true,"result":`), out...)
		if verdict := rules.verdict(op, out); verdict != NoVerdict {
			reply = append(reply, `,"verdict":"`+string(verdict)+`"`...)
		}
		return append(reply, '}')
	}
	slots := make(chan struct{}, MaxConnections)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-slots }()
				handleConn(c, layer, token, instance, rules, dispatch)
			}(conn)
		default:
			conn.Close()
		}
	}
}

// finish half-closes, then drains until the client closes, so no unread
// data turns our close into a reset that could discard the response.
func finish(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_ = c.SetReadDeadline(time.Now().Add(IOTimeout))
	_, _ = io.Copy(io.Discard, c)
}

func handleConn(c net.Conn, layer string, token []byte, instance string, rules Rules, dispatch func(string, json.RawMessage) []byte) {
	defer c.Close()
	nonce := FreshNonce()
	hello, err := json.Marshal(helloMessage{Agios: ProtocolVersion, Layer: layer, Nonce: nonce, Instance: instance})
	if err != nil {
		return
	}
	_ = c.SetWriteDeadline(time.Now().Add(IOTimeout))
	if WriteFrame(c, hello) != nil {
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(IOTimeout))
	frame, err := ReadFrame(c)
	if err != nil || frame == nil {
		return
	}
	reject := func(message string) {
		_ = c.SetWriteDeadline(time.Now().Add(IOTimeout))
		if WriteFrame(c, append([]byte("-\n"), errorBody(message)...)) == nil {
			finish(c)
		}
	}
	mac, body, ok := splitMAC(frame)
	if !ok {
		reject("malformed request frame")
		return
	}
	if !hmac.Equal(mac, []byte(requestMAC(token, layer, nonce, body))) {
		reject("unauthenticated")
		return
	}
	env, err := parseStrict(body)
	if err != nil {
		reject("invalid JSON: " + err.Error())
		return
	}
	op, request, clientNonce, epoch := env.field("op"), env.field("request"), env.field("client_nonce"), env.field("epoch")
	plain := len(env.keys) == 3 && epoch == nil
	named := len(env.keys) == 4 && epoch != nil && epoch.kind == 's'
	if !(plain || named) || op == nil || op.kind != 's' || request == nil || clientNonce == nil || clientNonce.kind != 's' {
		reject("request must be {op, request, client_nonce} with an optional epoch")
		return
	}
	// The epoch is checked before the layer sees the request: nothing made
	// for an earlier instance reaches this instance's state.
	var reply []byte
	switch {
	case named && epoch.text != instance:
		reply = errorBody(fmt.Sprintf("wrong epoch: the request was made for layer instance %s, and this is instance %s; "+
			"the layer restarted and holds none of the earlier state", epoch.text, instance))
	case plain && rules.EpochBound && op.text != "describe":
		reply = errorBody(fmt.Sprintf("epoch required: %s keeps used-once state, so `%s` must name the epoch (the hello's instance) "+
			"it was made for", layer, op.text))
	default:
		reply = dispatch(op.text, json.RawMessage(body[request.start:request.end]))
	}
	mac = []byte(responseMAC(token, layer, nonce, clientNonce.text, reply))
	_ = c.SetWriteDeadline(time.Now().Add(IOTimeout))
	if WriteFrame(c, append(append(mac, '\n'), reply...)) == nil {
		finish(c)
	}
}

// Run is a layer's main: it prints the layer's startup line, serves
// decisions when AGIOS_GATE_TOKEN holds a token, and then stays alive
// like every supervised layer process. It never exits the process.
func Run(layer string, handler Handler) {
	RunRules(layer, Rules{}, handler)
}

// RunRules is Run for a layer with decision ops or used-once state.
func RunRules(layer string, rules Rules, handler Handler) {
	fmt.Println(layer + " layer running...")
	if token, ok := TokenFromEnv(); ok {
		// Serve retries its listener and only returns if the listener closes.
		if err := ServeRules(layer, token, rules, handler); err != nil {
			fmt.Fprintf(os.Stderr, "%s decision interface stopped: %v\n", layer, err)
		}
	} else {
		fmt.Fprintf(os.Stderr, "%s decision interface disabled: %s must hold at least %d bytes\n",
			layer, TokenEnv, MinTokenBytes)
	}
	for {
		time.Sleep(time.Hour)
	}
}

// ----------------------------------------------------------------- client

// Reply is a verified reply from a layer.
type Reply struct {
	// Instance is the layer's epoch. It changes whenever the layer process
	// restarts (its in-memory state is new).
	Instance string
	Result   json.RawMessage
	// Verdict is the layer's verdict when the op is a decision op, and
	// NoVerdict for a lookup or a registration, which approves nothing.
	Verdict Verdict
}

// DeniedPrefix starts the message of the error Call returns for a denied
// decision. The layer's result, with its reasons, follows as JSON.
const DeniedPrefix = "denied: "

// DeniedError is the error for a decision the layer denied. Result holds
// the layer's result, with its reasons.
type DeniedError struct {
	Result json.RawMessage
}

func (e *DeniedError) Error() string { return DeniedPrefix + string(e.Result) }

// RestartedError is the error for a request made for an earlier layer
// instance: the layer is Instance now and holds none of the state
// registered before. The request was not sent.
type RestartedError struct {
	Instance string
	Epoch    string
}

func (e *RestartedError) Error() string {
	return fmt.Sprintf("layer restarted: this is instance %s, and the request was made for instance %s", e.Instance, e.Epoch)
}

// Approval is proof that a layer approved one decision. Only Decide makes
// one that reports Approved, and only from a verified reply whose verdict
// is "approved"; the zero value approves nothing.
type Approval struct {
	layer, op, instance string
	result              json.RawMessage
	approved            bool
}

// Approved reports whether this is an approval Decide made.
func (a Approval) Approved() bool { return a.approved }

func (a Approval) Layer() string { return a.layer }

func (a Approval) Op() string { return a.op }

// Instance is the layer instance that approved.
func (a Approval) Instance() string { return a.instance }

func (a Approval) Result() json.RawMessage { return a.result }

// exchange sends one request and returns its verified reply. epoch, when
// not nil, names the layer instance the request was made for. With pin, the
// hello is checked against it first, so nothing made for an earlier instance
// is sent to a restarted layer; restarted then reports the layer's instance.
func exchange(addr, layer string, token []byte, op string, request json.RawMessage, epoch *string, pin bool) (reply Reply, restarted bool, err error) {
	target, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		return Reply{}, false, fmt.Errorf("bad address %s: %v", addr, err)
	}
	if !target.IP.IsLoopback() {
		return Reply{}, false, fmt.Errorf("%s is not a loopback address", addr)
	}
	conn, err := net.DialTimeout("tcp", target.String(), IOTimeout)
	if err != nil {
		return Reply{}, false, fmt.Errorf("connect %s: %v", addr, err)
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(IOTimeout))
	frame, err := ReadFrame(conn)
	if err != nil {
		return Reply{}, false, fmt.Errorf("hello: %v", err)
	}
	if frame == nil {
		return Reply{}, false, errors.New("layer closed before hello")
	}
	hello, err := parseStrict(frame)
	if err != nil {
		return Reply{}, false, err
	}
	if v := hello.field("agios"); v == nil || v.kind != 'n' || v.text != strconv.Itoa(ProtocolVersion) {
		return Reply{}, false, errors.New("unsupported protocol version")
	}
	if v := hello.field("layer"); v == nil || v.kind != 's' || v.text != layer {
		return Reply{}, false, fmt.Errorf("endpoint is not layer %s", layer)
	}
	nonce, instance := hello.field("nonce"), hello.field("instance")
	if nonce == nil || nonce.kind != 's' {
		return Reply{}, false, errors.New("hello without nonce")
	}
	if instance == nil || instance.kind != 's' {
		return Reply{}, false, errors.New("hello without instance")
	}
	if pin && epoch != nil && *epoch != instance.text {
		return Reply{Instance: instance.text}, true, nil
	}

	clientNonce := FreshNonce()
	opText, _ := marshal(op)
	nonceText, _ := marshal(clientNonce)
	compact := &bytes.Buffer{}
	if err := json.Compact(compact, request); err != nil {
		return Reply{}, false, fmt.Errorf("request is not JSON: %v", err)
	}
	named := ""
	if epoch != nil {
		epochText, _ := marshal(*epoch)
		named = `,"epoch":` + string(epochText)
	}
	body := []byte(`{"op":` + string(opText) + `,"request":` + compact.String() + `,"client_nonce":` + string(nonceText) + named + `}`)
	mac := requestMAC(token, layer, nonce.text, body)
	_ = conn.SetWriteDeadline(time.Now().Add(IOTimeout))
	if err := WriteFrame(conn, append([]byte(mac+"\n"), body...)); err != nil {
		return Reply{}, false, fmt.Errorf("send: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(IOTimeout))
	frame, err = ReadFrame(conn)
	if err != nil {
		return Reply{}, false, fmt.Errorf("response: %v", err)
	}
	if frame == nil {
		return Reply{}, false, errors.New("layer closed without a response")
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	gotMAC, body, ok := splitMAC(frame)
	if !ok {
		return Reply{}, false, errors.New("malformed response frame")
	}
	if !hmac.Equal(gotMAC, []byte(responseMAC(token, layer, nonce.text, clientNonce, body))) {
		// Unsigned replies (for example "unauthenticated") are reported but
		// never trusted.
		return Reply{}, false, fmt.Errorf("unverified response: %s", body)
	}
	parsed, err := parseStrict(body)
	if err != nil {
		return Reply{}, false, err
	}
	verdict := NoVerdict
	if v := parsed.field("verdict"); v != nil {
		if v.kind != 's' || (v.text != string(Approved) && v.text != string(Denied)) {
			return Reply{}, false, errors.New("malformed response body")
		}
		verdict = Verdict(v.text)
	}
	okField, result, failure := parsed.field("ok"), parsed.field("result"), parsed.field("error")
	isOK := okField != nil && okField.kind == 'b' && okField.text == "true"
	isFailure := okField != nil && okField.kind == 'b' && okField.text == "false"
	switch {
	case isOK && result != nil && failure == nil:
		return Reply{Instance: instance.text, Result: json.RawMessage(body[result.start:result.end]), Verdict: verdict}, false, nil
	case isFailure && result == nil && failure != nil && failure.kind == 's' && verdict == NoVerdict:
		return Reply{}, false, errors.New(failure.text)
	}
	return Reply{}, false, errors.New("malformed response body")
}

// Call calls one op on a layer and verifies the layer's identity and
// response MAC. Any failure is an error; a gate must treat errors as
// denials. A decision the layer denied is an error too, a *DeniedError, so
// a successful call to a decision op is an approval and carries the verdict
// Approved. A lookup or a registration returns with NoVerdict and approves
// nothing.
func Call(addr, layer string, token []byte, op string, request json.RawMessage) (Reply, error) {
	reply, _, err := exchange(addr, layer, token, op, request, nil, false)
	if err != nil {
		return Reply{}, err
	}
	if reply.Verdict == Denied {
		return Reply{}, &DeniedError{Result: reply.Result}
	}
	return reply, nil
}

// CallIn is Call for a request made for the layer instance epoch. The
// request is sent only while the layer is still that instance, and the
// layer checks the epoch as well; otherwise the error is a *RestartedError.
func CallIn(addr, layer string, token []byte, op string, request json.RawMessage, epoch string) (Reply, error) {
	reply, restarted, err := exchange(addr, layer, token, op, request, &epoch, true)
	switch {
	case err != nil:
		return Reply{}, err
	case restarted:
		return Reply{}, &RestartedError{Instance: reply.Instance, Epoch: epoch}
	case reply.Verdict == Denied:
		return Reply{}, &DeniedError{Result: reply.Result}
	}
	return reply, nil
}

// Decide asks a layer for one decision, for a gate. An approval comes back
// only when the verified reply carries the verdict "approved". Everything
// else is an error, and a gate must not act on an error: a denial
// (*DeniedError), a restarted layer (*RestartedError), an error reply, a
// timeout, and an op that carries no verdict (a lookup, a registration, or
// a layer that predates verdicts).
func Decide(addr, layer string, token []byte, op string, request json.RawMessage, epoch string) (Approval, error) {
	reply, restarted, err := exchange(addr, layer, token, op, request, &epoch, true)
	switch {
	case err != nil:
		return Approval{}, err
	case restarted:
		return Approval{}, &RestartedError{Instance: reply.Instance, Epoch: epoch}
	case reply.Verdict == Denied:
		return Approval{}, &DeniedError{Result: reply.Result}
	case reply.Verdict != Approved:
		return Approval{}, fmt.Errorf("`%s` of layer %s returned no verdict: it is not a decision op", op, layer)
	}
	return Approval{layer: layer, op: op, instance: reply.Instance, result: reply.Result, approved: true}, nil
}
