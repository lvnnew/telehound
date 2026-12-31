package rbac

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// ExprEnv is the evaluation environment for *_labels_expression predicates.
// Mirrors Teleport CE 17/18 label-expression variables (Apache-2.0 reimplementation;
// teleport/api ships no evaluator; lib/services is AGPL — not used).
type ExprEnv struct {
	Labels   map[string]string
	Traits   map[string][]string
	UserName string // unused by CE 17/18 label expressions (user.metadata.name is rejected)
}

// EvalLabelsExpression evaluates expr against resource labels only (no user).
func EvalLabelsExpression(expr string, labels map[string]string) (bool, error) {
	return EvalLabelsExpressionEnv(expr, ExprEnv{Labels: labels})
}

// EvalLabelsExpressionEnv evaluates a Teleport *_labels_expression.
//
// Supported surface verified against Teleport CE 18.4.0 (tsh) and the
// documented label-expression language (same on 17/18):
//
//	labels["k"] / labels.k
//	user.spec.traits["k"]   (list; use with contains/contains_any/contains_all)
//	== != && || ! ( ) string literals
//	contains, contains_any, contains_all
//	regexp.match, regexp.replace
//	labels_matching, email.local, strings.upper, strings.lower
//
// List-typed arguments also accept a single string (coerced to a one-element list).
// == / != require string operands (Teleport rejects list == string).
//
// Intentionally unevaluable (Teleport parse errors — must never grant):
// equals, hasPrefix, is_subset, set, exists, split, user.metadata.name,
// user.spec.traits["k"][i] indexing.
func EvalLabelsExpressionEnv(expr string, env ExprEnv) (bool, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true, nil
	}
	p := &exprParser{s: expr, env: env}
	v, err := p.parseOr()
	if err != nil {
		return false, err
	}
	if p.skipSpaces(); p.pos < len(p.s) {
		return false, fmt.Errorf("trailing input at %q", p.s[p.pos:])
	}
	b, err := v.asBool()
	if err != nil {
		return false, err
	}
	return b, nil
}

type exprKind int

const (
	exprBool exprKind = iota
	exprStr
	exprList
)

type exprValue struct {
	kind exprKind
	b    bool
	s    string
	list []string
}

func boolVal(b bool) exprValue      { return exprValue{kind: exprBool, b: b} }
func strVal(s string) exprValue     { return exprValue{kind: exprStr, s: s} }
func listVal(xs []string) exprValue { return exprValue{kind: exprList, list: xs} }

func (v exprValue) asBool() (bool, error) {
	if v.kind != exprBool {
		return false, fmt.Errorf("expression did not evaluate to a boolean")
	}
	return v.b, nil
}

func (v exprValue) asString() (string, error) {
	switch v.kind {
	case exprStr:
		return v.s, nil
	case exprBool:
		return strconv.FormatBool(v.b), nil
	default:
		return "", fmt.Errorf("expected string, got list")
	}
}

func (v exprValue) asList() []string {
	switch v.kind {
	case exprList:
		return v.list
	case exprStr:
		if v.s == "" {
			return nil
		}
		return []string{v.s}
	case exprBool:
		return []string{strconv.FormatBool(v.b)}
	default:
		return nil
	}
}

func (v exprValue) typeName() string {
	switch v.kind {
	case exprBool:
		return "bool"
	case exprStr:
		return "string"
	case exprList:
		return "[]string"
	default:
		return "unknown"
	}
}

type exprParser struct {
	s   string
	pos int
	env ExprEnv
}

func (p *exprParser) skipSpaces() {
	for p.pos < len(p.s) && unicode.IsSpace(rune(p.s[p.pos])) {
		p.pos++
	}
}

func (p *exprParser) consume(prefix string) bool {
	p.skipSpaces()
	if strings.HasPrefix(p.s[p.pos:], prefix) {
		p.pos += len(prefix)
		return true
	}
	return false
}

func (p *exprParser) peekIdent() string {
	p.skipSpaces()
	start := p.pos
	for p.pos < len(p.s) {
		r := rune(p.s[p.pos])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.' {
			p.pos++
			continue
		}
		break
	}
	id := p.s[start:p.pos]
	p.pos = start
	return id
}

func (p *exprParser) parseOr() (exprValue, error) {
	left, err := p.parseAnd()
	if err != nil {
		return exprValue{}, err
	}
	for p.consume("||") {
		right, err := p.parseAnd()
		if err != nil {
			return exprValue{}, err
		}
		lb, err := left.asBool()
		if err != nil {
			return exprValue{}, err
		}
		rb, err := right.asBool()
		if err != nil {
			return exprValue{}, err
		}
		left = boolVal(lb || rb)
	}
	return left, nil
}

func (p *exprParser) parseAnd() (exprValue, error) {
	left, err := p.parseUnary()
	if err != nil {
		return exprValue{}, err
	}
	for p.consume("&&") {
		right, err := p.parseUnary()
		if err != nil {
			return exprValue{}, err
		}
		lb, err := left.asBool()
		if err != nil {
			return exprValue{}, err
		}
		rb, err := right.asBool()
		if err != nil {
			return exprValue{}, err
		}
		left = boolVal(lb && rb)
	}
	return left, nil
}

func (p *exprParser) parseUnary() (exprValue, error) {
	if p.consume("!") {
		v, err := p.parseUnary()
		if err != nil {
			return exprValue{}, err
		}
		b, err := v.asBool()
		if err != nil {
			return exprValue{}, err
		}
		return boolVal(!b), nil
	}
	return p.parsePrimary()
}

func (p *exprParser) parsePrimary() (exprValue, error) {
	if p.consume("(") {
		v, err := p.parseOr()
		if err != nil {
			return exprValue{}, err
		}
		if !p.consume(")") {
			return exprValue{}, fmt.Errorf("expected )")
		}
		return v, nil
	}
	v, err := p.parseValue()
	if err != nil {
		return exprValue{}, err
	}
	// Reject Teleport-unsupported indexing: user.spec.traits["k"][0]
	if p.consume("[") {
		return exprValue{}, fmt.Errorf("parsing key of index expression: expected type string, got non-string index (unsupported)")
	}
	p.skipSpaces()
	switch {
	case p.consume("=="):
		right, err := p.parseValue()
		if err != nil {
			return exprValue{}, err
		}
		return compareStrings("==", v, right)
	case p.consume("!="):
		right, err := p.parseValue()
		if err != nil {
			return exprValue{}, err
		}
		eq, err := compareStrings("!=", v, right)
		if err != nil {
			return exprValue{}, err
		}
		return boolVal(!eq.b), nil
	default:
		// Bare values are valid as function arguments; top-level asBool enforces boolean.
		return v, nil
	}
}

func compareStrings(op string, a, b exprValue) (exprValue, error) {
	if a.kind != exprStr {
		return exprValue{}, fmt.Errorf("operator (%s) not supported for type: %s", op, a.typeName())
	}
	if b.kind != exprStr {
		return exprValue{}, fmt.Errorf("operator (%s) not supported for type: %s", op, b.typeName())
	}
	return boolVal(a.s == b.s), nil
}

func (p *exprParser) parseValue() (exprValue, error) {
	p.skipSpaces()
	if p.pos >= len(p.s) {
		return exprValue{}, fmt.Errorf("unexpected end of expression")
	}
	if ch := p.s[p.pos]; ch == '"' || ch == '\'' {
		s, err := p.parseString()
		if err != nil {
			return exprValue{}, err
		}
		return strVal(s), nil
	}
	id := p.peekIdent()
	switch {
	case id == "labels_matching":
		return p.parseCall()
	case id == "labels" || strings.HasPrefix(id, "labels."):
		if p.looksLikeCall("labels") {
			return exprValue{}, fmt.Errorf("unsupported function: labels")
		}
		return p.parseLabelsRef()
	case strings.HasPrefix(id, "user."):
		return p.parseUserRef()
	case isLabelExprFunc(id):
		return p.parseCall()
	case id != "" && looksLikeUnknownFunc(p, id):
		return exprValue{}, fmt.Errorf("unsupported function: %s", id)
	default:
		start := p.pos
		for p.pos < len(p.s) {
			r := rune(p.s[p.pos])
			if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' || r == '.' {
				p.pos++
				continue
			}
			break
		}
		if p.pos == start {
			return exprValue{}, fmt.Errorf("expected value at %q", p.s[p.pos:])
		}
		return strVal(p.s[start:p.pos]), nil
	}
}

func looksLikeUnknownFunc(p *exprParser, id string) bool {
	save := p.pos
	ok := p.consume(id) && p.consume("(")
	p.pos = save
	return ok
}

func (p *exprParser) looksLikeCall(name string) bool {
	save := p.pos
	ok := p.consume(name) && p.consume("(")
	p.pos = save
	return ok
}

func isLabelExprFunc(id string) bool {
	switch id {
	case "contains", "contains_any", "contains_all",
		"regexp.match", "regexp.replace",
		"labels_matching", "email.local",
		"strings.upper", "strings.lower":
		return true
	default:
		return false
	}
}

func (p *exprParser) parseCall() (exprValue, error) {
	name := p.peekIdent()
	if name == "" {
		return exprValue{}, fmt.Errorf("expected function name")
	}
	if !isLabelExprFunc(name) {
		return exprValue{}, fmt.Errorf("unsupported function: %s", name)
	}
	p.pos += len(name)
	if !p.consume("(") {
		return exprValue{}, fmt.Errorf("expected ( after %s", name)
	}
	var args []exprValue
	p.skipSpaces()
	if !p.consume(")") {
		for {
			arg, err := p.parseOr()
			if err != nil {
				return exprValue{}, err
			}
			args = append(args, arg)
			if p.consume(")") {
				break
			}
			if !p.consume(",") {
				return exprValue{}, fmt.Errorf("expected , or ) in %s(...)", name)
			}
		}
	}
	return evalLabelExprCall(name, args, p.env)
}

func evalLabelExprCall(name string, args []exprValue, env ExprEnv) (exprValue, error) {
	switch name {
	case "contains":
		if len(args) != 2 {
			return exprValue{}, fmt.Errorf("contains expects 2 arguments")
		}
		item, err := args[1].asString()
		if err != nil {
			return exprValue{}, err
		}
		return boolVal(containsString(args[0].asList(), item)), nil
	case "contains_any":
		if len(args) != 2 {
			return exprValue{}, fmt.Errorf("contains_any expects 2 arguments")
		}
		return boolVal(containsAny(args[0].asList(), args[1].asList())), nil
	case "contains_all":
		if len(args) != 2 {
			return exprValue{}, fmt.Errorf("contains_all expects 2 arguments")
		}
		return boolVal(containsAll(args[0].asList(), args[1].asList())), nil
	case "regexp.match":
		if len(args) != 2 {
			return exprValue{}, fmt.Errorf("regexp.match expects 2 arguments")
		}
		pat, err := args[1].asString()
		if err != nil {
			return exprValue{}, err
		}
		ok, err := regexpMatchAny(args[0].asList(), pat)
		if err != nil {
			return exprValue{}, err
		}
		return boolVal(ok), nil
	case "regexp.replace":
		if len(args) != 3 {
			return exprValue{}, fmt.Errorf("regexp.replace expects 3 arguments")
		}
		pat, err := args[1].asString()
		if err != nil {
			return exprValue{}, err
		}
		repl, err := args[2].asString()
		if err != nil {
			return exprValue{}, err
		}
		out, err := regexpReplaceAll(args[0].asList(), pat, repl)
		if err != nil {
			return exprValue{}, err
		}
		return listVal(out), nil
	case "labels_matching":
		if len(args) != 1 {
			return exprValue{}, fmt.Errorf("labels_matching expects 1 argument")
		}
		keyExpr, err := args[0].asString()
		if err != nil {
			return exprValue{}, err
		}
		var vals []string
		for k, v := range env.Labels {
			ok, err := matchTeleportString(k, keyExpr)
			if err != nil {
				return exprValue{}, err
			}
			if ok {
				vals = append(vals, v)
			}
		}
		return listVal(vals), nil
	case "email.local":
		if len(args) != 1 {
			return exprValue{}, fmt.Errorf("email.local expects 1 argument")
		}
		var out []string
		for _, s := range args[0].asList() {
			local, err := emailLocal(s)
			if err != nil {
				return exprValue{}, err
			}
			out = append(out, local)
		}
		return listVal(out), nil
	case "strings.upper":
		if len(args) != 1 {
			return exprValue{}, fmt.Errorf("strings.upper expects 1 argument")
		}
		in := args[0].asList()
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = strings.ToUpper(s)
		}
		return listVal(out), nil
	case "strings.lower":
		if len(args) != 1 {
			return exprValue{}, fmt.Errorf("strings.lower expects 1 argument")
		}
		in := args[0].asList()
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = strings.ToLower(s)
		}
		return listVal(out), nil
	default:
		return exprValue{}, fmt.Errorf("unsupported function: %s", name)
	}
}

func (p *exprParser) parseString() (string, error) {
	quote := p.s[p.pos]
	p.pos++
	var b strings.Builder
	for p.pos < len(p.s) {
		ch := p.s[p.pos]
		if ch == quote {
			p.pos++
			return b.String(), nil
		}
		if ch == '\\' && p.pos+1 < len(p.s) {
			p.pos++
			b.WriteByte(p.s[p.pos])
			p.pos++
			continue
		}
		b.WriteByte(ch)
		p.pos++
	}
	return "", fmt.Errorf("unterminated string")
}

func (p *exprParser) parseBracketKey() (string, error) {
	if !p.consume("[") {
		return "", fmt.Errorf("expected [")
	}
	p.skipSpaces()
	key, err := p.parseString()
	if err != nil {
		p.skipSpaces()
		start := p.pos
		for p.pos < len(p.s) && p.s[p.pos] != ']' {
			p.pos++
		}
		key = strings.TrimSpace(p.s[start:p.pos])
		key = strings.Trim(key, `"'`)
		if key == "" {
			return "", fmt.Errorf("empty key: %w", err)
		}
	}
	if !p.consume("]") {
		return "", fmt.Errorf("expected ]")
	}
	return key, nil
}

func (p *exprParser) parseLabelsRef() (exprValue, error) {
	if !p.consume("labels") {
		return exprValue{}, fmt.Errorf("expected labels")
	}
	p.skipSpaces()
	key := ""
	switch {
	case strings.HasPrefix(p.s[p.pos:], "["):
		var err error
		key, err = p.parseBracketKey()
		if err != nil {
			return exprValue{}, err
		}
	case p.consume("."):
		start := p.pos
		for p.pos < len(p.s) {
			r := rune(p.s[p.pos])
			if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' {
				p.pos++
				continue
			}
			break
		}
		if p.pos == start {
			return exprValue{}, fmt.Errorf("expected label key after labels.")
		}
		key = p.s[start:p.pos]
	default:
		return exprValue{}, fmt.Errorf("expected labels[…] or labels.key")
	}
	if p.env.Labels == nil {
		return strVal(""), nil
	}
	return strVal(p.env.Labels[key]), nil
}

func (p *exprParser) parseUserRef() (exprValue, error) {
	p.skipSpaces()
	switch {
	case p.consume("user.spec.traits"):
		key, err := p.parseBracketKey()
		if err != nil {
			return exprValue{}, err
		}
		if p.env.Traits == nil {
			return listVal(nil), nil
		}
		return listVal(append([]string(nil), p.env.Traits[key]...)), nil
	case strings.HasPrefix(p.s[p.pos:], "user.metadata.name"):
		return exprValue{}, fmt.Errorf("unknown identifier: %q", "user.metadata.name")
	default:
		id := p.peekIdent()
		return exprValue{}, fmt.Errorf("unknown identifier: %q", id)
	}
}

func containsString(list []string, item string) bool {
	for _, s := range list {
		if s == item {
			return true
		}
	}
	return false
}

func containsAny(list, items []string) bool {
	set := stringSet(list)
	for _, item := range items {
		if _, ok := set[item]; ok {
			return true
		}
	}
	return false
}

func containsAll(list, items []string) bool {
	if len(items) == 0 {
		return false
	}
	set := stringSet(list)
	for _, item := range items {
		if _, ok := set[item]; !ok {
			return false
		}
	}
	return true
}

func stringSet(xs []string) map[string]struct{} {
	m := make(map[string]struct{}, len(xs))
	for _, x := range xs {
		m[x] = struct{}{}
	}
	return m
}

func emailLocal(addr string) (string, error) {
	parts := strings.Split(addr, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("email.local: invalid email %q", addr)
	}
	return parts[0], nil
}

func matchTeleportString(value, expr string) (bool, error) {
	if expr == "" {
		return value == "", nil
	}
	if strings.HasPrefix(expr, "^") || strings.HasSuffix(expr, "$") || strings.Contains(expr, "\\") {
		re, err := regexp.Compile(expr)
		if err != nil {
			return false, fmt.Errorf("invalid regular expression %q: %w", expr, err)
		}
		return re.MatchString(value), nil
	}
	if strings.ContainsAny(expr, "*?[") {
		ok, err := path.Match(expr, value)
		if err != nil {
			return false, err
		}
		return ok, nil
	}
	return value == expr, nil
}

func regexpMatchAny(list []string, pat string) (bool, error) {
	for _, s := range list {
		ok, err := matchTeleportString(s, pat)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func regexpReplaceAll(list []string, pat, repl string) ([]string, error) {
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, fmt.Errorf("invalid regular expression %q: %w", pat, err)
	}
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = re.ReplaceAllString(s, repl)
	}
	return out, nil
}

// MatchLabelMatchers mirrors Teleport LabelMatchers with an expression env.
// Empty matchers match nothing (caller decides). When labels map and/or
// expression are set, both must match (AND). exprErr is non-nil when the
// expression could not be evaluated.
func MatchLabelMatchers(sel map[string][]string, expr string, env ExprEnv) (matched bool, reason string, exprErr error) {
	hasSel := len(sel) > 0
	hasExpr := strings.TrimSpace(expr) != ""
	if !hasSel && !hasExpr {
		return false, "", nil
	}
	parts := make([]string, 0, 2)
	ok := true
	if hasSel {
		m, why := MatchLabels(sel, env.Labels)
		if !m {
			ok = false
		} else if why != "" {
			parts = append(parts, why)
		}
	}
	if hasExpr {
		m, err := EvalLabelsExpressionEnv(expr, env)
		if err != nil {
			return false, "", err
		}
		if !m {
			ok = false
		} else {
			parts = append(parts, "expression "+strconv.Quote(expr))
		}
	}
	if !ok {
		return false, "", nil
	}
	return true, strings.Join(parts, " && "), nil
}

// ExpressionParsable reports whether expr is empty or evaluates under an empty env.
func ExpressionParsable(expr string) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true
	}
	_, err := EvalLabelsExpressionEnv(expr, ExprEnv{})
	return err == nil
}
