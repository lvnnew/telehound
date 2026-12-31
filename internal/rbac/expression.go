package rbac

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// EvalLabelsExpression evaluates a Teleport-style labels_*_expression against
// resource labels. Supported subset (Apache-2.0, no AGPL predicate lib):
//
//	labels["key"] / labels.key
//	== !=
//	&& ||
//	! (unary not)
//	parentheses
//	string literals ('…' or "…")
//
// Returns (matched, error). On parse/eval error, matched is false.
func EvalLabelsExpression(expr string, labels map[string]string) (bool, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true, nil // empty expression is a no-op matcher
	}
	p := &exprParser{s: expr, labels: labels}
	v, err := p.parseOr()
	if err != nil {
		return false, err
	}
	if p.skipSpaces(); p.pos < len(p.s) {
		return false, fmt.Errorf("trailing input at %q", p.s[p.pos:])
	}
	return v, nil
}

type exprParser struct {
	s      string
	pos    int
	labels map[string]string
}

func (p *exprParser) skipSpaces() {
	for p.pos < len(p.s) && unicode.IsSpace(rune(p.s[p.pos])) {
		p.pos++
	}
}

func (p *exprParser) peek() byte {
	p.skipSpaces()
	if p.pos >= len(p.s) {
		return 0
	}
	return p.s[p.pos]
}

func (p *exprParser) consume(prefix string) bool {
	p.skipSpaces()
	if strings.HasPrefix(p.s[p.pos:], prefix) {
		p.pos += len(prefix)
		return true
	}
	return false
}

func (p *exprParser) parseOr() (bool, error) {
	left, err := p.parseAnd()
	if err != nil {
		return false, err
	}
	for p.consume("||") {
		right, err := p.parseAnd()
		if err != nil {
			return false, err
		}
		left = left || right
	}
	return left, nil
}

func (p *exprParser) parseAnd() (bool, error) {
	left, err := p.parseUnary()
	if err != nil {
		return false, err
	}
	for p.consume("&&") {
		right, err := p.parseUnary()
		if err != nil {
			return false, err
		}
		left = left && right
	}
	return left, nil
}

func (p *exprParser) parseUnary() (bool, error) {
	if p.consume("!") {
		v, err := p.parseUnary()
		if err != nil {
			return false, err
		}
		return !v, nil
	}
	return p.parsePrimary()
}

func (p *exprParser) parsePrimary() (bool, error) {
	if p.consume("(") {
		v, err := p.parseOr()
		if err != nil {
			return false, err
		}
		if !p.consume(")") {
			return false, fmt.Errorf("expected )")
		}
		return v, nil
	}
	return p.parseComparison()
}

func (p *exprParser) parseComparison() (bool, error) {
	left, err := p.parseValue()
	if err != nil {
		return false, err
	}
	p.skipSpaces()
	op := ""
	switch {
	case p.consume("=="):
		op = "=="
	case p.consume("!="):
		op = "!="
	default:
		// bare truthy string is not valid for our subset
		return false, fmt.Errorf("expected comparison operator after %q", left)
	}
	right, err := p.parseValue()
	if err != nil {
		return false, err
	}
	switch op {
	case "==":
		return left == right, nil
	case "!=":
		return left != right, nil
	default:
		return false, fmt.Errorf("unknown operator %q", op)
	}
}

func (p *exprParser) parseValue() (string, error) {
	p.skipSpaces()
	if p.pos >= len(p.s) {
		return "", fmt.Errorf("unexpected end of expression")
	}
	// string literal
	if ch := p.s[p.pos]; ch == '"' || ch == '\'' {
		return p.parseString()
	}
	// labels["key"] or labels.key
	if strings.HasPrefix(p.s[p.pos:], "labels") {
		return p.parseLabelsRef()
	}
	// bare identifier as literal fallback (rare)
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
		return "", fmt.Errorf("expected value at %q", p.s[p.pos:])
	}
	return p.s[start:p.pos], nil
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

func (p *exprParser) parseLabelsRef() (string, error) {
	if !p.consume("labels") {
		return "", fmt.Errorf("expected labels")
	}
	p.skipSpaces()
	key := ""
	switch {
	case p.consume("["):
		p.skipSpaces()
		var err error
		key, err = p.parseString()
		if err != nil {
			// allow unquoted key inside brackets
			p.skipSpaces()
			start := p.pos
			for p.pos < len(p.s) && p.s[p.pos] != ']' {
				p.pos++
			}
			key = strings.TrimSpace(p.s[start:p.pos])
			key = strings.Trim(key, `"'`)
			if key == "" {
				return "", fmt.Errorf("empty labels key: %w", err)
			}
		}
		if !p.consume("]") {
			return "", fmt.Errorf("expected ] after labels key")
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
			return "", fmt.Errorf("expected label key after labels.")
		}
		key = p.s[start:p.pos]
	default:
		return "", fmt.Errorf("expected labels[…] or labels.key")
	}
	if p.labels == nil {
		return "", nil
	}
	return p.labels[key], nil
}

// MatchLabelMatchers mirrors Teleport LabelMatchers: empty matchers match
// nothing for allow (caller decides); when labels map and/or expression are
// set, both must match (AND). exprErr is non-nil when the expression could
// not be evaluated.
func MatchLabelMatchers(sel map[string][]string, expr string, labels map[string]string) (matched bool, reason string, exprErr error) {
	hasSel := len(sel) > 0
	hasExpr := strings.TrimSpace(expr) != ""
	if !hasSel && !hasExpr {
		return false, "", nil
	}
	parts := make([]string, 0, 2)
	ok := true
	if hasSel {
		m, why := MatchLabels(sel, labels)
		if !m {
			ok = false
		} else if why != "" {
			parts = append(parts, why)
		}
	}
	if hasExpr {
		m, err := EvalLabelsExpression(expr, labels)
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
