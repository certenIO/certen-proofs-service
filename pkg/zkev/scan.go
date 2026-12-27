package zkev

// The canonical bytes of ZKEV1.md 2.1. A scan over the whole text comes first: it takes nothing but the one form, so that
// no second encoding is needed to compare with. It keeps nothing, so a hostile text costs time in proportion to its length.

const maxDepth = 64

type scanner struct {
	s string
	i int
}

func (c *scanner) eat(b byte) bool {
	if c.i < len(c.s) && c.s[c.i] == b {
		c.i++
		return true
	}
	return false
}

func (c *scanner) literal(l string) bool {
	if len(c.s)-c.i >= len(l) && c.s[c.i:c.i+len(l)] == l {
		c.i += len(l)
		return true
	}
	return false
}

// str reads a string and gives what stands between its quotes, still escaped.
func (c *scanner) str() (string, bool) {
	if !c.eat('"') {
		return "", false
	}
	start := c.i
	for c.i < len(c.s) {
		b := c.s[c.i]
		switch {
		case b == '"':
			c.i++
			return c.s[start : c.i-1], true
		case b == '\\':
			if c.i+1 >= len(c.s) || (c.s[c.i+1] != '"' && c.s[c.i+1] != '\\') {
				return "", false
			}
			c.i += 2
		case b < 0x20 || b > 0x7e:
			return "", false
		default:
			c.i++
		}
	}
	return "", false
}

func (c *scanner) number() bool {
	start := c.i
	for c.i < len(c.s) && c.s[c.i] >= '0' && c.s[c.i] <= '9' {
		c.i++
	}
	return c.i > start && (c.s[start] != '0' || c.i == start+1)
}

func (c *scanner) value(depth int) bool {
	if depth > maxDepth || c.i >= len(c.s) {
		return false
	}
	switch c.s[c.i] {
	case '{':
		return c.object(depth, nil)
	case '[':
		c.i++
		if c.eat(']') {
			return true
		}
		for {
			if !c.value(depth + 1) {
				return false
			}
			if c.eat(']') {
				return true
			}
			if !c.eat(',') {
				return false
			}
		}
	case '"':
		_, ok := c.str()
		return ok
	case 't':
		return c.literal("true")
	case 'f':
		return c.literal("false")
	case 'n':
		return c.literal("null")
	default:
		return c.number()
	}
}

// object reads an object with rising keys. seen, when given, gets the text of each value.
func (c *scanner) object(depth int, seen func(key, value string)) bool {
	if !c.eat('{') {
		return false
	}
	if c.eat('}') {
		return true
	}
	last, first := "", true
	for {
		key, ok := c.str()
		if !ok || !c.eat(':') {
			return false
		}
		key = unescape(key)
		if !first && key <= last {
			return false
		}
		last, first = key, false
		start := c.i
		if !c.value(depth + 1) {
			return false
		}
		if seen != nil {
			seen(key, c.s[start:c.i])
		}
		if c.eat('}') {
			return true
		}
		if !c.eat(',') {
			return false
		}
	}
}

func unescape(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			out := []byte(s[:i])
			for ; i < len(s); i++ {
				if s[i] == '\\' {
					i++
				}
				out = append(out, s[i])
			}
			return string(out)
		}
	}
	return s
}

// canonical says whether the text is one value in canonical bytes, with nothing after it.
func canonical(s string) bool {
	c := &scanner{s: s}
	return c.value(0) && c.i == len(s)
}

// fields gives the values of an object by key, as text. The text is canonical already.
func fields(s string) (map[string]string, bool) {
	out := map[string]string{}
	c := &scanner{s: s}
	if !c.object(0, func(k, v string) {
		if len(out) < 64 {
			out[k] = v
		}
	}) || c.i != len(s) {
		return nil, false
	}
	return out, true
}
