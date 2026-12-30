package strftime

import "unicode/utf8"

type parser struct {
	format  func(spec, flag byte) error
	literal func(byte) error
	lax     bool
}

func (p *parser) parse(fmt string) error {
	const (
		initial = iota
		percent
		colon
		dash
		modified
	)

	var flag, modifier byte
	var err error
	state := initial
	start := 0
	for i, b := range []byte(fmt) {
		switch state {
		default:
			if b == '%' {
				state = percent
				start = i
				flag = 0
				continue
			}
			err = p.literal(b)

		case percent:
			if b == ':' {
				state = colon
				continue
			}
			if b == '-' {
				state = dash
				flag = '-'
				continue
			}
			if b == 'E' || b == 'O' {
				state = modified
				modifier = b
				continue
			}
			err = p.format(b, 0)
			state = initial

		case colon:
			if b == 'z' {
				err = p.format('z', ':')
			} else {
				err = formatError{}
			}
			state = initial

		case dash:
			if b == 'E' || b == 'O' {
				state = modified
				modifier = b
				continue
			}
			err = p.directive(b, flag)
			state = initial

		case modified:
			if okModifier(modifier, b) {
				err = p.directive(b, flag)
			} else {
				err = formatError{}
			}
			state = initial
		}

		if err != nil {
			if err, ok := err.(formatError); ok {
				if p.lax {
					p.literals(fmt[start : i+1])
					continue
				}
				err.setDirective(fmt, start, i)
				return err
			}
			return err
		}
	}

	if state != initial {
		return p.literals(fmt[start:])
	}
	return nil
}

func (p *parser) directive(spec, flag byte) error {
	if flag == '-' {
		switch spec {
		case 'e':
			spec = 'd'
		case 'k':
			spec = 'H'
		case 'l':
			spec = 'I'
		}
	}
	return p.format(spec, flag)
}

func (p *parser) literals(literal string) error {
	for _, b := range []byte(literal) {
		if err := p.literal(b); err != nil {
			return err
		}
	}
	return nil
}

type literalErr string

func (e literalErr) Error() string {
	return "strftime: unsupported literal: " + string(e)
}

type formatError struct {
	message   string
	directive string
}

func (e formatError) Error() string {
	return "strftime: unsupported directive: " + e.directive + " " + e.message
}

func (e *formatError) setDirective(str string, i, j int) {
	_, n := utf8.DecodeRuneInString(str[j:])
	e.directive = str[i : j+n]
}
