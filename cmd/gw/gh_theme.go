package main

import (
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// gh 2.107.0 picks table header (and, with accessible colors, muted) styles
// from the terminal background: pkg/iostreams IOStreams.TerminalTheme calls
// go-gh v2.17.1 pkg/term Term.Theme, which asks muesli/termenv v0.16.0
// HasDarkBackground. termenv sends an OSC 11 background color query and a
// cursor position report request to the terminal on stdout and reads the
// replies from it. ghThemeProbe ports that exchange so gw writes the same
// bytes to the terminal and picks the same style.

const (
	ghThemeDark  = "dark"
	ghThemeLight = "light"
	ghThemeNone  = "none"

	// ghOSCTimeout is termenv's OSCTimeout, applied to every reply byte.
	ghOSCTimeout = 5 * time.Second
)

var errGHStatusReport = errors.New("unable to retrieve status report")

// ghThemeProbe detects the terminal theme once, the first time gw writes to
// the terminal or needs a theme-dependent style, matching gh asking for its
// color scheme before it prints.
type ghThemeProbe struct {
	fd    int
	term  string
	done  bool
	theme string
}

func newGHThemeProbe(fd int, term string) *ghThemeProbe {
	return &ghThemeProbe{fd: fd, term: term}
}

// resolve returns the theme, running the terminal query on first use. A nil
// probe means color is disabled, for which gh uses theme "none".
func (p *ghThemeProbe) resolve() string {
	if p == nil {
		return ghThemeNone
	}
	if !p.done {
		p.done = true
		p.theme = ghThemeDark
		if !ghHasDarkBackground(p.fd, p.term) {
			p.theme = ghThemeLight
		}
	}
	return p.theme
}

// ghHasDarkBackground ports termenv Output.HasDarkBackground with
// backgroundColor: the OSC 11 reply's color when the terminal answers, else
// ANSI black (gw gh refuses COLORFGBG on a terminal), so dark.
func ghHasDarkBackground(fd int, term string) bool {
	reply, err := ghTermStatusReport(fd, term, 11)
	if err != nil {
		return true
	}
	r, g, b, ok := ghXTermColor(reply)
	if !ok {
		return true
	}
	return ghHSLLightness(r, g, b) < 0.5
}

// ghTermStatusReport ports termenv v0.16.0 termenv_unix.go termStatusReport.
func ghTermStatusReport(fd int, term string, sequence int) (string, error) {
	if strings.HasPrefix(term, "screen") || strings.HasPrefix(term, "tmux") || strings.HasPrefix(term, "dumb") {
		return "", errGHStatusReport
	}
	pgrp, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if err != nil || pgrp != unix.Getpgrp() {
		return "", errGHStatusReport
	}
	saved, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return "", errGHStatusReport
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, saved) }()
	noecho := *saved
	noecho.Lflag &^= unix.ECHO
	noecho.Lflag &^= unix.ICANON
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &noecho); err != nil {
		return "", errGHStatusReport
	}

	tty := ghFDWriter(fd)
	_, _ = io.WriteString(tty, "\x1b]"+strconv.Itoa(sequence)+";?\x1b\\")
	_, _ = io.WriteString(tty, "\x1b[6n")

	res, isOSC, err := ghReadNextResponse(fd)
	if err != nil || !isOSC {
		return "", errGHStatusReport
	}
	if _, _, err := ghReadNextResponse(fd); err != nil {
		return "", err
	}
	return res, nil
}

type ghFDWriter int

func (w ghFDWriter) Write(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		m, err := unix.Write(int(w), p[n:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return n, err
		}
		n += m
	}
	return n, nil
}

func ghReadNextByte(fd int) (byte, error) {
	tv := unix.NsecToTimeval(int64(ghOSCTimeout))
	for {
		var readfds unix.FdSet
		readfds.Set(fd)
		n, err := unix.Select(fd+1, &readfds, nil, nil, &tv)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, errGHStatusReport
		}
		break
	}
	var b [1]byte
	for {
		n, err := unix.Read(fd, b[:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, io.EOF
		}
		return b[0], nil
	}
}

// ghReadNextResponse ports termenv readNextResponse: an OSC reply ends at BEL
// or at the ESC of its string terminator, a cursor position reply at 'R'.
func ghReadNextResponse(fd int) (string, bool, error) {
	start, err := ghReadNextByte(fd)
	if err != nil {
		return "", false, err
	}
	for start != 0x1b {
		if start, err = ghReadNextByte(fd); err != nil {
			return "", false, err
		}
	}
	response := string(start)
	tpe, err := ghReadNextByte(fd)
	if err != nil {
		return "", false, err
	}
	response += string(tpe)
	var osc bool
	switch tpe {
	case '[':
	case ']':
		osc = true
	default:
		return "", false, errGHStatusReport
	}
	for {
		b, err := ghReadNextByte(fd)
		if err != nil {
			return "", false, err
		}
		response += string(b)
		if osc {
			if b == '\a' || strings.HasSuffix(response, "\x1b") {
				return response, true, nil
			}
		} else if b == 'R' {
			return response, false, nil
		}
		if len(response) > 25 {
			return "", false, errGHStatusReport
		}
	}
}

// ghXTermColor ports termenv xTermColor followed by go-colorful Hex parsing
// ("#rrggbb" from the first two hex digits of each channel).
func ghXTermColor(s string) (r, g, b float64, ok bool) {
	if len(s) < 24 || len(s) > 25 {
		return 0, 0, 0, false
	}
	switch {
	case strings.HasSuffix(s, "\a"):
		s = strings.TrimSuffix(s, "\a")
	case strings.HasSuffix(s, "\x1b"):
		s = strings.TrimSuffix(s, "\x1b")
	case strings.HasSuffix(s, "\x1b\\"):
		s = strings.TrimSuffix(s, "\x1b\\")
	default:
		return 0, 0, 0, false
	}
	s = s[4:]
	const prefix = ";rgb:"
	if !strings.HasPrefix(s, prefix) {
		return 0, 0, 0, false
	}
	parts := strings.Split(strings.TrimPrefix(s, prefix), "/")
	if len(parts) < 3 {
		return 0, 0, 0, false
	}
	var ch [3]float64
	for i := range ch {
		if len(parts[i]) < 2 {
			return 0, 0, 0, false
		}
		v, okHex := ghParseHexByte(parts[i][:2])
		if !okHex {
			// go-colorful returns black for an unparsable color.
			return 0, 0, 0, true
		}
		ch[i] = float64(v) / 255
	}
	return ch[0], ch[1], ch[2], true
}

func ghParseHexByte(s string) (int, bool) {
	v := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			v = v*16 + int(c-'0')
		case c >= 'a' && c <= 'f':
			v = v*16 + int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v = v*16 + int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

// redetect is cli/cli v2.107.0 IOStreams.DetectTerminalTheme, which the
// view commands call again after fetching: it asks the terminal once more.
func (p *ghThemeProbe) redetect() {
	if p == nil {
		return
	}
	p.done = false
	p.resolve()
}

// ghHSLLightness is go-colorful Color.Hsl's lightness: (max+min)/2.
func ghHSLLightness(r, g, b float64) float64 {
	return (max(r, g, b) + min(r, g, b)) / 2
}

// ghThemeTriggerWriter runs the theme query before the first byte gw writes
// to stdout or stderr, as gh builds its color scheme before printing.
type ghThemeTriggerWriter struct {
	w     io.Writer
	probe *ghThemeProbe
}

func (t ghThemeTriggerWriter) Write(p []byte) (int, error) {
	t.probe.resolve()
	return t.w.Write(p)
}

func (t ghThemeTriggerWriter) Fd() uintptr {
	if f, ok := t.w.(fdProvider); ok {
		return f.Fd()
	}
	return ^uintptr(0)
}
