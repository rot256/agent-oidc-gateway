// Package resources embeds the Baxter logos used by the owner UI.
package resources

import _ "embed"

// LogoSVG is the monochrome logo for light backgrounds.
//
//go:embed baxter.svg
var LogoSVG []byte

// LogoDarkSVG is the monochrome logo for dark backgrounds.
//
//go:embed baxter-dark.svg
var LogoDarkSVG []byte
