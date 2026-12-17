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

//go:embed baxter-approved.svg
var ApprovedSVG []byte

//go:embed baxter-approved-dark.svg
var ApprovedDarkSVG []byte

//go:embed baxter-declined.svg
var DeclinedSVG []byte

//go:embed baxter-declined-dark.svg
var DeclinedDarkSVG []byte
