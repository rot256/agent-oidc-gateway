//go:build darwin

package main

import (
	"os"
)

func shrinkTestPipeBuffer(*os.File) {}
