//go:build !(js && wasm)

// Command playground is the in-browser demo of toolsentry. It only does
// something useful when compiled to WebAssembly (make web).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "playground: build with GOOS=js GOARCH=wasm (make web)")
	os.Exit(2)
}
