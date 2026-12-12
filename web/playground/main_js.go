//go:build js && wasm

// Command playground is the in-browser demo of toolsentry, compiled to
// WebAssembly. It registers one JavaScript function and then blocks so the
// Go runtime stays alive to serve calls.
package main

import "syscall/js"

func main() {
	js.Global().Set("toolsentryAnalyze", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 || args[0].Type() != js.TypeString {
			return js.Null()
		}
		return analyze(args[0].String())
	}))
	js.Global().Call("dispatchEvent", js.Global().Get("Event").New("toolsentry-ready"))
	select {}
}
