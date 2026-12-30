// Command emulator serves the emulator of plugin-dependabot.
package main

import (
	"github.com/compliance-framework/ccf-plugin-harness/kit"

	emulator "github.com/compliance-framework/plugin-dependabot/emulator"
)

func main() { kit.Main(emulator.Contract, emulator.Register) }
