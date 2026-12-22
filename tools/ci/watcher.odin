package main

import "core:fmt"
import "core:os"

capture :: proc(command: []string) -> (output: string, err: os.Error) {
	state, stdout, stderr := os.process_exec({command = command}, context.allocator) or_return
	if state.exit_code != 0 {
		fmt.eprint(string(stderr))
		return "", .Invalid_Command
	}

	return string(stdout), nil
}

// Build the released watcher for the host with the pinned compiler and locked packages.
build_watcher :: proc(args: []string) -> os.Error {
	if len(args) != 1 {
		fmt.eprintln("Usage: task protocol:build -- OUTPUT")
		return .Invalid_Command
	}

	work := os.make_directory_temp("", "owa-watcher-*", context.allocator) or_return
	defer os.remove_all(work)

	compiler, shared := locked_toolchain(work) or_return
	return run(
		{
			compiler,
			"build",
			"tools/protocol_watcher/src",
			fmt.aprintf("-collection:shared=%s", shared),
			"-microarch:generic",
			"-use-single-module",
			"-o:speed",
			"-source-code-locations:filename",
			"-vet",
			OWA_VET_PACKAGES,
			"-warnings-as-errors",
			fmt.aprintf("-out:%s", args[0]),
		},
	)
}
