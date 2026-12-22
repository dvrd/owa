# Odin imports

Omit the alias when it repeats the last component of the import path. Write `import "core:encoding/endian"` and `import "shared:surf"`. Use an explicit alias when the code needs a different local name.

# Odin block spacing

Leave a blank line between the closing `}` of a completed brace-delimited construct and the next statement or declaration. This applies to structs, procedures, control-flow statements, and braced literals, including single-line forms.

The only exception is an `if` immediately followed by a `defer` that frees memory. Keep those lines together:

```odin
data, err := os.read_entire_file(path, context.allocator)
if err != nil {
	return err
}
defer delete(data)

process(data)
```

Leave a blank line after every complete `defer` statement, including between consecutive defers and before a closing brace. For a deferred block, place the blank line after its closing brace.

# Checks

Run the locked suite with `task check`. `task check:local` uses the local compiler and local shared packages. The commands and test paths are in [Running checks](docs/functions/README.md#running-checks).

# Releases

`develop` merges to `main` by pull request, as a merge commit with GitHub's default subject (`gh pr merge N --merge`). A squash, a rebase or an edited subject publishes nothing. The merge publishes the owa release and its tag, and the protocol watcher when it changed (`.github/workflows/release.yml`, the same flow as saba and surf). Commit subjects determine the version. Never tag or publish by hand. See [Publishing owa](docs/releases.md).
