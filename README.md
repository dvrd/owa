# owa

This is the owa library, imported as `shared:whatsapp`.

Daily commits go on `develop`. Releases are described in [docs/releases.md](docs/releases.md).

The compiler pin is the revision in `ODIN_VERSION`.

`task check` is the locked suite. `task test` is an alias of `task check` and stays the full locked suite. `task check:local` uses the local compiler and local shared packages.

How the checks run, and the function catalog, are in [Running checks](docs/functions/README.md#running-checks).
