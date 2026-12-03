# Publishing owa

Use `develop`, the default branch, for daily commits and feature PRs. Push to `develop` as often as needed. Each push updates the open release PR for that branch.

When preparing a release, open one PR from this repository's `develop` into `main`. You can keep it in draft while collecting changes. Choose a title that reflects the largest change in the batch, mark it ready, and merge. Use **Create a merge commit** to preserve the ancestry of the long-lived branches. The merge publishes one Git tag and one GitHub Release at the merged commit. Consumers can pin that tag in KRS.

The release PR title determines the bump:

| PR title | Example starting at `v0.2.0` |
| --- | --- |
| `feat: add contact lookup` or `feat(contacts): add lookup` | `v0.3.0` |
| `feat!: change the contact API` or `fix(contacts)!: change lookup results` | `v0.3.0` |
| Any other title, including `fix:`, `docs:` and `ci:` | `v0.2.1` |

While the version is below `v1.0.0`, a breaking title is a minor bump like a feature. The workflow never creates `v1.0.0`. That release marks a stable API and is tagged by hand once it has been agreed. From `v1.0.0` on, a breaking title raises the major version.

If publication fails, rerun **Release owa** in GitHub Actions. It resumes from the last published version and processes outstanding merges in order. The protocol watcher keeps its own checksum-based tags.

Release owa also starts from `workflow_dispatch` with required inputs `merge_sha` and `pr_title`, for a merge commit already on `main`, when `pull_request_target` does not run.

## Checking the release inputs

The Taskfile invokes the Odin program in `tools/ci`. To run the tools directly, build once with `odin build tools/ci -out:/tmp/owa-ci` and invoke the binary from the repository root. For example, `/tmp/owa-ci test --package tests/unit` runs the library suite and `/tmp/owa-ci locked` runs the release checks.

The default `task check` and the pre-push hook use the same locked runner. Use `task check:local -- --shared /path/to/shared` to test a development checkout.

Run `task check:locked` with the compiler revision in `ODIN_VERSION` and Git access to the Surf and async repositories. The runner fetches the locked tags, reads the exact commits, verifies the package digests, runs the suites and compiles the private audio example. To work offline, set `OWA_LOCKED_REPOS` to the directory containing the two Git clones or `OWA_LOCKED_SHARED` to an installed package mirror. Vet runs on owa, Surf, and owa’s tools, examples and tests. The released async sources have vet diagnostics with owa’s pinned compiler. The package manifest records each locked tag, commit, and digest. [Release dependencies](../.krs/packages.json)

The GitHub Actions job `owa locked tests` targets pull requests to develop and main. It checks out the exact commits and supplies a read-only deploy key for async in `OWA_ASYNC_DEPLOY_KEY`. The WebSocket codec used by the fixtures ships in async.
