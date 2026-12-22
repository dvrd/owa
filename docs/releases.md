# Publishing owa

Use `develop`, the default branch, for daily commits and feature PRs. Push to `develop` as often as needed. Each push updates the open release PR for that branch.

When preparing a release, open one PR from this repository's `develop` into `main`. You can keep it in draft while collecting changes. Mark it ready and merge it with **Create a merge commit**, keeping GitHub's default subject (`gh pr merge N --merge`). A squash, a rebase or an edited subject publishes nothing. Never tag a release by hand, except `v1.0.0`.

The push to `main` starts **Release owa**, the same flow as saba and surf. It waits for `owa locked tests` to pass on the head of the pull request, then publishes one Git tag and one GitHub Release at the merge commit. Consumers can pin that tag in KRS.

The commits since the last release determine the bump. The largest change wins, and the pull request title has no effect:

| Commits since the release | Example starting at `v0.2.0` |
| --- | --- |
| A `feat:` or `feat(contacts):` subject | `v0.3.0` |
| A `feat!:` or `fix(contacts)!:` subject, or a `BREAKING CHANGE:` footer | `v0.3.0` |
| Only other subjects, including `fix:`, `docs:` and `ci:` | `v0.2.1` |

While the version is below `v1.0.0`, a breaking change is a minor bump like a feature. The workflow never creates `v1.0.0`. That release marks a stable API and is tagged by hand once it has been agreed. From `v1.0.0` on, a breaking change raises the major version.

If publication fails, rerun the failed run of **Release owa**. The next merge also publishes whatever an earlier run left out.

## Protocol watcher

The same workflow then publishes the protocol watcher when its source, build command, locked packages or compiler revision changed. `.github/watcher-tag.sh` derives the `protocol-watch-` tag from those inputs. The daily scan derives the same tag from `main`, downloads that release and verifies its checksum file. Each release merge starts a scan with the current watcher. Nothing is published or committed by hand.

## Checking the release inputs

The Taskfile invokes the Odin program in `tools/ci`. To run the tools directly, build once with `odin build tools/ci -out:/tmp/owa-ci` and invoke the binary from the repository root. For example, `/tmp/owa-ci test --package tests/unit` runs the library suite and `/tmp/owa-ci locked` runs the release checks.

The default `task check` and the pre-push hook use the same locked runner. Use `task check:local -- --shared /path/to/shared` to test a development checkout.

Run `task check:locked` with the compiler revision in `ODIN_VERSION` and Git access to the Surf and async repositories. The runner fetches the locked tags, reads the exact commits, verifies the package digests, runs the suites and compiles the private audio example. To work offline, set `OWA_LOCKED_REPOS` to the directory containing the two Git clones or `OWA_LOCKED_SHARED` to an installed package mirror. Vet runs on owa, Surf, and owa’s tools, examples and tests. The released async sources have vet diagnostics with owa’s pinned compiler. The package manifest records each locked tag, commit, and digest. [Release dependencies](../.krs/packages.json)

The GitHub Actions job `owa locked tests` runs on pushes to develop and main. It also builds the watcher as the release does. It checks out the exact commits and supplies a read-only deploy key for async in `OWA_ASYNC_DEPLOY_KEY`. The WebSocket codec used by the fixtures ships in async.
