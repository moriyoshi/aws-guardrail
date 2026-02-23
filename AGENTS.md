# Rules and protocols

# Documents for coding agents

* [./.agents/docs/DESIGN.md](./.agents/docs/DESIGN.md) ... design documents
* [./.agents/docs/IMPLEMENTATION.md](./.agents/docs/IMPLEMENTATION.md) ... implementation notes and workplan.
* [./.agents/docs/JOURNAL.md](./.agents/docs/JOURNAL.md) ... work journal.


## File Management

* When you'd make summary documents for your work, be sure to write them under `./.agent/docs`, not under `/tmp`.
* Temporary files should be created under `./.agent/tmp`, not under `/tmp`.
* ❌ Do not randomly create a binary under the version controlled directory through `go build ./cmd/s3router`. Always put it under `./.agent/tmp`.
* ❌ Never delete user files without permission. Only safe to delete: files YOU created in THIS session that are in `./.agent/tmp/`. Always ask first if unsure. Assume all pre-existing files belong to user.

## Documentation

* Try to write your work summary to one of the existing documents.
* ❌ Avoid editing any existing sections of PEER_REVIEW.md. You should rather just append texts to it.

## Testing

* Make sure that regression tests are ready for your fix.
* Use `github.com/stretchr/testify/assert` for Go code unit tests, and use pytest for integration tests.
* ❌ You shouldn't run the entire integration test suites at once. Or if you can spare them 2+ minutes, be patient with it. You should always specify `--maxfail=n` (n should be a number less than 10), and also be sure to specify `--lf` as well when you want to run the last failing tests.

## Git Workflow

* ❌ Don't resort to either `git checkout ...` or `git restore ...` relentlessly. Someone (or another coding agent) may have touched the files. Also, your past changes haven't been committed as you expected them to be.

## Go

### Path Handling

* Always use `path/filepath.Join()` for filesystem paths, never manual string concatenation.

  ❌ Don't do this:

  ```go
  dir + "/" + filename
  dir + "/" + certName + "/" + keyName
  ```

  ✅ Do this:

  ```go
  filepath.Join(dir, filename)
  filepath.Join(dir, certName, keyName)
  ```

  Why: `filepath.Join()` handles:
  - Cross-platform path separators (Windows uses `\`, Unix uses `/`)
  - Cleaning up redundant separators
  - Proper path semantics

  This applies everywhere in Go code — not just new code, but fix it when found.
