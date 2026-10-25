/**
 * Shipped-build guard: the `lib/` a `github:` consumer installs must be the build
 * of the `src/` in the same commit.
 *
 * `lib/` is committed here because the alternative is closed off. A `prepare`
 * script makes an install two steps against pnpm — it refuses a git dependency's
 * build script until the package is allowed in the consumer's `pnpm-workspace.yaml`
 * under a key the error message prints, and that key names both the resolved URL
 * *and* the commit, so every later commit here invalidated a consumer's profile
 * config (0.27.1 → 0.27.2). Committing the build removes the step, and it makes
 * these bytes the only artifact a consumer ever executes.
 *
 * Nothing here compared the two. `pretest` runs `tsc` before the suite, which
 * regenerates every file in `lib/` from `src/` first, so an assertion reading
 * `lib/` off the disk is reading a file that was written seconds earlier by the
 * same toolchain it is checking. A commit that edits `src/` and forgets to rebuild
 * therefore ships the previous advisory — every family, every remedy, every
 * retraction — to every consumer, and the suite reports the change as tested.
 *
 * What the existing arms do see is narrower than that, and the difference is worth
 * stating because it is why this file had to exist: two specs pin the *prose* the
 * module renders (`a confined Windows child … is necessary and NOT sufficient`),
 * so an edit to a pinned sentence is caught even though it was never rebuilt — the
 * assertion is against the regenerated text. A change carried only in the emitted
 * code has no such pin, and on this tree it leaves all 193 existing tests green
 * while the committed `lib/` still describes the old advisory. That is the shape
 * this repository has already paid for twice on other published surfaces: the
 * assertion-free file is where the stale text lives.
 *
 * So these arms read the build out of git rather than off the disk. `git show
 * HEAD:<path>` is the byte string a consumer receives; `<path>` is the byte string
 * `tsc` just produced; a difference between them is the defect, and the message
 * names the file and the first offset where they part.
 *
 * A tree with no git object store — an extracted tarball, a vendored copy — cannot
 * answer the question at all, so it says that and skips. A skip here is not a pass:
 * it is the one state in which this guard was not run.
 */

import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const manifest = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))

/** Run git in the repository root and return its stdout as bytes. */
function git(args) {
  return execFileSync('git', args, { cwd: ROOT, encoding: 'buffer', stdio: ['ignore', 'pipe', 'pipe'] })
}

/** The bytes of `path` as committed at `HEAD`, or `null` when this tree has no such object. */
function committed(path) {
  try {
    return git(['show', `HEAD:${path}`])
  } catch {
    return null
  }
}

/** Offset of the first byte where two buffers differ, or -1 when they are identical. */
function firstDifference(left, right) {
  const shorter = Math.min(left.length, right.length)
  for (let index = 0; index < shorter; index += 1) {
    if (left[index] !== right[index]) return index
  }
  return left.length === right.length ? -1 : shorter
}

const sourceModules = readdirSync(join(ROOT, 'src'))
  .filter(name => name.endsWith('.ts'))
  .map(name => name.slice(0, -'.ts'.length))
  .sort()

/** Every file the build must produce from `src/`, in the two shapes `tsc` emits. */
const built = sourceModules.flatMap(name => [`lib/${name}.js`, `lib/types/${name}.d.ts`])

/** Whether this tree is a git checkout at all — a different question from whether the build is committed. */
function hasCommitHistory() {
  try {
    git(['rev-parse', '--verify', 'HEAD'])
    return true
  } catch {
    return false
  }
}

const NO_HISTORY = hasCommitHistory()
  ? false
  : 'this tree carries no git history, so the committed build cannot be compared with the built one'

test('the guard has something to guard', () => {
  // A walk that found nothing would make every comparison below vacuous, and a
  // guard that cannot fail is how the defect it exists for gets published.
  assert.ok(sourceModules.length >= 5, `expected the source modules, read ${sourceModules.join(', ') || 'none'}`)
  const missing = built.filter(path => !existsSync(join(ROOT, path)))
  assert.deepEqual(missing, [], `the build did not produce ${missing.join(', ')} — tsc ran, so this is a broken emit rather than a stale commit`)
})

test('every module a consumer installs is the build of the module in this commit', { skip: NO_HISTORY }, () => {
  for (const name of sourceModules) {
    const path = `lib/${name}.js`
    const head = committed(path)
    assert.ok(head, `${path} is not committed, and a \`github:\` install runs no build: the package would arrive without its own module`)
    const live = readFileSync(join(ROOT, path))
    const offset = firstDifference(head, live)
    assert.equal(
      offset,
      -1,
      `${path} on disk is ${live.length} bytes and the committed build is ${head.length} bytes; they part at byte ${offset}. ` +
      `Run \`npm run build\` and commit lib/ — until then every consumer of this package runs the advisory this commit does not carry.`,
    )
  }
})

test('every type declaration a consumer resolves is the build of the source it describes', { skip: NO_HISTORY }, () => {
  for (const name of sourceModules) {
    const path = `lib/types/${name}.d.ts`
    const head = committed(path)
    assert.ok(head, `${path} is not committed, so the package's own "types" entry points at a file consumers do not receive`)
    const live = readFileSync(join(ROOT, path))
    const offset = firstDifference(head, live)
    assert.equal(offset, -1, `${path} on disk is ${live.length} bytes and the committed declaration is ${head.length} bytes; they part at byte ${offset}`)
  }
})

test('the build is committed rather than ignored, and no install hook stands in for it', { skip: NO_HISTORY }, () => {
  const tracked = git(['ls-files', 'lib']).toString('utf8').split('\n').filter(Boolean)
  assert.ok(tracked.length >= built.length, `expected all ${built.length} built files to be tracked, found ${tracked.length}`)
  for (const path of built) assert.ok(tracked.includes(path), `${path} is on disk but not tracked, so it is not in the commit a consumer installs`)

  // The hook half of the same defect: a build script is not a substitute for the
  // committed build, it is the route that made every commit invalidate a
  // consumer's configuration. Both cannot be claimed at once.
  const hooks = ['preinstall', 'install', 'postinstall', 'prepare'].filter(hook => hook in (manifest.scripts ?? {}))
  assert.deepEqual(hooks, [], `the package declares ${hooks.join(', ')}; pnpm refuses a git dependency that builds on install, and the committed build is what makes the hook unnecessary`)
})

test('no committed artifact is empty where its source is not', { skip: NO_HISTORY }, () => {
  // A tracked file of zero bytes satisfies every existence check in this
  // repository and installs as a module that exports nothing.
  for (const name of sourceModules) {
    for (const path of [`lib/${name}.js`, `lib/types/${name}.d.ts`]) {
      const head = committed(path)
      if (head === null) continue
      assert.ok(head.length > 0, `${path} is committed as an empty file, and \`src/${name}.ts\` is not empty`)
    }
  }
})
