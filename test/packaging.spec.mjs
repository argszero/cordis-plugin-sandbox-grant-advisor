/**
 * Packaging guard: the published artifact must declare every bare specifier it
 * imports, must not declare packages it never imports, must actually ship the
 * files the manifest promises — and must describe its own compatibility range
 * the same way in the manifest and in the README.
 *
 * Every arm here is a defect this family has already shipped once:
 *
 * - A value import declared only in `devDependencies` resolves on the publishing
 *   machine and fails for a consumer with `ERR_MODULE_NOT_FOUND`.
 * - A `files` list that names the entry but not its modules publishes a package
 *   whose own relative imports are missing — reachability probes stay green
 *   while the artifact is wrong, so the check asks npm itself what the tarball
 *   will contain and then walks every relative import inside it.
 * - A peer range is a claim about versions nobody ran. It has twice been written
 *   too long (admitting lines where an imported symbol does not exist) and twice
 *   been quoted only partially in a README, which turns the documentation into
 *   the trap. Both halves are asserted against one list of supported lines.
 *
 * `npm pack --dry-run` is deliberate: it uses npm's own matcher, where a
 * hand-rolled glob would be the same guess the defect is made of.
 */

import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync, readdirSync, existsSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import semver from 'semver'

import { ACL_AGGREGATE_DISCUSSIONS, ACL_DISCUSSIONS, CIM_WMI_DISCUSSIONS, NATIVE_INIT_DISCUSSIONS, PTY_DISCUSSIONS, TEMP_ROOT_DISCUSSIONS, WORKSPACE_DENIAL_DISCUSSIONS } from '../lib/advice.js'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const manifest = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))

/**
 * The prerelease lines this plugin claims to work on.
 *
 * The first five are the floors of the range's `||` segments; the last two are the
 * builds the reports in this family ran on, kept so the range is checked against
 * a real release of the line rather than only against its own boundary. Adding a
 * line here without running the suite on it is how a wrong range gets published,
 * so the list is the contract, not the manifest — every entry above was probed
 * (`npm run test:probe-lines`) for the version that claims it.
 */
const SUPPORTED_LINES = ['0.1.2-rc.1', '0.1.3-alpha.2', '0.1.5-alpha.1', '0.1.6-alpha.1', '0.1.7-alpha.1', '0.1.7-rc.1', '0.1.7-rc.2', '0.2.1-alpha.2', '0.2.1-rc.3']

/** Every file under `dir` whose name ends with one of `extensions`. */
function walk(dir, extensions, found = []) {
  if (!existsSync(dir)) return found
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) walk(path, extensions, found)
    else if (extensions.some(extension => entry.name.endsWith(extension))) found.push(path)
  }
  return found
}

/** Specifiers reached by static import/export, dynamic `import()`, and `require()`. */
function allSpecifiers(source) {
  const specifiers = new Set()
  const patterns = [
    /(?:^|[\s;{])(?:import|export)\s[^'"]*?from\s*['"]([^'"]+)['"]/g,
    /(?:^|[\s;(=])(?:import|require)\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
    /(?:^|[\s;{])import\s*['"]([^'"]+)['"]/g,
  ]
  for (const pattern of patterns) {
    for (const match of source.matchAll(pattern)) specifiers.add(match[1])
  }
  return [...specifiers]
}

/** Bare (installable) specifiers only: relative targets and `node:` builtins are not packages. */
function bareSpecifiers(source) {
  return allSpecifiers(source).filter(specifier => !specifier.startsWith('.') && !specifier.startsWith('/') && !specifier.startsWith('node:'))
}

/** The package a specifier resolves to: `@scope/name` or `name`, subpath dropped. */
function packageOf(specifier) {
  const segments = specifier.split('/')
  return specifier.startsWith('@') ? segments.slice(0, 2).join('/') : segments[0]
}

const runtimeDeclared = new Set([
  ...Object.keys(manifest.dependencies ?? {}),
  ...Object.keys(manifest.peerDependencies ?? {}),
])

/** The harness packages whose API this plugin is compiled against. */
const dshPeers = Object.keys(manifest.peerDependencies ?? {}).filter(name => name.startsWith('@deepseek-ai/dsh-'))

const sourceFiles = [...walk(join(ROOT, 'src'), ['.ts']), ...walk(join(ROOT, 'lib'), ['.js'])]
const imported = new Set()
for (const file of sourceFiles) {
  for (const specifier of bareSpecifiers(readFileSync(file, 'utf8'))) imported.add(packageOf(specifier))
}

/** What npm itself would put in the tarball. */
function packedPaths() {
  const output = execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], { cwd: ROOT, encoding: 'utf8' })
  const parsed = JSON.parse(output)
  const entry = Array.isArray(parsed) ? parsed[0] : parsed
  return new Set(entry.files.map(file => file.path))
}

test('the guard has something to guard', () => {
  // A walk that silently finds nothing would make every assertion below vacuous.
  const relative = sourceFiles.flatMap(file => allSpecifiers(readFileSync(file, 'utf8')).filter(specifier => specifier.startsWith('.')))
  assert.ok(sourceFiles.some(file => file.endsWith(join('src', 'index.ts'))), 'src/index.ts must be scanned')
  assert.ok(sourceFiles.some(file => file.endsWith(join('lib', 'index.js'))), 'lib/index.js must be built and scanned')
  assert.ok(imported.size >= 1, `expected at least one bare import, saw ${imported.size}`)
  assert.ok(relative.length >= 3, `expected the entry to import its own modules, saw ${relative.length} relative specifiers`)
})

test('every bare import in the published artifact is a runtime dependency', () => {
  const undeclared = [...imported].filter(name => !runtimeDeclared.has(name))
  assert.deepEqual(
    undeclared,
    [],
    `imported by shipped code but declared only in devDependencies (or nowhere): ${undeclared.join(', ')}`
      + ' — a consumer installing this package by name gets ERR_MODULE_NOT_FOUND',
  )
})

test('no runtime dependency is declared without being imported', () => {
  const unused = [...runtimeDeclared].filter(name => !imported.has(name))
  assert.deepEqual(unused, [], `declared but never imported by shipped code: ${unused.join(', ')}`)
})

test('every harness peer range admits exactly the lines this plugin claims, and no next major', () => {
  // Every `@deepseek-ai/dsh-*` peer is a claim about versions this plugin was
  // run against — `dsh-agent` and `dsh-tools` are imported for their types, and
  // those types are what the shipped `.d.ts` compiles against, so they carry the
  // same claim as the runtime peer. Checking only one of them is how a range that
  // admits a line nobody ran gets published.
  assert.ok(dshPeers.length >= 3, `expected the harness peers to be declared, saw ${dshPeers.join(', ')}`)
  for (const name of dshPeers) {
    const range = manifest.peerDependencies[name]
    assert.ok(typeof range === 'string' && range.length > 0, `${name} must carry a range`)
    for (const line of SUPPORTED_LINES) {
      assert.ok(semver.satisfies(line, range), `the peer range for ${name} rejects ${line}, which the README claims`)
    }
    assert.ok(!semver.satisfies('0.2.0', range), `the peer range for ${name} must not admit the next minor line`)
  }
})

test('the README quotes the range it is describing, in full', () => {
  const readme = readFileSync(join(ROOT, 'README.md'), 'utf8')
  // A README that quotes only the first `||` segment is a trap: it admits one
  // line where the published range admits five.
  for (const name of dshPeers) {
    assert.ok(readme.includes(manifest.peerDependencies[name]), `the README must quote the ${name} range verbatim`)
  }
  for (const line of ['0.1.7', '0.1.5']) {
    assert.ok(readme.includes(line), `the README must name the ${line} line it was verified against`)
  }
})

test('the advertised install spec names this version, and names it once', () => {
  const readme = readFileSync(join(ROOT, 'README.md'), 'utf8')
  // The repository install spec is the only channel this package has (the
  // registry copy stops at 0.27.0 and the runtime refuses it), and no script runs
  // at install time — so the ref that spec names IS the code a consumer gets. An
  // unpinned spec re-points at every later push, and a spec pinned to the wrong
  // tag installs an advisory this version does not contain. The version it names
  // is therefore asserted against the manifest rather than trusted, and it is
  // asserted as the only one: a second line quoting an older version is a reader
  // installing that one.
  const tagged = [...readme.matchAll(/github:argszero\/cordis-plugin-sandbox-grant-advisor#([^\s`)]+)/g)].map(match => match[1])
  assert.ok(tagged.length >= 1, 'the README advertises no pinned `github:` spec, so a consumer cannot install this version reproducibly')
  for (const ref of tagged) {
    assert.equal(ref, `v${manifest.version}`, `the README advertises ${ref} while the manifest is ${manifest.version}`)
  }
  assert.ok(!/github:argszero\/cordis-plugin-sandbox-grant-advisor(?!\S*#)/.test(readme), 'the README still carries an unpinned `github:` spec beside the pinned one')
})

test('the tarball carries the entry, its modules, the bundle patch, and the type declarations', () => {
  const paths = packedPaths()
  for (const required of ['package.json', 'lib/index.js', 'lib/signature.js', 'lib/advice.js', 'lib/state.js', 'lib/mode.js', 'lib/types/index.d.ts', 'lib/types/signature.d.ts', 'lib/types/mode.d.ts', 'cordis.patch.yml', 'README.md', 'LICENSE']) {
    assert.ok(paths.has(required), `npm pack omits ${required} (declared in "files"): ${[...paths].join(', ')}`)
  }
  // `tools/` is pointed at from three published carriers — the README's own text,
  // the bundle patch's header, and the native-init advisory's rendered advice — so a
  // `files` list that leaves it out publishes a package whose every pointer to it
  // resolves to nothing on the reader's disk. The list is read from the directory
  // rather than written here: a script added to `tools/` and not declared is the same
  // defect one release later.
  const instruments = [...readdirSync(join(ROOT, 'tools')).filter(name => name.endsWith('.mjs')).map(name => `tools/${name}`), 'tools/README.md']
  assert.ok(instruments.length >= 7, `expected the instruments and their README on disk, saw ${instruments.join(', ')}`)
  for (const required of instruments) {
    assert.ok(paths.has(required), `npm pack omits ${required} (declared in "files"): ${[...paths].join(', ')}`)
  }
  assert.ok(![...paths].some(path => path.startsWith('test/') || path.startsWith('src/') || path.startsWith('scripts/')), 'source, tests and scripts stay unpublished')
})

test('every manifest entry point is in the tarball, and the patch names this plugin', () => {
  const paths = packedPaths()
  assert.ok(paths.has(manifest.main), `"main" (${manifest.main}) is not in the tarball`)
  assert.ok(paths.has(manifest.types), `"types" (${manifest.types}) is not in the tarball`)
  assert.equal(manifest.dsh.bundle.patch, './cordis.patch.yml', 'the bundle patch declaration points at the shipped file')
  const patch = readFileSync(join(ROOT, 'cordis.patch.yml'), 'utf8')
  assert.ok(patch.includes(manifest.name), 'the bundle patch must mount this package by name')
  assert.ok(patch.includes('sandbox-grant-advisor'), 'the bundle patch must use this plugin\'s id')
})

test('the shipped bundle patch describes the family the advice module covers, and the remedy it recommends', () => {
  // The patch is published prose: a reader mounting the plugin reads it before any
  // advisory fires. It was written when the family had three reports and one
  // remedy, and it then kept saying so through every later release — three
  // families, twelve reports and a remedy forked on ownership arrived in the
  // advisory and in the README while this file stayed as it was first written.
  // Nothing caught it, because the only assertion here was that the file exists
  // and names the package: a published surface with no assertion is where the
  // stale text lives. These two assertions are derived from the module rather
  // than spelled out, so the patch cannot drift from what the plugin says.
  const patch = readFileSync(join(ROOT, 'cordis.patch.yml'), 'utf8')
  const tracked = ACL_DISCUSSIONS.match(/#\d+/g) ?? []
  assert.ok(tracked.length >= 10, `expected the advice module to name the family, read ${tracked.length}`)
  for (const id of tracked) {
    assert.ok(patch.includes(id), `the bundle patch never names ${id}, which the advisories cover: the mount instructions describe a smaller family than the plugin`)
  }
  // All seven families, not only the first: the patch documents what the plugin
  // recognizes, and a family whose threads are missing from it is a family the
  // mount instructions do not admit exists. The last release that added threads
  // to the second and third families left this file behind for exactly that
  // reason — only the first list was wired to an assertion.
  for (const [name, discussions] of [['the persistent-shell family', PTY_DISCUSSIONS], ['the native-init family', NATIVE_INIT_DISCUSSIONS], ['the workspace-denial family', WORKSPACE_DENIAL_DISCUSSIONS], ['the temp-root family', TEMP_ROOT_DISCUSSIONS], ['the CIM/WMI family', CIM_WMI_DISCUSSIONS], ['the aggregate-refusal family', ACL_AGGREGATE_DISCUSSIONS]]) {
    for (const id of discussions.match(/#\d+/g) ?? []) {
      assert.ok(patch.includes(id), `the bundle patch never names ${id} (${name}), which the advisories cover`)
    }
  }
  assert.ok(/\(Get-Acl/.test(patch), 'the bundle patch does not hand over the ownership check its remedy is forked on')
  assert.ok(/\(WO\)/.test(patch), 'the bundle patch does not name the narrow right; the broad one-liner is the remedy that is refused on a directory the caller does not own')
  // The fourth family forks three ways since 0.14.0, and the third branch is the
  // only one whose remedy is not a diagnosis to read but an action the user takes:
  // a mount instruction that stops at the two propagation halves describes a
  // smaller family than the plugin covers, and drops the one recovery it has.
  assert.ok(/THE ROOT ITSELF REFUSED/.test(patch), 'the bundle patch does not describe the fourth family\'s third branch')
  assert.ok(/restart the desktop/i.test(patch), 'the bundle patch never names the recovery the third branch has')
  // …and since 0.22.0 that second branch covers TWO shapes, which a reader who
  // stops at the breadth will miss. The patch has to carry the read that separates
  // them, and it has to say whose the one relabel command in it is — the patch is
  // where a mounting operator reads the family first, and an attributed proposal
  // read as this plugin's remedy is the confidently wrong cause in the other
  // direction.
  assert.ok(/NEITHER — no ACE and no\s+#\s+label/.test(patch), 'the bundle patch does not describe the wider shape the second breadth covers')
  assert.ok(/Breadth is the first cut, not the last: ask the read\s+#\s+whenever the root still writes\./.test(patch), 'the bundle patch does not hand over the read that separates the two shapes')
  assert.ok(/recorded as the\s+#\s+reporter's/.test(patch), 'the bundle patch prints a relabel command without saying whose it is')
  assert.ok(/ERROR_NONE_MAPPED 1332, a ceiling that extends to the removal side/.test(patch), 'the bundle patch drops the ceiling that bounds the proposed relabel')
  // The fifth family's whole remedy is one environment change, and its two
  // producers are the fact a maintainer needs: a mount instruction that describes
  // the refusal without either would leave the reader with a diagnosis and no way
  // to act on it — which is exactly the shape #9175 reported.
  assert.ok(/%TMP%/.test(patch), 'the bundle patch never names the environment lever the temp-root remedy turns on')
  assert.ok(/GetTempPathW/.test(patch), 'the bundle patch does not say why `%TMP%` is the lever')
  assert.ok(/two producers/i.test(patch), 'the bundle patch does not state that one sentence has two producers, which a fix must satisfy')
  // And the first family's independent confirmation, which is the difference
  // between a reading of the source and a measurement of it.
  assert.ok(/confirmed from outside/.test(patch), 'the bundle patch does not carry the independent confirmation of the missing right')
  // The sixth family is the one whose mechanism the harness documents, so the
  // patch has to say what the family adds on top of that sentence rather than
  // retell it: the two shapes that answer wrongly with no error, and the
  // measured native substitutes. A mount instruction carrying only the code
  // would tell a reader what failed and not what to run instead, which is the
  // half #9272 asked for first.
  assert.ok(/0x80041003/.test(patch), 'the bundle patch does not name the status code the sixth family is recognized by')
  assert.ok(/Get-PSDrive/.test(patch), 'the bundle patch does not name the silent wrong-value shape the sixth family warns about')
  assert.ok(/SilentlyContinue/.test(patch), 'the bundle patch does not name the error-suppression shape that turns a refusal into an empty result')
  assert.ok(/netstat -ano/.test(patch), 'the bundle patch does not hand over a measured native substitute')
  // The seventh family's whole point is that the surfaced line cannot name a
  // cause, so a mount instruction that presents the sentence as a diagnosis
  // would teach the reader the opposite of what the text it loads says. The three
  // things asserted here are the three the advisory is built on: what the line
  // is (an `AggregateError` message), why that matters (the members are where the
  // code and the directory are), and the candidate a listing settles before any
  // privilege is involved (the per-path lock).
  assert.ok(/AggregateError/.test(patch), 'the bundle patch does not say what the seventh family\'s line actually is')
  assert.ok(/by construction/i.test(patch), 'the bundle patch does not say the missing code and directory are missing by construction rather than by accident')
  assert.ok(/dsh-acl-locks/.test(patch), 'the bundle patch does not name the per-path lock directory, the one candidate a directory listing can settle')
  assert.ok(/no ACL AT ALL/i.test(patch), 'the bundle patch does not say the lock candidate needs no ACL work, which is why it is ordered first')
})

test('the two published copies carry the withdrawn rule and the statement that replaced it', () => {
  // 0.24.0 withdraws the restricting-list rule the plugin announced in 0.20.0, and
  // the README and the bundle patch are where a mounting operator reads the family
  // before any advisory fires. Both carried the rule and the one-part trustee
  // reading beside it; a release that fixes the advisory's rendered text and leaves
  // these two behind re-publishes the retracted conclusion, which is exactly the
  // drift the patch's own drift guard was added for.
  const readme = readFileSync(join(ROOT, 'README.md'), 'utf8')
  const patch = readFileSync(join(ROOT, 'cordis.patch.yml'), 'utf8')
  for (const [file, text] of [['README.md', readme], ['cordis.patch.yml', patch]]) {
    assert.ok(/withdraw/i.test(text), `${file} does not say the restricting-list rule is withdrawn`)
    assert.ok(/WITHDRAWS|withdraws/.test(text), `${file} keeps the retracted rule without naming the withdrawal`)
    assert.ok(/enabled\s+group of the (?:restricted\s+)?token/i.test(text), `${file} does not carry part (a) of the conjunction`)
    assert.ok(/also be carried in the restricting list/i.test(text), `${file} does not carry part (b) of the conjunction`)
    assert.ok(/still carry the logon SID and/i.test(text), `${file} does not carry part (c) of the conjunction`)
    assert.ok(/path-derived SID (?:can never be|is never) an enabled group/.test(text), `${file} does not keep the reason no setting repairs it`)
  }
  // The retracted rule is a claim about the LIST, and both copies still describe the
  // list; what must not survive is the sentence, so it is asserted absent in each.
  for (const [file, text] of [['README.md', readme], ['cordis.patch.yml', patch]]) {
    assert.ok(
      !/dies exactly when the list carries a SID that is not an enabled group/.test(text),
      `${file} still states the retracted rule as a rule`,
    )
  }
})

test("the two published copies carry 0.26.0's corrections, not the text they replace", () => {
  // The same reason as the test above, one release later: the README and the bundle
  // patch are the two places a mounting operator reads the family before any advisory
  // fires, so a correction that lands in the rendered advice alone is re-published
  // every release. Each assertion below is one correction — the logon entry's mask,
  // the thread the measurement is credited to, and the SetTokenInformation citation
  // that 0.24.0 stopped printing and 0.26.0 restores in its measured form.
  const readme = readFileSync(join(ROOT, 'README.md'), 'utf8')
  const patch = readFileSync(join(ROOT, 'cordis.patch.yml'), 'utf8')
  for (const [file, text] of [['README.md', readme], ['cordis.patch.yml', patch]]) {
    assert.ok(text.includes('0xA0000000'), `${file} does not carry the logon entry's mask`)
    assert.ok(
      !/the logon SID at `0x10000000`/.test(text),
      `${file} still gives the logon entry the two ambient trustees' mask`,
    )
    assert.ok(/#8497/.test(text), `${file} does not credit the thread the default-DACL candidate was filed in`)
    assert.ok(/#9626/.test(text), `${file} drops #9626 entirely, which is still this family's producer-2 isolation`)
    assert.ok(
      !/reporter in \[`#9626`\]'s thread/.test(text),
      `${file} still credits the three-part statement to a thread that carries none of its rows`,
    )
    // The two copies spell the call differently on purpose — the README quotes the
    // probe's own invocation with its arguments, the patch names the information
    // class — so the assertion is on the call rather than on one spelling of it.
    assert.ok(/SetTokenInformation\(/.test(text), `${file} does not cite the measured refusal`)
    assert.ok(/reason not traced/.test(text), `${file} cites the refusal without the scope it was measured with`)
  }
})

test('every relative import inside the tarball resolves to a file the tarball contains', () => {
  const paths = packedPaths()
  let checked = 0
  for (const file of [...paths].filter(path => path.startsWith('lib/') && path.endsWith('.js'))) {
    for (const specifier of allSpecifiers(readFileSync(join(ROOT, file), 'utf8'))) {
      if (!specifier.startsWith('.')) continue
      checked += 1
      const target = resolve(ROOT, dirname(file), specifier)
      const candidates = [target, `${target}.js`, join(target, 'index.js')]
      assert.ok(
        candidates.some(candidate => paths.has(resolve(candidate).slice(ROOT.length + 1))),
        `${file} imports ${specifier}, which the tarball does not contain`,
      )
    }
  }
  assert.ok(checked >= 3, `expected to check the entry's own modules, checked ${checked}`)
})
