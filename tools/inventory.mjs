// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
// Refresh first-party changes only. Supplier changes require new build evidence.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { writeFile, rename, mkdtemp, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { verifyLicenseFiles } from './licenses.mjs'
import { dependencyBom } from './sbom.mjs'
import { regularBytes, sourceDigest, verifySource } from './verify-source.mjs'

const root = process.cwd()
const manifestPath = 'SOURCE-MANIFEST.json'
const bomPath = 'SBOM.cdx.json'
const read = path => regularBytes(root, path)
const json = async path => JSON.parse(await read(path))
const encode = item => Buffer.from(JSON.stringify(item, null, 2) + '\n')
const record = (path, bytes) => ({ path, bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') })

async function inventory(write) {
  const manifest = await json(manifestPath)
  const map = await json('COMPONENT-LICENSES.json')
  const tracked = execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8' }).split('\0').filter(Boolean)
  const expected = new Set([manifestPath, ...map.files.map(f => f.path), ...manifest.generated_artifacts.map(f => f.path)])
  for (const path of tracked) {
    if (!expected.delete(path)) throw new Error('Unmapped or duplicate tracked file ' + path)
  }
  if (expected.size) throw new Error('Missing from Git index ' + [...expected].join(', '))
  const notices = manifest.generated_artifacts.filter(f => f.path.startsWith('DEPENDENCY-NOTICES/'))
  if (!notices.length || manifest.generated_artifacts.length !== notices.length + 1 ||
      !manifest.generated_artifacts.some(f => f.path === bomPath)) throw new Error('Unexpected generated inventory')
  for (const entry of manifest.generated_artifacts) {
    const current = record(entry.path, await read(entry.path))
    if (entry.bytes !== current.bytes || entry.sha256 !== current.sha256) throw new Error('Changed artifact ' + entry.path)
  }
  const evidence = await json('DEPENDENCY-LICENSES.json')
  const hashes = new Map(notices.map(f => [f.path, f.sha256]))
  for (const module of evidence.modules) {
    for (const notice of module.notices) {
      if (hashes.get(notice.path) !== notice.sha256) throw new Error('Supplier notice mismatch ' + notice.path)
    }
  }
  const modules = evidence.modules.map(m => ({ Path: m.module, Version: m.version, Sum: m.checksum }))
  const sums = (await read('go.sum')).toString()
  const lock = await json('web/package-lock.json')
  function buildBom() {
    const bom = dependencyBom(manifest, modules, sums, lock, undefined, evidence)
    bom.metadata.component.properties.push({ name: 'agentgate:supplier-notice-files', value: String(notices.length) })
    return encode(bom)
  }
  if (!(await read(bomPath)).equals(buildBom())) throw new Error('SBOM differs from reviewed dependency records')
  if (write) {
    // An unstaged edit would record bytes absent from the next commit.
    execFileSync('git', ['diff', '--quiet', '--'], { stdio: 'inherit' })
    const previous = new Map(manifest.files.map(f => [f.path, f.sha256]))
    const files = []
    for (const { path } of map.files) files.push(record(path, await read(path)))
    for (const path of ['go.mod', 'go.sum', 'web/package.json', 'web/package-lock.json', 'DEPENDENCY-LICENSES.json']) {
      if (!previous.has(path) || previous.get(path) !== files.find(f => f.path === path)?.sha256) {
        throw new Error('New supplier evidence required for ' + path)
      }
    }
    manifest.files = files.sort((a, b) => a.path.localeCompare(b.path))
    await verifyLicenseFiles(root, manifest, map)
    manifest.source_sha256 = sourceDigest(files)
    manifest.source_id = 'agentgate-community-sha256:' + manifest.source_sha256
    const bytes = buildBom()
    manifest.generated_artifacts = [...notices, record(bomPath, bytes)]
    const tmp = await mkdtemp(join(root, '.inventory-'))
    try {
      for (const [path, content] of [[bomPath, bytes], [manifestPath, encode(manifest)]]) {
        await writeFile(join(tmp, path), content, { flag: 'wx' })
      }
      for (const path of [bomPath, manifestPath]) await rename(join(tmp, path), join(root, path))
    } finally {
      await rm(tmp, { recursive: true, force: true })
    }
  }
  const checked = await verifySource(root)
  await verifyLicenseFiles(root, checked, map)
  console.log(checked.source_id, checked.files.length, 'source files,', notices.length, 'supplier notices, SBOM and licenses verified')
}

const args = process.argv.slice(2)
if (args.length > 1 || args.length === 1 && args[0] !== '--write') throw new Error('Usage: node tools/inventory.mjs [--write]')
await inventory(args[0] === '--write')
