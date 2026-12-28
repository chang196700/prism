// Optional differential test, exclusively for the trusted, pinned fixtures.
// Generated sources live under target/ and are never part of Prism builds.
const fs = require('node:fs')
const path = require('node:path')
const tools = path.resolve('target/reference-tools')
const compiler = require(path.join(tools, 'node_modules/kaitai-struct-compiler'))
const yaml = require(path.join(tools, 'node_modules/yaml'))
const source = path.resolve('formats/ksy')
const output = path.join(tools, 'generated')
const manifest = fs.readFileSync(path.join(source, 'SHA256SUMS'), 'utf8').trim()
const paths = new Set(manifest.split(/\r?\n/).map(line => line.split(/\s+/)[1]))
const entries = ['network/ipv4_packet', 'network/tcp_segment', 'image/png',
                 'executable/elf', '../icc-types-test']

function read(file) {
  return yaml.parse(fs.readFileSync(path.join(source, file), 'utf8'))
}
const importer = {
  async importYaml(key) {
    const rel = key.replace(/^\/?(ksy\/)?/, '') + '.ksy'
    const files = [...paths].filter(x => x === rel || x.endsWith('/' + rel))
    if (files.length !== 1) throw new Error('Unresolved import ' + key)
    return read(files[0])
  }
}
async function main() {
  if (compiler.version !== '0.11.0') throw new Error('Expected KSC 0.11.0')
  fs.mkdirSync(output, {recursive: true})
  for (const name of entries) {
    const files = await compiler.compile('python', read(name + '.ksy'), importer, false)
    for (const [file, data] of Object.entries(files)) {
      fs.writeFileSync(path.join(output, path.basename(file)), data)
    }
  }
}
main().catch(error => {
  console.error(String(error))
  process.exitCode = 1
})
