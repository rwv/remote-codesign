'use strict'
const {execFileSync} = require('node:child_process')
const {createHash} = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const lock = require('./clients.json')

function platformName(os, cpu) {
  const system = {win32: 'windows', darwin: 'darwin', linux: 'linux'}[os]
  const arch = {x64: 'amd64', arm64: 'arm64'}[cpu]
  if (!system || !arch) throw new Error('Unsupported runner platform')
  return 'remote-codesign-' + system + '-' + arch + (os === 'win32' ? '.exe' : '')
}

function inputs(env) {
  const mode = env.INPUT_MODE || 'sign'
  const append = env.INPUT_APPEND || 'false'
  const files = env.INPUT_FILES || ''
  const profile = env.INPUT_PROFILE || env.CODESIGN_PROFILE || ''
  const route = env.INPUT_ROUTE || 'auto'
  if (!['sign', 'setup', 'verify'].includes(mode)) throw new Error('Invalid mode')
  if (!['true', 'false'].includes(append)) throw new Error('Invalid append setting')
  if (!/^[A-Za-z0-9_.-]+$/.test(route)) throw new Error('Invalid route')
  if (mode === 'setup' && (files.trim() || append === 'true')) throw new Error('setup takes no files or append')
  if (mode !== 'setup' && !files.trim()) throw new Error('Specify files or select setup mode')
  if (mode === 'verify') {
    if (append === 'true') throw new Error('verify does not take append')
    return {mode, files}
  }
  if (mode === 'setup' && !profile) return {mode, profile, route}
  try {
    if (!JSON.parse(profile)?.service_id) throw new Error()
  } catch {
    throw new Error('Supply a public JSON profile via profile or CODESIGN_PROFILE')
  }
  return {mode, append, files, profile, route}
}

function verify(bytes, sha256) {
  if (createHash('sha256').update(bytes).digest('hex') !== sha256) {
    throw new Error('Client checksum mismatch')
  }
}

async function install(temp, name) {
  const expected = lock.sha256[name]
  if (!expected) throw new Error('Missing checksum for ' + name)
  const exe = path.join(temp, expected + '-' + name)
  if (!fs.existsSync(exe)) {
    const url = 'https://github.com/rwv/remote-codesign/releases/download/' + lock.version + '/' + name
    const result = await fetch(url, {signal: AbortSignal.timeout(60000)})
    if (!result.ok) throw new Error('Client download failed with HTTP ' + result.status)
    const bytes = Buffer.from(await result.arrayBuffer())
    verify(bytes, expected)
    fs.writeFileSync(exe, bytes, {mode: 0o700, flag: 'wx'})
  }
  verify(fs.readFileSync(exe), expected)
  if (process.platform !== 'win32') fs.chmodSync(exe, 0o700)
  console.log('Verified', name, lock.version)
  return exe
}

function output(file, values) {
  for (const [key, value] of Object.entries(values)) {
    if (/[\r\n]/.test(value)) throw new Error('Invalid action output')
    fs.appendFileSync(file, key + '=' + value + '\n')
  }
}

async function main() {
  const {mode, append, files, profile, route} = inputs(process.env)
  const binary = await install(process.env.RUNNER_TEMP, platformName(process.platform, (process.env.RUNNER_ARCH || process.arch).toLowerCase()))
  const hook = path.join(__dirname, 'electron-builder.cjs')
  output(process.env.GITHUB_OUTPUT, {binary, hook})
  if (mode === 'verify') {
    if (process.platform !== 'win32') throw new Error('Windows trust verification requires a Windows runner')
    execFileSync(binary, ['--verify', '--', ...files.split('\n')], {stdio: 'inherit'})
    return
  }
  if (mode === 'setup') {
    output(process.env.GITHUB_ENV, {
      REMOTE_CODESIGN_EXE: binary, REMOTE_CODESIGN_HOOK: hook,
      CODESIGN_PROFILE_B64: Buffer.from(profile).toString('base64'), CODESIGN_ROUTE: route
    })
    return
  }
  execFileSync(binary, append === 'true' ? ['--append'] : [], {
    stdio: 'inherit',
    env: {...process.env, CODESIGN_PROFILE: profile, CODESIGN_PROFILE_B64: '',
      CODESIGN_FILES: files, CODESIGN_ROUTE: route}
  })
}

module.exports = {inputs, platformName, verify, install}
if (require.main === module) main().catch(error => {
  console.error(error.message)
  process.exitCode = 1
})
