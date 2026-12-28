'use strict'
const {execFileSync} = require('node:child_process')
const {createHash} = require('node:crypto')
const {createReadStream} = require('node:fs')
const {basename, resolve} = require('node:path')

// Pass the absolute path from REMOTE_CODESIGN_HOOK to win.signtoolOptions.sign.
async function sign({path: file, hash, isNest}) {
  if (hash !== 'sha256' || isNest) {
    throw new Error('Set win.signtoolOptions.signingHashAlgorithms to ["sha256"]')
  }
  const bin = process.env.REMOTE_CODESIGN_EXE
  if (!bin) throw new Error('Run remote-codesign in setup mode first')
  const target = resolve(file)
  const defer = process.env.CODESIGN_DEFER_INSTALLER
  if (defer && resolve(defer) === target) {
    console.log('Deferring outer installer to the release job')
    return
  }
  const pins = (process.env.CODESIGN_PRESERVE_SHA256 || '').toLowerCase().split(/\s+/).filter(Boolean)
  if (pins.length) {
    const h = createHash('sha256')
    for await (const chunk of createReadStream(target)) h.update(chunk)
    if (pins.includes(h.digest('hex'))) {
      if (process.platform !== 'win32') throw new Error('Vendor verification requires Windows')
      execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
        '$s = Get-AuthenticodeSignature -LiteralPath $env:VENDOR_PATH; if ($s.Status -ne "Valid" -or !$s.TimeStamperCertificate) {exit 1}'],
        {stdio:'inherit', env:{...process.env,VENDOR_PATH:target}})
      console.log('Preserving pinned vendor file', basename(target))
      return
    }
  }
  execFileSync(bin, ['--', target], {stdio:'inherit', windowsHide:true})
}
module.exports = sign
module.exports.sign = sign
