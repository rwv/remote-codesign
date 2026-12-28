'use strict'
// Seed the same per-job cache used by the Action before the release exists.
const {platformName, verify} = require('../action.cjs')
const {sha256} = require('../clients.json')
const fs = require('node:fs')
const path = require('node:path')
const os = process.platform
const arch = process.env.RUNNER_ARCH.toLowerCase()
const name = platformName(os, arch)
if (name !== process.argv[2]) throw new Error('Unexpected native runner for ' + name)
const bytes = fs.readFileSync(path.join('dist', name))
verify(bytes, sha256[name])
fs.writeFileSync(path.join(process.env.RUNNER_TEMP, sha256[name] + '-' + name),
  bytes, {mode: 0o700, flag: 'wx'})
