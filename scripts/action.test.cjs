'use strict'
const {test} = require('node:test')
const assert = require('node:assert/strict')
const {createHash} = require('node:crypto')
const {inputs, platformName, verify} = require('../action.cjs')
const {sha256} = require('../clients.json')

test('the lock covers all six runner architectures', () => {
  const expected = ['darwin', 'linux', 'win32'].flatMap(os =>
    ['x64', 'arm64'].map(arch => platformName(os, arch)))
  assert.deepEqual(Object.keys(sha256).sort(), expected.sort())
  assert.throws(() => platformName('linux', 'ia32'))
})

test('accept a profile from the input or job environment, without exposing malformed JSON', () => {
  const profile = '{"service_id":"example"}'
  const valid = {CODESIGN_PROFILE: profile, INPUT_FILES: 'a.exe\nb.dll'}
  assert.equal(inputs(valid).route, 'auto')
  assert.equal(inputs({INPUT_MODE: 'setup', INPUT_PROFILE: profile}).profile, profile)
  assert.equal(inputs({INPUT_MODE: 'setup'}).profile, '')
  assert.throws(() => inputs({INPUT_FILES: 'a.exe'}))
  assert.throws(() => inputs({...valid, INPUT_PROFILE: 'invalid'}), /public JSON profile/)
  assert.throws(() => inputs({...valid, INPUT_ROUTE: 'auto\nOTHER=1'}))
  assert.throws(() => inputs({...valid, INPUT_MODE: 'setup'}))
  assert.throws(() => inputs({...valid, INPUT_FILES: ''}))
  assert.throws(() => inputs({...valid, INPUT_APPEND: 'sometimes'}))
})

test('verification needs files and no signing credentials', () => {
  const valid = {INPUT_MODE: 'verify', INPUT_FILES: 'dist/**/*.exe'}
  assert.equal(inputs(valid).mode, 'verify')
  assert.throws(() => inputs({...valid, INPUT_APPEND: 'true'}))
  assert.throws(() => inputs({...valid, INPUT_FILES: ''}))
})

test('reject a modified executable', () => {
  const sha = createHash('sha256').update('original').digest('hex')
  verify(Buffer.from('original'), sha)
  assert.throws(() => verify(Buffer.from('modified'), sha))
})
