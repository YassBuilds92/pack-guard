import test from 'node:test';
import assert from 'node:assert/strict';
import { compareVersions as c } from '../src/semver.js';

test('semver precedence, prereleases included', () => {
  const asc = ['1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0', '1.9.0', '1.10.0', '2.0.0'];
  for (let i = 0; i < asc.length - 1; i++) {
    assert.equal(c(asc[i], asc[i + 1]), -1, `${asc[i]} < ${asc[i + 1]}`);
    assert.equal(c(asc[i + 1], asc[i]), 1);
  }
  assert.equal(c('1.0.0+build.1', '1.0.0'), 0);
  assert.equal(c('1.0.0', 'not-a-version'), null);
});
