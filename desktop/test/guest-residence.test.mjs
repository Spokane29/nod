import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createGate,
  holdSignature,
  legacyGuestReceipt,
  pacificStamp,
  validateRequest,
} from '../main/signin-inbox.mjs';

test('one legacy missing-city receipt matches the signed original hold, guest order, max price and consent', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'guest-home-'));
  try {
    const site = 'onesource',
      job = 'autohold',
      ref = 'Q-5SRQ',
      route = site + '.' + job;
    const sites = new Map([[site, 'https://www.onesourcecruises.com/']]),
      policy = { sites: new Set([site]), key: 'fixture'.repeat(8) };
    const original = {
      ship: 'Regal Princess',
      sailDate: '2027-05-06',
      category: 'Inside',
      guests: 4,
      maxTotal: 2578,
      currency: 'USD',
      yesId: 'original-consent',
      ages: [40, 39, 20, 18],
    };
    const homes = [
      ['Seattle', 'WA'],
      ['Tacoma', 'WA'],
      ['Victoria', 'BC'],
      ['Montréal', 'QC'],
    ];
    const signed = (hold) =>
      JSON.stringify({
        site,
        job,
        ref,
        hold,
        sig: holdSignature(policy.key, site, job, ref, hold),
      });
    const attempt = (hold) => validateRequest(signed(hold), sites, policy);
    const at = Date.now(),
      stamp = pacificStamp(new Date(at)),
      base = join(dir, route + '-' + stamp.file);
    await writeFile(base + '.json', signed(original));
    await writeFile(
      base + '.result.json',
      JSON.stringify({ site, job, ref, turnId: 'old-turn', acceptedAt: stamp.text }),
    );
    const outcome = async (id) => {
      assert.equal(id, 'old-turn');
      return { turn: 'succeeded', reply: 'NO-HOLD NEEDS-GUEST-DETAILS: Home City required.' };
    };
    const result = attempt({ ...original, homes });
    const args = { result, at, now: at + 60000, acceptedDirectory: dir, sites, policy, outcome };
    const receipt = await legacyGuestReceipt(args);
    assert.ok(receipt);
    assert.equal(
      await legacyGuestReceipt({
        ...args,
        result: attempt({ ...original, maxTotal: 3000, homes }),
      }),
      null,
    );
    assert.equal(
      await legacyGuestReceipt({
        ...args,
        result: attempt({ ...original, yesId: 'different-consent', homes }),
      }),
      null,
    );
    assert.equal(
      await legacyGuestReceipt({
        ...args,
        outcome: async () => ({
          turn: 'succeeded',
          reply: 'NO-HOLD NEEDS-GUEST-DETAILS\nBOOKING 1234 EXPIRES Friday',
        }),
      }),
      null,
    );
    // Nod's real OneSource reply (Q-ESBN 2026-12-18): "No hold was placed" and "BOOKING UNKNOWN" mean nothing was held.
    assert.equal(
      await legacyGuestReceipt({
        ...args,
        outcome: async () => ({
          turn: 'succeeded',
          reply:
            'NO-HOLD NEEDS-GUEST-DETAILS: OneSource requires the guests\u2019 Home City, which wasn\u2019t provided.\n\nNo hold was placed or payment made for Q-1. The signed-in portal is left open.\n\nBOOKING UNKNOWN EXPIRES UNKNOWN\nDEPOSIT UNKNOWN',
        }),
      }),
      receipt,
    );
    assert.equal(
      await legacyGuestReceipt({
        ...args,
        outcome: async () => ({
          turn: 'succeeded',
          reply: 'NO-HOLD NEEDS-GUEST-DETAILS: Home City.\nThe hold was placed anyway.',
        }),
      }),
      null,
    );
    const gate = createGate({ file: join(dir, 'state'), now: () => at, siteMs: 0 });
    gate.track(route, 'old-turn', at, ref);
    assert.equal(gate.check(route, at + 1, ref, result.hold).state, 'reject');
    assert.equal(gate.check(route, at + 1, ref, result.hold, receipt).state, 'ok');
    gate.track(route, 'retry-turn', at + 1, ref, result.hold);
    gate.retryGuestDetails(route, 'NO-HOLD NEEDS-GUEST-DETAILS: Home City');
    assert.equal(gate.check(route, at + 2, ref, result.hold).state, 'reject');
    const genders = ['Female', 'Male', 'Female', 'Male'];
    const signedOriginal = { ...original, genders };
    const signedCorrection = { ...signedOriginal, homes };
    assert.equal(
      await legacyGuestReceipt({ ...args, result: attempt(signedCorrection) }),
      null,
      'a correction cannot add gender details missing from the original',
    );
    await writeFile(base + '.json', signed(signedOriginal));
    assert.ok(await legacyGuestReceipt({ ...args, result: attempt(signedCorrection) }));
    assert.equal(await legacyGuestReceipt(args), null, 'a correction cannot drop signed genders');
    const changed = { ...signedCorrection, genders: ['Male', 'Female', 'Female', 'Male'] };
    assert.equal(
      await legacyGuestReceipt({ ...args, result: attempt(changed) }),
      null,
      'a correction cannot reorder signed genders',
    );
    const signedGate = createGate({ file: join(dir, 'signed-state'), now: () => at, siteMs: 0 });
    signedGate.track(route, 'signed-turn', at, ref, attempt(signedOriginal).hold);
    signedGate.retryGuestDetails(route, 'NO-HOLD NEEDS-GUEST-DETAILS: Home City');
    assert.equal(signedGate.check(route, at + 1, ref, attempt(signedCorrection).hold).state, 'ok');
    assert.equal(signedGate.check(route, at + 1, ref, attempt(changed).hold).state, 'reject');
    const stored = JSON.stringify(signedGate.state);
    assert.doesNotMatch(stored, /Female|Male/);
    await writeFile(base + '.json', signed({ ...original, homes }));
    assert.equal(
      await legacyGuestReceipt(args),
      null,
      'a corrected request cannot rearm the legacy retry',
    );
    await writeFile(base + '.json', signed(original).replace('2578', '2500'));
    assert.equal(await legacyGuestReceipt(args), null, 'the original receipt must verify');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
