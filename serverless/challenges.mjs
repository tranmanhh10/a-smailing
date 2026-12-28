import { randomBytes, randomInt } from 'node:crypto';
import { drawAnimals } from '../auth/challenge-art.mjs';
import { allow } from './store.mjs';
import { browserToken, cookie, cookies, sha, token } from '../auth/secrets.mjs';

const animals = ['dog', 'cat', 'rabbit', 'bird'];
const id = () => randomBytes(16).toString('base64url');
const duration = 3 * 60_000;
const limit = 64;

function shuffle(values) {
  for (let i = values.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [values[i], values[j]] = [values[j], values[i]];
  }
  return values;
}
const random = items => items[randomInt(items.length)];

export function createImageChallenge(kind = randomInt(2) ? 'multiple' : 'single') {
  const target = random(animals), challengeId = id(), phrasing = randomInt(2);
  if (kind === 'single') {
    const options = shuffle(animals.map(animal => ({ id: id(), animal })));
    const cards = [{ id: id(), bytes: drawAnimals([target]) }];
    return { id: challengeId, kind, options, cards, phrasing, answers: [options.find(choice => choice.animal === target).id] };
  }
  const alternatives = animals.filter(animal => animal !== target);
  const count = randomInt(4, 7), right = randomInt(1, Math.min(count, 4));
  const correct = shuffle(Array.from({ length: count }, (_, index) => index < right));
  const answers = [];
  const cards = correct.map(isMatch => {
    const cardId = id();
    const scene = [isMatch ? target : random(alternatives)];
    if (randomInt(2)) scene.push(random(isMatch ? animals : alternatives));
    if (isMatch) answers.push(cardId);
    return { id: cardId, bytes: drawAnimals(shuffle(scene)) };
  });
  return { id: challengeId, kind, cards, target, phrasing, answers };
}

const serialize = challenge => JSON.stringify({
  ...challenge,
  cards: challenge.cards.map(card => ({ id: card.id, image: Buffer.from(card.bytes).toString('base64') }))
});
const deserialize = payload => {
  const state = JSON.parse(payload);
  return { ...state, cards: state.cards.map(card => ({ id: card.id, bytes: Buffer.from(card.image, 'base64') })) };
};
const publicView = state => ({
  ...state,
  cards: state.cards.map(card => ({ id: card.id }))
});

export function challenges(turso, secure, create = createImageChallenge) {
  const db = turso.DB;
  const keyFor = req => browserToken(req, cookies.challenge);

  async function purge() {
    await db.prepare('DELETE FROM challenges WHERE expires_at<=?').bind(Date.now()).run();
  }

  async function load(key) {
    const row = await db.prepare('SELECT payload FROM challenges WHERE token_hash=? AND expires_at>?')
      .bind(key, Date.now()).first();
    return row ? deserialize(row.payload) : null;
  }

  async function issue(req, peer, refresh = false) {
    await purge();
    const existing = keyFor(req);
    if (!refresh && existing) {
      const state = await load(existing);
      if (state) return { challenge: publicView(state) };
    }
    if (!await allow(turso, 'challenge:issue:' + peer, 35, 300_000)) return null;
    const count = await db.prepare('SELECT COUNT(*) AS n FROM challenges').first('n');
    if (count >= limit) return null;
    const raw = token(), state = { ...create(), expires: Date.now() + duration };
    await db.prepare(`INSERT INTO challenges VALUES (?,?,?)
      ON CONFLICT(token_hash) DO UPDATE SET payload=excluded.payload,expires_at=excluded.expires_at`)
      .bind(sha(raw), serialize(state), state.expires).run();
    return { challenge: publicView(state), cookie: cookie(cookies.challenge, raw, duration / 1000, secure) };
  }

  async function check(req, fields) {
    await purge();
    const key = keyFor(req);
    if (!key) return 'expired';
    const state = await load(key);
    if (!state || state.id !== fields?.get('challenge')) return 'expired';
    await db.prepare('DELETE FROM challenges WHERE token_hash=?').bind(key).run();
    const choices = fields.getAll('image-answer');
    return choices.length === state.answers.length && new Set(choices).size === choices.length &&
      choices.every(value => state.answers.includes(value)) ? 'passed' : 'challenge';
  }

  async function image(req, challengeId, cardId) {
    await purge();
    const key = keyFor(req);
    if (!key) return null;
    const state = await load(key);
    if (state?.id !== challengeId) return null;
    const card = state.cards.find(card => card.id === cardId);
    return card ? card.bytes : null;
  }

  return { issue, check, image, close: () => {} };
}
