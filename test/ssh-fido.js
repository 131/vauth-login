'use strict';

const assert = require('node:assert/strict');
const {test} = require('node:test');
const {createHash, randomUUID} = require('crypto');
const {once} = require('events');
const {createServer} = require('net');
const {tmpdir} = require('os');
const {join} = require('path');
const Vauth = require('../index');

function uint32(value) {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32BE(value);
  return buffer;
}

function field(value) {
  value = Buffer.from(value);
  return Buffer.concat([uint32(value.length), value]);
}

test('FIDO login preserves flags and counter through a forwarded-agent socket', {skip : process.platform === 'win32'}, async () => {
  const type = 'sk-ssh-ed25519@openssh.com';
  const nonce = Buffer.from('fixture-nonce');
  const key = Buffer.concat([field(type), field(Buffer.alloc(32, 1)), field('ssh:medtech-workstation')]);
  const signature = Buffer.concat([field(type), field(Buffer.alloc(64, 42)), Buffer.from([5]), uint32(12)]);
  const message = Buffer.concat([Buffer.from('SSHSIG'), field('vault-plugin-auth-ssh'), field(''), field('sha256'),
    field(createHash('sha256').update(nonce).digest())]);
  const address = join(tmpdir(), `vauth-fido-${randomUUID()}.sock`);
  const seen = [];
  const agent = createServer(socket => {
    let buffer = Buffer.alloc(0);
    socket.on('data', chunk => {
      buffer = Buffer.concat([buffer, chunk]);
      if(buffer.length < 4 || buffer.length < 4 + buffer.readUInt32BE())
        return;
      const length = buffer.readUInt32BE();
      const req = buffer.subarray(4, 4 + length);
      buffer = buffer.subarray(4 + length);
      seen.push(req);
      const result = req[0] === 11 ? Buffer.concat([Buffer.from([12]), uint32(1), field(key), field('fixture')])
        : Buffer.concat([Buffer.from([14]), field(signature)]);
      socket.write(uint32(result.length));
      socket.write(result);
    });
  });
  agent.listen(address);
  await once(agent, 'listening');
  try {
    const client = new Vauth();
    client.Request = async (method, endpoint, token, payload) => {
      if(method === 'GET')
        return {body : JSON.stringify({data : {nonce : nonce.toString()}})};
      assert.equal(endpoint, 'auth/ssh/login');
      assert.equal(payload.public_key, `${type} ${key.toString('base64')}`);
      assert.equal(payload.nonce, nonce.toString('base64'));
      assert.equal(payload.signature, signature.toString('base64'));
      return {body : JSON.stringify({auth : {client_token : 'fixture', lease_duration : 60}})};
    };
    const auth = await client._login_vault_ssh({role : 'fido'}, address);
    assert.equal(auth.client_token, 'fixture');
    assert.deepEqual(seen, [Buffer.from([11]), Buffer.concat([Buffer.from([13]), field(key), field(message), uint32(0)])]);
  } finally {
    await new Promise((resolve, reject) => agent.close(err => err ? reject(err) : resolve()));
  }
});
