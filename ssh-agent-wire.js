'use strict';

const {createHash} = require('crypto');
const {createConnection} = require('net');

function uint32(value) {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32BE(value);
  return buffer;
}

function sshString(value) {
  const buffer = Buffer.from(value);
  return Buffer.concat([uint32(buffer.length), buffer]);
}

function reader(body) {
  let offset = 0;
  function read(size) {
    if(size > body.length - offset)
      throw new Error('Truncated SSH agent response');
    const value = body.subarray(offset, offset + size);
    offset += size;
    return value;
  }
  const number = () => read(4).readUInt32BE();
  return {number, string : () => read(number()), done : () => offset === body.length};
}

function exchange(path, packet, expected) {
  return new Promise((resolve, reject) => {
    const socket = createConnection(path);
    let received = Buffer.alloc(0);
    const fail = err => { socket.destroy(); reject(err); };
    socket.once('connect', () => socket.write(Buffer.concat([uint32(packet.length), packet])));
    socket.once('error', fail);
    socket.once('close', () => reject(new Error('SSH agent closed the connection')));
    socket.setTimeout(60000, () => fail(new Error('SSH agent did not answer')));
    socket.on('data', chunk => {
      received = Buffer.concat([received, chunk]);
      if(received.length < 4)
        return;
      const size = received.readUInt32BE();
      if(size < 1 || size > 1024 * 1024 || received.length > size + 4)
        return fail(new Error('Invalid SSH agent frame'));
      if(received.length !== size + 4)
        return;
      if(received[4] !== expected)
        return fail(new Error('SSH agent refused the request'));
      resolve(reader(received.subarray(5)));
      socket.destroy();
    });
  });
}

async function identities(path) {
  const response = await exchange(path, Buffer.from([11]), 12);
  const count = response.number();
  const keys = [];
  for(let i = 0; i < count; i++) {
    const blob = response.string();
    const type = reader(blob).string().toString();
    const comment = response.string().toString();
    keys.push({blob, type, comment});
  }
  if(!response.done())
    throw new Error('Invalid SSH agent identity list');
  return keys;
}

async function sign(path, key, nonce) {
  const securityKey = ['sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com'].includes(key.type);
  let challenge = nonce;
  if(securityKey) {
    const digest = createHash('sha256').update(nonce).digest();
    challenge = Buffer.concat([Buffer.from('SSHSIG'), ...['vault-plugin-auth-ssh', '', 'sha256', digest].map(sshString)]);
  }
  const packet = Buffer.concat([Buffer.from([13]), sshString(key.blob), sshString(challenge), uint32(0)]);
  const answer = await exchange(path, packet, 14);
  const signature = answer.string();
  if(!answer.done())
    throw new Error('Invalid SSH agent signature frame');
  if(securityKey)
    return signature;
  const legacy = reader(signature);
  legacy.string(); // algorithm
  return legacy.string();
}

module.exports = {identities, sign};
