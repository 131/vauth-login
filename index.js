'use strict';

const os   = require('os');
const fs    = require('fs');
const path  = require('path');
const {createHash, randomUUID} = require('crypto');
const net = require('net');
const {encrypt, decrypt} = require('ssh-agent-crypt');

const {parse} = require('yaml');
const semver     = require('semver');
const trim       = require('mout/string/trim');
const walk       = require('nyks/object/walk');
const structuredClone = require('nyks/object/structuredClone');
const freeze     = require('nyks/object/freeze');
const humanDiff  = require('nyks/date/humanDiff');

const request    = require('nyks/http/request');
const drain      = require('nyks/stream/drain');
const replaceEnv = require('nyks/string/replaceEnv');


const Agent = require('ssh-agent-js/client');
const debug = require('debug');

const logger  = {
  debug : debug('vauth-login:debug'),
  info  : debug('vauth-login:info'),
  error : debug('vauth-login:error'),
};


const {name : PACKAGE_NAME, version : VERSION} = require('./package.json');
const RC_KEYS  = ['vault_addr', 'ssh_auth', 'jwt_auth', 'token_cache', 'known_vaults'];

const normalizeAddr = addr => trim(String(addr || ''), '/');

// Read the authentication keys of a .vauthrc, expanding $${env.X} macros.
function loadRC(file, env = process.env) {
  const rc = parse(fs.readFileSync(file, 'utf8'));
  return walk(Object.fromEntries(RC_KEYS.filter(key => rc && Object.hasOwn(rc, key)).map(key => [key, rc[key]])), v => replaceEnv(v, {env}));
}

function securityKeyChallenge(nonce) {
  const digest = createHash('sha256').update(nonce).digest();
  const fields = ['vault-plugin-auth-ssh', '', 'sha256', digest].map(value => {
    const field = Buffer.from(value);
    const length = Buffer.alloc(4);
    length.writeUInt32BE(field.length);
    return Buffer.concat([length, field]);
  });
  return Buffer.concat([Buffer.from('SSHSIG'), ...fields]);
}

class HTTPError extends Error {
  constructor(status, body) {
    super(`Unexpected Vault status ${status}`);
    this.status = status;
    // The response remains available to callers, while error logging shows status.
    Object.defineProperty(this, 'body', {value : body});
    this.res = {statusCode : status};
  }
}

class VauthLogin {
  #rc;
  #rcFile;
  #VAULT_ADDR;
  #vaultToken;

  constructor() {
    const HOME_RC = path.join(os.homedir(), '.vauthrc');
    const VAUTH_RC = [process.env.VAUTHRC, path.join(process.cwd(), '.vauthrc'), HOME_RC];
    // A project may pin the vauth-login version it expects.
    // Only vauth-login itself is checked, against the running version.
    let manifest = path.resolve('package.json');
    if(fs.existsSync(manifest)) {
      const {dependencies = {}} = JSON.parse(fs.readFileSync(manifest, 'utf8'));
      const required = dependencies[PACKAGE_NAME];
      if(required && !semver.satisfies(VERSION, required))
        throw `Unsupported ${PACKAGE_NAME} version ${VERSION} (project requires ${required})`;
    }

    this.#rcFile = VAUTH_RC.find(file => file && fs.existsSync(file));

    let document = {};
    if(this.#rcFile)
      document = parse(fs.readFileSync(this.#rcFile, 'utf8')) || {};
    JSON.stringify(document, (key, value) => {
      if(typeof value === 'number' && !Number.isFinite(value))
        throw new Error('Configuration is not JSON-compatible');
      return value;
    });
    const snapshot = freeze(document);

    const auth = {};
    for(const key of RC_KEYS) {
      if(Object.hasOwn(document, key))
        auth[key] = document[key];
    }
    this.#rc = walk(structuredClone(auth), value => replaceEnv(value, {env : process.env}));
    if(typeof this.#rc.ssh_auth?.role === 'string')
      this.#rc.ssh_auth.role = this.#rc.ssh_auth.role.toLowerCase();
    this.#rc.document = snapshot;
    if(!process.env.SSH_AUTH_SOCK)
      this.#rc.token_cache = false;

    this.#VAULT_ADDR = this.#rc.vault_addr || process.env.VAULT_ADDR; //might be null
    this.#vaultToken = process.env.VAULT_TOKEN;

    // A project's ./.vauthrc chooses the Vault; the user vouches for it in
    // ~/.vauthrc (its vault_addr or its known_vaults list) or VAULT_ADDR; otherwise the request is refused.
    this._safe_vault = true;
    if(this.#rcFile === VAUTH_RC[1] && this.#rcFile !== HOME_RC && this.#rc.vault_addr) {
      const home = fs.existsSync(HOME_RC) ? loadRC(HOME_RC) : {};
      const known = [process.env.VAULT_ADDR, home.vault_addr, ...(Array.isArray(home.known_vaults) ? home.known_vaults : [])].map(normalizeAddr);
      this._safe_vault = known.includes(normalizeAddr(this.#rc.vault_addr));
    }
  }

  get RC() { return this.#rc.document; }
  get VAULT_ADDR() { return this.#VAULT_ADDR; }
  get VAULT_TOKEN() { return this.#vaultToken; }

  static Version() {
    return VERSION;
  }

  _token_cache_key() {
    const authHash = (kind, auth) => {
      if(!auth)
        return '';
      const fields = [auth.role || '', auth.path || ''];
      if(kind === 'jwt')
        fields.push(auth.jwt || '');
      return kind + '/' + fields.join('/');
    };
    const {ssh_auth, jwt_auth} = this.#rc;
    const key = [trim(this.#VAULT_ADDR || '', '/'), authHash('ssh', ssh_auth), authHash('jwt', jwt_auth)].join('/');
    return createHash('sha256').update(key).digest('hex');
  }

  _token_cache_file() {
    return path.join(os.homedir(), '.vauth', 'tokens', this._token_cache_key() + '.creds');
  }

  Logout() {
    const file = this._token_cache_file();
    try {
      if(!fs.lstatSync(file).isFile())
        throw new Error('Vauth token cache is not a regular file');
      fs.unlinkSync(file);
    } catch(err) {
      if(err.code !== 'ENOENT')
        throw err;
    }
    this.#vaultToken = undefined;
    this._connected = false;
  }

  async _read_token_cache() {
    if(this.#rc.token_cache === false)
      return;
    try {
      const armor = fs.readFileSync(this._token_cache_file(), 'utf8');
      return JSON.parse(await decrypt(armor));
    } catch(err) {}
  }

  async _save_cached_token(token, metadata) {
    if(this.#rc.token_cache === false)
      return;
    const ttl = metadata.ttl === undefined ? metadata.lease_duration : metadata.ttl;
    const file = this._token_cache_file();
    const temporary = file + '.' + randomUUID() + '.next';
    try {
      const {lease_duration} = metadata;
      const cache = {
        token, lease_duration, renewable : metadata.renewable === true,
        expires_at : ttl === 0 ? null : Date.now() + ttl * 1000,
      };
      fs.mkdirSync(path.dirname(file), {recursive : true, mode : 0o700});
      const identity = process.env.VAUTH_USER_IDENTITY || process.env.VAUTH_USER_MAIL;
      const armor = await encrypt(JSON.stringify(cache), identity);
      fs.writeFileSync(temporary, armor, {mode : 0o600, flag : 'wx'});
      fs.renameSync(temporary, file);
    } catch(err) {
      // Cache failures must not prevent authentication or expose credentials.
      console.error('Could not encrypt/write token cache; token not persisted');
    } finally {
      try { fs.unlinkSync(temporary); } catch(err) {}
    }
  }

  _token_status(operation, metadata) {
    const ttl = metadata.ttl === undefined ? metadata.lease_duration : metadata.ttl;
    const validity = ttl === 0 ? 'valid indefinitely' : humanDiff(ttl, 2);
    console.error('Vauth token: %s · %s', operation, validity);
  }

  async Connect(renew = false) /**
   * @interactive_runner hide
   */ {
    if(this._connected && !renew)
      return this.#vaultToken;

    // An inherited token is the caller's: returned as is, never looked up,
    // renewed or persisted.
    if(this.#vaultToken && !renew) {
      console.error('Vauth token: inherited');
      this._connected = true;
      return this.#vaultToken;
    }

    const {ssh_auth, jwt_auth} = this.#rc;
    if(!ssh_auth && !jwt_auth) {
      this.#vaultToken = undefined;
      return;
    }
    this._connected = false;

    const cached = await this._read_token_cache();
    let token = cached && cached.token;
    const had_token = !!token;
    let metadata, operation = 'reused';
    if(renew || (cached && cached.expires_at !== null && cached.expires_at <= Date.now()))
      token = undefined;

    if(token) {
      const ttl = cached.expires_at === null ? 0 : (cached.expires_at - Date.now()) / 1000;
      metadata = {...cached, ttl};
      if(ttl > 0 && ttl <= cached.lease_duration / 3) {
        if(cached.renewable) {
          try {
            metadata = await this._renew_token(token);
            token = metadata.client_token;
            operation = 'renewed';
          } catch(err) {
            // Reauthenticate on invalid tokens, not network/server failures.
            const status = err.res && err.res.statusCode;
            if(![400, 403].includes(status))
              throw err;
            token = undefined;
          }
        } else {
          token = undefined;
        }
      }
    }

    if(!token) {
      const agent_path = process.env.SSH_AUTH_SOCK;
      if(ssh_auth && agent_path) {
        metadata = await this._login_vault_ssh({...ssh_auth}, agent_path);
      } else if(jwt_auth && jwt_auth.jwt) {
        const {path, jwt, role} = jwt_auth;
        metadata = await this._login_vault(path || 'jwt', {jwt, role});
      } else if(ssh_auth) {
        throw new Error('SSH_AUTH_SOCK is required for SSH authentication');
      }
      token = metadata && metadata.client_token;
      if(!token && (renew || had_token))
        throw new Error('Could not login to vault: no authentication method available');
      operation = 'generated';
    }

    if(token) {
      if(operation !== 'reused')
        await this._save_cached_token(token, metadata);
      this._token_status(operation, metadata);
    }
    this.#vaultToken = token;
    this._connected = true;
    return token;
  }

  async _renew_token(token) {
    const {body} = await this.Request('POST', 'auth/token/renew-self', token, {}, 200);
    const auth = JSON.parse(body).auth;
    if(!auth || !auth.client_token || !Number.isFinite(auth.lease_duration) || auth.lease_duration < 0)
      throw new Error('Invalid Vault token renewal response');
    return auth;
  }

  async _login_vault_ssh({path = 'ssh', role}, agent_path = process.env.SSH_AUTH_SOCK) {
    logger.info("Trying to auth as '%s'", role);
    const socket = net.connect(agent_path);
    const agent = new Agent(socket);
    try {
      for(const key of Object.values(await agent.list_keys())) {
        const {body} = await this.Request('GET', `auth/${path}/nonce`, '', null, 200);
        const {data : {nonce} = {}} = JSON.parse(body);
        if(typeof nonce !== 'string' || !nonce)
          throw new Error('Invalid Vault nonce response');

        const challenge = Buffer.from(nonce);
        const fido = ['sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com'].includes(key.type);
        const message = fido ? securityKeyChallenge(challenge) : challenge;
        const public_key = key.type + ' ' + key.ssh_key;
        try {
          const {signature, wire} = await agent.sign(key.blob, message);
          const proof = fido ? wire : signature;
          return await this._login_vault(path, {public_key, role, nonce : challenge.toString('base64'), signature : proof.toString('base64')});
        } catch(err) {
          logger.debug('ssh : invalid challenge for public key', key.comment);
        }
      }
    } finally {
      socket.destroy();
    }
    throw new Error('Could not login to vault');
  }

  async LookupSelf(token = this.#vaultToken) {
    const {body} = await this.Request('GET', 'auth/token/lookup-self', token, null, 200);
    const response = JSON.parse(body).data;
    if(!response || !Number.isFinite(response.ttl) || response.ttl < 0)
      throw new Error('Invalid Vault token TTL');
    const cached = await this._read_token_cache();
    response.lease_duration = cached && cached.token === token ? cached.lease_duration : response.creation_ttl;
    return response;
  }

  async _login_vault(path, payload) {
    const {body} = await this.Request('POST', `auth/${path}/login`, '', payload, 200);
    const auth = JSON.parse(body).auth;
    if(!auth || !auth.client_token || !Number.isFinite(auth.lease_duration) || auth.lease_duration < 0)
      throw new Error('Invalid Vault login response');
    return auth;
  }

  _vault_url(apiPath) {
    return `${trim(this.#VAULT_ADDR || '', '/')}/v1/${String(apiPath).replace(/^\/+/, '')}`;
  }

  async Request(method, apiPath, token = '', payload = null, expect = 200) {
    if(!this._safe_vault)
      throw new Error(`Unknown vault ${normalizeAddr(this.#VAULT_ADDR)}, selected by ${this.#rcFile}. Add it to known_vaults in ~/.vauthrc or set VAULT_ADDR.`);
    const headers = {};
    if(token) headers['X-Vault-Token'] = token;
    if(payload !== null) headers['Content-Type'] = 'application/json';
    const target = new URL(this._vault_url(apiPath));
    const query = {
      protocol : target.protocol, hostname : target.hostname.replace(/^\[(.*)\]$/, '$1'),
      port : target.port, path : target.pathname + target.search,
      method, headers, json : true, reqtimeout : this.requestTimeout || 60000,
    };
    const res = await request(query, payload);
    const body = await drain(res);
    if(expect && res.statusCode !== expect)
      throw new HTTPError(res.statusCode, body.toString());
    return {status : res.statusCode, body};
  }


}

module.exports = VauthLogin;
module.exports.HTTPError = HTTPError;
