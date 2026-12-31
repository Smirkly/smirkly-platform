// Executed in a disposable, trusted https://localhost document. Only step
// names and HTTP status codes cross the DevTools pipe on a failure.
window.passkeys = (() => {
  const options = "/api/v0/auth/passkeys/options";
  const finish = "/api/v0/auth/passkeys/finish";
  const token = "/api/v0/auth/token";
  const keys = "/api/v0/users/me/passkeys";
  let account, access, id, login, signed;
  const check = (condition, name) => {
    if (!condition) throw new Error(name);
  };
  async function send(path, body, expected = 200, protectedRoute = false) {
    const headers = {};
    if (protectedRoute) headers.Authorization = "Bearer " + access;
    if (body) headers["Content-Type"] = "application/json";
    const response = await fetch(path, {
      method: body ? "POST" : "GET",
      headers, body: body && JSON.stringify(body),
    });
    if (response.status !== expected) throw new Error("HTTP " + response.status + " " + path);
    if (response.status !== 204) return response.json();
  }
  async function password() {
    const result = await send(token, {type: "password", ...account});
    access = result.tokens.access_token;
  }
  async function proof(action, target) {
    return (await send("/api/v0/users/me/action-proofs",
      {action, target, password: account.password}, 200, true)).proof;
  }
  async function list() {
    return (await send(keys, undefined, 200, true)).passkeys;
  }
  async function assertion(purpose, data = {}) {
    const input = await send(options, {purpose, ...data}, 200, purpose === "confirm");
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(input);
    const credential = await navigator.credentials.get({publicKey});
    const {authenticatorData, clientDataJSON, signature, userHandle} = credential.toJSON().response;
    return {purpose, challenge: input.challenge, id: credential.id,
      authenticatorData, clientDataJSON, signature, userHandle};
  }
  const steps = {
    async register(credentials) {
      account = credentials;
      await password();
      const name = "Travel laptop";
      const authorization = await proof("passkey_add", name);
      const input = await send(options, {purpose: "register", name}, 200, true);
      const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(input);
      const credential = await navigator.credentials.create({publicKey});
      const {authenticatorData, clientDataJSON} = credential.toJSON().response;
      id = credential.id;
      const request = {purpose: "register", id, proof: authorization,
        challenge: input.challenge, authenticatorData, clientDataJSON};
      await send(finish, request, 204, true);
      await send(finish, request, 403, true);
      const [key] = await list();
      check(key.id === id && key.name === name && key.last_used_at === null, "key list");
      const logout = await fetch("/api/v0/auth/logout", {
        method: "POST", headers: {Authorization: "Bearer " + access},
      });
      check(logout.status === 204, "logout");
    },
    async cancel() {
      const input = await send(options, {purpose: "sign_in"});
      const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(input);
      const controller = new AbortController();
      const pending = navigator.credentials.get({publicKey, signal: controller.signal});
      controller.abort();
      await pending.then(() => check(false, "expected cancellation"),
        error => check(error.name === "AbortError", "unexpected cancellation"));
      await send("/api/v0/auth/passkeys/cancel",
        {purpose: "sign_in", challenge: input.challenge}, 204);
    },
    async noVerification() {
      const request = await assertion("sign_in");
      check(!(Uint8Array.fromBase64(request.authenticatorData, {alphabet: "base64url"})[32] & 4),
        "missing UV override");
      await send(finish, request, 403);
    },
    async signIn() {
      const request = await assertion("sign_in");
      login = await send(finish, request);
      access = login.tokens.access_token;
      await send(finish, request, 403);
      check((await list())[0].last_used_at > 0, "last use");
    },
    async confirm() {
      const request = await assertion("confirm", {action: "totp_enroll"});
      await send(finish, {...request, purpose: "sign_in"}, 403);
      const confirmed = await send(finish, request, 200, true);
      check(confirmed.expires_in === 300 && !confirmed.tokens, "confirmation");
      await send(finish, request, 403, true);
      const body = {proof: confirmed.proof};
      await send(keys + "/remove", {id, ...body}, 403, true);
      const path = "/api/v0/users/me/totp/enroll";
      const issued = await send(path, body, 200, true);
      check(issued.enrollment && issued.secret && !issued.codes, "begin enrollment");
      await send(path, body, 403, true);
      const refreshed = await send(token, {type: "refresh_token"});
      check(refreshed.authenticated_at === login.authenticated_at &&
        refreshed.absolute_expires_at === login.absolute_expires_at, "session extension");
      signed = await assertion("sign_in");
    },
    async loss() {
      await password();
      const authorization = await proof("passkey_remove", id);
      await send(keys + "/remove", {id, proof: authorization}, 204, true);
      check((await list()).length === 0, "lost key");
      await send(finish, signed, 403);
      await password();
    }
  };
  return async (name, data) => {
    try {
      await steps[name](data);
      return "ok";
    } catch (error) {
      const status = /^HTTP [0-9]+ [a-z0-9/-]+$/.test(error.message);
      return status ? error.message : error.name;
    }
  };
})();
