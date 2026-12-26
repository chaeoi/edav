import { commit, getEntry } from "./db.js";
import { encodeHref, etagMatches, HttpError, parentOf, parseDestinationPath, response, xmlEscape } from "./http.js";
import { dav, readXml, serialize, XML_HEADERS } from "./properties.js";

function below(path, parent) {
  return path !== parent && path.startsWith(parent === "/" ? "/" : parent + "/");
}

function covers(lock, path) {
  return lock.path === path || (lock.depth === "infinity" && below(path, lock.path));
}

function activeXml(lock) {
  const seconds = Math.max(0, Math.ceil((lock.expires - Date.now()) / 1000));
  return "<D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope>" +
    `<D:depth>${lock.depth}</D:depth>${lock.owner}<D:timeout>Second-${seconds}</D:timeout>` +
    `<D:locktoken><D:href>${xmlEscape(lock.token)}</D:href></D:locktoken>` +
    `<D:lockroot><D:href>${xmlEscape(encodeHref(lock.path, lock.dir))}</D:href></D:lockroot></D:activelock>`;
}

// DAV If lists are alternatives. Within one list all conditions must match.
async function conditions(header, url, path, locks, lookup) {
  const tokens = new Set();
  if (header === null) return tokens;
  const invalid = () => { throw new HttpError(400, "Invalid If header"); };
  let rest = header.trim();
  const tagged = rest.startsWith("<");
  let matched = false;
  function take(pattern) {
    const match = rest.match(pattern);
    if (!match) invalid();
    rest = rest.slice(match[0].length).trimStart();
    return match[1];
  }
  do {
    const resource = tagged ? parseDestinationPath(take(/^<([^<>]+)>/), url) : path;
    if (!resource) invalid();
    do {
      take(/^\(/);
      let valid = true;
      do {
        const negate = /^Not\s+/i.test(rest);
        if (negate) take(/^Not\s+/i);
        let ok;
        if (rest.startsWith("[")) {
          const tag = take(/^\[((?:W\/)?"[^"]*")\]/);
          const entry = await lookup(resource);
          ok = Boolean(entry && etagMatches(tag, entry.blob_id, { weak: true }));
        } else {
          const token = take(/^<([^<>]+)>/);
          ok = locks.some(lock => lock.token === token && covers(lock, resource));
          if (!negate) tokens.add(token);
        }
        if (ok === negate) valid = false;
      } while (!rest.startsWith(")"));
      take(/^\)/);
      if (valid) matched = true;
    } while (rest.startsWith("("));
  } while (tagged && rest);
  if (rest) invalid();
  if (!matched) throw new HttpError(412, "DAV condition failed");
  return tokens;
}

export async function loadLocks(request, db, username, vault, path) {
  const { results } = await db.prepare("SELECT * FROM dav_locks WHERE username = ? AND expires_at > ?")
    .bind(username, Date.now()).all();
  const locks = [];
  for (const row of results) {
    const details = JSON.parse(await vault.decryptPath(row.details_enc, "lock:" + row.token));
    locks.push({ ...details, token: row.token, expires: row.expires_at });
  }
  const tokens = await conditions(request.headers.get("If"), new URL(request.url), path, locks,
    resource => getEntry(db, username, vault, resource));
  function remove(lock) {
    return db.prepare("DELETE FROM dav_locks WHERE username = ? AND token = ?").bind(username, lock.token);
  }
  return {
    locks, tokens, remove,
    discovery: target => locks.filter(lock => covers(lock, target)).map(activeXml).join(""),
    require(target, { membership = false, tree = false } = {}) {
      for (const lock of locks) {
        if (covers(lock, target) || (membership && lock.path === parentOf(target)) || (tree && below(lock.path, target))) {
          if (!tokens.has(lock.token)) throw new HttpError(423, "Resource locked");
        }
      }
    },
    release(target, includeRoot = true) {
      return locks.filter(lock => (includeRoot && lock.path === target) || below(lock.path, target)).map(remove);
    },
  };
}

export async function handleLock(request, db, username, vault, path, entry, state, createEmpty) {
  const { locks, tokens } = state;
  if (request.method === "UNLOCK") {
    const token = request.headers.get("Lock-Token")?.match(/^<([^<>]+)>$/)?.[1];
    if (!token) throw new HttpError(400, "Lock-Token required");
    const lock = locks.find(item => item.token === token && covers(item, path));
    if (!lock) throw new HttpError(409, "Lock token does not match resource");
    await commit(db, username, vault, [state.remove(lock)]);
    return response(null, 204);
  }
  const info = await readXml(request, "lockinfo");
  const refresh = !info;
  const statements = [db.prepare("DELETE FROM dav_locks WHERE username = ? AND expires_at <= ?").bind(username, Date.now())];
  let lock;
  if (refresh) {
    if (!request.headers.has("If")) throw new HttpError(400, "LOCK requires lockinfo or a refresh token");
    lock = locks.find(item => tokens.has(item.token) && covers(item, path));
    if (!lock || tokens.size !== 1) throw new HttpError(412, "Lock token required");
  } else {
    const depth = (request.headers.get("Depth") ?? "infinity").toLowerCase();
    if (!["0", "infinity"].includes(depth)) throw new HttpError(400, "Invalid lock depth");
    const scope = info.children.find(n => dav(n, "lockscope"));
    const type = info.children.find(n => dav(n, "locktype"));
    if (!dav(scope?.children[0], "exclusive") || !dav(type?.children[0], "write")) {
      throw new HttpError(400, "Only exclusive write locks are supported");
    }
    if (locks.some(item => covers(item, path) || (depth === "infinity" && below(item.path, path)))) {
      throw new HttpError(423, "Conflicting lock");
    }
    if (!entry) statements.push(...await createEmpty());
    const owner = info.children.find(n => dav(n, "owner"));
    lock = { path, dir: Boolean(entry?.is_dir), depth, owner: owner ? serialize(owner) : "",
      token: `opaquelocktoken:${crypto.randomUUID()}` };
  }
  const timeout = request.headers.get("Timeout")?.match(/^Second-(\d+)/i);
  lock.expires = Date.now() + Math.min(3600, Number(timeout?.[1]) || 3600) * 1000;
  const encrypted = await vault.encryptPath(JSON.stringify(lock), "lock:" + lock.token);
  statements.push(db.prepare("INSERT OR REPLACE INTO dav_locks (username, token, details_enc, expires_at) VALUES (?, ?, ?, ?)")
    .bind(username, lock.token, encrypted, lock.expires));
  await commit(db, username, vault, statements);
  return response(`<D:prop xmlns:D="DAV:"><D:lockdiscovery>${activeXml(lock)}</D:lockdiscovery></D:prop>`,
    entry ? 200 : 201, refresh ? XML_HEADERS : { ...XML_HEADERS, "Lock-Token": `<${lock.token}>` });
}
