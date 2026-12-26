import { SaxesParser } from "./saxes.js";
import { HttpError, encodeHref, nameOf, readTextBody, response, xmlEscape } from "./http.js";

export const XML_HEADERS = { "Content-Type": "application/xml; charset=utf-8", "Cache-Control": "no-store" };
const declaration = '<?xml version="1.0" encoding="utf-8"?>';
const live = new Set([
  "displayname", "resourcetype", "getcontentlength", "getcontenttype", "getetag", "getlastmodified",
  "creationdate", "quota-used-bytes", "quota-available-bytes", "lockdiscovery", "supportedlock",
]);

export function dav(node, name) {
  return node?.uri === "DAV:" && node.local === name;
}

// Keep inherited namespaces when a property (or lock owner) is stored on its own.
export async function readXml(request, expected) {
  const text = await readTextBody(request);
  if (!text.trim()) return null;
  const parser = new SaxesParser({ xmlns: true });
  const stack = [];
  let root;
  parser.on("doctype", () => { throw new HttpError(400, "DOCTYPE not supported"); });
  parser.on("opentag", tag => {
    if (stack.length >= 32) throw new HttpError(400, "XML nesting limit exceeded");
    const parent = stack.at(-1);
    const node = { local: tag.local, uri: tag.uri, name: tag.name, children: [], content: [],
      attributes: Object.values(tag.attributes), ns: { ...parent?.ns, ...tag.ns } };
    if (parent) {
      parent.children.push(node);
      parent.content.push(node);
    } else root = node;
    stack.push(node);
  });
  parser.on("closetag", () => stack.pop());
  const addText = value => stack.at(-1)?.content.push(xmlEscape(value));
  parser.on("text", addText);
  parser.on("cdata", addText);
  try {
    parser.write(text).close();
  } catch {
    throw new HttpError(400, "Invalid XML");
  }
  if (!dav(root, expected)) throw new HttpError(400, `Expected DAV:${expected}`);
  return root;
}

export function serialize(node, root = true) {
  let attrs = "";
  if (root) {
    for (const [prefix, uri] of Object.entries(node.ns)) {
      attrs += ` xmlns${prefix ? ":" + prefix : ""}="${xmlEscape(uri)}"`;
    }
  }
  for (const attr of node.attributes) {
    if (root && (attr.prefix === "xmlns" || attr.name === "xmlns")) continue;
    attrs += ` ${attr.name}="${xmlEscape(attr.value)}"`;
  }
  const content = node.content.map(part => typeof part === "string" ? part : serialize(part, false)).join("");
  return `<${node.name}${attrs}>${content}</${node.name}>`;
}

function key(prop) {
  return JSON.stringify([prop.uri, prop.local]);
}

function nameXml({ uri, local }) {
  return uri === "DAV:" ? `<D:${local}/>` : `<${local} xmlns="${xmlEscape(uri)}"/>`;
}

export async function loadProperties(db, username, vault, entries) {
  const props = new Map();
  for (let i = 0; i < entries.length; i += 90) {
    const hashes = entries.slice(i, i + 90).map(item => item.path_hash);
    const { results } = await db.prepare(`SELECT path_hash, properties_enc FROM dav_properties
      WHERE username = ? AND path_hash IN (${hashes.map(() => "?")})`).bind(username, ...hashes).all();
    for (const row of results) {
      const value = await vault.decryptPath(row.properties_enc, "props:" + row.path_hash);
      props.set(row.path_hash, JSON.parse(value));
    }
  }
  return props;
}

export async function propertyStatement(db, username, vault, pathHash, properties) {
  if (!properties?.length) {
    return db.prepare("DELETE FROM dav_properties WHERE username = ? AND path_hash = ?").bind(username, pathHash);
  }
  const text = JSON.stringify(properties);
  if (new TextEncoder().encode(text).length > 65536) throw new HttpError(507, "Property limit exceeded");
  const encrypted = await vault.encryptPath(text, "props:" + pathHash);
  return db.prepare(`INSERT OR REPLACE INTO dav_properties (username, path_hash, properties_enc)
    VALUES (?, ?, ?)`).bind(username, pathHash, encrypted);
}

function propstat(xml, status) {
  if (!xml) return "";
  return `<D:propstat><D:prop>${xml}</D:prop><D:status>HTTP/1.1 ${status}</D:status></D:propstat>`;
}

function itemXml(entry, stats) {
  const href = xmlEscape(encodeHref(entry.path, entry.is_dir));
  return `<D:response><D:href>${href}</D:href>${stats}</D:response>`;
}

function multi(items) {
  return response(`${declaration}<D:multistatus xmlns:D="DAV:">${items.join("")}</D:multistatus>`, 207, XML_HEADERS);
}

export async function patchProperties(request, db, username, vault, entry) {
  const root = await readXml(request, "propertyupdate");
  if (!root?.children.length) throw new HttpError(400, "Property update required");
  const stored = (await loadProperties(db, username, vault, [entry])).get(entry.path_hash) || [];
  const values = new Map(stored.map(prop => [key(prop), prop]));
  const denied = [], changed = [];
  for (const action of root.children) {
    const remove = dav(action, "remove");
    const [group] = action.children;
    if ((!remove && !dav(action, "set")) || action.children.length !== 1 || !dav(group, "prop") || !group.children.length) {
      throw new HttpError(400, "Invalid property update");
    }
    for (const prop of group.children) {
      if (prop.uri === "DAV:" && live.has(prop.local)) {
        denied.push(nameXml(prop));
        continue;
      }
      changed.push(nameXml(prop));
      if (remove) values.delete(key(prop));
      else values.set(key(prop), { uri: prop.uri, local: prop.local, xml: serialize(prop) });
    }
  }
  const stats = propstat(denied.join(""), "403 Forbidden") +
    propstat(changed.join(""), denied.length ? "424 Failed Dependency" : "200 OK");
  const stmt = denied.length ? null : await propertyStatement(db, username, vault, entry.path_hash, [...values.values()]);
  return { stmt, result: multi([itemXml(entry, stats)]) };
}

export async function findProperties(request, db, username, vault, entries, quota, locks) {
  const root = await readXml(request, "propfind");
  const mode = root?.children[0];
  const namesOnly = dav(mode, "propname");
  if (root && !namesOnly && !dav(mode, "allprop") && !dav(mode, "prop")) {
    throw new HttpError(400, "Invalid propfind");
  }
  const include = root?.children.find(node => dav(node, "include"));
  if (root && (root.children.length !== (include ? 2 : 1) || (include && !dav(mode, "allprop")))) {
    throw new HttpError(400, "Invalid propfind selection");
  }
  const needsCustom = !dav(mode, "prop") || mode.children.some(prop => prop.uri !== "DAV:" || !live.has(prop.local));
  const stored = needsCustom ? await loadProperties(db, username, vault, entries) : new Map();
  return multi(entries.map((entry, i) => {
    const date = new Date(entry.mtime);
    const props = new Map();
    function add(local, content) {
      const prop = { uri: "DAV:", local, xml: `<D:${local}>${content}</D:${local}>` };
      props.set(key(prop), prop);
    }
    add("displayname", xmlEscape(nameOf(entry.path)));
    add("resourcetype", entry.is_dir ? "<D:collection/>" : "");
    if (!entry.is_dir) {
      add("getcontentlength", entry.size);
      add("getcontenttype", "application/octet-stream");
      add("getetag", `"${xmlEscape(entry.blob_id)}"`);
    }
    add("getlastmodified", date.toUTCString());
    if (entry.created_at) add("creationdate", new Date(entry.created_at).toISOString());
    add("supportedlock", "<D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>");
    add("lockdiscovery", locks.discovery(entry.path));
    if (i === 0 && quota) {
      add("quota-used-bytes", quota.used);
      add("quota-available-bytes", quota.avail);
    }
    for (const prop of stored.get(entry.path_hash) || []) props.set(key(prop), prop);
    const requested = dav(mode, "prop") ? mode.children : [...props.values()];
    if (include) requested.push(...include.children.filter(prop => !props.has(key(prop))));
    const found = [], missing = [];
    for (const prop of requested) {
      const value = props.get(key(prop));
      if (value) found.push(namesOnly ? nameXml(prop) : value.xml);
      else missing.push(nameXml(prop));
    }
    return itemXml(entry, propstat(found.join(""), "200 OK") + propstat(missing.join(""), "404 Not Found"));
  }));
}
