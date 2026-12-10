/**
 * fxmanifest.lua / __resource.lua parsing to decide whether a Lua file runs on
 * the server, the client or both. Falls back to path and content heuristics.
 */
import { walk, exprPath, callArgs, isCall, stringValue, type LuaNode } from './lua/ast.js';
import { parseLua } from './lua/parse.js';
import { globToRegExp } from './glob.js';

export interface ResourceManifest {
  /** Resource directory relative to scan root ('' for the root itself), forward slashes. */
  dir: string;
  server: RegExp[];
  client: RegExp[];
  shared: RegExp[];
}

export interface Role {
  server: boolean;
  client: boolean;
  /** How the role was decided (for debugging / --verbose). */
  via: 'manifest' | 'path' | 'content' | 'default';
}

const SERVER_KEYS = new Set(['server_script', 'server_scripts']);
const CLIENT_KEYS = new Set(['client_script', 'client_scripts']);
const SHARED_KEYS = new Set(['shared_script', 'shared_scripts']);

export function parseManifest(dir: string, source: string): ResourceManifest {
  const m: ResourceManifest = { dir, server: [], client: [], shared: [] };
  const res = parseLua(source);
  if (!res.ok) return m;
  walk(res.ast, (node: LuaNode) => {
    if (!isCall(node)) return;
    const name = exprPath(node.base);
    if (!name) return;
    const target = SERVER_KEYS.has(name) ? m.server : CLIENT_KEYS.has(name) ? m.client : SHARED_KEYS.has(name) ? m.shared : null;
    if (!target) return;
    const files: string[] = [];
    for (const a of callArgs(node)) {
      if (a.type === 'TableConstructorExpression') {
        for (const f of a.fields ?? []) {
          const s = stringValue(f.value);
          if (s !== null) files.push(s);
        }
      } else {
        const s = stringValue(a);
        if (s !== null) files.push(s);
      }
    }
    for (const f of files) {
      if (f.startsWith('@')) continue; // file from another resource
      target.push(globToRegExp(f.replace(/\\/g, '/').replace(/^\.\//, '')));
    }
    return false;
  });
  return m;
}

const SERVER_PATH = /(^|\/)(server|servers|sv|srv|server_?side)(\/|$)|(^|\/)(sv_|server_)[^/]*\.lua$|(_sv|_server)\.lua$|(^|\/)server\.lua$/i;
const CLIENT_PATH = /(^|\/)(client|clients|cl|cli|client_?side)(\/|$)|(^|\/)(cl_|client_)[^/]*\.lua$|(_cl|_client)\.lua$|(^|\/)client\.lua$/i;
const SHARED_PATH = /(^|\/)(shared|common|config|configs|locales?|data)(\/|$)|(^|\/)(config|shared|sh_)[^/]*\.lua$/i;

export function roleFor(rel: string, manifests: ResourceManifest[], source: string): Role {
  // Nearest manifest whose dir is a prefix of the file path.
  const owners = manifests
    .filter((m) => m.dir === '' || rel === m.dir || rel.startsWith(m.dir + '/'))
    .sort((a, b) => b.dir.length - a.dir.length);
  const m = owners[0];
  if (m) {
    const inner = m.dir === '' ? rel : rel.slice(m.dir.length + 1);
    const s = m.server.some((r) => r.test(inner));
    const c = m.client.some((r) => r.test(inner));
    const sh = m.shared.some((r) => r.test(inner));
    if (s || c || sh) return { server: s || sh, client: c || sh, via: 'manifest' };
  }
  const inner = m ? (m.dir === '' ? rel : rel.slice(m.dir.length + 1)) : rel;
  const sp = SERVER_PATH.test(inner);
  const cp = CLIENT_PATH.test(inner);
  if (sp && !cp) return { server: true, client: false, via: 'path' };
  if (cp && !sp) return { server: false, client: true, via: 'path' };
  if (SHARED_PATH.test(inner)) return { server: true, client: true, via: 'path' };

  const serverHints = /\b(TriggerClientEvent|RegisterServerEvent|GetPlayerIdentifiers?|GetPlayerFromId|Functions\.GetPlayer|RegisterServerCallback|CreateCallback|lib\.callback\.register|MySQL\.|exports\.oxmysql|DropPlayer|GetPlayers\(\))/;
  const clientHints = /\b(TriggerServerEvent|PlayerPedId\(\)|TriggerServerCallback|TriggerCallback|lib\.callback\.await|SetNuiFocus|SendNUIMessage|RegisterNUICallback|DrawMarker|IsControlJustPressed)/;
  const sh = serverHints.test(source);
  const ch = clientHints.test(source);
  if (sh && !ch) return { server: true, client: false, via: 'content' };
  if (ch && !sh) return { server: false, client: true, via: 'content' };
  return { server: true, client: true, via: 'default' };
}
