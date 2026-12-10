/** Minimal glob → RegExp (supports **, *, ?, {a,b}); case-insensitive, forward slashes. */
export function globToRegExp(glob: string): RegExp {
  let re = '';
  let i = 0;
  let inBrace = false;
  while (i < glob.length) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') {
        // `**/` matches zero or more directories, `**` at the end matches everything
        if (glob[i + 2] === '/') {
          re += '(?:.*/)?';
          i += 3;
        } else {
          re += '.*';
          i += 2;
        }
        continue;
      }
      re += '[^/]*';
    } else if (c === '?') {
      re += '[^/]';
    } else if (c === '{') {
      inBrace = true;
      re += '(?:';
    } else if (c === '}' && inBrace) {
      inBrace = false;
      re += ')';
    } else if (c === ',' && inBrace) {
      re += '|';
    } else if ('\\^$.|+()[]'.includes(c)) {
      re += '\\' + c;
    } else {
      re += c;
    }
    i++;
  }
  return new RegExp('^' + re + '$', 'i');
}

/** Does `rel` (forward slashes) match `glob`? Globs without a slash match any path segment suffix. */
export function matchGlob(rel: string, glob: string): boolean {
  const g = glob.replace(/\\/g, '/').replace(/^\.\//, '');
  if (globToRegExp(g).test(rel)) return true;
  if (!g.includes('/')) {
    // `*.client.lua` or `vendor` style: match against basename or any directory name
    const parts = rel.split('/');
    const re = globToRegExp(g);
    return parts.some((p) => re.test(p));
  }
  // `dir/**` should also match the directory prefix
  return globToRegExp(g.replace(/\/$/, '') + '/**').test(rel);
}
