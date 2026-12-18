/**
 * Migration lint (plan §3, CLAUDE.md "retention for every table", M-1(e), L-8; fix F-5 for
 * TE-checker-ui-r2-2 and SEC-checker-ui-r2-3). Used by migrations.test.ts on every file in
 * db/migrations and on db/roles.sql. It is a lint, not a SQL parser: a CREATE TABLE it recognises
 * but cannot parse makes it FAIL (the count must equal the number of parsed tables). It does NOT
 * see every spelling (SELECT INTO, a later ALTER TABLE, comment markers inside quotes, ...), so
 * the RLS, expires_at, column-name and search_path rules are enforced on the migrated database by
 * catalog-lint.ts (J-4). Only the '-- retention:' header depends on this file alone, because
 * comments do not reach the catalog. Do not extend the regexes; extend the catalog check.
 */

/** M-1(e): column names that suggest a stored address, marketing consent or lead. Used here and in catalog-lint.ts. */
export const FORBIDDEN_COLUMN = /e_?mail|address|recipient$|marketing|consent$|lead/;

export interface ParsedTable {
  /** Unqualified table name: lower-cased unless it was quoted. */
  name: string;
  /** The "--" comment lines directly above the statement. */
  header: string;
  /** Text between the column-list parentheses (comments blanked). */
  body: string;
}

/**
 * Replaces `-- ...` and `/* ... *\/` comments with spaces (newlines kept), so indexes into the
 * result are indexes into the original. Single-quoted strings are left untouched.
 */
export function stripSqlComments(sql: string): string {
  let out = "";
  let i = 0;
  while (i < sql.length) {
    const c = sql[i]!;
    if (c === "'") {
      const end = sql.indexOf("'", i + 1);
      const stop = end === -1 ? sql.length : end + 1;
      out += sql.slice(i, stop);
      i = stop;
    } else if (c === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i);
      const stop = nl === -1 ? sql.length : nl;
      out += " ".repeat(stop - i);
      i = stop;
    } else if (c === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      const stop = end === -1 ? sql.length : end + 2;
      out += sql.slice(i, stop).replace(/[^\n]/g, " ");
      i = stop;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

const CREATE_TABLE = /\bCREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\b/gi;
const IDENT = String.raw`(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)`;
const CREATE_TABLE_HEAD = new RegExp(
  String.raw`\bCREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:${IDENT}\.)?${IDENT})\s*\(`,
  "gi",
);

/** Number of CREATE TABLE statements outside comments (the reference count for the parser). */
export function countCreateTables(sql: string): number {
  return stripSqlComments(sql).match(CREATE_TABLE)?.length ?? 0;
}

function unqualified(ident: string): string {
  const last = ident.match(new RegExp(`${IDENT}$`))![0];
  return last.startsWith('"') ? last.slice(1, -1) : last.toLowerCase();
}

/** Index of the parenthesis closing the one at `open`, or -1 (single-quoted strings skipped). */
function closingParen(s: string, open: number): number {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    const c = s[i];
    if (c === "'") {
      const end = s.indexOf("'", i + 1);
      if (end === -1) return -1;
      i = end;
    } else if (c === "(") depth++;
    else if (c === ")" && --depth === 0) return i;
  }
  return -1;
}

/** CREATE TABLE statements with their column list and the comment block directly above each one. */
export function parseTables(sql: string): ParsedTable[] {
  const code = stripSqlComments(sql);
  const out: ParsedTable[] = [];
  for (const m of code.matchAll(CREATE_TABLE_HEAD)) {
    const open = m.index + m[0].length - 1;
    const close = closingParen(code, open);
    if (close === -1) continue;
    const before = sql.slice(0, m.index).trimEnd().split("\n");
    const header: string[] = [];
    for (let i = before.length - 1; i >= 0 && before[i]!.trimStart().startsWith("--"); i--) header.unshift(before[i]!.trim());
    out.push({ name: unqualified(m[1]!), header: header.join("\n"), body: code.slice(open + 1, close) });
  }
  return out;
}

/** End index (exclusive) of the statement starting at `start`: the first `;` outside quotes. */
function statementEnd(s: string, start: number): number {
  let i = start;
  while (i < s.length) {
    const c = s[i]!;
    if (c === ";") return i + 1;
    if (c === "'") {
      const end = s.indexOf("'", i + 1);
      i = end === -1 ? s.length : end + 1;
      continue;
    }
    if (c === "$") {
      const tag = /^\$[A-Za-z_0-9]*\$/.exec(s.slice(i))?.[0];
      if (tag) {
        const end = s.indexOf(tag, i + tag.length);
        i = end === -1 ? s.length : end + tag.length;
        continue;
      }
    }
    i++;
  }
  return s.length;
}

const ROUTINE_START = /\b(?:CREATE\s+(?:OR\s+REPLACE\s+)?|ALTER\s+)(?:FUNCTION|PROCEDURE|ROUTINE)\b/gi;
const DEFINER = /\bSECURITY\s+DEFINER\b/gi;

/**
 * SEC-checker-ui-r2-3: every SECURITY DEFINER routine must pin its search_path in the same
 * statement (`SET search_path = ...`), or it can be hijacked through objects in a writable schema.
 */
export function securityDefinerProblems(sql: string): string[] {
  const code = stripSqlComments(sql);
  const problems: string[] = [];
  const covered: [number, number][] = [];
  for (const m of code.matchAll(ROUTINE_START)) {
    const end = statementEnd(code, m.index);
    covered.push([m.index, end]);
    const stmt = code.slice(m.index, end);
    if (/\bSECURITY\s+DEFINER\b/i.test(stmt) && !/\bSET\s+search_path\b/i.test(stmt)) {
      problems.push(`SECURITY DEFINER without SET search_path: ${stmt.slice(0, 80).replace(/\s+/g, " ")}`);
    }
  }
  for (const m of code.matchAll(DEFINER)) {
    if (!covered.some(([a, b]) => m.index >= a && m.index < b)) {
      problems.push(`SECURITY DEFINER outside a CREATE/ALTER FUNCTION statement at offset ${m.index}`);
    }
  }
  return problems;
}

/** All lint problems of one SQL file; an empty array means it passes. */
export function lintSql(sql: string): string[] {
  const code = stripSqlComments(sql);
  const tables = parseTables(sql);
  const problems: string[] = [];
  const count = countCreateTables(sql);
  if (count !== tables.length) problems.push(`unparsed CREATE TABLE: ${count} statement(s), ${tables.length} parsed`);
  for (const t of tables) {
    if (!/-- retention: \S/.test(t.header)) problems.push(`${t.name}: missing '-- retention:' header`);
    if (!/\bexpires_at\s+timestamptz\s+NOT\s+NULL\b/i.test(t.body)) problems.push(`${t.name}: no 'expires_at timestamptz NOT NULL' column`);
    const name = t.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const rls = new RegExp(
      String.raw`\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:"?public"?\.)?"?${name}"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b`,
      "i",
    );
    if (!rls.test(code)) problems.push(`${t.name}: ROW LEVEL SECURITY not enabled`);
  }
  return [...problems, ...securityDefinerProblems(sql)];
}
