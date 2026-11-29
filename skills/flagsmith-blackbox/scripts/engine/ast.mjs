// Engines 16/17, parser half: JavaScript, TypeScript, JSX and inline HTML scripts through @babel/parser. Every reference carries where it is,
// how it was found and how sure that is. Other languages stay text evidence (debt.mjs) and say so. Nothing here edits a file.
import { createRequire } from 'node:module';

let babel = null; let version = null; try { const r = createRequire(import.meta.url); babel = r('@babel/parser'); version = r('@babel/parser/package.json').version; } catch { /* reported as unavailable, never replaced silently */ }
export const PARSER = babel ? `@babel/parser ${version}` : null;
export const JS = /\.(m?[jt]sx?|cjs|cts|mts)$/; export const HTML = /\.html?$/;
// What evaluates a flag, and which of those answer a plain on/off question.
const BOOLEAN = new Set(['hasFeature', 'isEnabled', 'isFeatureEnabled', 'is_feature_enabled', 'IsFeatureEnabled']);
const EVALUATES = new Set([...BOOLEAN, 'getValue', 'getFeatureValue', 'get_feature_value', 'getExperimentFlag', 'getFlag', 'useExperiment', 'GetExperimentFlag', 'evaluate']);
const LISTS = new Set(['useFlags']); const IDENTITY = new Set(['identify', 'getIdentityFlags', 'getIdentitySegments']); const BAG = /^(flags?|features?|featureFlags|toggles)$/i;

export function parse(text, file) {
  if (!babel) throw new Error('@babel/parser is not installed');
  const ts = /\.[mc]?tsx?$/.test(file); return babel.parse(text, { sourceType: 'unambiguous', errorRecovery: false, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, plugins: [ts ? 'typescript' : 'flow', ...(/\.[mc]?ts$/.test(file) ? [] : ['jsx']), 'decorators-legacy', 'importAttributes'].filter((p) => !(ts && p === 'flow')) });
}
// Inline scripts, parsed at their real position so that line numbers are those of the page.
export function htmlScripts(text) { const out = []; const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi; let m; while ((m = re.exec(text))) { if (/\bsrc\s*=/.test(m[1]) || /type\s*=\s*["']?(application|importmap|text\/(?!javascript))/i.test(m[1])) continue; const start = m.index + m[0].indexOf('>') + 1; out.push({ code: text.slice(0, start).replace(/[^\n]/g, ' ') + m[2], start }); } return out; }
const isNode = (x) => x && typeof x === 'object' && typeof x.type === 'string'; const SKIP = new Set(['loc', 'start', 'end', 'leadingComments', 'trailingComments', 'innerComments', 'extra', 'errors', 'comments', 'tokens']);
function walk(node, visit, parents = []) { visit(node, parents); for (const k of Object.keys(node)) { if (SKIP.has(k)) continue; const v = node[k]; if (Array.isArray(v)) { for (const x of v) if (isNode(x)) walk(x, visit, [...parents, { node, key: k }]); } else if (isNode(v)) walk(v, visit, [...parents, { node, key: k }]); } }
const CALL = new Set(['CallExpression', 'OptionalCallExpression']); const MEMBER = new Set(['MemberExpression', 'OptionalMemberExpression']);
const nameOf = (c) => (c.type === 'Identifier' ? c.name : MEMBER.has(c.type) ? (c.computed ? (c.property.type === 'StringLiteral' ? c.property.value : null) : c.property.name) : null);
const textOf = (n) => (n?.type === 'StringLiteral' ? n.value : n?.type === 'TemplateLiteral' && !n.expressions.length ? n.quasis[0].value.cooked : undefined);
const fnName = (ps) => { for (let i = ps.length - 1; i >= 0; i--) { const n = ps[i].node; if (/Function|Method/.test(n.type)) { if (n.id?.name) return n.id.name; if (n.key) return n.key.name ?? n.key.value ?? null; const up = ps[i - 1]?.node; if (up?.type === 'VariableDeclarator') return up.id.name ?? null; if (/Property$/.test(up?.type ?? '')) return up.key.name ?? up.key.value ?? null; if (up?.type === 'AssignmentExpression') return nameOf(up.left); if (up?.type === 'ExportDefaultDeclaration') return 'default'; } } return null; };
const routeOf = (ps) => { for (let i = ps.length - 1; i >= 0; i--) { const n = ps[i].node; if (CALL.has(n.type) && MEMBER.has(n.callee.type) && /^(get|post|put|patch|delete|use|all)$/.test(nameOf(n.callee) ?? '') && /^(app|router|server)$/i.test(n.callee.object.name ?? '') && textOf(n.arguments[0])?.startsWith('/')) return `${nameOf(n.callee).toUpperCase()} ${textOf(n.arguments[0])}`; } return null; };
function branchOf(ps) { // the nearest construct whose outcome this expression decides
  for (let i = ps.length - 1; i >= 0; i--) { const { node: n, key } = ps[i]; if (['IfStatement', 'ConditionalExpression', 'WhileStatement', 'DoWhileStatement', 'ForStatement'].includes(n.type) && key === 'test') return n.type === 'IfStatement' ? 'IF' : n.type === 'ConditionalExpression' ? 'TERNARY' : 'LOOP'; if (n.type === 'LogicalExpression') { const up = branchOf(ps.slice(0, i)); return up ?? `LOGICAL ${n.operator}`; } if (n.type === 'SwitchStatement' && key === 'discriminant') return 'SWITCH'; if (n.type === 'VariableDeclarator' && key === 'init') return 'ASSIGNED'; if (/Statement$|Function|Program|Class/.test(n.type) && n.type !== 'ExpressionStatement') return null; } return null;
}

// Facts of one parsed file. `consts` and helpers are resolved across files afterwards.
export function facts(ast) {
  const f = { consts: new Map(), imports: new Map(), exports: new Map(), calls: [], bags: [], literals: [], helpers: new Map(), identities: [], lists: [], handlers: new Map() };
  walk(ast.program ?? ast, (n, ps) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && ps.at(-1)?.node.kind === 'const' && textOf(n.init) !== undefined) f.consts.set(n.id.name, textOf(n.init));
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && ps.at(-1)?.node.kind === 'const' && ['ObjectExpression', 'TSAsExpression'].includes(n.init?.type)) { const o = n.init.type === 'TSAsExpression' ? n.init.expression : n.init; for (const p of o.properties ?? []) if (p.type === 'ObjectProperty' && !p.computed && textOf(p.value) !== undefined) f.consts.set(`${n.id.name}.${p.key.name ?? p.key.value}`, textOf(p.value)); }
    if (n.type === 'ImportDeclaration') for (const s of n.specifiers) f.imports.set(s.local.name, { from: n.source.value, name: s.type === 'ImportDefaultSpecifier' ? 'default' : s.type === 'ImportNamespaceSpecifier' ? '*' : s.imported.name ?? s.imported.value });
    if (n.type === 'ExportNamedDeclaration') { for (const d of n.declaration?.declarations ?? []) if (d.id.name) f.exports.set(d.id.name, d.id.name); if (n.declaration?.id) f.exports.set(n.declaration.id.name, n.declaration.id.name); if (!n.source) for (const s of n.specifiers) f.exports.set(s.exported.name ?? s.exported.value, s.local.name); }
    if (n.type === 'ExportDefaultDeclaration') f.exports.set('default', n.declaration.id?.name ?? n.declaration.name ?? 'default');
    if (CALL.has(n.type)) {
      const nm = nameOf(n.callee); const at = { node: n, ps, name: nm, arg: n.arguments[0], member: MEMBER.has(n.callee.type) ? n.callee.object : null };
      if (n.arguments.length > 1 && textOf(n.arguments[0])?.startsWith('/') && routeOf([{ node: n }])) for (const h of n.arguments.slice(1)) if (h.type === 'Identifier') f.handlers.set(h.name, routeOf([{ node: n }])); // app.get('/x', handler)
      if (IDENTITY.has(nm)) f.identities.push({ loc: n.loc.start, kind: textOf(n.arguments[0]) !== undefined ? 'LITERAL' : 'EXPRESSION' });
      if (EVALUATES.has(nm) || LISTS.has(nm)) { if (LISTS.has(nm) && n.arguments[0]?.type === 'ArrayExpression') for (const el of n.arguments[0].elements) if (textOf(el) !== undefined) f.lists.push({ ...at, node: el, value: textOf(el) }); if (n.arguments.length && !LISTS.has(nm)) f.calls.push(at); } else if (nm && n.arguments.length) f.calls.push({ ...at, maybeHelper: true });
    }
    if (MEMBER.has(n.type) && BAG.test(nameOf(n.object) ?? n.object.name ?? '')) { const key = n.computed ? textOf(n.property) ?? null : n.property.name; if (key !== null) f.bags.push({ node: n, ps, key }); }
    if ((n.type === 'StringLiteral' || (n.type === 'TemplateLiteral' && !n.expressions.length)) && ps.at(-1)?.key !== 'source') f.literals.push({ node: n, ps, value: textOf(n) });
  });
  return f;
}
// A function that only passes its own parameter on as the flag name.
function findHelpers(f, isEval) { let grew = false; for (const c of f.calls) { if (!isEval(c) || c.arg?.type !== 'Identifier') continue; for (let i = c.ps.length - 1; i >= 0; i--) { const n = c.ps[i].node; if (!/Function|ObjectMethod|ClassMethod/.test(n.type)) continue; const idx = n.params.findIndex((p) => p.type === 'Identifier' && p.name === c.arg.name); if (idx < 0) continue; const name = fnName([...c.ps.slice(0, i + 1)]); if (name && !f.helpers.has(name)) { f.helpers.set(name, { idx, boolean: BOOLEAN.has(c.name) || c.viaBoolean === true }); grew = true; } break; } } return grew; }
const guardNames = (ps, evalsByNode) => { const out = new Set(); for (const { node: n, key } of ps) { if ((n.type === 'IfStatement' && ['consequent', 'alternate'].includes(key)) || (n.type === 'ConditionalExpression' && key !== 'test') || (n.type === 'LogicalExpression' && key === 'right')) for (const [node, flag] of evalsByNode) if (node.start >= (n.test ?? n.left).start && node.end <= (n.test ?? n.left).end) out.add(flag); } return [...out]; };

// files: [{ file, text }]. resolveImport(from, spec) -> file name or null.
export function analyse(files, flags, { resolveImport = () => null } = {}) {
  const out = { parser: PARSER, refs: Object.fromEntries(flags.map((x) => [x, []])), dynamic: [], called: new Set(), identities: [], unparsed: [], parsed: [], nested: [] }; const all = new Map(); const want = new Set(flags);
  for (const { file, text } of files) { try { const parts = HTML.test(file) ? htmlScripts(text).map((s) => s.code) : [text]; const fs = parts.map((t) => facts(parse(t, HTML.test(file) ? 'x.js' : file))); all.set(file, { fs, text }); out.parsed.push(file); } catch (e) { out.unparsed.push({ file, reason: e.message.slice(0, 120) }); } }
  const lookup = (file, name, what, depth = 0) => { if (depth > 8) return undefined; for (const f of all.get(file)?.fs ?? []) { if (f[what].has(name)) return f[what].get(name); const [head, ...rest] = name.split('.'); const im = f.imports.get(head); if (im) { const t = resolveImport(file, im.from); if (!t) continue; const inner = im.name === '*' ? rest.join('.') : [im.name, ...rest].join('.'); const tf = all.get(t)?.fs ?? []; for (const g of tf) { const [h2, ...r2] = inner.split('.'); const local = g.exports.get(h2) ?? h2; const hit = lookup(t, [local, ...r2].join('.'), what, depth + 1); if (hit !== undefined) return hit; } } } return undefined; };
  const callee = (c) => (c.member?.type === 'Identifier' ? `${c.member.name}.${c.name}` : c.name); const helperOf = (file, c) => (c.maybeHelper ? lookup(file, c.name, 'helpers') ?? (c.member?.type === 'Identifier' ? lookup(file, callee(c), 'helpers') : undefined) : undefined);
  for (let i = 0; i < 6; i++) { let grew = false; for (const [file, { fs }] of all) for (const f of fs) grew = findHelpers(f, (c) => { if (!c.maybeHelper) return true; const h = helperOf(file, c); if (h && c.node.arguments[h.idx]) { c.arg = c.node.arguments[h.idx]; c.viaBoolean = h.boolean; return true; } return false; }) || grew; if (!grew) break; } // helpers of helpers, across files
  const value = (file, a) => textOf(a) ?? (a?.type === 'Identifier' ? lookup(file, a.name, 'consts') : MEMBER.has(a?.type) && !a.computed && a.object.type === 'Identifier' ? lookup(file, `${a.object.name}.${a.property.name}`, 'consts') : undefined);
  for (const [file, { fs, text }] of all) for (const f of fs) {
    const seen = new Set(); const evals = []; const own = new Set([...f.helpers.keys()]);
    const add = (flag, n, ps, kind, cls, confidence, extra = {}) => { const key = `${n.start}:${flag}`; if (seen.has(key)) return; seen.add(key); out.called.add(flag); if (!want.has(flag)) return; out.refs[flag].push({ file, line: n.loc.start.line, column: n.loc.start.column + 1, end: { line: n.loc.end.line, column: n.loc.end.column + 1 }, range: [n.start, n.end], symbol: fnName(ps), fn: fnName(ps), route: routeOf(ps) ?? f.handlers.get(fnName(ps)) ?? null, expression: text.slice(n.start, n.end).slice(0, 160), kind, evidence: cls, confidence, parser: PARSER, branch: branchOf(ps), ...extra }); };
    for (const c of f.calls) { let a = c.arg; let h; if (c.maybeHelper) { h = helperOf(file, c); if (!h) continue; a = c.node.arguments[h.idx]; } const v = value(file, a); const inHelper = a?.type === 'Identifier' && own.has(fnName(c.ps)); if (v === undefined) { if (!inHelper && c.name !== 'evaluate') out.dynamic.push({ file, line: c.node.loc.start.line, column: c.node.loc.start.column + 1, text: text.slice(c.node.start, c.node.end).slice(0, 120), parser: PARSER }); continue; } evals.push([c.node, v]); const d = c.node.arguments[(h?.idx ?? 0) + 1]; add(v, c.node, c.ps, h ? 'EVALUATION_THROUGH_HELPER' : 'EVALUATION', 'AST_CONFIRMED', 1, { boolean: h ? h.boolean : BOOLEAN.has(c.name), call: c.name, default_value: d ? text.slice(d.start, d.end).slice(0, 80) : null, resolved_from: textOf(a) === undefined ? 'CONSTANT' : 'LITERAL' }); }
    for (const l of f.lists) add(l.value, l.node, l.ps, 'LISTED', 'AST_CONFIRMED', 1);
    for (const b of f.bags) if (want.has(b.key)) { evals.push([b.node, b.key]); add(b.key, b.node, b.ps, 'PROPERTY_READ', 'AST_CONFIRMED', 0.9); }
    for (const l of f.literals) if (want.has(l.value) && ![...seen].some((k) => k.endsWith(`:${l.value}`) && within(l.node, f, k))) add(l.value, l.node, l.ps, 'STRING_LITERAL', 'INFERRED', 0.5); // the text is certain, its purpose is not
    for (const c of f.calls) { const me = evals.find(([n]) => n === c.node); if (!me) continue; for (const g of guardNames(c.ps, evals.filter(([n]) => n !== c.node))) if (g !== me[1]) out.nested.push({ flag: me[1], inside: g, file, line: c.node.loc.start.line, parser: PARSER, evidence: 'AST_CONFIRMED' }); }
    for (const i of f.identities) out.identities.push({ file, line: i.loc.line, column: i.loc.column + 1, argument: i.kind });
  }
  for (const r of Object.values(out.refs)) r.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.range[0] - b.range[0])); out.called = [...out.called]; return out;
}
const within = (node, f, key) => { const start = Number(key.split(':')[0]); return [...f.calls.map((c) => c.node), ...f.lists.map((l) => l.node), ...f.bags.map((b) => b.node)].some((n) => n.start === start && node.start >= n.start && node.end <= n.end); };

// ---------- dead branches: exact edits, reviewed by a person ----------
// Replaces every boolean evaluation of `flag` with the settled value and removes the branches that can no longer run. Conditions that depend on
// something else keep it. Returns edits with ranges; the result must parse again or the file is left alone.
export function simplify(text, file, isFlag, keep) {
  const ast = parse(text, file); const edits = []; const left = []; const src = (n) => text.slice(n.start, n.end);
  const fold = (n) => { // -> { v: true|false } when settled, { s: text } when partly settled, null when the flag is not in it
    if (n.type === 'ParenthesizedExpression') return fold(n.expression); if (n.type === 'AwaitExpression') { const x = fold(n.argument); return x && 'v' in x ? x : null; } if (CALL.has(n.type) && isFlag(n)) return { v: keep };
    if (n.type === 'UnaryExpression' && n.operator === '!') { const x = fold(n.argument); return x ? ('v' in x ? { v: !x.v } : { s: `!(${x.s})` }) : null; }
    if (n.type === 'LogicalExpression' && ['&&', '||'].includes(n.operator)) { const a = fold(n.left); const b = fold(n.right); if (!a && !b) return null; const stop = n.operator === '||'; if (a && 'v' in a) return a.v === stop ? { v: stop } : b ?? { s: src(n.right) }; if (b && 'v' in b) { if (b.v !== stop) return a ?? { s: src(n.left) }; return { s: `(${a ? a.s : src(n.left)}, ${stop})` }; } return { s: `${a ? a.s : src(n.left)} ${n.operator} ${b ? b.s : src(n.right)}` }; }
    return null;
  };
  const hasLexical = (b) => b.type === 'BlockStatement' && b.body.some((x) => (x.type === 'VariableDeclaration' && x.kind !== 'var') || /^(Class|Function)Declaration$/.test(x.type));
  const inner = (b) => { if (b.type !== 'BlockStatement' || hasLexical(b)) return src(b); if (!b.body.length) return ''; const s = b.body[0].start; const e = b.body.at(-1).end; const lead = text.slice(b.start + 1, s); const pad = (/[^\n]*$/.exec(lead)?.[0] ?? '').replace(/\S.*/, ''); const out = /[^\n]*$/.exec(text.slice(0, b.start))?.[0].match(/^\s*/)?.[0] ?? ''; return text.slice(s, e).split('\n').map((l, i) => (i && l.startsWith(pad) ? out + l.slice(pad.length) : l)).join('\n'); };
  const put = (n, to, why, removed) => edits.push({ range: [n.start, n.end], loc: { start: { line: n.loc.start.line, column: n.loc.start.column + 1 }, end: { line: n.loc.end.line, column: n.loc.end.column + 1 } }, before: src(n), after: to, why, removed: removed ?? null });
  const visit = (n, parent, key) => {
    if (n.type === 'IfStatement') { const t = fold(n.test); if (t) { if ('v' in t) { const dead = t.v ? n.alternate : n.consequent; const live = t.v ? n.consequent : n.alternate; const isElse = parent?.type === 'IfStatement' && key === 'alternate'; let body = live ? (isElse ? src(live) : inner(live)) : ''; if (!live && (isElse || !['BlockStatement', 'Program', 'StaticBlock', 'SwitchCase'].includes(parent?.type))) body = '{}'; else if (live && live.type === 'BlockStatement' && !isElse && !['BlockStatement', 'Program'].includes(parent?.type)) body = src(live); put(n, body, `the condition is always ${t.v} once the flag is settled to ${keep}`, dead ? src(dead) : null); return; } put(n.test, t.s, 'the flag part of the condition is settled; the rest still decides'); for (const k of ['consequent', 'alternate']) if (n[k]) visit(n[k], n, k); return; } }
    if (n.type === 'ConditionalExpression') { const t = fold(n.test); if (t && 'v' in t) { const live = t.v ? n.consequent : n.alternate; put(n, /^(SequenceExpression|AssignmentExpression|ArrowFunctionExpression|ConditionalExpression|LogicalExpression)$/.test(live.type) ? `(${src(live)})` : src(live), `always the ${t.v ? 'first' : 'second'} value`, src(t.v ? n.alternate : n.consequent)); return; } }
    if (n.type === 'LogicalExpression' || (n.type === 'UnaryExpression' && n.operator === '!') || n.type === 'AwaitExpression' || (CALL.has(n.type) && isFlag(n))) { const t = fold(n); if (t) { put(n, 'v' in t ? String(t.v) : t.s, 'v' in t ? `always ${t.v}` : 'the flag part is settled; the rest still decides'); if (parent?.type === 'VariableDeclarator' && 'v' in t) left.push({ line: n.loc.start.line, name: parent.id.name ?? null, why: 'a constant is now stored in a variable; simplify its uses by hand' }); return; } }
    for (const k of Object.keys(n)) { if (SKIP.has(k)) continue; const v = n[k]; if (Array.isArray(v)) { for (const x of v) if (isNode(x)) visit(x, n, k); } else if (isNode(v)) visit(v, n, k); }
  };
  visit(ast.program, null, null); edits.sort((a, b) => b.range[0] - a.range[0]); let now = text; for (const e of edits) now = now.slice(0, e.range[0]) + e.after + now.slice(e.range[1]);
  try { parse(now, file); } catch (e) { return { text, edits: [], follow_up: [{ line: null, why: `the simplified file would not parse (${e.message.slice(0, 80)}); nothing is proposed for it` }], changed: false }; }
  return { text: now, edits: edits.reverse(), follow_up: left, changed: now !== text };
}
