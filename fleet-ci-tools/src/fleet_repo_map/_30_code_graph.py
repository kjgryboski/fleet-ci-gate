TS_GRAPH_NODE_SCRIPT = r"""
const fs = require("fs");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const ts = require(input.ts_js_path);
const fleetMounts = new Map(input.fleet_mounts);

const SQL_INLINE_RE = /\b(?:FROM|INTO|UPDATE|JOIN)\s+(?:ONLY\s+)?(?:(?:["`]?([A-Za-z_][A-Za-z0-9_]*)["`]?\.)?["`]?([A-Za-z_][A-Za-z0-9_]*)["`]?)/gi;
const SQL_TBL_HELPER_RE = /\btbl\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\)/g;
const ORM_DEF_CALLEES = new Set(["sqliteTable", "pgTable", "mysqlTable"]);
const DB_BOOTSTRAP_CALLEES = new Set(["drizzle", "initGatedClient"]);
const DB_BOOTSTRAP_EXPORTS = new Set(["db", "client", "executeSQL", "executeSQLAll", "executeSQLGet", "executeSQLTransaction", "dbReady"]);

function isTypeOnlyNode(node) {
  if (!node) return false;
  if (ts.isTypeNode(node)) return true;
  const k = node.kind;
  return (
    k === ts.SyntaxKind.InterfaceDeclaration ||
    k === ts.SyntaxKind.TypeAliasDeclaration ||
    k === ts.SyntaxKind.TypeParameter
  );
}

function collectBindingIdents(nameNode, outSet) {
  if (!nameNode) return;
  if (ts.isIdentifier(nameNode)) {
    outSet.add(nameNode.text);
  } else if (ts.isObjectBindingPattern(nameNode) || ts.isArrayBindingPattern(nameNode)) {
    for (const el of nameNode.elements) {
      if (ts.isBindingElement(el)) collectBindingIdents(el.name, outSet);
    }
  }
}

function ormTableDefInit(initNode) {
  if (!initNode) return;
  let cur = initNode;
  while (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isSatisfiesExpression(cur)) {
    cur = cur.expression;
  }
  if (!ts.isCallExpression(cur)) return;
  const ex = cur.expression;
  const name = ts.isIdentifier(ex) ? ex.text : ts.isPropertyAccessExpression(ex) ? ex.name.text : "";
  if (ORM_DEF_CALLEES.has(name)) return {name, table:cur.arguments[0]};
}

function extractInlineSqlTables(text, outSet) {
  if (!text) return;
  if (!/\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|INTO|JOIN)\b/i.test(text) && text.indexOf("tbl(") === -1) return;
  SQL_INLINE_RE.lastIndex = 0;
  let m;
  while ((m = SQL_INLINE_RE.exec(text)) !== null) {
    const s = (m[1] || "").toLowerCase();
    const t = (m[2] || "").toLowerCase();
    if (t) outSet.add(s ? (s + "." + t) : t);
  }
  SQL_TBL_HELPER_RE.lastIndex = 0;
  while ((m = SQL_TBL_HELPER_RE.exec(text)) !== null) {
    const t = (m[1] || "").toLowerCase();
    if (t) outSet.add(t);
  }
}

// Reuse the existing SourceFile. Server dispatch and tool definitions are
// deliberately gated so ordinary client code pays no second traversal.
function collectSurfaces(sf, src, rec, imports, tableConsts) {
  const http = /\b(?:createServer|pathname|(?:req|request)\.method|method(?=\s*===?)|path\.match|handle\w*Route|(?:app|router)\.(?:get|post|put|patch|delete|options|head))\b/.test(src);
  const mcp = /inputSchema|tools\/list|\.registerTool\s*\(|\.tool\s*\(/.test(src);
  const duck = /\bduckdb|\b(?:read_parquet|read_json_auto)\s*\(|ASOF\s+JOIN/i.test(src);
  const ddl = /\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:TABLE|VIEW)\b/i.test(src);
  const authSource = /\b(?:hostCheck|requireLocalhost|requireAuth\w*|authenticateRequest|verifySession\w*|timingSafeEqual|verifyBearer\w*)\b/.test(src);
  if (!http && !mcp && !ddl && !duck && !authSource) return;
  // Comments and lists of supported file extensions are not database usage.
  if (duck && rec.specs.some(s => /^(?:@duckdb\/|duckdb(?:$|[-/]))/i.test(s))) rec.duckdb_signal = true;

  const K = ts.SyntaxKind, rows = [], tools = new Set(), streams = new Map(), tables = new Map();
  const verb = /^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)$/;
  const literal = n => n && ts.isStringLiteralLike(n) ? n.text : "";
  const key = n => n && (ts.isIdentifier(n) || ts.isStringLiteralLike(n)) ? n.text : "";
  const name = n => n && ts.isPropertyAccessExpression(n) ? n.name.text : key(n);
  const line = n => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  function unwrap(n) {
    while (n && (ts.isAsExpression(n) || ts.isSatisfiesExpression(n) ||
           ts.isParenthesizedExpression(n) || ts.isAwaitExpression(n) || ts.isNonNullExpression(n))) n = n.expression;
    return n;
  }
  function regexPath(expr) {
    const n = unwrap(expr);
    if (!n || !ts.isCallExpression(n)) return;
    const call = n.expression;
    if (!ts.isPropertyAccessExpression(call)) return;
    const exec = name(call) === "exec";
    if (!exec && name(call) !== "match") return;
    const arg = exec ? n.arguments[0] : call.expression;
    const rx = exec ? call.expression : n.arguments[0];
    if (!/^(?:path|pathname)$/.test(name(arg)) || !rx || !ts.isRegularExpressionLiteral(rx)) return;
    if (!/^\/\^.*\$\/[iug]*$/.test(rx.text)) return;
    const path = rx.text.slice(2, rx.text.lastIndexOf("$")).replace(/\\\//g,"/")
      .replace(/\((?:\[\^\/\]\+|\\d\+|\[[0-9a-fA-F-]+\]\{\d+\}|\[0-9\]\+)\)/g, "{param}")
      .replace(/\\\./g, ".");
    if (/^\/[a-z0-9_.\-/{}]+$/i.test(path)) return path;
  }
  function combined(value) {
    const m = /^([A-Z]+) (\/[^\s?#]*)$/.exec(value);
    return m && verb.test(m[1]) ? {method:m[1], path:m[2]} : {};
  }
  // Split OR into alternatives and join AND constraints without constructing
  // an unbounded product for deeply nested expressions.
  function constraints(n, vars) {
    n = unwrap(n);
    if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind;
      if (op === K.AmpersandAmpersandToken || op === K.BarBarToken) {
        const a = constraints(n.left, vars), b = constraints(n.right, vars);
        if (op === K.BarBarToken) return [...a, ...b].slice(0,32);
        return a.flatMap(x => b.map(y => ({...x,...y}))).slice(0,32);
      }
      if (op === K.EqualsEqualsEqualsToken || op === K.EqualsEqualsToken) {
        const variable = literal(n.left) ? n.right : n.left;
        const value = literal(n.left) || literal(n.right);
        if (name(variable) === "method" && verb.test(value)) return [{method:value}];
        if (/^(?:pathname|path)$/.test(name(variable)) && value.startsWith("/")) return [{path:value}];
        if (vars.get(key(variable)) === "$route" || key(variable) === "route") return [combined(value)];
      }
    }
    const path = regexPath(n) || vars.get(key(n));
    return path?.startsWith("/") ? [{path}] : [{}];
  }
  function authCall(ex) {
    const id = (ex && ts.isIdentifier(ex) && imports.get(ex.text)?.orig) || name(ex);
    if (/^(?:timingSafe(?:Hex)?Equal|(?:verify|check|require|authenticate)?Bearer\w*|bearer\w*)$/.test(id)) return "cron-or-token";
    if (/^(?:verifySession\w*|requireAuth\w*|authenticate\w*|hostCheck|requireLocalhost)$/.test(id) ||
        name(ex?.expression) === "auth" && id.startsWith("verify")) return "session-rbac";
  }
  // A verifier returning a boolean can be used for an optional feature.
  // Require that its result actually controls access to the branch.
  function evidence(n, vars, negative = false) {
    n = unwrap(n);
    if (!n) return;
    if (ts.isPrefixUnaryExpression(n) && n.operator === K.ExclamationToken)
      return evidence(n.operand, vars, !negative);
    if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind;
      if (op === K.AmpersandAmpersandToken || op === K.BarBarToken) {
        const a = evidence(n.left, vars, negative), b = evidence(n.right, vars, negative);
        return (op === K.BarBarToken) !== negative ? a && b : a || b;
      }
      if (op === (negative ? K.ExclamationEqualsEqualsToken : K.EqualsEqualsEqualsToken)) {
        const a = n.getText(sf);
        if (/\bbearer\b/i.test(a) && /authorization|headers/i.test(a)) return "cron-or-token";
      }
    }
    if (negative) return;
    if (ts.isIdentifier(n)) {
      const value = vars.get(n.text);
      if (value === "cron-or-token" || value === "session-rbac") return value;
    }
    if (ts.isCallExpression(n)) {
      if (key(n.expression) === "Boolean") return evidence(n.arguments[0], vars);
      return authCall(n.expression);
    }
  }
  function exits(n) {
    if (!n) return false;
    if (ts.isBlock(n)) return exits(n.statements[n.statements.length - 1]);
    return ts.isReturnStatement(n) || ts.isThrowStatement(n);
  }
  function gate(st, vars) {
    if (ts.isIfStatement(st) && exits(st.thenStatement) && !st.elseStatement)
      return evidence(st.expression, vars, true);
    if (ts.isVariableStatement(st) && (st.declarationList.flags & ts.NodeFlags.Const)) {
      for (const d of st.declarationList.declarations) {
        const guard = evidence(d.initializer, vars);
        if (guard && ts.isIdentifier(d.name)) vars.set(d.name.text, guard);
      }
    }
    if (ts.isExpressionStatement(st)) {
      const expr = unwrap(st.expression);
      if (ts.isCallExpression(expr) && /^(?:requireAuth\w*|verifySession\w*|hostCheck|requireLocalhost|authenticateRequest)$/.test(
            imports.get(key(expr.expression))?.orig || name(expr.expression)))
        return authCall(expr.expression);
    }
  }
  function branchGate(n, vars) {
    if (!n) return;
    if (ts.isFunctionLike(n)) return branchGate(n.body, new Map());
    if (ts.isBlock(n) || ts.isCaseClause(n)) {
      const local = new Map(vars);
      for (const s of n.statements) {
        const g = gate(s, local);
        if (g) return g;
        if (exits(s)) break;
      }
    } else return evidence(n, vars) || authCall(n);
  }
  // Only entry guards on named functions can flow to a delegated call.
  // A guard on a sibling export never protects an unrelated route.
  const entryGuards = new Map();
  if (authSource) {
    for (const st of sf.statements) {
      const declarations = ts.isVariableStatement(st) ? st.declarationList.declarations : [st];
      for (const d of declarations) {
        const fn = ts.isVariableDeclaration(d) ? unwrap(d.initializer) : d;
        if (!fn || !ts.isFunctionLike(fn) || !fn.body) continue;
        const g = branchGate(fn, new Map());
        if (g && key(d.name)) entryGuards.set(key(d.name), g);
        if (g && st.modifiers?.some(m => m.kind === K.DefaultKeyword)) entryGuards.set("default", g);
      }
    }
    if (entryGuards.size) rec.dispatch_guards = Object.fromEntries(entryGuards);
  }
  if (!http && !mcp && !ddl && !duck) return;
  function delegate(node) {
    let n = unwrap(node);
    if (ts.isIfStatement(n)) n = n.thenStatement;
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) &&
        verb.test(name(n.expression).toUpperCase())) n = n.arguments[n.arguments.length - 1];
    if (n && ts.isFunctionLike(n)) n = n.body;
    if (n && (ts.isBlock(n) || ts.isCaseClause(n))) n = n.statements[n.statements.length - 1];
    if (n && (ts.isReturnStatement(n) || ts.isExpressionStatement(n))) n = n.expression;
    n = unwrap(n);
    if (n && ts.isCallExpression(n)) n = n.expression;
    return key(n);
  }
  function emit(method, path, auth, node) {
    if (!verb.test(method) || !path || !/^\/[^\s?#]*$/.test(path)) return;
    const route = path.replace(/:([A-Za-z_]\w*)/g, "{$1}").replace(/\/+$/, "") || "/";
    const target = delegate(node), imported = imports.get(target);
    if (!auth && ts.getLeadingCommentRanges(src, node.pos)?.some(
        c => /^\/\/\s*@public-route\b/i.test(src.slice(c.pos,c.end)))) auth = "public-explicit";
    if (imported) (rec.http_delegates ??= []).push([rows.length, imported.mod, imported.orig]);
    rows.push([route, method, auth || entryGuards.get(target) || "", line(node)]);
    // One server can dispatch many independent queries. Keep SQL literals
    // and imported names inside the matching branch, including ORM aliases.
    const deps = (rec.http_deps ??= Object.create(null));
    const refs = new Set(deps[route]?.sql || []), pairs = new Set(deps[route]?.imports || []);
    function collect(n) {
      if (isTypeOnlyNode(n)) return;
      if (ts.isIdentifier(n)) {
        const imp = imports.get(n.text);
        if (imp) pairs.add(imp.mod + "\0" + imp.orig);
        if (tableConsts.has(n.text)) refs.add(tableConsts.get(n.text));
      } else if (ts.isStringLiteralLike(n) || ts.isTemplateLiteralToken(n)) {
        extractInlineSqlTables(n.text, refs);
      } else if (ts.isCallExpression(n) && /^(from|tbl)$/.test(name(n.expression))) {
        const table = literal(n.arguments[0]);
        if (table) refs.add(table.toLowerCase());
      }
      ts.forEachChild(n, collect);
    }
    if (ts.isIfStatement(node)) collect(node.thenStatement);
    else collect(node);
    deps[route] = {sql:[...refs].sort(), imports:[...pairs].sort()};
  }
  // A Node dispatcher can select the path and leave the method check to
  // a local handler. Follow one direct return with the same request argument.
  const handlerScopes = [];
  function delegatedMethods(node, path, shared) {
    const branch = node.thenStatement;
    if (!ts.isReturnStatement(branch)) return;
    const call = unwrap(branch.expression);
    if (!call || !ts.isCallExpression(call) || !ts.isIdentifier(call.expression)) return;
    const arg = call.arguments[0];
    if (!arg || !ts.isIdentifier(arg) || !/^(req|request)$/.test(arg.text)) return;
    let fn;
    for (let i = handlerScopes.length - 1; !fn && i >= 0; --i)
      fn = handlerScopes[i].find(s => ts.isFunctionDeclaration(s) && s.name?.text === call.expression.text);
    if (!fn?.body || key(fn.parameters[0]?.name) !== arg.text) return;
    for (const st of fn.body.statements) {
      if (!ts.isIfStatement(st)) continue;
      const test = unwrap(st.expression);
      if (!ts.isBinaryExpression(test) || !ts.isPropertyAccessExpression(test.left) ||
          key(test.left.expression) !== arg.text || name(test.left) !== "method") continue;
      const method = literal(test.right), op = test.operatorToken.kind;
      const rejects = exits(st.thenStatement) && /\b405\b/.test(st.thenStatement.getText(sf));
      if (op === K.EqualsEqualsEqualsToken && !rejects)
        emit(method, path, branchGate(st.thenStatement, new Map()) || shared, node);
      if (op === K.ExclamationEqualsEqualsToken && rejects && !st.elseStatement)
        emit(method, path, shared, node);
    }
  }
  function toolArray(node) {
    const a = unwrap(node);
    if (!a || !ts.isArrayLiteralExpression(a)) return;
    for (const value of a.elements) {
      const v = unwrap(value);
      if (!ts.isObjectLiteralExpression(v) || !v.properties.some(p => key(p.name) === "inputSchema")) continue;
      const id = literal(v.properties.find(p => key(p.name) === "name")?.initializer);
      if (id) tools.add(id);
    }
  }
  function toolResults(n) {
    if (!n || isTypeOnlyNode(n)) return;
    if (ts.isReturnStatement(n)) toolArray(n.expression);
    if (ts.isPropertyAssignment(n) && key(n.name) === "tools") toolArray(n.initializer);
    ts.forEachChild(n, toolResults);
  }
  let hasDynamicDdl = false;
  function visit(n, vars, shared, constraint) {
    if (!n || isTypeOnlyNode(n)) return;
    if (duck && !rec.duckdb_signal) {
      if ((ts.isStringLiteralLike(n) || ts.isTemplateLiteralToken(n)) &&
          /\b(?:read_parquet|read_json_auto)\s*\(|\bASOF\s+JOIN\b/i.test(n.text))
        rec.duckdb_signal = true;
      if ((ts.isCallExpression(n) || ts.isNewExpression(n)) &&
          (/^duckdb/i.test(name(n.expression)) || /^duckdb$/i.test(name(n.expression.expression)) ||
           /^(?:spawn|execFile)(?:Sync)?$/.test(name(n.expression)) && literal(n.arguments?.[0]) === "duckdb"))
        rec.duckdb_signal = true;
    }
    if (ts.isFunctionLike(n)) {
      visit(n.body, new Map(), undefined, {});
      return;
    }
    if (ts.isSourceFile(n) || ts.isBlock(n)) {
      const env = new Map(vars);
      handlerScopes.push(n.statements);
      for (const st of n.statements) {
        visit(st, env, shared, constraint);
        if (http) shared = gate(st, env) || shared;
      }
      handlerScopes.pop();
      return;
    }
    if (ts.isVariableDeclaration(n) && n.initializer) {
      const id = key(n.name), init = unwrap(n.initializer);
      if (http && id) {
        const path = regexPath(init);
        if (path) vars.set(id, path);
        else if (ts.isTemplateExpression(init) && init.templateSpans.length === 2 &&
            name(init.templateSpans[0].expression) === "method" && name(init.templateSpans[1].expression) === "pathname")
          vars.set(id, "$route");
        else vars.delete(id);
      }
      if (mcp && /TOOL_DEFINITIONS|TOOLS/i.test(id)) toolArray(init);
      if (ddl && /SCHEMA_BY_STREAM|STREAMS/.test(id) && ts.isObjectLiteralExpression(init)) {
        for (const p of init.properties) if (/^[a-z_]\w*$/i.test(key(p.name))) streams.set(key(p.name), line(p));
      }
    }
    if (mcp && ts.isIfStatement(n) && ts.isBinaryExpression(n.expression) &&
        [K.EqualsEqualsEqualsToken, K.EqualsEqualsToken].includes(n.expression.operatorToken.kind) &&
        [literal(n.expression.left), literal(n.expression.right)].includes("tools/list"))
      toolResults(n.thenStatement);
    if (mcp && ts.isCaseClause(n) && literal(n.expression) === "tools/list") toolResults(n);
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const op = name(n.expression), first = literal(n.arguments[0]);
      if (mcp && op === "setRequestHandler" && name(n.arguments[0]) === "ListToolsRequestSchema")
        toolResults(n.arguments[1]);
      if (mcp && first && (op === "tool" || op === "registerTool") &&
          /(?:server|mcp)$/i.test(name(n.expression.expression))) tools.add(first);
      const receiver = name(n.expression.expression);
      if (http && /^(app|router)$/.test(receiver)) {
        const middleware = "\0middleware:" + receiver;
        const guards = vars.get(middleware) || [];
        const check = arg => branchGate(arg, vars) || entryGuards.get(key(arg));
        if (op === "use") {
          const prefix = first || "/";
          const g = n.arguments.slice(first ? 1 : 0).map(check).find(Boolean);
          if (g && (first.startsWith("/") || !first && check(n.arguments[0])))
            vars.set(middleware, [...guards, [prefix.replace(/\/+$/, ""), g]]);
        } else if (verb.test(op.toUpperCase())) {
          const scoped = guards.find(([p]) => first === p || first.startsWith(p + "/"));
          emit(op.toUpperCase(), first, n.arguments.slice(1).map(check).find(Boolean) || scoped?.[1] || shared, n);
        }
      }
    }
    if (ddl && (ts.isStringLiteralLike(n) || ts.isTemplateExpression(n))) {
      const text = ts.isTemplateExpression(n) ? n.head.text : n.text;
      if (ts.isTemplateExpression(n) && /\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:TABLE|VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?["\x60]?$/i.test(text)) hasDynamicDdl = true;
      for (const m of text.matchAll(/\bCREATE\s+(?:OR\s+REPLACE\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?!IF\s+NOT\b)["\x60]?([a-z_]\w*)["\x60]?(?=\s|\()/gi))
        tables.set(m[1], line(n));
    }
    if (http && ts.isIfStatement(n)) {
      const conditions = constraints(n.expression, vars);
      let nested = constraint;
      for (const c of conditions) {
        if (!c.method && !c.path) continue;
        const pair = {...constraint,...c};
        if (pair.method && pair.path)
          emit(pair.method, pair.path, branchGate(n.thenStatement, vars) || evidence(n.expression, vars) || shared, n);
        else if (conditions.length === 1) {
          nested = pair;
          if (c.path) delegatedMethods(n, c.path, shared);
        }
      }
      visit(n.thenStatement, new Map(vars), shared, nested);
      visit(n.elseStatement, new Map(vars), shared, constraint);
      return;
    }
    if (http && ts.isSwitchStatement(n) && (key(n.expression) === "route" || vars.get(key(n.expression)) === "$route")) {
      for (const c of n.caseBlock.clauses) {
        const pair = combined(literal(c.expression));
        if (pair.path) emit(pair.method, pair.path, branchGate(c, vars) || shared, c);
      }
    }
    ts.forEachChild(n, c => visit(c, vars, shared, constraint));
  }
  visit(sf, new Map(), undefined, {});
  if (rows.length) rec.http_routes = rows;
  if (tools.size) rec.mcp_tools = [...tools].filter(v => /^[\w.-]+$/.test(v)).sort();
  if (hasDynamicDdl) for (const [key, pos] of streams) tables.set(key, pos);
  if (tables.size) rec.ddl_tables = [...tables.entries()];
}


// Use the already-parsed source for OpenAPI calls. A wrapper can establish
// a path even when its HTTP method is unknown. Never infer GET for a wrapper.
function envName(n) {
  if (!n) return;
  if (ts.isPropertyAccessExpression(n) && n.expression?.name?.text === "env") return n.name.text;
  if (ts.isElementAccessExpression(n) && n.expression?.name?.text === "env" &&
      ts.isStringLiteralLike(n.argumentExpression)) return n.argumentExpression.text;
  if (ts.isCallExpression(n) && n.expression?.name?.text === "get" &&
      n.expression.expression?.name?.text === "env" && n.arguments[0] && ts.isStringLiteralLike(n.arguments[0]))
    return n.arguments[0].text;
}

// Record the receiver of each .from() separately. The Python resolver can
// join an imported binding to an exported client across TypeScript batches.
function collectRemoteTables(sf, bare, imports, rec) {
  const clients = [], reads = [];
  const name = n => n && ts.isIdentifier(n) ? n.text : "";
  const isExport = n => n.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword);
  const isDefault = n => n.modifiers?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword);
  function source(n, scope, depth = 0) {
    n = bare(n);
    if (!n || depth > 5) return;
    if (ts.isAwaitExpression(n)) return source(n.expression, scope, depth+1);
    if (ts.isIdentifier(n)) return scope.get(n.text);
    const env = envName(n);
    if (env?.endsWith("_SUPABASE_URL")) return {env};
    if (ts.isCallExpression(n)) {
      const id = name(n.expression);
      const binding = ts.isPropertyAccessExpression(n.expression)
        ? source(n.expression, scope, depth+1) : scope.get(id);
      if (id === "createClient" || binding?.orig === "createClient") {
        const url = source(n.arguments[0], scope, depth+1);
        if (url?.env) return {client:url.env};
      }
      if (binding?.factory) return {client:binding.factory};
      if (binding?.mod) return binding;
    }
    if (ts.isPropertyAccessExpression(n)) {
      const obj = scope.get(name(n.expression));
      if (obj?.orig === "*") return {mod:obj.mod, orig:n.name.text};
    }
  }
  function factory(fn, scope) {
    const local = new Map(scope);
    for (const p of fn.parameters) local.delete(name(p.name));
    if (!fn.body) return;
    if (!ts.isBlock(fn.body)) return source(fn.body, local)?.client;
    const returns = new Set();
    for (const st of fn.body.statements) {
      if (ts.isVariableStatement(st)) for (const d of st.declarationList.declarations)
        local.set(name(d.name), source(d.initializer, local));
      if (ts.isReturnStatement(st) && st.expression?.kind !== ts.SyntaxKind.NullKeyword)
        returns.add(source(st.expression, local)?.client);
    }
    if (returns.size === 1) return [...returns][0];
  }
  function walk(n, scope) {
    if (isTypeOnlyNode(n)) return;
    if (ts.isFunctionLike(n) || ts.isBlock(n)) {
      scope = new Map(scope);
      for (const p of n.parameters || []) scope.delete(name(p.name));
    }
    if (ts.isVariableDeclaration(n)) {
      const init = bare(n.initializer);
      scope.set(name(n.name), init && ts.isFunctionLike(init) ? {factory:factory(init, scope)} : source(init, scope));
    }
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(n.left))
      scope.set(n.left.text, source(n.right, scope));
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) &&
        n.expression.name.text === "from" && n.arguments[0] && ts.isStringLiteralLike(n.arguments[0])) {
      const ref = source(n.expression.expression, scope);
      if (ref?.client || ref?.mod) reads.push([ref, n.arguments[0].text]);
    }
    ts.forEachChild(n, child => walk(child, scope));
  }
  const scope = new Map(imports);
  function record(id, value, exported) {
    if (id) scope.set(id, value);
    if (exported && (value?.client || value?.factory)) clients.push([exported, value.client || value.factory]);
  }
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st)) {
      const id = name(st.name);
      record(id, {factory:factory(st, scope)}, isExport(st) && (isDefault(st) ? "default" : id));
    } else if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations) {
        const init = bare(d.initializer), id = name(d.name);
        const value = init && ts.isFunctionLike(init) ? {factory:factory(init, scope)} : source(init, scope);
        record(id, value, isExport(st) && id);
      }
    } else if (ts.isExportAssignment(st)) record("", source(st.expression, scope), "default");
    else if (ts.isExportDeclaration(st) && !st.isTypeOnly && !st.moduleSpecifier)
      for (const el of st.exportClause?.elements || [])
        if (!el.isTypeOnly) record("", scope.get(name(el.propertyName || el.name)), name(el.name));
  }
  for (const st of sf.statements) walk(st, scope);
  if (clients.length) rec.fleet_clients = clients;
  if (reads.length) rec.fleet_reads = reads;
}

function collectClientCalls(sf, bare, rows, e2e, fleet = false) {
  const queryVar = /^(?:qs|query|queryString|search|suffix|params)$/;
  const http = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/;
  const root = /^\/(?:v1|\.well-known|healthz|readyz|metrics|doctor)(?:\/|$)/;
  const nameOf = n => n && (ts.isIdentifier(n) || ts.isStringLiteralLike(n)) ? n.text : "";
  const member = n => ts.isPropertyAccessExpression(n) ? n.name.text : nameOf(n);
  const literal = n => n && ts.isStringLiteralLike(n) ? n.text : null;
  const helpers = new Map(), resolved = new WeakSet(), expansions = [];
  function template(node, scope, depth) {
    let path = node.head.text;
    const spans = node.templateSpans;
    for (const [i, sp] of spans.entries()) {
      const id = nameOf(bare(sp.expression));
      const trailing = i === spans.length - 1 && !sp.literal.text;
      // A bound path prefix can itself contain a template. Only substitute it
      // in URL position, never interpret an arbitrary ID as another route.
      if (scope && (id || fleet) && (path === "" || path === "*")) {
        const bound = value(fleet ? sp.expression : scope.get(id), scope, depth + 1);
        if (bound && (fleet || root.test(bound.replace(/^\*/, "")))) {
          path = bound + sp.literal.text;
          continue;
        }
      }
      if (trailing && i && !spans[i-1].literal.text && /^(?:sub|suffix|path)$/.test(id))
        return {path, parameter:id};
      if (trailing && !path.endsWith("/") && queryVar.test(id)) break;
      if (scope && /^(?:sub|suffix|path)$/.test(id)) {
        const segment = value(scope.get(id), scope, depth + 1);
        if (!segment) return {path:null};
        path += segment + sp.literal.text;
        continue;
      }
      path += "*" + sp.literal.text;
    }
    return {path};
  }
  function register(name, fn) {
    if (!name || !fn || !ts.isFunctionLike(fn) || !fn.body) return;
    const body = bare(ts.isBlock(fn.body) ? fn.body.statements.find(ts.isReturnStatement)?.expression : fn.body);
    if (!body || !ts.isTemplateExpression(body)) return;
    const {path, parameter} = template(body);
    if (!parameter || !root.test(path)) return;
    const index = fn.parameters.findIndex(p => nameOf(p.name) === parameter);
    if (index !== -1) helpers.set(name, {path, index});
  }
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st)) register(nameOf(st.name), st);
    if (ts.isVariableStatement(st)) for (const d of st.declarationList.declarations)
      register(nameOf(d.name), bare(d.initializer));
  }
  function value(node, scope, depth = 0) {
    node = bare(node);
    if (!node || depth > 5) return null;
    if (ts.isStringLiteralLike(node)) return fleet && node.text.includes("\0") ? null : node.text;
    if (ts.isIdentifier(node)) return value(scope.get(node.text), scope, depth + 1);
    if (fleet) {
      const env = envName(node);
      if (env) return "\0env:" + env;
      if (ts.isBinaryExpression(node) && [ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken]
            .includes(node.operatorToken.kind)) {
        const a = value(node.left, scope, depth+1), b = value(node.right, scope, depth+1);
        // Only a registered endpoint can replace the configured fleet origin.
        const endpoint = a?.startsWith("\0env:") && /^(https?):\/\/([^/?#\s]+)(\/[^?#]+)/i.exec(b);
        if (endpoint) {
          const host = endpoint[2].toLowerCase().replace(endpoint[1].toLowerCase() === "https" ? /:443$/ : /:80$/, "");
          const mount = fleetMounts.get(host);
          if (mount !== undefined && (endpoint[3] === mount || endpoint[3].startsWith(mount + "/"))) return b;
        }
        return a || b;
      }
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)
          && /^(?:toString|trim)$/.test(node.expression.name.text))
        return value(node.expression.expression, scope, depth+1);
      if (ts.isPropertyAccessExpression(node) && node.name.text === "href")
        return value(node.expression, scope, depth+1);
      if (ts.isNewExpression(node) && nameOf(node.expression) === "URL") {
        const path = value(node.arguments?.[0], scope, depth+1);
        if (!path || !node.arguments?.[1] || /^https?:\/\//i.test(path)) return path;
        const base = value(node.arguments[1], scope, depth+1);
        if (!base || path.startsWith("//")) return null;
        if (base.startsWith("\0env:"))
          return path.startsWith("/") ? base.split("/")[0] + path : base.replace(/\/+$/, "") + "/" + path;
        try {return new URL(path, base).href;} catch {return null;}
      }
    }
    if (ts.isTemplateExpression(node)) {
      const {path, parameter} = template(node, scope, depth);
      return parameter && parameter !== "suffix" ? null : path;
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const left = value(node.left, scope, depth + 1) ?? "*";
      if (queryVar.test(nameOf(node.right)) && !left.endsWith("/")) return left;
      const right = value(node.right, scope, depth + 1);
      if (right == null && /^(?:sub|path)$/.test(nameOf(node.right))) return null;
      return left + (right ?? "*");
    }
    if (ts.isCallExpression(node) && helpers.has(nameOf(node.expression))) {
      const {path, index} = helpers.get(node.expression.text);
      const sub = value(node.arguments[index], scope, depth + 1);
      if (sub && sub.startsWith("/")) {
        resolved.add(node);
        return path + sub;
      }
    }
    if (ts.isNewExpression(node) && nameOf(node.expression) === "URL")
      return value(node.arguments?.[0], scope, depth + 1);
    return null;
  }
  function candidates(node, scope, depth = 0) {
    node = bare(node);
    if (!node || depth > 6) return [];
    if (ts.isIdentifier(node)) return candidates(scope.get(node.text), scope, depth + 1);
    if (ts.isConditionalExpression(node))
      return [...candidates(node.whenTrue, scope, depth + 1), ...candidates(node.whenFalse, scope, depth + 1)];
    if (!fleet && ts.isNewExpression(node) && nameOf(node.expression) === "URL")
      return candidates(node.arguments?.[0], scope, depth + 1);
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "toString")
      return candidates(node.expression.expression, scope, depth + 1);
    return [value(node, scope)];
  }
  function requestMethod(node) {
    const expr = node.expression;
    if (!ts.isPropertyAccessExpression(expr)) return null;
    const method = expr.name.text;
    if (http.test(method)) return method;
    if (fleet && /^(?:axios|http|https|client|api|got|ky|request)$/i.test(member(expr.expression))
        && http.test(method.toUpperCase())) return method.toUpperCase();
    // Playwright request clients make real calls. Do not count page.route
    // matchers, route.fulfill fixtures or assertions as outbound requests.
    if (member(expr.expression) === "request" && http.test(method.toUpperCase())) return method.toUpperCase();
    return null;
  }
  function methodOf(node, scope, urlIndex) {
    const name = member(node.expression);
    const verb = requestMethod(node);
    if (verb) return verb;
    // A request wrapper may take auth context before the URL. Only an
    // explicit method in the following options supplies its HTTP verb.
    let method = name === "fetch" ? "GET" : null;
    let options = bare(node.arguments[urlIndex + 1]);
    if (!options) return method;
    if (ts.isIdentifier(options)) options = bare(scope.get(options.text));
    if (!options || !ts.isObjectLiteralExpression(options)) return null;
    for (const prop of options.properties) {
      if (ts.isSpreadAssignment(prop) || (prop.name && ts.isComputedPropertyName(prop.name))) method = null;
      if (nameOf(prop.name) === "method") {
        const verb = value(prop.initializer || prop.name, scope);
        method = verb && /^[a-z]+$/i.test(verb) ? verb.toUpperCase() : null;
      }
    }
    return method;
  }
  function add(path, method, site, seen = new Set()) {
    if (!path) return;
    if (fleet) {
      if (/^(?:https?:\/\/|\0env:)/i.test(path)) rows.push([path, method]);
      return;
    }
    path = path.split(/[?#]/, 1)[0].replace(/^\*+(?=\/)/, "").replace(/\/+$/, "")
      .replace(/\{[^/{}]+\}/g, "*").replace(/:[$\w]+/g, "*");
    if (!root.test(path) || /\s/.test(path) || seen.has(path)) return;
    seen.add(path);
    rows.push({path, method, line:sf.getLineAndCharacterOfPosition(site.getStart(sf)).line + 1});
  }
  function walk(node, scope, inLiteralLoop = false) {
    if (isTypeOnlyNode(node)) return;
    if (!inLiteralLoop && ts.isForOfStatement(node) && ts.isVariableDeclarationList(node.initializer)
        && ts.isArrayLiteralExpression(node.expression)) {
      const name = nameOf(node.initializer.declarations[0]?.name);
      const values = node.expression.elements;
      if (/^(?:sub|path|suffix)$/.test(name) && values.length && values.length <= 16
          && values.every(v => literal(v) !== null)) {
        // Expand one bounded literal suffix loop, never a Cartesian product.
        for (const v of values) walk(node.statement, new Map(scope).set(name, v), true);
        return;
      }
    }
    if (ts.isSourceFile(node) || ts.isBlock(node) || ts.isFunctionLike(node)) {
      scope = new Map(scope);
      for (const param of node.parameters || []) scope.delete(nameOf(param.name));
    }
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name))
      scope.set(node.name.text, node.initializer);
    if (fleet && ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
        && ts.isIdentifier(node.left)) scope.set(node.left.text, node.right);
    // The assigned URL reaches the following request only if construction
    // succeeded. A catch that continues would leave the binding ambiguous.
    if (fleet && ts.isTryStatement(node) && !node.finallyBlock &&
        node.catchClause?.block.statements.some(s => ts.isThrowStatement(s) || ts.isReturnStatement(s))) {
      for (const st of node.tryBlock.statements) {
        const e = ts.isExpressionStatement(st) && st.expression;
        if (e && ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
            ts.isIdentifier(e.left) && scope.has(e.left.text)) scope.set(e.left.text, e.right);
      }
    }
    if (ts.isNewExpression(node) && nameOf(node.expression) === "EventSource") {
      for (const path of candidates(node.arguments?.[0], scope)) add(path, "GET", node);
    }
    if (ts.isCallExpression(node) && node.arguments.length) {
      const name = member(node.expression);
      const typed = requestMethod(node) || name === "fetch";
      if (fleet) {
        if (typed || /^(?:request|axios|got|ky|fetchJson|fetchWithTimeout)$/i.test(name))
          for (const path of candidates(node.arguments[0], scope)) add(path, methodOf(node, scope, 0), node);
      } else if (!e2e && helpers.has(nameOf(node.expression))) {
        expansions.push([node, scope]);
      } else if ((!e2e || typed) && !["require", "import", "match", "startsWith", "endsWith", "includes",
                 "log", "warn", "debug", "info", "error", "route", "expect", "assert", "test"].includes(name)
                 && node.expression.kind !== ts.SyntaxKind.ImportKeyword) {
        const seen = new Set();
        for (let i = 0; i < (typed ? 1 : node.arguments.length); i++) {
          for (const path of candidates(node.arguments[i], scope)) {
            if (path) add(path, methodOf(node, scope, i), node, seen);
          }
        }
      }
    }
    ts.forEachChild(node, child => walk(child, scope, inLiteralLoop));
  }
  walk(sf, new Map());
  for (const [call, scope] of expansions) if (!resolved.has(call)) add(value(call, scope), null, call);
}


const out = {};
for (const item of input.files) {
  const { rel, src } = item;
  const kind = (rel.endsWith(".tsx") || rel.endsWith(".jsx"))
    ? ts.ScriptKind.TSX
    : ((rel.endsWith(".js") || rel.endsWith(".mjs") || rel.endsWith(".cjs"))
        ? ts.ScriptKind.JS
        : ts.ScriptKind.TS);
  const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, false, kind);
  const specs = [];
  const typeSpecs = [];
  const extPkgs = [];
  const externalSymbols = new Map();
  const publicReexports = new Map();
  const exps = [];
  const exportCap = item.package_entry ? Infinity : 512;
  const exported = new Set();
  const addExport = name => {
    if (name && exps.length < exportCap && !exported.has(name)) {
      exps.push(name);
      exported.add(name);
    }
  };
  const apiRefs = [];
  const pushU = (arr, v, cap) => { if (v && !arr.includes(v) && arr.length < cap) arr.push(v); };
  const recordExt = (mod) => {
    if (mod && (mod.startsWith("@kj/") || mod.startsWith("@kjgryboski/"))) pushU(extPkgs, mod, 32);
  };
  // Keep type-only contracts without turning type imports into runtime edges.
  function recordContract(mod, bindings, defaultImport, reexport = false) {
    const external = mod.startsWith("@kj/");
    if (!external && !(reexport && item.package_entry && mod.startsWith("."))) return;
    const entries = external ? externalSymbols : publicReexports;
    if (!entries.has(mod)) entries.set(mod, new Set());
    const names = entries.get(mod);
    if (defaultImport) names.add("default");
    if (bindings?.elements) {
      for (const el of bindings.elements) {
        const symbol = external && el.propertyName ? el.propertyName : el.name;
        names.add(el.dotDotDotToken || !symbol.text ? "*" : symbol.text);
      }
    } else if (!defaultImport || bindings) {
      names.add(!external && bindings?.name ? bindings.name.text : "*");
    }
    if (!names.size) names.add("*");
  }

  function hasModifier(node, syntaxKind) {
    return Boolean(node.modifiers && node.modifiers.some((m) => m.kind === syntaxKind));
  }
  function hasExport(node) {
    return hasModifier(node, ts.SyntaxKind.ExportKeyword);
  }

  // Symbol-level tracking for non-test files (lightweight, exact AST attribution)
  const wantSyms = !item.is_test;
  const clientApiRefs = [];
  const isClientCand = Boolean(item.is_client_candidate);
  const impSyms = {};           // mod -> Set<origName | "default" | "*">
  const localToImp = new Map(); // localIdent -> { mod, orig }
  const starReexports = [];     // mod[]
  const namedReexports = {};    // mod -> Array<[orig, exp]>
  const addImpSym = (mod, sym) => {
    if (!wantSyms || !mod) return;
    if (!impSyms[mod]) impSyms[mod] = new Set();
    impSyms[mod].add(sym);
  };

  // Top-level declarations (each gets a declKey -> { nodes, exportNames, isInit })
  const decls = new Map();
  const identToDeclKey = new Map();
  const ensureDecl = (key, isInit = false) => {
    let d = decls.get(key);
    if (!d) {
      d = { nodes: [], exportNames: new Set(), isInit };
      decls.set(key, d);
    }
    return d;
  };
  const drizzleDefSyms = new Set();
  const sqliteTables = [];
  const moduleSchemaVars = new Map();
  const moduleTableConsts = new Map();
  let hasDbBootstrapCall = false;
  let hasCreateTableDdl = false;
  let declAnonCounter = 0;

  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st) && st.moduleSpecifier && ts.isStringLiteral(st.moduleSpecifier)) {
      const mod = st.moduleSpecifier.text;
      recordExt(mod);
      const ic = st.importClause;
      recordContract(mod, ic?.namedBindings, ic?.name);
      const isTypeOnly = Boolean(
        ic && (
          ic.isTypeOnly ||
          (!ic.name && ic.namedBindings && ts.isNamedImports(ic.namedBindings) &&
           ic.namedBindings.elements.length > 0 &&
           ic.namedBindings.elements.every((el) => el.isTypeOnly))
        )
      );
      pushU(isTypeOnly ? typeSpecs : specs, mod, 128);
      if (wantSyms && !isTypeOnly) {
        if (!ic) {
          addImpSym(mod, "*");
        } else {
          if (ic.name) {
            addImpSym(mod, "default");
            localToImp.set(ic.name.text, { mod, orig: "default" });
          }
          if (ic.namedBindings) {
            if (ts.isNamespaceImport(ic.namedBindings)) {
              addImpSym(mod, "*");
              localToImp.set(ic.namedBindings.name.text, { mod, orig: "*" });
            } else if (ts.isNamedImports(ic.namedBindings)) {
              for (const el of ic.namedBindings.elements) {
                if (el.isTypeOnly) continue;
                const orig = el.propertyName ? el.propertyName.text : el.name.text;
                addImpSym(mod, orig);
                localToImp.set(el.name.text, { mod, orig });
              }
            }
          }
        }
      }
    } else if (ts.isExportDeclaration(st)) {
      const hasMod = Boolean(st.moduleSpecifier && ts.isStringLiteral(st.moduleSpecifier));
      const mod = hasMod ? st.moduleSpecifier.text : null;
      if (mod) {
        recordExt(mod);
        recordContract(mod, st.exportClause, false, true);
        const isTypeOnly = Boolean(
          st.isTypeOnly ||
          (st.exportClause && ts.isNamedExports(st.exportClause) &&
           st.exportClause.elements.length > 0 &&
           st.exportClause.elements.every((el) => el.isTypeOnly))
        );
        pushU(isTypeOnly ? typeSpecs : specs, mod, 128);
        if (wantSyms && !isTypeOnly) {
          if (!st.exportClause) {
            if (!starReexports.includes(mod)) starReexports.push(mod);
            addImpSym(mod, "*");
          } else if (ts.isNamespaceExport(st.exportClause)) {
            if (!namedReexports[mod]) namedReexports[mod] = [];
            namedReexports[mod].push(["*", st.exportClause.name.text]);
            addImpSym(mod, "*");
          } else if (ts.isNamedExports(st.exportClause)) {
            if (!namedReexports[mod]) namedReexports[mod] = [];
            for (const el of st.exportClause.elements) {
              if (el.isTypeOnly) continue;
              const orig = el.propertyName ? el.propertyName.text : el.name.text;
              namedReexports[mod].push([orig, el.name.text]);
              addImpSym(mod, orig);
            }
          }
        }
      }
      if (st.exportClause && ts.isNamedExports(st.exportClause)) {
        for (const el of st.exportClause.elements) {
          addExport(el.name.text);
          if (wantSyms && !mod && !st.isTypeOnly && !el.isTypeOnly) {
            const localName = el.propertyName ? el.propertyName.text : el.name.text;
            const dKey = identToDeclKey.get(localName);
            if (dKey) {
              ensureDecl(dKey).exportNames.add(el.name.text);
            } else if (localToImp.has(localName)) {
              const info = localToImp.get(localName);
              if (!namedReexports[info.mod]) namedReexports[info.mod] = [];
              namedReexports[info.mod].push([info.orig, el.name.text]);
            }
          }
        }
      } else if (st.exportClause && ts.isNamespaceExport(st.exportClause)) {
        addExport(st.exportClause.name.text);
      }
    } else if (ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st) || ts.isEnumDeclaration(st)) {
      const isExp = hasExport(st);
      const isDef = hasModifier(st, ts.SyntaxKind.DefaultKeyword);
      if (isExp) {
        addExport(isDef ? "default" : st.name?.text);
      }
      if (wantSyms) {
        const dKey = st.name ? st.name.text : `__def_${++declAnonCounter}`;
        const d = ensureDecl(dKey, false);
        d.nodes.push(st);
        if (st.name) identToDeclKey.set(st.name.text, dKey);
        if (isExp) {
          if (st.name) d.exportNames.add(st.name.text);
          if (!st.name || isDef) d.exportNames.add("default");
        }
      }
    } else if ((ts.isInterfaceDeclaration(st) || ts.isTypeAliasDeclaration(st)) && hasExport(st)) {
      addExport(hasModifier(st, ts.SyntaxKind.DefaultKeyword) ? "default" : st.name?.text);
    } else if (ts.isVariableStatement(st)) {
      const isExp = hasExport(st);
      for (const vd of st.declarationList.declarations) {
        if (isExp) {
          const names = new Set();
          collectBindingIdents(vd.name, names);
          for (const name of names) addExport(name);
        }
        if (wantSyms) {
          const idents = new Set();
          collectBindingIdents(vd.name, idents);
          const def = ormTableDefInit(vd.initializer);
          if (def) {
            for (const nm of idents) drizzleDefSyms.add(nm);
            if (def.name === "sqliteTable" && isExp && ts.isIdentifier(vd.name) && def.table &&
                ts.isStringLiteralLike(def.table) && /^[A-Za-z_]\w*$/.test(def.table.text)) {
              sqliteTables.push([vd.name.text, def.table.text, sf.getLineAndCharacterOfPosition(vd.getStart(sf)).line + 1]);
            }
            continue;
          }
          if (ts.isIdentifier(vd.name) && vd.initializer) {
            let initM = vd.initializer;
            while (ts.isParenthesizedExpression(initM) || ts.isAsExpression(initM) || ts.isSatisfiesExpression(initM)) initM = initM.expression;
            if (ts.isCallExpression(initM) && ts.isPropertyAccessExpression(initM.expression) && initM.expression.name.text === "schema" && initM.arguments && initM.arguments.length >= 1) {
              const saM = initM.arguments[0];
              if (ts.isStringLiteral(saM) || ts.isNoSubstitutionTemplateLiteral(saM)) {
                moduleSchemaVars.set(vd.name.text, saM.text.trim().toLowerCase());
              }
            } else if ((ts.isStringLiteral(initM) || ts.isNoSubstitutionTemplateLiteral(initM)) && /TABLE/.test(vd.name.text) && /^[a-z][a-z0-9_]*$/.test(initM.text)) {
              moduleTableConsts.set(vd.name.text, initM.text.toLowerCase());
            }
          }
          const dKey = ts.isIdentifier(vd.name) ? vd.name.text : `__var_${++declAnonCounter}`;
          const d = ensureDecl(dKey, false);
          if (vd.initializer) d.nodes.push(vd.initializer);
          for (const nm of idents) {
            identToDeclKey.set(nm, dKey);
            if (isExp) d.exportNames.add(nm);
          }
        }
      }
    } else if (ts.isExportAssignment(st)) {
      addExport("default");
      if (wantSyms) {
        const d = ensureDecl(`__expdef_${++declAnonCounter}`, false);
        d.nodes.push(st.expression);
        d.exportNames.add("default");
      }
    } else if (wantSyms && !isTypeOnlyNode(st)) {
      // Non-declaration top-level statement (module-init side effects)
      const d = ensureDecl("__init__", true);
      d.nodes.push(st);
      d.exportNames.add("*");
    }
  }

  // Second pass for local `export { foo }` statements that appeared BEFORE declaration (hoisted functions)
  if (wantSyms) {
    for (const st of sf.statements) {
      if (ts.isExportDeclaration(st) && !st.moduleSpecifier && !st.isTypeOnly && st.exportClause && ts.isNamedExports(st.exportClause)) {
        for (const el of st.exportClause.elements) {
          if (el.isTypeOnly) continue;
          const localName = el.propertyName ? el.propertyName.text : el.name.text;
          const dKey = identToDeclKey.get(localName);
          if (dKey) ensureDecl(dKey).exportNames.add(el.name.text);
        }
      }
    }
  }

  function extractApiRef(text, targetArr, maxLen) {
    if (!text) return;
    // A JSX description (or other prose) quoting an example URL is not a client.
    if (!item.is_test && /\s/.test(text.trim().split(/[?#]/, 1)[0])) return;
    const rx = /(\/(?:api|v[1-9])(?:\/[A-Za-z0-9_.\-\[\]{}:*]+)+)/g;
    let m;
    while ((m = rx.exec(text)) !== null) {
      const cleaned = m[1]
        .split("?")[0]
        .split("#")[0]
        .replace(/\{[^}/]+\}/g, "*")
        .replace(/:[A-Za-z_][A-Za-z0-9_]*/g, "*")
        .replace(/\/+$/, "");
      if (cleaned && cleaned !== "/api" && !/^\/v[1-9]$/.test(cleaned)) {
        pushU(targetArr, cleaned, maxLen);
      }
    }
  }

  function flattenPlusChain(node) {
    if (ts.isBinaryExpression(node) && node.operatorToken && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      return flattenPlusChain(node.left) + flattenPlusChain(node.right);
    }
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      return node.text || "";
    }
    if (ts.isTemplateExpression(node)) {
      let s = node.head.text || "";
      for (const sp of node.templateSpans) {
        s += "*" + (sp.literal.text || "");
      }
      return s;
    }
    return "*";
  }

  function isModuleSpecLiteral(node, parent) {
    if (!parent) return false;
    if ((ts.isImportDeclaration(parent) || ts.isExportDeclaration(parent)) && parent.moduleSpecifier === node) {
      return true;
    }
    if (ts.isExternalModuleReference(parent) && parent.expression === node) {
      return true;
    }
    if (ts.isCallExpression(parent) && parent.arguments && parent.arguments[0] === node) {
      if (parent.expression.kind === ts.SyntaxKind.ImportKeyword ||
          (ts.isIdentifier(parent.expression) && parent.expression.text === "require")) {
        return true;
      }
    }
    return false;
  }

  // A factory import alone says nothing about which of its methods a screen uses.
  // Track instance bindings in their lexical block, including useMemo callbacks.
  const factoryCalls = Object.create(null), callBindings = new WeakMap();
  function bare(n) {
    while (n && (ts.isParenthesizedExpression(n) || ts.isAsExpression(n) ||
           ts.isSatisfiesExpression(n) || ts.isNonNullExpression(n))) n = n.expression;
    return n;
  }
  function factoryImport(expr, scope) {
    expr = bare(expr);
    if (!expr || !ts.isCallExpression(expr)) return;
    const callee = bare(expr.expression);
    const name = ts.isPropertyAccessExpression(callee) ? callee.name.text : callee.text;
    if (name === "useMemo") {
      const fn = bare(expr.arguments[0]);
      if (!fn || !ts.isFunctionLike(fn) || !fn.body) return;
      const value = ts.isBlock(fn.body) ? fn.body.statements.find(ts.isReturnStatement)?.expression : fn.body;
      return factoryImport(value, scope);
    }
    if (ts.isIdentifier(callee) && !scope.has(name)) return localToImp.get(name);
  }
  function factoryScope(n, scope) {
    if (!isClientCand || !localToImp.size) return scope;
    if (ts.isFunctionLike(n)) {
      const inner = new Map(scope);
      for (const p of n.parameters) {
        const ids = new Set();
        collectBindingIdents(p.name, ids);
        for (const id of ids) inner.set(id, null);
      }
      return inner;
    }
    if (!ts.isBlock(n) && !ts.isSourceFile(n)) return scope;
    let inner;
    for (const st of n.statements) {
      if (!ts.isVariableStatement(st)) continue;
      inner ??= new Map(scope);
      for (const d of st.declarationList.declarations) {
        if (ts.isIdentifier(d.name)) inner.set(d.name.text, factoryImport(d.initializer, inner));
        else {
          const ids = new Set();
          collectBindingIdents(d.name, ids);
          for (const id of ids) inner.set(id, null);
        }
      }
    }
    return inner || scope;
  }
  function noteFactoryCall(node, scope) {
    const callee = bare(node.expression);
    if (!ts.isPropertyAccessExpression(callee) && !ts.isElementAccessExpression(callee)) return;
    const obj = bare(callee.expression);
    const method = ts.isPropertyAccessExpression(callee) ? callee.name.text :
        (callee.argumentExpression && ts.isStringLiteralLike(callee.argumentExpression) ? callee.argumentExpression.text : "");
    const imp = ts.isIdentifier(obj) ? scope.get(obj.text) : factoryImport(obj, scope);
    if (!imp || !method) return;
    const target = (factoryCalls[imp.mod] ??= Object.create(null));
    pushU(target[imp.orig] ??= [], method, 128);
    callBindings.set(node, imp.mod + "\0" + imp.orig + "." + method);
  }
  // Recognize returned object methods without treating arbitrary nested
  // callbacks or response-object string fields as additional endpoints.
  function factoryMembers(roots) {
    const props = new Map();
    function collect(obj, locals) {
      obj = bare(obj);
      if (!obj || !ts.isObjectLiteralExpression(obj)) return;
      for (const p of obj.properties) {
        const init = bare(p.initializer);
        if (!ts.isMethodDeclaration(p) && !ts.isShorthandPropertyAssignment(p) &&
            !(init && (ts.isFunctionLike(init) || ts.isIdentifier(init)))) continue;
        if (p.name && (ts.isIdentifier(p.name) || ts.isStringLiteralLike(p.name))) {
          const id = ts.isShorthandPropertyAssignment(p) ? p.name : init;
          const local = id && ts.isIdentifier(id) ? locals.get(id.text) : undefined;
          props.set(p, {name:p.name.text, refs:[], siblings:new Set(), local});
        }
      }
    }
    for (const root of roots) {
      const fn = bare(root);
      if (!fn || !ts.isFunctionLike(fn) || !fn.body) continue;
      const locals = new Map();
      if (!ts.isBlock(fn.body)) collect(fn.body, locals);
      else {
        for (const st of fn.body.statements) {
          if (ts.isFunctionDeclaration(st) && st.name) locals.set(st.name.text, st);
          if (ts.isVariableStatement(st)) for (const d of st.declarationList.declarations) {
            const init = bare(d.initializer);
            if (ts.isIdentifier(d.name) && init && ts.isFunctionLike(init)) locals.set(d.name.text, init);
          }
        }
        for (const st of fn.body.statements) if (ts.isReturnStatement(st)) collect(st.expression, locals);
      }
    }
    return props;
  }


  // Walk AST for dynamic imports, require(), DDL, and test/client `/api/...` + `/v[1-9]/...` refs
  // Only the trusted TypeScript parser can certify tokens the graph does not
  // observe. Retain exact bytes for identifiers, strings, calls and delimiters.
  const projectionSpans = [];
  const destructured = new WeakMap();
  const recordSpans = !rel.endsWith(".astro") && !sf.parseDiagnostics.length && /^[\x00-\x7f]*$/.test(src);
  const arithmeticLeaf = n => ts.isIdentifier(n) || ts.isNumericLiteral(n);
  function walkGlobal(node, parent, instances) {
    instances = factoryScope(node, instances);
    if (ts.isVariableDeclaration(node) && ts.isObjectBindingPattern(node.name) && node.initializer) {
      let init = bare(node.initializer);
      if (ts.isAwaitExpression(init)) init = bare(init.expression);
      if (ts.isCallExpression(init)) destructured.set(init, node.name);
    }
    if (ts.isImportTypeNode(node)) {
      const mod = node.argument.literal?.text;
      if (mod?.startsWith("@kj/")) {
        let name = node.qualifier;
        while (name && ts.isQualifiedName(name)) name = name.left;
        if (!externalSymbols.has(mod)) externalSymbols.set(mod, new Set());
        externalSymbols.get(mod).add(name?.text || "*");
        pushU(typeSpecs, mod, 128);
      }
    }
    if (isClientCand && ts.isCallExpression(node)) noteFactoryCall(node, instances);
    if (recordSpans && projectionSpans.length < 128 && (ts.isNumericLiteral(node) ||
        node.kind === ts.SyntaxKind.TrueKeyword || node.kind === ts.SyntaxKind.FalseKeyword)) {
      const begin = node.getStart(sf);
      if (/^(?:0|[1-9]\d{0,14}|true|false)$/.test(src.slice(begin, node.end))) {
        projectionSpans.push([begin, node.end, ts.isNumericLiteral(node) ? "n" : "b"]);
      }
    } else if (recordSpans && projectionSpans.length < 128 && ts.isBinaryExpression(node) &&
               parent && !ts.isBinaryExpression(parent) &&
               arithmeticLeaf(node.left) && arithmeticLeaf(node.right)) {
      // Swapping a spaced arithmetic operator within its precedence class
      // preserves the AST shape. Exclude concatenation chains and strings:
      // the API reference extractor observes those plus operators.
      const token = node.operatorToken;
      const start = token.getStart(sf);
      const op = src.slice(start, token.end);
      if (/^[+*/%-]$/.test(op) && /\s/.test(src[start - 1]) && /\s/.test(src[token.end])) {
        projectionSpans.push([start, token.end, op === "+" || op === "-" ? "a" : "m"]);
      }
    }
    if (ts.isCallExpression(node) && node.arguments && node.arguments.length >= 1) {
      const a0 = node.arguments[0];
      if (ts.isStringLiteral(a0) || ts.isNoSubstitutionTemplateLiteral(a0)) {
        const txt = a0.text;
        if (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
            (ts.isIdentifier(node.expression) && node.expression.text === "require")) {
          pushU(specs, txt, 128);
          addImpSym(txt, "*");
          recordExt(txt);
          recordContract(txt, destructured.get(node));
        }
      }
      if (wantSyms && ts.isIdentifier(node.expression) && DB_BOOTSTRAP_CALLEES.has(node.expression.text)) {
        hasDbBootstrapCall = true;
      }
    }
    if (wantSyms && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))) {
      if (/\bCREATE\s+(?:TEMP\s+|TEMPORARY\s+)?(?:TABLE|TRIGGER)\b/i.test(node.text)) {
        hasCreateTableDdl = true;
      }
    }
    if (item.is_test || isClientCand) {
      const tArr = item.is_test ? apiRefs : clientApiRefs;
      const tMax = item.is_test ? 32 : 64;
      if (ts.isBinaryExpression(node) && node.operatorToken && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
        const isRootPlus = !(parent && ts.isBinaryExpression(parent) && parent.operatorToken && parent.operatorToken.kind === ts.SyntaxKind.PlusToken);
        if (isRootPlus) {
          const assembled = flattenPlusChain(node);
          if (/\/(?:api|v[1-9])\//.test(assembled)) {
            extractApiRef(assembled, tArr, tMax);
            // Do not recurse into literal pieces of this API `+` chain so "/api/billing/" + id
            // never also emits parent "/api/billing".
            return;
          }
        }
      } else if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
        if (!isModuleSpecLiteral(node, parent)) {
          extractApiRef(node.text, tArr, tMax);
        }
      } else if (ts.isTemplateExpression(node)) {
        let assembled = node.head.text || "";
        for (const sp of node.templateSpans) {
          assembled += "*" + (sp.literal.text || "");
        }
        extractApiRef(assembled, tArr, tMax);
      }
    }
    ts.forEachChild(node, (child) => walkGlobal(child, node, instances));
  }
  walkGlobal(sf, null, new Map());

  const rec = {
    specs,
    type_specs: typeSpecs,
    ext_pkgs: extPkgs,
    exports: exps,
    api_refs: apiRefs,
    client_api_refs: clientApiRefs,
    factory_calls: factoryCalls,
  };
  for (const [name, entries] of [["external_pkg_symbols", externalSymbols], ["public_reexports", publicReexports]]) {
    if (entries.size) rec[name] = Object.fromEntries([...entries].map(([mod, names]) => [mod, [...names].sort()]));
  }
  if (item.openapi_client) {
    rec.client_route_calls = [];
    collectClientCalls(sf, bare, rec.client_route_calls, item.is_test);
    if (!item.is_test) for (const call of rec.client_route_calls) pushU(clientApiRefs, call.path, 512);
  }
  if (item.fleet_http) {
    rec.fleet_urls = [];
    collectClientCalls(sf, bare, rec.fleet_urls, false, true);
  }
  if (item.fleet_tables) collectRemoteTables(sf, bare, localToImp, rec);

  if (wantSyms && item.is_client_candidate) collectSurfaces(sf, src, rec, localToImp, moduleTableConsts);

  if (wantSyms) {
    // Walk each top-level declaration to record direct imported refs, sibling decl refs, and SQL .from()/.rpc()/inline refs
    const declImpRefs = new Map();  // dKey -> Set<"mod\0orig">
    const declSibRefs = new Map();  // dKey -> Set<otherDKey>
    const declApiRefs = new Map(), factoryByDecl = new Map();
    const declFroms = new Map();    // dKey -> Set<tableLower>
    const declRpcs = new Map();     // dKey -> Set<rpcLower>

    for (const [dKey, dObj] of decls.entries()) {
      const iRefs = new Set();
      const sRefs = new Set();
      const fRefs = new Set();
      const rRefs = new Set();
      declImpRefs.set(dKey, iRefs);
      declSibRefs.set(dKey, sRefs);
      declFroms.set(dKey, fRefs);
      declRpcs.set(dKey, rRefs);
      const aRefs = [];
      declApiRefs.set(dKey, aRefs);
      const members = isClientCand && dObj.exportNames.size ? factoryMembers(dObj.nodes) : new Map();
      if (members.size) factoryByDecl.set(dKey, members);
      const declSchemaVars = new Map(moduleSchemaVars);

      function walkDecl(node, parent, method, insidePath = false) {
        if (node && ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
          let initE = node.initializer;
          while (ts.isParenthesizedExpression(initE) || ts.isAsExpression(initE) || ts.isSatisfiesExpression(initE)) initE = initE.expression;
          if (ts.isCallExpression(initE) && ts.isPropertyAccessExpression(initE.expression) && initE.expression.name.text === "schema" && initE.arguments && initE.arguments.length >= 1) {
            const sa = initE.arguments[0];
            if (ts.isStringLiteral(sa) || ts.isNoSubstitutionTemplateLiteral(sa)) {
              declSchemaVars.set(node.name.text, sa.text.trim().toLowerCase());
            }
          }
        }
        if (!node || isTypeOnlyNode(node)) return;
        if (isClientCand) {
          const member = members.get(node);
          if (member?.local) return walkDecl(member.local, undefined, member);
          method = member || method;
          const refs = method ? method.refs : aRefs;
          if (!insidePath && ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
            const assembled = flattenPlusChain(node);
            if (/\/(?:api|v[1-9])\//.test(assembled)) {
              extractApiRef(assembled, refs, 128);
              insidePath = true;
            }
          } else if (!insidePath && ts.isTemplateExpression(node)) {
            extractApiRef(flattenPlusChain(node), refs, 128);
          } else if (!insidePath && ts.isStringLiteralLike(node) && !isModuleSpecLiteral(node, parent)) {
            extractApiRef(node.text, refs, 128);
          }
          if (callBindings.has(node)) iRefs.add(callBindings.get(node));
        }
        if (ts.isIdentifier(node)) {
          // Skip property access RHS (obj.prop), object literal non-shorthand keys ({ prop: val }), decl names
          if (parent) {
            if (ts.isPropertyAccessExpression(parent) && parent.name === node) return;
            if (ts.isPropertyAssignment(parent) && parent.name === node) return;
            if (ts.isMethodDeclaration(parent) && parent.name === node) return;
            if (ts.isPropertyDeclaration(parent) && parent.name === node) return;
            if (ts.isParameter(parent) && parent.name === node) return;
            if (ts.isFunctionDeclaration(parent) && parent.name === node) return;
            if (ts.isClassDeclaration(parent) && parent.name === node) return;
            if (ts.isVariableDeclaration(parent) && parent.name === node) return;
            if (ts.isBindingElement(parent) && (parent.propertyName === node || parent.name === node)) return;
          }
          const nm = node.text;
          const imp = localToImp.get(nm);
          if (imp) {
            iRefs.add(imp.mod + "\0" + imp.orig);
          } else {
            const sib = identToDeclKey.get(nm);
            if (sib && sib !== dKey) {
              sRefs.add(sib);
              if (method) method.siblings.add(sib);
            }
          }
          return;
        }
        if (ts.isCallExpression(node)) {
          if (ts.isPropertyAccessExpression(node.expression) && node.arguments && node.arguments.length >= 1) {
            const mName = node.expression.name.text;
            const a0 = node.arguments[0];
            if ((mName === "from" || mName === "rpc") && (ts.isStringLiteral(a0) || ts.isNoSubstitutionTemplateLiteral(a0))) {
              const rawRef = a0.text.trim().toLowerCase();
              if (rawRef) {
                let schQual = "";
                const recv = node.expression.expression;
                if (ts.isCallExpression(recv) && ts.isPropertyAccessExpression(recv.expression) && recv.expression.name.text === "schema" && recv.arguments && recv.arguments.length >= 1) {
                  const sa0 = recv.arguments[0];
                  if (ts.isStringLiteral(sa0) || ts.isNoSubstitutionTemplateLiteral(sa0)) schQual = sa0.text.trim().toLowerCase();
                } else if (ts.isIdentifier(recv) && declSchemaVars.has(recv.text)) {
                  schQual = declSchemaVars.get(recv.text);
                }
                const normRef = rawRef.includes(".") ? rawRef : (schQual ? (schQual + "." + rawRef) : rawRef);
                if (mName === "from") fRefs.add(normRef);
                else rRefs.add(normRef);
              }
            }
          } else if (ts.isIdentifier(node.expression) && node.expression.text === "tbl" && node.arguments && node.arguments.length >= 1) {
            const a0 = node.arguments[0];
            if (ts.isStringLiteral(a0) || ts.isNoSubstitutionTemplateLiteral(a0)) {
              const rawRef = a0.text.trim().toLowerCase();
              if (rawRef) fRefs.add(rawRef);
            }
          } else if (node.arguments && node.arguments.length >= 1) {
            const a0 = node.arguments[0];
            if ((node.expression.kind === ts.SyntaxKind.ImportKeyword ||
                 (ts.isIdentifier(node.expression) && node.expression.text === "require")) &&
                (ts.isStringLiteral(a0) || ts.isNoSubstitutionTemplateLiteral(a0))) {
              iRefs.add(a0.text + "\0*");
            }
          }
        } else if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
          extractInlineSqlTables(node.text, fRefs);
        } else if (ts.isTemplateExpression(node)) {
          let joined = node.head.text || "";
          for (const sp of node.templateSpans) {
            if (ts.isIdentifier(sp.expression) && moduleTableConsts.has(sp.expression.text)) {
              joined += " " + moduleTableConsts.get(sp.expression.text) + " ";
            } else {
              joined += " ";
            }
            joined += (sp.literal.text || "");
          }
          extractInlineSqlTables(joined, fRefs);
        }
        ts.forEachChild(node, ch => walkDecl(ch, node, method, insidePath));
      }

      for (const n of dObj.nodes) walkDecl(n, null);
    }

    // Intra-file transitive closure over sibling top-level declarations (bounded fixed-point)
    let changed = true;
    let iters = 0;
    while (changed && iters < 30) {
      changed = false;
      iters += 1;
      for (const [dKey, sRefs] of declSibRefs.entries()) {
        if (sRefs.size === 0) continue;
        const myI = declImpRefs.get(dKey);
        const myF = declFroms.get(dKey);
        const myR = declRpcs.get(dKey);
        const myA = declApiRefs.get(dKey);
        for (const sib of sRefs) {
          for (const ref of declApiRefs.get(sib) || []) {
            if (myA.length < 128 && !myA.includes(ref)) { myA.push(ref); changed = true; }
          }
          const sibI = declImpRefs.get(sib);
          if (sibI) {
            for (const x of sibI) {
              if (!myI.has(x)) { myI.add(x); changed = true; }
            }
          }
          const sibF = declFroms.get(sib);
          if (sibF) {
            for (const x of sibF) {
              if (!myF.has(x)) { myF.add(x); changed = true; }
            }
          }
          const sibR = declRpcs.get(sib);
          if (sibR) {
            for (const x of sibR) {
              if (!myR.has(x)) { myR.add(x); changed = true; }
            }
          }
        }
      }
    }

    // Invert into mod_dep_map[mod][orig] = [expNames], sql_from_exp[tbl] = [expNames], sql_rpc_exp[rpc] = [expNames]
    const apiByRef = Object.create(null), factoryRefs = Object.create(null);
    const modDepMap = Object.create(null);
    const sqlFromExp = {};
    const sqlRpcExp = {};
    for (const [dKey, dObj] of decls.entries()) {
      if (dObj.exportNames.size === 0) continue;
      const expList = Array.from(dObj.exportNames);
      for (const ref of declApiRefs.get(dKey)) {
        for (const en of expList) pushU(apiByRef[ref] ??= [], en, 128);
      }
      for (const method of factoryByDecl.get(dKey)?.values() || []) {
        const refs = new Set(method.refs);
        for (const sibling of method.siblings)
          for (const ref of declApiRefs.get(sibling) || []) refs.add(ref);
        if (!refs.size) continue;
        for (const en of expList) {
          const group = (factoryRefs[en] ??= Object.create(null));
          group[method.name] = [...new Set([...(group[method.name] || []), ...refs])].sort();
          for (const ref of refs) pushU(apiByRef[ref] ??= [], en, 128);
        }
      }
      for (const pair of declImpRefs.get(dKey)) {
        const sep = pair.indexOf("\0");
        const mod = pair.slice(0, sep);
        const orig = pair.slice(sep + 1);
        if (!modDepMap[mod]) modDepMap[mod] = {};
        if (!modDepMap[mod][orig]) modDepMap[mod][orig] = new Set();
        for (const en of expList) modDepMap[mod][orig].add(en);
      }
      for (const t of declFroms.get(dKey)) {
        if (!sqlFromExp[t]) sqlFromExp[t] = new Set();
        for (const en of expList) sqlFromExp[t].add(en);
      }
      for (const r of declRpcs.get(dKey)) {
        if (!sqlRpcExp[r]) sqlRpcExp[r] = new Set();
        for (const en of expList) sqlRpcExp[r].add(en);
      }
    }

    const impSymsOut = {};
    for (const [m, s] of Object.entries(impSyms)) impSymsOut[m] = Array.from(s);
    const modDepOut = {};
    for (const [m, om] of Object.entries(modDepMap)) {
      modDepOut[m] = {};
      for (const [o, es] of Object.entries(om)) modDepOut[m][o] = Array.from(es);
    }
    const sqlFromOut = {};
    for (const [t, es] of Object.entries(sqlFromExp)) sqlFromOut[t] = Array.from(es);
    const sqlRpcOut = {};
    for (const [r, es] of Object.entries(sqlRpcExp)) sqlRpcOut[r] = Array.from(es);

    const hasDbExp = exps.some((e) => DB_BOOTSTRAP_EXPORTS.has(e));
    rec.imp_syms = impSymsOut;
    rec.star_reexports = starReexports;
    rec.named_reexports = namedReexports;
    rec.mod_dep_map = modDepOut;
    const sqlRefs = new Set();
    for (const refs of declFroms.values()) for (const ref of refs) sqlRefs.add(ref);
    if (sqlRefs.size) rec.sql_refs = [...sqlRefs].sort();
    rec.api_refs_exp = apiByRef;
    rec.factory_api_refs = factoryRefs;
    rec.sql_from_exp = sqlFromOut;
    rec.sql_rpc_exp = sqlRpcOut;
    if (drizzleDefSyms.size > 0) rec.drizzle_def_syms = Array.from(drizzleDefSyms);
    if (sqliteTables.length) rec.sqlite_tables = sqliteTables;
    if (hasDbBootstrapCall && hasDbExp) rec.is_db_bootstrap = true;
    if (hasCreateTableDdl && drizzleDefSyms.size === 0 && (/(?:local-schema|schema|migration|setup-fts)/i.test(rel) || (hasDbBootstrapCall && hasDbExp))) {
      rec.is_ddl_bootstrap = true;
    }
  }
  if (recordSpans && projectionSpans.length) {
    rec.projection_spans = projectionSpans.sort((a, b) => a[0] - b[0]);
  }
  out[rel] = rec;
}
process.stdout.write(JSON.stringify(out));
"""


def _strip_jsonc_comments_and_trailing_commas(raw: str) -> str:
    """Strip //, /* ... */, and trailing commas ONLY outside JSON string literals."""
    out: list[str] = []
    n = len(raw)
    i = 0
    in_str = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(raw[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
            continue
        out.append(ch)
        i += 1
    no_comments = "".join(out)
    # Remove trailing commas outside string literals
    res: list[str] = []
    m = len(no_comments)
    j = 0
    in_str = False
    while j < m:
        ch = no_comments[j]
        if in_str:
            res.append(ch)
            if ch == "\\" and j + 1 < m:
                res.append(no_comments[j + 1])
                j += 2
                continue
            if ch == '"':
                in_str = False
            j += 1
            continue
        if ch == '"':
            in_str = True
            res.append(ch)
            j += 1
            continue
        if ch == ",":
            k = j + 1
            while k < m and no_comments[k] in " \t\r\n":
                k += 1
            if k < m and no_comments[k] in "}]":
                j += 1
                continue
        res.append(ch)
        j += 1
    return "".join(res)


def _resolve_tsconfig_options(
    root_res: Path,
    tsconfig_rel: str,
    *,
    allowed_files: set[str] | None,
    parsed_cache: dict[str, dict | None],
    budget_state: dict,
    _seen: frozenset[str] = frozenset(),
    _depth: int = 0,
) -> tuple[dict | None, str, str, str, bool]:
    """Resolve effective TS compilerOptions (paths, paths_dir, baseUrl, baseUrl_dir, has_base_url)
    using a shared deduplicated budget and tracked/allowed inventory so cold and warm cache match."""
    tdir = "" if "/" not in tsconfig_rel else tsconfig_rel.rsplit("/", 1)[0]
    if tsconfig_rel in _seen or _depth > 4:
        return None, tdir, "", tdir, False

    if tsconfig_rel in parsed_cache:
        data = parsed_cache[tsconfig_rel]
    else:
        if len(parsed_cache) >= TSCONFIG_MAX_FILES:
            budget_state.setdefault("truncated_paths", set()).add(tsconfig_rel)
            budget_state["truncated"] = len(budget_state["truncated_paths"])
            return None, tdir, "", tdir, False
        raw, err = _safe_read_text_rel(root_res, tsconfig_rel, max_bytes=256 * 1024)
        if err == "too-large":
            parsed_cache[tsconfig_rel] = None
            budget_state["skipped_large"].add(tsconfig_rel)
            budget_state["errors"].append(f"tsconfig exceeded size cap: {tsconfig_rel}")
            return None, tdir, "", tdir, False
        if err or not raw:
            parsed_cache[tsconfig_rel] = None
            return None, tdir, "", tdir, False
        cleaned = _strip_jsonc_comments_and_trailing_commas(raw)
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError:
            parsed = None
        data = parsed if isinstance(parsed, dict) else None
        parsed_cache[tsconfig_rel] = data

    if data is None:
        return None, tdir, "", tdir, False

    eff_paths: dict | None = None
    paths_dir = tdir
    eff_base_url = ""
    base_url_dir = tdir
    has_base_url = False

    ext = data.get("extends")
    if isinstance(ext, str) and ext.strip().startswith("."):
        ext_norm = ext.strip()
        cand_rel = (
            os.path.normpath(os.path.join(tdir, ext_norm)).replace("\\", "/")
            if tdir
            else os.path.normpath(ext_norm).replace("\\", "/")
        )
        if not cand_rel.startswith("..") and not _match_cleanroom(cand_rel):
            for ext_cand in (cand_rel, f"{cand_rel}.json", f"{cand_rel}/tsconfig.json"):
                if ext_cand in _seen or ext_cand.startswith(".."):
                    continue
                # Only consult files in the tracked/allowed inventory (or root tsconfig.json) so warm cache
                # and cold runs always inspect the exact same fingerprinted file set!
                if allowed_files is not None and ext_cand not in allowed_files:
                    continue
                if allowed_files is None and not os.path.lexists(root_res / ext_cand):
                    continue
                eff_paths, paths_dir, eff_base_url, base_url_dir, has_base_url = _resolve_tsconfig_options(
                    root_res,
                    ext_cand,
                    allowed_files=allowed_files,
                    parsed_cache=parsed_cache,
                    budget_state=budget_state,
                    _seen=_seen | {tsconfig_rel},
                    _depth=_depth + 1,
                )
                break

    co = data.get("compilerOptions")
    if isinstance(co, dict):
        if isinstance(co.get("baseUrl"), str):
            bu = co["baseUrl"].strip().strip("/")
            eff_base_url = "" if bu == "." else bu
            base_url_dir = tdir
            has_base_url = True
        if isinstance(co.get("paths"), dict):
            # TypeScript whole-object replacement semantics for compilerOptions.paths
            eff_paths = co["paths"]
            paths_dir = tdir

    return eff_paths, paths_dir, eff_base_url, base_url_dir, has_base_url


def _compile_tsconfig_aliases(
    tdir: str,
    eff_paths: dict | None,
    paths_dir: str,
    eff_base_url: str,
    base_url_dir: str,
    has_base_url: bool,
) -> list[tuple[str, list[str]]]:
    """Emit repo-relative alias rules honoring TS baseUrl origin & top-level @/* fallback."""
    fallback_tgts = [f"{tdir}/src/*", f"{tdir}/*"] if tdir else ["src/*", "*"]
    out: list[tuple[str, list[str]]] = []
    if isinstance(eff_paths, dict):
        if has_base_url:
            if eff_base_url:
                anchor = (
                    os.path.normpath(f"{base_url_dir}/{eff_base_url}").replace("\\", "/")
                    if base_url_dir
                    else eff_base_url
                )
            else:
                anchor = base_url_dir
        else:
            anchor = paths_dir
        for pat, targets in eff_paths.items():
            if not isinstance(pat, str) or not isinstance(targets, list):
                continue
            norm_tgts: list[str] = []
            for t in targets:
                if not isinstance(t, str):
                    continue
                t_norm = re.sub(r"^\./+", "", t)
                if anchor:
                    t_norm = os.path.normpath(f"{anchor}/{t_norm}").replace("\\", "/")
                else:
                    t_norm = os.path.normpath(t_norm).replace("\\", "/")
                if not t_norm.startswith(".."):
                    norm_tgts.append(t_norm)
            if norm_tgts:
                out.append((pat, norm_tgts))
    if not any(p.startswith("@/") for p, _ in out):
        out.append(("@/*", fallback_tgts))
    return out


def _parse_single_tsconfig(root_res: Path, tsconfig_rel: str) -> list[tuple[str, list[str]]]:
    """Parse one root-contained tsconfig.json into repo-relative alias rules."""
    tdir = "" if "/" not in tsconfig_rel else tsconfig_rel.rsplit("/", 1)[0]
    budget_state: dict = {"truncated": 0, "skipped_large": set(), "errors": []}
    opts = _resolve_tsconfig_options(
        root_res,
        tsconfig_rel,
        allowed_files=None,
        parsed_cache={},
        budget_state=budget_state,
    )
    return _compile_tsconfig_aliases(tdir, *opts)


def _load_tsconfig_aliases(root_res: Path) -> list[tuple[str, list[str]]]:
    """Backwards-compatible root tsconfig alias loader."""
    return _parse_single_tsconfig(root_res, "tsconfig.json")


def _load_monorepo_ts_context(root_res: Path, mat_set: set[str], files_set: set[str]) -> dict:
    """Load nearest-ancestor tsconfig aliases across monorepo subprojects + workspace package entries."""
    by_dir: dict[str, list[tuple[str, list[str]]]] = {}
    tsconfigs = sorted(
        (
            f for f in mat_set
            if (f == "tsconfig.json" or f.endswith("/tsconfig.json"))
            and not _match_cleanroom(f)
            and not f.startswith(("vendor/", "node_modules/", ".next/", "dist/", "build/"))
        ),
        key=lambda p: (0 if p == "tsconfig.json" else 1, p),
    )
    allowed_ts_files = set(mat_set)
    if os.path.lexists(root_res / "tsconfig.json"):
        allowed_ts_files.add("tsconfig.json")
        if "tsconfig.json" not in tsconfigs:
            tsconfigs.insert(0, "tsconfig.json")

    parsed_cache: dict[str, dict | None] = {}
    budget_state: dict = {"truncated": 0, "skipped_large": set(), "errors": []}
    for tc in tsconfigs:
        tdir = "" if "/" not in tc else tc.rsplit("/", 1)[0]
        if tc not in parsed_cache and len(parsed_cache) >= TSCONFIG_MAX_FILES:
            budget_state.setdefault("truncated_paths", set()).add(tc)
            budget_state["truncated"] = len(budget_state["truncated_paths"])
            continue
        opts = _resolve_tsconfig_options(
            root_res,
            tc,
            allowed_files=allowed_ts_files,
            parsed_cache=parsed_cache,
            budget_state=budget_state,
        )
        by_dir[tdir] = _compile_tsconfig_aliases(tdir, *opts)
    if "" not in by_dir:
        by_dir[""] = [("@/*", ["src/*", "*"])]
    ordered_dirs = sorted([d for d in by_dir if d], key=lambda d: (-d.count("/"), -len(d), d))

    workspace_pkgs: dict[str, tuple[str, list[str]]] = {}
    pkg_jsons = sorted(
        f for f in mat_set
        if f.endswith("/package.json")
        and f.count("/") == 2
        and f.startswith(WORKSPACE_ROOTS)
        and not _match_cleanroom(f)
    )
    truncated_workspace_pkgs = max(0, len(pkg_jsons) - WORKSPACE_PKG_MAX_FILES)
    skipped_large_pkgs: list[str] = []
    for pj in pkg_jsons[:WORKSPACE_PKG_MAX_FILES]:
        raw, err = _safe_read_text_rel(root_res, pj, max_bytes=64 * 1024)
        if err == "too-large":
            skipped_large_pkgs.append(pj)
            continue
        if err or not raw:
            continue
        try:
            pd = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(pd, dict):
            continue
        pkg_name = pd.get("name")
        if not isinstance(pkg_name, str) or not pkg_name.strip():
            continue
        pdir = pj.rsplit("/", 1)[0]
        entry_cands: list[str] = []
        for field in ("source", "main", "module"):
            v = pd.get(field)
            if isinstance(v, str) and v.strip():
                rel_v = re.sub(r"^\./+", "", v.strip())
                cand = os.path.normpath(f"{pdir}/{rel_v}").replace("\\", "/")
                if not cand.startswith(".."):
                    entry_cands.append(cand)
        for fallback in (f"{pdir}/src/index", f"{pdir}/index", f"{pdir}/src"):
            if fallback not in entry_cands:
                entry_cands.append(fallback)
        workspace_pkgs[pkg_name.strip()] = (pdir, entry_cands)
    return {
        "by_dir": by_dir,
        "ordered_dirs": ordered_dirs,
        "workspace_pkgs": workspace_pkgs,
        "truncated_tsconfigs": budget_state["truncated"],
        "truncated_workspace_pkgs": truncated_workspace_pkgs,
        "skipped_large_pkgs": skipped_large_pkgs,
        "skipped_large_tsconfigs": sorted(budget_state["skipped_large"]),
        "tsconfig_errors": budget_state["errors"],
    }

def _aliases_for_src(src_rel: str, ts_ctx: dict) -> list[tuple[str, list[str]]]:
    for d in ts_ctx["ordered_dirs"]:
        if src_rel.startswith(d + "/"):
            return ts_ctx["by_dir"][d]
    return ts_ctx["by_dir"][""]


def _resolve_ts_spec(src_rel: str, spec: str, files_set: set[str], aliases_or_ctx: list[tuple[str, list[str]]] | dict) -> str | None:
    if not spec or spec.startswith(("http://", "https://", "node:")):
        return None
    if isinstance(aliases_or_ctx, dict):
        aliases = _aliases_for_src(src_rel, aliases_or_ctx)
        workspace_pkgs = aliases_or_ctx.get("workspace_pkgs", {})
    else:
        aliases = aliases_or_ctx
        workspace_pkgs = {}
    candidates: list[str] = []
    if spec.startswith("."):
        parent = str(Path(src_rel).parent)
        joined = os.path.normpath(os.path.join("" if parent == "." else parent, spec)).replace("\\", "/")
        if not joined.startswith(".."):
            candidates.append(joined)
    else:
        if spec in workspace_pkgs:
            _, entry_cands = workspace_pkgs[spec]
            candidates.extend(entry_cands)
        else:
            for pkg_name, (pdir, _entry_cands) in workspace_pkgs.items():
                if spec.startswith(pkg_name + "/"):
                    sub = spec[len(pkg_name) + 1 :]
                    if not sub or sub.startswith("/") or "\\" in sub or any(seg in ("", ".", "..") for seg in sub.split("/")):
                        continue
                    candidates.append(os.path.normpath(f"{pdir}/src/{sub}").replace("\\", "/"))
                    candidates.append(os.path.normpath(f"{pdir}/{sub}").replace("\\", "/"))
        for pat, tgts in aliases:
            if pat.endswith("*"):
                prefix = pat[:-1]
                if spec.startswith(prefix):
                    rest = spec[len(prefix):]
                    for tgt in tgts:
                        cand = (tgt[:-1] + rest) if tgt.endswith("*") else tgt
                        candidates.append(os.path.normpath(cand).replace("\\", "/"))
            elif spec == pat:
                for tgt in tgts:
                    candidates.append(os.path.normpath(tgt).replace("\\", "/"))
    if not candidates:
        return None
    exts = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts",
            "/index.ts", "/index.tsx", "/index.js", "/index.mjs")
    for base in candidates:
        b = base.lstrip("./")
        # Strip explicit .js/.mjs ESM suffix pointing to .ts/.tsx source
        bases = [b]
        if b.endswith((".js", ".mjs", ".cjs")):
            bases.append(re.sub(r"\.[cm]?js$", "", b))
        for bb in bases:
            for ext in exts:
                cand = bb + ext
                if cand in files_set and cand != src_rel:
                    return cand
    return None


def _package_entrypoints(root: Path, files: set[str]) -> tuple[str, dict[str, str]]:
    """Map the root package's public subpaths to tracked source, including dist aliases."""
    if "package.json" not in files:
        return "", {}
    package = _safe_read_json_rel(root, "package.json")
    name = package.get("name") if isinstance(package, dict) else None
    if not isinstance(name, str) or not re.fullmatch(r"@kj/[\w.-]+", name):
        return "", {}
    if _match_cleanroom(name):
        _refuse("package name matched clean-room token")

    def targets(value, depth=0):
        if depth > 12:
            return
        if isinstance(value, str):
            yield value
        elif isinstance(value, (dict, list)):
            for child in value.values() if isinstance(value, dict) else value:
                yield from targets(child, depth + 1)

    def resolve(value):
        for target in targets(value):
            rel = target.removeprefix("./")
            if not _validate_rel_spec(rel) or "*" in rel:
                continue
            if _match_cleanroom(rel):
                _refuse("package export matched clean-room token")
            # Build outputs need not exist in a source checkout. Use the target
            # basename, since e.g. ./web-push/node is built from web-push-node.ts.
            base = re.sub(r"(?:\.d)?\.[cm]?[jt]sx?$", "", rel)
            candidates = [rel, base]
            if base.startswith(("dist/", "build/", "lib/")):
                candidates.insert(0, "src/" + base.split("/", 1)[1])
            for candidate in candidates:
                resolved = _resolve_ts_spec("package.json", "./" + candidate, files, [])
                if resolved and resolved.endswith(ROUTE_CODE_EXTS) and not resolved.endswith(TS_DECLARATION_EXTS):
                    return resolved
        return ""

    exports = package.get("exports", [package.get("source"), package.get("module"), package.get("main"), "./src/index"])
    if not isinstance(exports, dict) or not any(key.startswith(".") for key in exports):
        exports = {".": exports}
    entries = {key: resolve(value) for key, value in exports.items()
               if (key == "." or key.startswith("./")) and value is not None and "*" not in key}
    return name, entries


def _package_contract(name, entries, exports, reexports, files, ctx) -> dict:
    """Read one re-export hop from the original rows, independent of file order."""
    if not name:
        return {}
    public, sources = {}, {}
    for subpath, entry in sorted(entries.items()):
        if not entry:
            public[subpath] = None  # distinction between unresolved and a known empty export list
            continue
        names = set(exports.get(entry, []))
        origins = {entry: ["*"]}
        for spec, symbols in reexports.get(entry, {}).items():
            target = _resolve_ts_spec(entry, spec, files, ctx)
            if not target:
                continue
            additional = set(symbols)
            if "*" in additional:
                additional.remove("*")
                additional.update(s for s in exports.get(target, []) if s != "default")
            names.update(additional)
            origins[target] = sorted(set(origins.get(target, ())) | additional)
        public[subpath] = sorted(names)
        sources[subpath] = origins
    return {"package_name": name, "package_exports": public, "package_export_sources": sources}


_CONTRACT_DECL = re.compile(
    r"""(?:^|(?<=[;\n]))\s*(import|export)\s+(?:type\s+)?"""
    r"""(?:(?:([\w$]+)\s*,?\s*)?(\{[^{};]*\}|\*(?:\s+as\s+[\w$]+)?)?\s*from\s*)?"""
    r"""['"]([^'"\n]+)['"]""", re.M,
)


def _fallback_contracts(text: str, entry: bool) -> tuple[dict, dict, list[str]]:
    """Static ESM clauses for standalone installations without the TypeScript runtime."""
    external = collections.defaultdict(set)
    reexports = collections.defaultdict(set)
    names = [m[1] for m in TS_EXPORT_FALLBACK_RE.finditer(text)]
    if re.search(r"\bexport\s+default\b", text):
        names.append("default")
    for match in _CONTRACT_DECL.finditer(text):
        kind, default, clause, mod = match.groups()
        original, exported = set(), set()
        if default:
            original.add("default")
        if clause and clause.startswith("{"):
            for part in clause[1:-1].split(","):
                pair = re.sub(r"^type\s+", "", part.strip()).split()
                if pair:
                    original.add(pair[0])
                    exported.add(pair[-1])
        elif clause:
            original.add("*")
            exported.add(clause.split()[-1])
        if mod.startswith("@kj/"):
            external[mod].update(original or {"*"})
        elif entry and kind == "export" and mod.startswith("."):
            reexports[mod].update(exported)
    for clause in re.finditer(r"\bexport\s+(?:type\s+)?\{([^{};]*)\}", text):
        names.extend(part.split()[-1] for part in clause[1].split(",") if part.strip())
    for m in re.finditer(r"""\b(?:import|require)\s*\(\s*['"](@kj/[^'"]+)['"]\s*\)(?:\.([\w$]+))?""", text):
        external[m[1]].add(m[2] if m[2] and m[2] not in ("then", "catch", "finally") else "*")
    return ({k: sorted(v) for k, v in external.items()}, reexports, list(dict.fromkeys(names)))


TS_IMPORT_FALLBACK_RE = re.compile(
    r"""(?:import|export)\s+(?:type\s+)?(?:[\s\S]{0,160}?\s+from\s+)?['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\)"""
)
TS_EXPORT_FALLBACK_RE = re.compile(
    r"""(?m)^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let|var|type|interface|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)"""
)
GO_IMPORT_SPEC = r'(?:([A-Za-z_]\w*|\.)\s+)?"([^"\n]+)"'
GO_IMPORT_SINGLE_RE = re.compile(r'(?m)^[ \t]*import\s+' + GO_IMPORT_SPEC)
GO_IMPORT_BLOCK_RE = re.compile(r'(?m)^[ \t]*import\s*\(([\s\S]*?)\)')
GO_IMPORT_SPEC_RE = re.compile(GO_IMPORT_SPEC)
GO_EXPORT_RE = re.compile(r'(?m)^(?:func\s+(?:\([^)]*\)\s*)?|(?:type|var|const)\s+)([A-Z][A-Za-z0-9_]*)')
RUST_USE_CRATE_RE = re.compile(r'(?m)^\s*(?:pub\s+)?use\s+crate::([A-Za-z0-9_:]+)')
RUST_MOD_RE = re.compile(r'(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z0-9_]+)\s*;')
RUST_PUB_RE = re.compile(r'(?m)^\s*pub(?:\([^)]*\))?\s+(?:async\s+)?(?:fn|struct|enum|trait|type)\s+([A-Za-z0-9_]+)')


_OPENAPI_PREFIX = re.compile(r"/(?:v1|\.well-known|healthz|readyz|metrics|doctor)(?=[/?#\s$\"'`]|$)")


def _client_call_key(row: dict):
    return row["file"], row["line"], row["path"], row["method"] or ""


def _fallback_client_calls(rel: str, text: str):
    """Resolve literal calls and two-argument path factories when Node is unavailable."""
    if not _OPENAPI_PREFIX.search(text):
        return
    factories = {}
    for fn in re.finditer(
        r"\b(?:function\s+|(?:const|let)\s+)([\w$]+)\s*(?:=\s*)?"
        r"\([^,()]*,\s*(sub|path|suffix)(?:\s*:\s*[\w.]+)?\s*\)\s*"
        r"(?::\s*string\s*)?(?:=>\s*)?(?:\{\s*return\s+)?"
        r"`([^`\n]*\})\$\{\2\}`", text,
    ):
        if _OPENAPI_PREFIX.search(fn[3]):
            factories[fn[1]] = fn[3]
    if factories:
        def expand(match):
            prefix = factories.get(match[1])
            return "`" + prefix + match[3] + "`" if prefix else match[0]

        # Replacing only one-line calls preserves source line numbers.
        text = re.sub(r"""\b([\w$]+)\([^\n,()]*,[ \t]*(['"`])(/[^'"`\n]*)\2[ \t]*\)""", expand, text)
    literal = r"""(?P<quote>['"`])(?P<path>[^'"`\n]*)(?P=quote)"""
    for match in re.finditer(r"(?:\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)|\b(fetch))\s*\(\s*" + literal, text):
        path = re.sub(r"(?<!/)\$\{(?:qs|query|queryString|search|suffix|params)\}$", "", match["path"])
        path = re.split(r"[?#]", path)[0].rstrip("/")
        path = re.sub(r"\$?\{[^{}]*\}", "*", path).removeprefix("*")
        if not _OPENAPI_PREFIX.match(path) or re.search(r"\s", path):
            continue
        method = match[1]
        if match[2]:
            rest = text[match.end():match.end() + 2048]
            method = "GET" if re.match(r"\s*\)", rest) else None
            options = re.match(r"\s*,\s*\{([^}]*)\}", rest)
            if options:
                verb = re.search(r"""\bmethod['"]?\s*:\s*['"]([a-zA-Z]+)['"]""", options[1])
                method = verb[1].upper() if verb else None
        yield {"path": path, "method": method, "file": rel, "line": text.count("\n", 0, match.start()) + 1}


def _tarjan_cycles(nodes: list[str], adj: list[list[int]]) -> list[list[str]]:
    index_counter = 0
    indices = [-1] * len(nodes)
    lowlink = [0] * len(nodes)
    on_stack = bytearray(len(nodes))
    tarjan_stack: list[int] = []
    cycles: list[list[str]] = []
    for start in range(len(nodes)):
        if indices[start] >= 0 or not adj[start]:
            continue
        call_stack: list[tuple[int, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        tarjan_stack.append(start)
        on_stack[start] = 1
        while call_stack:
            v, idx_i = call_stack[-1]
            nbrs = adj[v]
            if idx_i < len(nbrs):
                call_stack[-1] = (v, idx_i + 1)
                w = nbrs[idx_i]
                if not adj[w]:
                    continue  # A sink cannot participate in a cycle.
                if indices[w] < 0:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack[w] = 1
                    call_stack.append((w, 0))
                elif on_stack[w]:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]
            else:
                call_stack.pop()
                if call_stack:
                    parent_v = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent_v]:
                        lowlink[parent_v] = lowlink[v]
                if lowlink[v] == indices[v]:
                    if tarjan_stack[-1] == v:
                        tarjan_stack.pop()
                        on_stack[v] = 0
                        continue
                    comp: list[str] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack[w] = 0
                        comp.append(nodes[w])
                        if w == v:
                            break
                    if len(comp) >= 2:
                        cycles.append(sorted(comp))
    cycles.sort(key=lambda c: (len(c), c[0]))
    return cycles


def _compute_hubs_and_cycles(
    languages: dict[str, str], imports: dict, type_imports: dict, exports: dict,
    deprioritized=(),
) -> dict:
    """Rank in lexicographic order, retaining the original IEEE-754 accumulation order."""
    names = sorted(f for f in languages if not _is_test_file(f) and not f.startswith(tuple(deprioritized)))
    n = len(names)
    ids = {name: i for i, name in enumerate(names)}
    schemas = {f for f in names if _is_generated_type_file(f)}
    outgoing: list[list[int]] = []
    incoming = [0] * n
    runtime: list[list[int]] = []
    for name in names:
        targets = imports.get(name)
        out = sorted(ids[t] for t in targets if t != name and t in ids) if targets else []
        outgoing.append(out)
        for target in out:
            incoming[target] += 1
        types = type_imports.get(name)
        runtime.append([t for t in out if names[t] not in types] if types else out)

    hubs = []
    if n:
        d = 0.85
        rank = [1.0 / n] * n
        sinks = [i for i, targets in enumerate(outgoing) if not targets]
        links = [(i, targets, len(targets)) for i, targets in enumerate(outgoing) if targets]
        for _ in range(25):
            sink_mass = sum(map(rank.__getitem__, sinks))
            nxt = [(1.0 - d) / n + d * sink_mass / n] * n
            for i, targets, degree in links:
                if degree == 1:
                    nxt[targets[0]] += d * rank[i]
                else:
                    share = d * rank[i] / degree
                    for target in targets:
                        nxt[target] += share
            rank = nxt
        ranked = sorted(
            (i for i, name in enumerate(names) if name not in schemas),
            key=lambda i: (-round(rank[i], 8), -incoming[i], i),
        )
        for i in ranked[:30]:
            name = names[i]
            if not incoming[i] and not outgoing[i] and not exports.get(name):
                continue
            hubs.append({
                "file": name, "pagerank": round(rank[i], 6), "in_degree": incoming[i],
                "out_degree": len(outgoing[i]), "exports": exports.get(name, [])[:8],
            })

    cycles = _tarjan_cycles(names, runtime)
    type_cycles = []
    if runtime != outgoing:
        seen = {tuple(c) for c in cycles}
        type_cycles = [c for c in _tarjan_cycles(names, outgoing) if tuple(c) not in seen]
    return {
        "hubs": hubs, "schema_type_files": sorted(schemas),
        "cycles": cycles[:20], "cycle_count": len(cycles),
        "type_cycles": type_cycles[:20], "type_cycle_count": len(type_cycles),
    }


def _find_go_brace_end(text: str, open_idx: int) -> int:
    """Find the matching `}` for the `{` at `open_idx` in Go source, skipping strings, runes, and comments."""
    depth = 0
    in_str: str | None = None
    i_c = open_idx
    n_c = len(text)
    while i_c < n_c:
        ch = text[i_c]
        if in_str:
            if in_str == "`":
                if ch == "`":
                    in_str = None
            else:
                if ch == "\\":
                    i_c += 2
                    continue
                if ch == in_str:
                    in_str = None
        else:
            if ch in ('"', "`", "'"):
                in_str = ch
            elif ch == "/" and i_c + 1 < n_c and text[i_c + 1] == "/":
                nl = text.find("\n", i_c)
                i_c = n_c if nl == -1 else nl
            elif ch == "/" and i_c + 1 < n_c and text[i_c + 1] == "*":
                end_c = text.find("*/", i_c + 2)
                i_c = n_c if end_c == -1 else end_c + 1
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return i_c
        i_c += 1
    return n_c - 1


def _strip_go_comments_and_strings(text: str) -> str:
    """Replace Go comments and string/rune literals with spaces (preserving newlines) for code-only selector matching."""
    out: list[str] = []
    i_c = 0
    n_c = len(text)
    while i_c < n_c:
        ch = text[i_c]
        if ch == "`":
            out.append(" ")
            i_c += 1
            while i_c < n_c and text[i_c] != "`":
                out.append("\n" if text[i_c] == "\n" else " ")
                i_c += 1
            out.append(" ")
            i_c = min(n_c, i_c + 1)
            continue
        if ch in ('"', "'"):
            q = ch
            out.append(" ")
            i_c += 1
            while i_c < n_c:
                c2 = text[i_c]
                if c2 == "\\" and i_c + 1 < n_c:
                    out.append("  ")
                    i_c += 2
                    continue
                out.append("\n" if c2 == "\n" else " ")
                i_c += 1
                if c2 == q:
                    break
            continue
        if ch == "/" and i_c + 1 < n_c and text[i_c + 1] == "/":
            while i_c < n_c and text[i_c] != "\n":
                out.append(" ")
                i_c += 1
            continue
        if ch == "/" and i_c + 1 < n_c and text[i_c + 1] == "*":
            out.append("  ")
            i_c += 2
            while i_c + 1 < n_c and not (text[i_c] == "*" and text[i_c + 1] == "/"):
                out.append("\n" if text[i_c] == "\n" else " ")
                i_c += 1
            out.append("  ")
            i_c = min(n_c, i_c + 2)
            continue
        out.append(ch)
        i_c += 1
    return "".join(out)


def _extract_go_handler_body(h_src: str, hname: str) -> str:
    """Extract the exact brace-delimited Go function body for `hname`, stopping at its closing `}`."""
    hm = re.search(rf"(?m)^func\s+(?:\([^)]*\)\s*)?{re.escape(hname)}\s*\(", h_src)
    if not hm:
        return ""
    # Find opening `{` of the function body starting after the parameter list `(...)`
    n_c = len(h_src)
    pos = hm.end() - 1
    p_depth = 0
    in_str: str | None = None
    after_params = False
    open_brace = -1
    while pos < n_c:
        ch = h_src[pos]
        if in_str:
            if in_str == "`":
                if ch == "`":
                    in_str = None
            else:
                if ch == "\\":
                    pos += 2
                    continue
                if ch == in_str:
                    in_str = None
        else:
            if ch in ('"', "`", "'"):
                in_str = ch
            elif ch == "/" and pos + 1 < n_c and h_src[pos + 1] == "/":
                nl = h_src.find("\n", pos)
                pos = n_c if nl == -1 else nl
            elif ch == "/" and pos + 1 < n_c and h_src[pos + 1] == "*":
                ec = h_src.find("*/", pos + 2)
                pos = n_c if ec == -1 else ec + 1
            elif ch == "(":
                p_depth += 1
            elif ch == ")":
                p_depth = max(0, p_depth - 1)
                if p_depth == 0:
                    after_params = True
            elif ch == "{" and after_params and p_depth == 0:
                # Skip inline `interface{}` / `struct{}` in return type declarations
                before = h_src[max(0, pos - 16) : pos].rstrip()
                if before.endswith("interface") or before.endswith("struct"):
                    pos = _find_go_brace_end(h_src, pos) + 1
                    continue
                open_brace = pos
                break
        pos += 1
    if open_brace == -1:
        return ""
    close_brace = _find_go_brace_end(h_src, open_brace)
    return h_src[hm.start() : close_brace + 1]


def _extract_go_pkg_string_consts(h_src: str) -> dict[str, str]:
    """Extract package-level (brace-depth 0) Go `const`/`var` string declarations (`name -> literal`)."""
    consts: dict[str, str] = {}
    n_c = len(h_src)
    depth = 0
    in_str: str | None = None
    top_chunks: list[str] = []
    cur_start = 0
    i_c = 0
    while i_c < n_c:
        ch = h_src[i_c]
        if in_str:
            if in_str == "`":
                if ch == "`":
                    in_str = None
            else:
                if ch == "\\":
                    i_c += 2
                    continue
                if ch == in_str:
                    in_str = None
        else:
            if ch in ('"', "`", "'"):
                in_str = ch
            elif ch == "/" and i_c + 1 < n_c and h_src[i_c + 1] == "/":
                nl = h_src.find("\n", i_c)
                i_c = n_c if nl == -1 else nl
            elif ch == "/" and i_c + 1 < n_c and h_src[i_c + 1] == "*":
                ec = h_src.find("*/", i_c + 2)
                i_c = n_c if ec == -1 else ec + 1
            elif ch == "{":
                if depth == 0:
                    top_chunks.append(h_src[cur_start:i_c])
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
                if depth == 0:
                    cur_start = i_c + 1
        i_c += 1
    if depth == 0 and cur_start < n_c:
        top_chunks.append(h_src[cur_start:])
    top_src = "\n".join(top_chunks)
    # Match standalone `const/var name [string] = "..."` and grouped `const/var ( name = "..." )`
    assign_re = re.compile(
        r"(?m)^\s*(?:(?:const|var)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:string\s*)?=\s*(`[^`]*`|\"(?:\\.|[^\"\\])*\")"
    )
    for m in assign_re.finditer(top_src):
        consts[m.group(1)] = m.group(2)
    return consts


def _ts_projection_signature(text: str, spans: list) -> str:
    """Hash all source bytes outside AST-certified token spans.

    Gaps are relative to the previous token's end. A length-changing replacement
    preserves the gaps, while a different token class or any edit to an identifier,
    comment, quoted string, delimiter or surrounding code invalidates the signature.
    """
    prev = 0
    gaps = []
    digest = hashlib.sha256()
    for start, end, kind in spans:
        if start < prev:
            return ""
        digest.update(text[prev:start].encode("ascii"))
        gaps.append(str(start - prev) + kind)
        prev = end
    digest.update(text[prev:].encode("ascii"))
    return digest.hexdigest() + "," + ",".join(gaps)


_TS_PROJECTION_TOKENS = {
    "n": re.compile(r"(?:0|[1-9][0-9]{0,14})(?![0-9])"),
    "b": re.compile(r"true|false"),
    "a": re.compile(r"[+-]"),
    "m": re.compile(r"[*/%]"),
}


def _same_ts_projection(text: str, signature: str) -> bool:
    if not signature or not text.isascii():
        return False
    spans = []
    pos = 0
    for slot in signature.split(",")[1:]:
        pos += int(slot[:-1])
        pattern = _TS_PROJECTION_TOKENS.get(slot[-1])
        if pattern is None:
            return False
        match = pattern.match(text, pos)
        if not match:
            return False
        spans.append((pos, match.end(), slot[-1]))
        pos = match.end()
    return _ts_projection_signature(text, spans) == signature


# Normalize complete expressions, never literal prefixes of a dynamic subroute.
_API_LITERAL = re.compile(r'/(?:v[1-9]|api|webhooks|healthz|readyz|authz|doctor|metrics|\.well-known)(?:/[^\s"\x60?#]*)?')
_GO_STRING = r'"(?:[^"\\]|\\.)*"|\x60[^\x60]*\x60'
_GO_TOKEN = re.compile(rf"(?P<value>{_GO_STRING}|'(?:[^'\\]|\\.)*')|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)")
_GO_PART = re.compile(rf'\s*\+\s*(?:({_GO_STRING})|[A-Za-z_]\w*(?:\.\w+|\[[^\]\n]*\]|\((?:[^()\n]|\([^()\n]*\))*\))*)')
_GO_QUOTED = re.compile(_GO_STRING)
_RUST_TOKEN = re.compile(r'r(?P<hash>#{0,32})"(?P<raw>.*?)"(?P=hash)|"(?P<string>(?:[^"\\]|\\.)*)"|//[^\n]*|/\*.*?(?:\*/|\Z)', re.S)


def _api_path_ref(value: str) -> str | None:
    value = re.sub(r"%(?:\[\d+\])?[+0-9.]*[sdvxq]|\{[^}/]*\}", "*", value)
    value = re.sub(r"^(?:\*|https?://[^/]+)", "", value).split("?", 1)[0].split("#", 1)[0].rstrip("/")
    if _API_LITERAL.fullmatch(value) and not _match_cleanroom(value):
        return value
    return None


def _go_without_comments(text: str) -> str:
    return _GO_TOKEN.sub(lambda m: m[0] if m["value"] else re.sub(r"[^\n]", " ", m[0]), text)


def _go_api_refs(clean: str) -> set[str]:
    refs = set()
    pos = 0
    while token := _GO_QUOTED.search(clean, pos):
        pieces = [token[0][1:-1]]
        pos = token.end()
        while part := _GO_PART.match(clean, pos):
            pieces.append(part[1][1:-1] if part[1] else "*")
            pos = part.end()
        if path := _api_path_ref("".join(pieces)):
            refs.add(path)
    return refs


def _python_api_literal(node, consumed: set) -> str | None:
    """Use the existing breadth-first ast.walk to suppress f-string and Add fragments."""
    import ast
    if node in consumed:
        return None
    if isinstance(node, ast.Constant):
        return _api_path_ref(node.value) if isinstance(node.value, str) else None
    if not (isinstance(node, ast.JoinedStr) or isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)):
        return None
    todo, pieces = [node], []
    while todo:
        item = todo.pop()
        consumed.add(item)
        if isinstance(item, ast.JoinedStr):
            todo.extend(reversed(item.values))
        elif isinstance(item, ast.BinOp) and isinstance(item.op, ast.Add):
            todo.extend((item.right, item.left))
        elif isinstance(item, ast.Constant) and isinstance(item.value, str):
            pieces.append(item.value)
        else:
            pieces.append("*")
    return _api_path_ref("".join(pieces))


def _rust_test_refs(rel: str, text: str) -> set[str]:
    if not _is_test_file(rel) and "cfg" not in text:
        return set()
    # Preserve offsets for inline test modules, while ignoring comments and
    # attributes inside raw strings. An ordinary production literal is not a test.
    strings = []
    def mask(match):
        value = match["raw"] if match["raw"] is not None else match["string"]
        if value is not None:
            strings.append((match.start(), value))
        return " " * len(match[0])

    masked = _RUST_TOKEN.sub(mask, text)
    if _is_test_file(rel):
        ranges = [(0, len(text))]
    else:
        ranges = [(m.end()-1, _find_go_brace_end(masked, m.end()-1))
                  for m in re.finditer(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\][^;{}]*\{", masked)]
    return {path for pos, value in strings if any(a <= pos < b for a, b in ranges)
            if (path := _api_path_ref(value))}



def _python_http_routes(tree) -> list[tuple[str, str, str, int]]:
    """Resolve handler-local dispatch and one self helper in the existing parse."""
    import ast
    rows = []
    funcs = (ast.FunctionDef, ast.AsyncFunctionDef)
    methods = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

    def attr(n, base, name):
        return (isinstance(n, ast.Attribute) and n.attr == name
                and isinstance(n.value, ast.Name) and n.value.id == base)

    def path_of(test):
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq):
            a, b = test.left, test.comparators[0]
            if attr(b, "self", "path"):
                a, b = b, a
            if attr(a, "self", "path") and isinstance(b, ast.Constant):
                return b.value
        if (isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute)
                and test.func.attr == "startswith" and attr(test.func.value, "self", "path")
                and test.args and isinstance(test.args[0], ast.Constant)):
            return test.args[0].value

    def _is_direct_digest_expr(expr, negative: bool = False) -> bool:
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
            return _is_direct_digest_expr(expr.operand, not negative)
        if isinstance(expr, ast.BoolOp):
            combine = all if isinstance(expr.op, ast.Or) != negative else any
            return combine(_is_direct_digest_expr(v, negative) for v in expr.values)
        return not negative and isinstance(expr, ast.Call) and (
            attr(expr.func, "hmac", "compare_digest") or attr(expr.func, "secrets", "compare_digest")
        )

    def _is_falsy_return(val) -> bool:
        return val is None or (isinstance(val, ast.Constant) and val.value in (False, None, 0, ""))

    def _is_positive_auth_helper(fn: ast.FunctionDef) -> bool:
        for dec in fn.decorator_list:
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                if isinstance(dec.func.value, ast.Name) and dec.func.value.id in ("app", "router"):
                    return False
        saw_positive_return = False

        def check_body(stmts, guaranteed_auth: bool) -> bool:
            nonlocal saw_positive_return
            auth = guaranteed_auth
            for st in stmts:
                if isinstance(st, (*funcs, ast.ClassDef)):
                    continue
                if isinstance(st, ast.Return):
                    if _is_falsy_return(st.value):
                        return True
                    if auth or _is_direct_digest_expr(st.value, negative=False):
                        saw_positive_return = True
                        return True
                    return False
                if isinstance(st, ast.Raise):
                    return True
                if isinstance(st, ast.If):
                    pos = _is_direct_digest_expr(st.test, negative=False)
                    neg = _is_direct_digest_expr(st.test, negative=True)
                    if not check_body(st.body, auth or pos):
                        return False
                    if st.orelse and not check_body(st.orelse, auth or neg):
                        return False
                    if neg and st.body and isinstance(st.body[-1], (ast.Return, ast.Raise)):
                        auth = True
                    continue
                if isinstance(st, (ast.With, ast.AsyncWith)):
                    if not check_body(st.body, auth):
                        return False
                    continue
                if isinstance(st, ast.Try):
                    if not check_body(st.body, auth):
                        return False
                    for handler in st.handlers:
                        if not check_body(handler.body, False):
                            return False
                    if st.orelse and not check_body(st.orelse, auth):
                        return False
                    if st.finalbody and not check_body(st.finalbody, False):
                        return False
                    continue
                if isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
                    if not check_body(st.body, auth):
                        return False
                    if st.orelse and not check_body(st.orelse, auth):
                        return False
                    continue
                if hasattr(ast, "Match") and isinstance(st, ast.Match):
                    for case in st.cases:
                        if not check_body(case.body, auth):
                            return False
                    continue
                if hasattr(ast, "TryStar") and isinstance(st, ast.TryStar):
                    if not check_body(st.body, auth):
                        return False
                    for handler in st.handlers:
                        if not check_body(handler.body, False):
                            return False
                    if st.orelse and not check_body(st.orelse, auth):
                        return False
                    if st.finalbody and not check_body(st.finalbody, False):
                        return False
                    continue
                # Fail closed on any future/unhandled compound statement containing a non-nested Return
                stack = list(ast.iter_child_nodes(st))
                while stack:
                    sub = stack.pop()
                    if isinstance(sub, (*funcs, ast.ClassDef, ast.Lambda)):
                        continue
                    if isinstance(sub, ast.Return):
                        return False
                    stack.extend(ast.iter_child_nodes(sub))
            return True

        return check_body(fn.body, False) and saw_positive_return

    auth_helpers: set[str] = set()
    for st in tree.body:
        if isinstance(st, ast.FunctionDef):
            if _is_positive_auth_helper(st):
                auth_helpers.add(st.name)
            else:
                auth_helpers.discard(st.name)
        elif isinstance(st, (ast.AsyncFunctionDef, ast.ClassDef)):
            auth_helpers.discard(st.name)
        elif isinstance(st, (ast.Import, ast.ImportFrom)):
            for alias in st.names:
                bound = alias.asname or alias.name.split(".", 1)[0]
                auth_helpers.discard(bound)
        elif isinstance(st, ast.Assign):
            for tgt in st.targets:
                for sub in ast.walk(tgt):
                    if isinstance(sub, ast.Name):
                        auth_helpers.discard(sub.id)
        elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
            auth_helpers.discard(st.target.id)
        elif isinstance(st, ast.Delete):
            for tgt in st.targets:
                if isinstance(tgt, ast.Name):
                    auth_helpers.discard(tgt.id)

    def guarded(n, negative=False):
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            return guarded(n.operand, not negative)
        if isinstance(n, ast.BoolOp):
            combine = all if isinstance(n.op, ast.Or) != negative else any
            return combine(guarded(v, negative) for v in n.values)
        return not negative and isinstance(n, ast.Call) and (
            attr(n.func, "self", "_authorized")
            or attr(n.func, "hmac", "compare_digest")
            or attr(n.func, "secrets", "compare_digest")
            or (isinstance(n.func, ast.Name) and n.func.id in auth_helpers)
        )

    def denies_access(st):
        return (isinstance(st, ast.If) and guarded(st.test, negative=True)
                and isinstance(st.body[-1], (ast.Return, ast.Raise)))

    def branch_guard(body):
        for st in body:
            if denies_access(st):
                return True
            if isinstance(st, (ast.Return, ast.Raise)):
                break
        return False

    def add(path, method, protected, node):
        if isinstance(path, str) and path.startswith("/") and method in methods:
            rows.append((path.rstrip("/") or "/", method, "cron-or-token" if protected else "", node.lineno))

    def dispatch(body, method, helpers, protected=False):
        for st in body:
            if isinstance(st, (*funcs, ast.ClassDef)):
                continue
            if isinstance(st, ast.If):
                path = path_of(st.test)
                gated = guarded(st.test)
                if path:
                    add(path, method, protected or gated or branch_guard(st.body), st)
                else:
                    dispatch(st.body, method, helpers, protected or gated)
                dispatch(st.orelse, method, helpers, protected or guarded(st.test, negative=True))
                if denies_access(st):
                    protected = True
                continue
            if isinstance(st, (ast.Try, ast.With, ast.AsyncWith)):
                dispatch(st.body, method, helpers, protected)
                continue
            if helpers:
                for call in ast.walk(st):
                    if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                            and call.func.attr in helpers and attr(call.func, "self", call.func.attr)):
                        dispatch(helpers[call.func.attr].body, method, {}, protected)

    for node in tree.body:
        if isinstance(node, funcs):
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                    continue
                fn = decorator.func
                if not isinstance(fn.value, ast.Name) or fn.value.id not in ("app", "router"):
                    continue
                if decorator.args and isinstance(decorator.args[0], ast.Constant):
                    add(decorator.args[0].value, fn.attr.upper(), branch_guard(node.body), node)
        if isinstance(node, ast.ClassDef) and any(
            getattr(b, "id", getattr(b, "attr", "")) == "BaseHTTPRequestHandler" for b in node.bases
        ):
            helpers = {f.name: f for f in node.body if isinstance(f, funcs) and f.name.startswith("_")}
            for f in node.body:
                if isinstance(f, funcs) and f.name.startswith("do_") and f.name[3:] in methods:
                    dispatch(f.body, f.name[3:], helpers)
    return rows


def _surface_routes(rel, source, rows, tools=()):
    """Combine methods for a dispatch path without sharing branch-local auth."""
    by_path = collections.defaultdict(dict)
    for path, method, gate, line in rows:
        auth = gate or ("public-explicit" if method in ("GET", "HEAD") and
                        re.match(r"^/(?:api/)?health(?:z|check)?(?:/|$)", path) else "public-or-unclassified")
        existing = by_path[path].get(method)
        if existing and existing["auth_class"] == "public-or-unclassified":
            continue
        by_path[path][method] = {"auth_class": auth, "line": line}
    for tool in tools:
        by_path[f"mcp:{tool}"]["TOOL"] = {"auth_class": "local-ipc"}
    for path, info in sorted(by_path.items()):
        ipc = "TOOL" in info
        classes = {m["auth_class"] for m in info.values()}
        unguarded = sorted(m for m in info if info[m]["auth_class"] == "public-or-unclassified")
        yield {
            "kind": "mcp-tool" if ipc else "http-route", "source": "mcp" if ipc else source,
            "route": path, "methods": sorted(info), "file": rel, "handler_files": [rel],
            "method_auth": info, "auth_class": next(c for c in (
                "local-ipc", "session-rbac", "cron-or-token", "public-explicit", "public-or-unclassified"
            ) if c in classes),
            "has_unguarded_method": 0 < len(unguarded) < len(info),
            "unguarded_methods": unguarded if len(info) >= 2 else [],
            "auth_guards": [], "uses_service_role": False, "rpcs": [], "tables": [],
        }


def _swift_route_literals(clean: str) -> set[str]:
    paths = set()
    for pattern in (
        r'"(?:[^"\\]|\\.)*?(/(?:api|v[1-9])/[A-Za-z0-9_.\-\[\]{}:\\()/*]+)(?:[?#][^"]*)?"',
        r'\bappendingPathComponent\s*\(\s*"((?:api|v[1-9])/[^"]+)"',
        r'\bmakeVoiceRequest\s*\([^,]+,\s*"(/[a-z][a-z0-9_/-]*)"',
    ):
        for match in re.finditer(pattern, clean):
            path = re.sub(r"\\\([^)]+\)", "*", match[1])
            path = re.sub(r"\{[^}/]+\}", "*", path).split("?")[0].split("#")[0].strip("/")
            if path and path != "api" and not re.fullmatch(r"v[1-9]", path):
                paths.add("/" + path)
    return paths



def _astro_script_source(text: str) -> str:
    """Expose frontmatter and executable scripts only, without treating HTML as JSX."""
    parts = []
    fm = re.match(r"\A\ufeff?---[ \t]*\r?\n(.*?)^---[ \t]*\r?$", text, re.S | re.M)
    if fm:
        parts.append(fm[1])
        text = text[fm.end():]
    for m in re.finditer(r"<script\b([^>]*)>(.*?)</script\s*>", text, re.S | re.I):
        if not re.search(r"""type\s*=\s*['"](?:application/(?:ld\+)?json|text/plain)['"]""", m[1], re.I):
            parts.append(m[2])
    return "\n;\n".join(parts)


def _visible_ts_symbols(value):
    """Apply the discovery exclusion to passive symbol lists and dependency maps.

    A permitted file can import a symbol from a pruned directory. Don't persist
    the excluded name in pending imports, exported symbols or overlay facts.
    Request URLs, client bindings and hydrated inputs are checked separately.
    """
    if isinstance(value, dict):
        return {key: _visible_ts_symbols(v) for key, v in value.items() if not _match_cleanroom(key)}
    if isinstance(value, list):
        visible = []
        for item in value:
            # Drop a whole source/alias pair if either name was excluded.
            names = item if isinstance(item, list) else [item]
            if not any(_match_cleanroom(name) for name in names):
                visible.append(item)
        return visible
    return value


def _extract_code_graph(
    root_res: Path, files: list[str] | set[str], materialized_files: list[str] | set[str], *,
    only: set[str] | None = None, previous: dict | None = None, prior_nodes: dict | None = None,
) -> dict:
    """Extract polyglot module import graph, top exported symbols, and test->source/route refs."""
    files_set = files if isinstance(files, set) else set(files)
    mat_set = materialized_files if isinstance(materialized_files, set) else set(materialized_files)
    previous = previous or {}
    _check_cleanroom_strings(FLEET_SERVICE_REGISTRY, "fleet service registry")
    external_calls = []
    remote_tables = {}
    env_vars: dict[str, set[str]] = collections.defaultdict(set)

    def record_env(rel, names):
        found = False
        for name in names:
            if _ENV_KEY.fullmatch(name) and not _match_cleanroom(name):
                env_vars[name].add(rel)
                found = True
        return found

    def requests_for(rel, requests):
        found = [call for url, method in requests if (call := _http_call(rel, url, method))]
        external_calls.extend(found)
        return found

    go_symbols: dict[str, list[str]] = {}
    go_test_handlers: dict[str, list[str]] = {}
    use_server: set[str] = set()
    ts_projection: dict[str, str] = {}
    pending: dict[str, set[str]] = collections.defaultdict(set)
    edges: dict[str, set[str]] = collections.defaultdict(set)
    runtime_edges: dict[str, set[str]] = collections.defaultdict(set)
    type_edges: dict[str, set[str]] = collections.defaultdict(set)
    ext_pkg_imports: dict[str, list[str]] = {}
    ext_pkg_symbols: dict[str, dict] = {}
    package_name, entries = _package_entrypoints(root_res, mat_set)
    entry_files = set(entries.values())
    public_reexports = {}
    openapi = any(_openapi_file(f) for f in mat_set)
    client_calls = []
    exports_map: dict[str, list[str]] = {}
    lang_map: dict[str, str] = {}
    test_api_refs: dict[str, set[str]] = collections.defaultdict(set)
    client_api_refs: dict[str, set[str]] = collections.defaultdict(set)
    swift_info = {}
    surface_routes = []
    ddl_tables = {}
    duckdb_sources = set()
    ts_sym_info: dict[str, dict] = {}
    truncated_files = 0

    # Declaration files contribute package contracts only, never runtime edges.
    ts_files: list[str] = []
    go_files: list[str] = []
    py_files: list[str] = []
    rs_files: list[str] = []
    swift_files: list[str] = []
    for rel in sorted(mat_set if only is None else only):
        if _match_cleanroom(rel):
            continue
        if rel.startswith(("vendor/", "public/", ".next/", "dist/", "build/")):
            continue
        if rel.endswith((*ROUTE_CODE_EXTS, ".astro")):
            ts_files.append(rel)
            lang_map[rel] = "ts" if rel.endswith((".ts", ".tsx", ".mts", ".cts", ".astro")) else "js"
        elif rel.endswith(".go"):
            go_files.append(rel)
            lang_map[rel] = "go"
        elif rel.endswith(".py"):
            py_files.append(rel)
            lang_map[rel] = "python"
        elif rel.endswith(".rs"):
            rs_files.append(rel)
            lang_map[rel] = "rust"
        elif rel.endswith(".swift"):
            swift_files.append(rel)
            lang_map[rel] = "swift"
        elif rel.endswith(".ps1"):
            text, _ = _safe_read_text_rel(root_res, rel, max_bytes=_EXTERNAL_MAX_BYTES)
            if text and record_env(rel, _source_env_names("powershell", text)):
                lang_map[rel] = "powershell"
            if text and _external_source(rel, text):
                clean = re.sub(r"(?ms)<#.*?#>|^[ \t]*#[^\n]*", "", text)
                if ("/" + rel).endswith("/scripts/ai-capacity-web-connector.ps1"):
                    refs = re.findall(r"""['"](/api/connector/[\w/-]+)['"]""", clean)
                    _check_cleanroom_strings(refs, "connector route")
                    client_api_refs[rel].update(refs)
                calls = requests_for(rel, _simple_requests(clean, powershell=True))
                if calls or client_api_refs.get(rel):
                    lang_map[rel] = "powershell"

    # Prioritize production files ahead of tests/fixtures if any ceiling is ever reached
    ts_files.sort(key=lambda p: (1 if _is_test_file(p) else 0, p))
    go_files.sort(key=lambda p: (1 if _is_test_file(p) else 0, p))
    py_files.sort(key=lambda p: (1 if _is_test_file(p) else 0, p))
    rs_files.sort(key=lambda p: (1 if _is_test_file(p) else 0, p))
    swift_files.sort(key=lambda p: (1 if _is_test_file(p) else 0, p))

    truncated_files = (
        max(0, len(go_files) - GO_MAX_FILES)
        + max(0, len(py_files) - PY_MAX_FILES)
        + max(0, len(rs_files) - RS_MAX_FILES)
        + max(0, len(swift_files) - SWIFT_MAX_FILES)
    )
    skipped_large_paths: set[str] = set()
    discovery_errors: list[str] = []
    ts_parser = "none"

    # 1. TypeScript / JavaScript extraction (chunked Node + typescript@5.9.3 AST when available)
    ts_ctx: dict = {"ordered_dirs": [], "by_dir": {"": []}, "workspace_pkgs": {}}
    if ts_files:
        ts_ctx = _load_monorepo_ts_context(root_res, mat_set, files_set)
        if ts_ctx.get("truncated_tsconfigs", 0) > 0:
            n_tc = ts_ctx["truncated_tsconfigs"]
            truncated_files += n_tc
            discovery_errors.append(f"tsconfig discovery truncated {n_tc} file(s) (cap={TSCONFIG_MAX_FILES})")
        if ts_ctx.get("skipped_large_tsconfigs"):
            skipped_large_paths.update(ts_ctx["skipped_large_tsconfigs"])
            discovery_errors.extend(ts_ctx.get("tsconfig_errors", []))
        if ts_ctx.get("truncated_workspace_pkgs", 0) > 0:
            n_wp = ts_ctx["truncated_workspace_pkgs"]
            truncated_files += n_wp
            discovery_errors.append(f"workspace package.json discovery truncated {n_wp} file(s) (cap={WORKSPACE_PKG_MAX_FILES})")
        if ts_ctx.get("skipped_large_pkgs"):
            skipped_large_paths.update(ts_ctx["skipped_large_pkgs"])
            discovery_errors.append(f"workspace package.json exceeded size cap: {', '.join(ts_ctx['skipped_large_pkgs'][:5])}")
        ts_payload_files: list[dict] = []
        ts_sources: dict[str, str] = {}
        ts_count = 0
        for rel in ts_files:
            declaration = rel.endswith(TS_DECLARATION_EXTS)
            if ts_count >= TS_MAX_FILES and not declaration:
                truncated_files += 1
                continue
            txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
            if declaration and (not txt or "@kj/" not in txt):
                lang_map.pop(rel, None)
                continue
            ts_count += 1
            if ts_count > TS_MAX_FILES:
                truncated_files += 1
                continue
            if err == "too-large":
                skipped_large_paths.add(rel)
                continue
            if err or txt is None:
                continue
            # An env key can change independently of the import/export signature.
            if not declaration:
                record_env(rel, _source_env_names("js", _astro_script_source(txt) if rel.endswith(".astro") else txt))
            # Match route-auth-map's leading directive, never a label or a string in a body.
            if "use server" in txt and re.match(
                r"""^\s*(?:['"]use server['"])\s*;?""", _strip_ts_comments_preserve_strings(txt)
            ):
                use_server.add(rel)
            # A token-value-only change can reuse the verified AST projection.
            # Changes to module membership always rerun resolution.
            eligible = _external_source(rel, txt)
            fleet_http = eligible and ("_URL" in txt or "_ORIGIN" in txt or "://" in txt)
            fleet_tables = eligible and ("_SUPABASE_URL" in txt or re.search(r"\.\s*from\s*\(", txt) is not None)
            signature = previous.get("ts_projection", {}).get(rel)
            if (prior_nodes is not None and signature and not openapi and not fleet_http and not fleet_tables
                    and _same_ts_projection(txt, signature)):
                ts_parser = "typescript-ast"
                ts_projection[rel] = signature
                old = prior_nodes[rel]
                if old.get("imports"):
                    edges[rel].update(old["imports"])
                    type_edges[rel].update(old.get("type_imports", ()))
                    runtime_edges[rel].update(edges[rel] - type_edges[rel])
                for key, field in (("exports", exports_map), ("external_pkg_imports", ext_pkg_imports),
                                   ("external_pkg_symbols", ext_pkg_symbols)):
                    if key in old:
                        field[rel] = old[key]
                for key, field in (("test_api_refs", test_api_refs), ("client_api_refs", client_api_refs),
                                   ("pending", pending), ("ts_symbols", ts_sym_info)):
                    if rel in previous.get(key, {}):
                        field[rel] = previous[key][rel]
                continue
            if rel.endswith(".astro"):
                txt = _astro_script_source(txt)
            ts_sources[rel] = txt
            is_t_rel = _is_test_file(rel)
            rel_low = rel.lower()
            is_client_cand = (
                not is_t_rel
                and not _is_nonprod_fixture_file(rel)
                and not (NEXT_API_ROUTE_RE.match(rel) or PAGES_API_ROUTE_RE.match(rel))
                and not rel_low.endswith((".d.ts", ".generated.ts", ".generated.js", ".generated.mjs", ".generated.cjs"))
                and "api-route-manifest" not in rel_low
            )
            ts_payload_files.append({"rel": rel, "src": txt, "is_test": is_t_rel, "is_client_candidate": is_client_cand,
                                     "package_entry": rel in entry_files,
                                     "fleet_http": fleet_http, "fleet_tables": fleet_tables,
                                     "openapi_client": openapi and (is_client_cand or rel.startswith("e2e/"))
                                                       and not _is_generated_type_file(rel)
                                                       and bool(_OPENAPI_PREFIX.search(txt))})

        ts_parsed: dict[str, dict] = {}
        rt = _resolve_ts_runtime_trusted(root_res)
        if rt and ts_payload_files:
            node_bin, ts_js = rt
            batches_ok = 0
            batches_fail = 0
            ts_chunks: list[list[dict]] = []
            cur_chunk: list[dict] = []
            cur_bytes = 0
            for item_p in ts_payload_files:
                item_b = len(item_p["src"])
                if cur_chunk and (len(cur_chunk) >= TS_BATCH_SIZE or cur_bytes + item_b > 16 * 1024 * 1024):
                    ts_chunks.append(cur_chunk)
                    cur_chunk = []
                    cur_bytes = 0
                cur_chunk.append(item_p)
                cur_bytes += item_b
            if cur_chunk:
                ts_chunks.append(cur_chunk)
            fleet_mounts = [(host, FLEET_SERVICE_REGISTRY[svc].get("mount_prefix", ""))
                            for host, svc in _HOST_SERVICE.items()]
            for chunk in ts_chunks:
                try:
                    proc = subprocess.run(
                        [node_bin, "-e", TS_GRAPH_NODE_SCRIPT], cwd="/", env={"PATH": os.defpath},
                        input=json.dumps({"ts_js_path": ts_js, "files": chunk, "fleet_mounts": fleet_mounts}),
                        capture_output=True,
                        text=True,
                        timeout=45,
                    )
                    if proc.returncode == 0:
                        parsed_chunk = json.loads(proc.stdout)
                        if isinstance(parsed_chunk, dict):
                            ts_parsed.update(parsed_chunk)
                            batches_ok += 1
                            continue
                except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
                    pass
                batches_fail += 1
            if batches_ok > 0 and batches_fail == 0:
                ts_parser = "typescript-ast"
            elif batches_ok > 0:
                ts_parser = "partial-regex-fallback"
            else:
                ts_parser = "regex-fallback"
        elif ts_payload_files:
            ts_parser = "regex-fallback"

        # Grammar-safe type-only import/export-from regexes (NEVER cross `=` or `;` statement boundaries!)
        ts_type_imp_fb_re = re.compile(
            r"(?ms)^\s*(?:import|export)\s+type\s+"
            r"(?:\{[^};=]*\}|\*(?:\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*)?|"
            r"[A-Za-z_$][A-Za-z0-9_$]*(?:\s*,\s*(?:\{[^};=]*\}|\*\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*))?)"
            r"\s+from\s+['\"]([^'\"]+)['\"]\s*;?"
        )
        ts_inline_type_imp_fb_re = re.compile(
            r"(?ms)^\s*(?:import|export)\s*\{\s*"
            r"(?:type\s+[A-Za-z_$][A-Za-z0-9_$]*(?:\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*)?\s*(?:,\s*)?)+\s*\}"
            r"\s+from\s+['\"]([^'\"]+)['\"]\s*;?"
        )
        for rel, txt in ts_sources.items():
            if rel in ts_parsed:
                rec = ts_parsed[rel]
                if rec.get("fleet_urls"):
                    requests_for(rel, rec["fleet_urls"])
                if rec.get("fleet_clients") or rec.get("fleet_reads"):
                    remote_tables[rel] = rec
                if _match_cleanroom(txt) or r"\u" in txt or r"\x" in txt:
                    for field in ("imp_syms", "named_reexports", "mod_dep_map", "sql_from_exp",
                                  "sql_rpc_exp", "api_refs_exp", "factory_api_refs", "factory_calls"):
                        if rec.get(field):
                            rec[field] = _visible_ts_symbols(rec[field])
                if rec.get("projection_spans"):
                    sig = _ts_projection_signature(txt, rec["projection_spans"])
                    if sig:
                        ts_projection[rel] = sig
                specs = rec.get("specs", [])
                type_specs = rec.get("type_specs", [])
                epkgs = rec.get("ext_pkgs", [])
                symbols = rec.get("external_pkg_symbols")
                if rec.get("public_reexports"):
                    public_reexports[rel] = rec["public_reexports"]
                client_calls.extend({"file": rel, **call} for call in rec.get("client_route_calls", []))
                exps = rec.get("exports", [])
                api_refs = rec.get("api_refs", [])
                c_api_refs = rec.get("client_api_refs", [])
            else:
                txt_clean = _strip_ts_comments_preserve_strings(txt)
                if _external_source(rel, txt):
                    if "_URL" in txt or "_ORIGIN" in txt or "://" in txt:
                        requests_for(rel, _simple_requests(txt_clean))
                    if "_SUPABASE_URL" in txt or re.search(r"\.\s*from\s*\(", txt):
                        remote_tables[rel] = _fallback_remote_tables(txt_clean)
                type_specs = [m.group(1) for m in ts_type_imp_fb_re.finditer(txt_clean)]
                type_specs.extend(m.group(1) for m in ts_inline_type_imp_fb_re.finditer(txt_clean))
                txt_no_type = ts_inline_type_imp_fb_re.sub("", ts_type_imp_fb_re.sub("", txt_clean))
                specs = [m.group(1) or m.group(2) for m in TS_IMPORT_FALLBACK_RE.finditer(txt_no_type)]
                epkgs = sorted({x for x in (specs + type_specs) if x and (x.startswith("@kj/") or x.startswith("@kjgryboski/"))})
                symbols, reexports, exps = _fallback_contracts(txt_clean, rel in entry_files)
                if reexports:
                    public_reexports[rel] = reexports
                if rel not in entry_files:
                    exps = exps[:512]
                is_t_fb = _is_test_file(rel)
                rel_low_fb = rel.lower()
                is_c_fb = (
                    not is_t_fb
                    and not _is_nonprod_fixture_file(rel)
                    and not (NEXT_API_ROUTE_RE.match(rel) or PAGES_API_ROUTE_RE.match(rel))
                    and not rel_low_fb.endswith((".d.ts", ".generated.ts", ".generated.js", ".generated.mjs", ".generated.cjs"))
                    and "api-route-manifest" not in rel_low_fb
                )
                raw_refs: list[str] = []
                if is_t_fb or is_c_fb:
                    for m in re.finditer(r"['\"`](?:[^'\"`]*?)(/(?:api|v[1-9])/[A-Za-z0-9_.\-\[\]{}:/${}*]+)(?:[?#][^'\"`]*)?['\"`]", txt_clean):
                        norm_r = re.sub(r"\$\{[^}]+\}", "*", m.group(1))
                        norm_r = re.sub(r"\{[^}/]+\}", "*", norm_r)
                        norm_r = re.sub(r":[A-Za-z_][A-Za-z0-9_]*", "*", norm_r).split("?")[0].split("#")[0].rstrip("/")
                        if norm_r and norm_r != "/api" and not re.fullmatch(r"/v[1-9]", norm_r) and norm_r not in raw_refs:
                            raw_refs.append(norm_r)
                api_refs = raw_refs[:32] if is_t_fb else []
                c_api_refs = raw_refs[:64] if is_c_fb else []
                if openapi and is_c_fb and not _is_generated_type_file(rel):
                    client_calls.extend(_fallback_client_calls(rel, txt_clean))
            if symbols:
                ext_pkg_symbols[rel] = symbols
                epkgs = [*epkgs, *symbols]
            if rel.endswith(TS_DECLARATION_EXTS):
                if symbols:
                    ext_pkg_imports[rel] = sorted(symbols)
                continue
            exps = [name for name in exps if not _match_cleanroom(name)]
            if exps:
                exports_map[rel] = exps
            if epkgs:
                ext_pkg_imports[rel] = sorted(set(epkgs))
            for sp in specs:
                if _match_cleanroom(sp):
                    continue
                tgt = _resolve_ts_spec(rel, sp, files_set, ts_ctx)
                if tgt:
                    edges[rel].add(tgt)
                    runtime_edges[rel].add(tgt)
                if not tgt or not sp.startswith("."):
                    pending[rel].add(sp)
            for sp in type_specs:
                if _match_cleanroom(sp):
                    continue
                tgt = _resolve_ts_spec(rel, sp, files_set, ts_ctx)
                if tgt:
                    edges[rel].add(tgt)
                    if tgt not in runtime_edges[rel]:
                        type_edges[rel].add(tgt)
                if not tgt or not sp.startswith("."):
                    pending[rel].add(sp)
            for ar in api_refs:
                test_api_refs[rel].add(ar)
            for cr in c_api_refs:
                client_api_refs[rel].add(cr)
            if rel in ts_parsed and not _is_test_file(rel):
                rec_s = ts_parsed[rel]
                rows = rec_s.get("http_routes", ())
                delegates = collections.defaultdict(set)
                for idx, spec, symbol in rec_s.get("http_delegates", ()):
                    target = _resolve_ts_spec(rel, spec, files_set, ts_ctx)
                    if target:
                        row = rows[idx]
                        delegates[row[0]].add(target)
                        if not row[2]:
                            row[2] = ts_parsed.get(target, {}).get("dispatch_guards", {}).get(symbol, "")
                for surface in _surface_routes(rel, "node-http", rows, rec_s.get("mcp_tools", ())):
                    if surface["route"] in delegates:
                        surface["handler_files"] = sorted({rel} | delegates[surface["route"]])
                    surface_routes.append(surface)
                if rec_s.get("ddl_tables"):
                    ddl_tables[rel] = rec_s["ddl_tables"]
                if rec_s.get("duckdb_signal"):
                    duckdb_sources.add(rel)
                imp_resolved: dict[str, set[str]] = collections.defaultdict(set)
                for sp_m, syms_m in (rec_s.get("imp_syms") or {}).items():
                    tgt_m = _resolve_ts_spec(rel, sp_m, files_set, ts_ctx)
                    if tgt_m:
                        imp_resolved[tgt_m].update(syms_m)
                star_resolved: set[str] = set()
                for sp_m in rec_s.get("star_reexports") or []:
                    tgt_m = _resolve_ts_spec(rel, sp_m, files_set, ts_ctx)
                    if tgt_m:
                        star_resolved.add(tgt_m)
                named_resolved: dict[str, list[tuple[str, str]]] = collections.defaultdict(list)
                for sp_m, pairs_m in (rec_s.get("named_reexports") or {}).items():
                    tgt_m = _resolve_ts_spec(rel, sp_m, files_set, ts_ctx)
                    if tgt_m:
                        for pair_m in pairs_m:
                            if isinstance(pair_m, list) and len(pair_m) == 2:
                                named_resolved[tgt_m].append((str(pair_m[0]), str(pair_m[1])))
                mod_dep_resolved: dict[str, dict[str, set[str]]] = collections.defaultdict(
                    lambda: collections.defaultdict(set)
                )
                unresolved_schema_symbols = set()
                for sp_m, orig_map in (rec_s.get("mod_dep_map") or {}).items():
                    tgt_m = _resolve_ts_spec(rel, sp_m, files_set, ts_ctx)
                    if tgt_m:
                        for orig_k, exp_list in (orig_map or {}).items():
                            mod_dep_resolved[tgt_m][str(orig_k)].update(str(x) for x in (exp_list or []))
                    elif not _match_cleanroom(sp_m) and re.search(r"(?:^|/)db/.*schema[^/]*$", sp_m, re.I):
                        # In a sparse workspace the schema path may be missing.
                        # Keep only symbols actually referenced by a declaration.
                        unresolved_schema_symbols.update(orig_map)
                factory_calls = collections.defaultdict(dict)
                for spec, calls in rec_s.get("factory_calls", {}).items():
                    target = _resolve_ts_spec(rel, spec, files_set, ts_ctx)
                    if target:
                        for symbol, methods in calls.items():
                            factory_calls[target].setdefault(symbol, set()).update(methods)
                http_deps = {}
                for url, deps in rec_s.get("http_deps", {}).items():
                    bindings = collections.defaultdict(set)
                    for pair in deps["imports"]:
                        spec, _, symbol = pair.partition("\0")
                        target = _resolve_ts_spec(rel, spec, files_set, ts_ctx)
                        if target:
                            bindings[target].add(symbol)
                    http_deps[url] = {"sql": deps["sql"], "imports": dict(bindings)}
                ts_sym_info[rel] = {
                    "http_deps": http_deps,
                    "api_refs_exp": rec_s.get("api_refs_exp", {}),
                    "factory_api_refs": rec_s.get("factory_api_refs", {}),
                    "factory_calls": dict(factory_calls),
                    "imp_syms": dict(imp_resolved),
                    "star_reexports": star_resolved,
                    "named_reexports": dict(named_resolved),
                    "mod_dep_map": {k: dict(v) for k, v in mod_dep_resolved.items()},
                    "sql_refs": rec_s.get("sql_refs", []),
                    "sql_from_exp": {str(k): set(v) for k, v in (rec_s.get("sql_from_exp") or {}).items()},
                    "sql_rpc_exp": {str(k): set(v) for k, v in (rec_s.get("sql_rpc_exp") or {}).items()},
                    "drizzle_def_syms": set(rec_s.get("drizzle_def_syms") or []),
                    "sqlite_tables": rec_s.get("sqlite_tables", []),
                    "unresolved_schema_symbols": sorted(unresolved_schema_symbols),
                    "is_db_bootstrap": bool(rec_s.get("is_db_bootstrap")),
                    "is_ddl_bootstrap": bool(rec_s.get("is_ddl_bootstrap")),
                }

    # 2. Go extraction (dynamic go.mod discovery across monorepos)
    if go_files:
        go_mod_prefixes: list[tuple[str, str]] = []
        go_mods = sorted(
            f for f in mat_set
            if (f == "go.mod" or f.endswith("/go.mod"))
            and not _match_cleanroom(f)
            and not f.startswith(("vendor/", "node_modules/"))
        )
        if len(go_mods) > GO_MOD_MAX_FILES:
            n_gm = len(go_mods) - GO_MOD_MAX_FILES
            truncated_files += n_gm
            discovery_errors.append(f"go.mod discovery truncated {n_gm} file(s) (cap={GO_MOD_MAX_FILES})")
        for gm in go_mods[:GO_MOD_MAX_FILES]:
            gtxt, gerr = _safe_read_text_rel(root_res, gm)
            if not gerr and gtxt:
                mm = re.search(r"(?m)^\s*module\s+(\S+)", gtxt)
                if mm:
                    base_dir = "" if gm == "go.mod" else gm.rsplit("/", 1)[0]
                    go_mod_prefixes.append((mm.group(1), base_dir))
        go_mod_prefixes.sort(key=lambda pair: -len(pair[0]))
        # Index the entire package before resolving import selectors. On an
        # overlay, unchanged files contribute their persisted declaration names.
        go_pkg_rep: dict[str, str] = {}
        go_pkg_exported_syms = collections.defaultdict(dict)
        go_dir_syms = collections.defaultdict(dict)
        go_dir_stems = collections.defaultdict(list)
        all_go = sorted(go_files) if only is None else sorted(
            f for f in mat_set if f.endswith(".go") and not f.startswith(("vendor/", "public/", ".next/", "dist/", "build/"))
        )
        go_sources = {}
        go_func_all_re = re.compile(r"(?m)^[ \t]*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(")
        for rel in go_files[:GO_MAX_FILES]:
            txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
            if err == "too-large":
                skipped_large_paths.add(rel)
                continue
            if err or txt is None:
                continue
            record_env(rel, _source_env_names("go", txt))
            clean = _go_without_comments(txt)
            if _external_source(rel, txt) and ("_URL" in txt or "_ORIGIN" in txt or "://" in txt):
                requests_for(rel, _simple_requests(clean))
            code = _strip_go_comments_and_strings(clean)
            go_sources[rel] = (clean, code)
            exported = list(dict.fromkeys(GO_EXPORT_RE.findall(code)))
            if exported:
                exports_map[rel] = exported[:16]
            if rel.endswith("_test.go"):
                if paths := _go_api_refs(clean):
                    test_api_refs[rel].update(paths)
                handlers = set(re.findall(r"\bhandle[A-Z]\w*\b", code))
                if handlers:
                    go_test_handlers[rel] = sorted(handlers)
            else:
                names = {name for name in go_func_all_re.findall(code) if len(name) >= 4}
                go_symbols[rel] = sorted(names.union(exported))

        prior_symbols = previous.get("go_symbols", {})
        for rel in all_go:
            if rel.endswith("_test.go"):
                continue
            directory = os.path.dirname(rel)
            go_pkg_rep.setdefault(directory, rel)
            names = go_symbols.get(rel, prior_symbols.get(rel))
            if names is None:
                continue
            go_dir_stems[directory].append((Path(rel).stem, rel))
            for name in names:
                go_dir_syms[directory].setdefault(name, rel)
                if name[0].isupper():
                    go_pkg_exported_syms[directory].setdefault(name, rel)
        for siblings in go_dir_stems.values():
            siblings.sort(key=lambda pair: (-len(pair[0]), pair[0]))

        noisy = {"init", "main", "String", "Error", "Close", "Reset"}
        for rel, (clean, code) in go_sources.items():
            imports = list(GO_IMPORT_SINGLE_RE.findall(clean))
            for block in GO_IMPORT_BLOCK_RE.finditer(clean):
                imports.extend(GO_IMPORT_SPEC_RE.findall(block[1]))
            selectors = collections.defaultdict(set)
            for alias, name in re.findall(r"\b([A-Za-z_]\w*)\s*\.\s*([A-Z]\w*)\b", code):
                selectors[alias].add(name)
            package_hits = collections.defaultdict(set)
            for alias, imp in imports:
                for prefix, base_dir in go_mod_prefixes:
                    if imp != prefix and not imp.startswith(prefix + "/"):
                        continue
                    directory = (base_dir + "/" + imp[len(prefix):].lstrip("/")).strip("/")
                    symbols = go_pkg_exported_syms.get(directory, {})
                    names = selectors.get(alias or imp.rsplit("/", 1)[-1], ())
                    package_hits[directory].update(symbols[name] for name in names if name in symbols)
                    break  # longest go.mod prefix wins
            for directory, hits in package_hits.items():
                if not hits and directory in go_pkg_rep:
                    hits.add(go_pkg_rep[directory])
                if hits:
                    edges[rel].update(hits - {rel})
                    runtime_edges[rel].update(hits - {rel})

            if not rel.endswith("_test.go"):
                continue
            directory = os.path.dirname(rel)
            siblings = go_dir_stems.get(directory, ())
            tstem = Path(rel).stem[:-5]
            matched = set()
            for stem, target in siblings:
                if tstem == stem or tstem.startswith(stem + "_"):
                    matched.add(target)
                    if tstem == stem:
                        break
            names = set(re.findall(r"\b[A-Za-z_]\w{3,}\b", code)) - noisy
            available = names.intersection(go_dir_syms[directory])
            priority = sorted(available, key=lambda name: (not name.startswith("handle"), not name[0].isupper(), name))
            matched.update(go_dir_syms[directory][name] for name in priority[:96])
            if not matched and not edges.get(rel) and not test_api_refs.get(rel) and len(siblings) <= 4:
                matched.update(f for _, f in siblings)
            edges[rel].update(matched)


    # 3. Python extraction (stdlib ast)
    if py_files:
        import ast
        py_mod_to_file: dict[str, str] = {}
        all_py = py_files if only is None else sorted(
            (f for f in mat_set if f.endswith(".py") and not f.startswith(("vendor/", "public/", ".next/", "dist/", "build/"))),
            key=lambda p: (_is_test_file(p), p),
        )
        for rel in all_py:
            mod = rel[:-3].replace("/", ".")
            if mod.endswith(".__init__"):
                mod = mod[:-9]
            py_mod_to_file[mod] = rel
            if "/" in rel:
                parts = rel[:-3].split("/")
                if parts[0] in ("src", "scripts", "lib") and len(parts) > 1:
                    py_mod_to_file[".".join(parts[1:])] = rel
        for rel in py_files[:PY_MAX_FILES]:
            txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
            if err == "too-large":
                skipped_large_paths.add(rel)
                continue
            if err or txt is None:
                continue
            try:
                tree = ast.parse(txt, filename=rel)
            except SyntaxError:
                continue
            if "environ" in txt or "getenv" in txt:
                record_env(rel, _python_env_names(tree))
            if _external_source(rel, txt) and ("_URL" in txt or "_ORIGIN" in txt or "://" in txt):
                requests_for(rel, _python_fleet_requests(tree))
            exps: list[str] = []
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if not node.name.startswith("_") and node.name not in exps and len(exps) < 16:
                        exps.append(node.name)
            if exps:
                exports_map[rel] = exps
            if (not _is_test_file(rel) and not _is_nonprod_fixture_file(rel)
                    and ("BaseHTTPRequestHandler" in txt or "@app." in txt or "@router." in txt)):
                surface_routes.extend(_surface_routes(rel, "python-http", _python_http_routes(tree)))
            cur_pkg = str(Path(rel).parent).replace("\\", "/").replace("/", ".")
            if cur_pkg == ".":
                cur_pkg = ""
            fragments = set()
            is_test = _is_test_file(rel)
            for node in ast.walk(tree):
                if isinstance(node, (ast.Constant, ast.JoinedStr, ast.BinOp)):
                    if path := _python_api_literal(node, fragments):
                        if is_test:
                            test_api_refs[rel].add(path)
                        elif not _is_nonprod_fixture_file(rel):
                            client_api_refs[rel].add(path)
                if isinstance(node, ast.Import):
                    for al in node.names:
                        pending[rel].add(al.name)
                        tgt = py_mod_to_file.get(al.name)
                        if tgt and tgt != rel:
                            edges[rel].add(tgt)
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if node.level and cur_pkg:
                        parts = cur_pkg.split(".")
                        up = parts[: max(0, len(parts) - (node.level - 1))]
                        cand_mod = ".".join(up + ([mod] if mod else []))
                    else:
                        cand_mod = mod
                    pending[rel].add(cand_mod)
                    tgt = py_mod_to_file.get(cand_mod)
                    if tgt and tgt != rel:
                        edges[rel].add(tgt)
                    for al in node.names:
                        sub_mod = f"{cand_mod}.{al.name}" if cand_mod else al.name
                        pending[rel].add(sub_mod)
                        stgt = py_mod_to_file.get(sub_mod)
                        if stgt and stgt != rel:
                            edges[rel].add(stgt)
            if ("duckdb" in pending.get(rel, ()) and "duckdb" not in py_mod_to_file
                    and not _is_test_file(rel) and not _is_nonprod_fixture_file(rel)):
                duckdb_sources.add(rel)

    # 4. Rust extraction
    if rs_files:
        for rel in rs_files[:RS_MAX_FILES]:
            txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
            if err == "too-large":
                skipped_large_paths.add(rel)
                continue
            if err or txt is None:
                continue
            record_env(rel, _source_env_names("rust", txt))
            if refs := _rust_test_refs(rel, txt):
                test_api_refs[rel].update(refs)
            exps = list(dict.fromkeys(m.group(1) for m in RUST_PUB_RE.finditer(txt)))[:16]
            if exps:
                exports_map[rel] = exps
            parent = str(Path(rel).parent).replace("\\", "/")
            crate_src = rel.split("/src/", 1)[0] + "/src" if "/src/" in rel else ("src" if rel.startswith("src/") else "")
            for m in RUST_MOD_RE.finditer(txt):
                mn = m.group(1)
                for cand in (f"{parent}/{mn}.rs", f"{parent}/{mn}/mod.rs"):
                    c = cand.lstrip("./")
                    if c in files_set and c != rel:
                        edges[rel].add(c)
                        break
            for m in RUST_USE_CRATE_RE.finditer(txt):
                seg = m.group(1).split("::")[0]
                if crate_src:
                    for cand in (f"{crate_src}/{seg}.rs", f"{crate_src}/{seg}/mod.rs"):
                        if cand in files_set and cand != rel:
                            edges[rel].add(cand)
                            break

    # 5. Swift extraction (type declarations + intra-module symbol-reference edges)
    if swift_files:
        swift_decl_re = re.compile(
            r"(?m)^\s*(?:@[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?\s+)*"
            r"(?:(?:public|internal|open|fileprivate|final|indirect)\s+)*"
            r"(?:struct|class|enum|protocol|actor)\s+([A-Z][A-Za-z0-9_]{2,})\b"
        )
        swift_sources: dict[str, tuple[str, bool]] = {}
        swift_sym_to_file: dict[str, str] = {}
        for rel in swift_files[:SWIFT_MAX_FILES]:
            txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
            if err == "too-large":
                skipped_large_paths.add(rel)
                continue
            if err or txt is None:
                continue
            record_env(rel, _source_env_names("swift", txt))
            swift_sources[rel] = (_strip_ts_comments_preserve_strings(txt), _external_source(rel, txt))
            exps = list(dict.fromkeys(m.group(1) for m in swift_decl_re.finditer(txt)))[:24]
            if exps:
                exports_map[rel] = exps
                if not _is_test_file(rel):
                    for sym_s in exps:
                        swift_sym_to_file.setdefault(sym_s, rel)
        swift_ident_re = re.compile(r"\b([A-Z][A-Za-z0-9_]{2,})\b")
        constants = {}
        for clean, eligible in swift_sources.values():
            if eligible:
                for key, origin in _swift_constants(clean).items():
                    if "." in key:
                        constants[key] = origin if constants.get(key, origin) == origin else ""
        for rel, (clean_s, eligible) in swift_sources.items():
            if swift_sym_to_file:
                for m in swift_ident_re.finditer(clean_s):
                    tgt = swift_sym_to_file.get(m.group(1))
                    if tgt and tgt != rel:
                        edges[rel].add(tgt)
                        type_edges[rel].add(tgt)
            refs = _swift_route_literals(clean_s)
            if eligible:
                local = {**constants, **_swift_constants(clean_s)}
                mobile = requests_for(rel, _swift_requests(clean_s, local))
                if re.search(r"\bFlywheelConfig\.(?:workerOrigin|voiceOrigin)\b", clean_s):
                    refs.clear()
                for call in mobile:
                    # A dynamic ID denotes a parameter, never a literal sibling.
                    refs.discard(call["path"].replace("[param]", "*"))
                    refs.add(call["path"])
            if not _is_test_file(rel) and not _is_nonprod_fixture_file(rel):
                methods = {}
                if refs and rel.endswith(("APIClient.swift", "ApiClient.swift")):
                    for fn in re.finditer(r"\bpublic\s+func\s+(\w+)\s*\([^{}]*?\)[^{}]*\{", clean_s):
                        body = clean_s[fn.end():_find_go_brace_end(clean_s, fn.end()-1)]
                        if paths := _swift_route_literals(body):
                            methods[fn[1]] = sorted(paths)
                calls = []
                if rel.endswith("AppState.swift") or "Views" in rel.split("/"):
                    code = re.sub(r'"(?:\\.|[^"\\])*"', '""', clean_s)
                    calls = sorted(set(re.findall(r"\.\s*(\w+)\s*\(", code)))
                if methods or calls:
                    swift_info[rel] = {"methods": methods, "calls": calls}
            if refs:
                if _is_test_file(rel):
                    test_api_refs[rel].update(refs)
                elif not _is_nonprod_fixture_file(rel):
                    client_api_refs[rel].update(refs)

    remote_clients, table_calls = _supabase_calls(
        remote_tables, files_set, ts_ctx, previous.get("supabase_clients", {}), only or set(),
    )
    external_calls.extend(table_calls)

    # Ensure Python/Rust edges are counted in runtime_edges too (Swift shares a flat target namespace without file init order)
    for f, tgts in edges.items():
        if lang_map.get(f) in ("python", "rust"):
            runtime_edges[f].update(tgts)

    ranking = _compute_hubs_and_cycles(lang_map, edges, type_edges, exports_map,
                                      _repo_scope(root_res).get("deprioritize_prefixes", ())) if only is None else {}

    # Build reverse import (all + runtime-only) & test linkage maps
    imported_by: dict[str, list[str]] = collections.defaultdict(list)
    runtime_imported_by: dict[str, list[str]] = collections.defaultdict(list)
    tested_by: dict[str, list[str]] = collections.defaultdict(list)
    for src_f, tgts in sorted(edges.items()):
        is_t = _is_test_file(src_f)
        for tgt in sorted(tgts):
            if is_t:
                tested_by[tgt].append(src_f)
            else:
                imported_by[tgt].append(src_f)
    for src_f, tgts in sorted(runtime_edges.items()):
        if not _is_test_file(src_f):
            for tgt in sorted(tgts):
                runtime_imported_by[tgt].append(src_f)

    return {
        "lang": lang_map,
        "imports": {k: sorted(v) for k, v in sorted(edges.items()) if v},
        "runtime_imports": {k: sorted(v) for k, v in sorted(runtime_edges.items()) if v},
        "runtime_imported_by": {k: sorted(set(v)) for k, v in sorted(runtime_imported_by.items())},
        "type_imports": {k: sorted(v) for k, v in sorted(type_edges.items()) if v},
        "external_pkg_imports": ext_pkg_imports,
        "external_pkg_symbols": ext_pkg_symbols,
        "package_contract": _package_contract(package_name, entries, exports_map, public_reexports, files_set, ts_ctx),
        "client_route_calls": sorted(client_calls, key=_client_call_key) if openapi else None,
        "external_http_calls": _project_external_calls(external_calls),
        "env_vars": _environment_projection(env_vars),
        "supabase_clients": remote_clients,
        "imported_by": {k: sorted(set(v)) for k, v in sorted(imported_by.items())},
        "exports": exports_map,
        "tested_by": {k: sorted(set(v)) for k, v in sorted(tested_by.items())},
        "test_api_refs": {k: sorted(v) for k, v in sorted(test_api_refs.items()) if v},
        "client_api_refs": {k: sorted(v) for k, v in sorted(client_api_refs.items()) if v},
        **ranking,
        "truncated_files": truncated_files,
        "skipped_large_files": len(skipped_large_paths),
        "skipped_large_paths": sorted(skipped_large_paths),
        "ts_parser": ts_parser,
        "discovery_errors": discovery_errors,
        "ts_ctx": ts_ctx,
        "surface_routes": surface_routes,
        "ddl_tables": ddl_tables,
        "duckdb_sources": duckdb_sources,
        "ts_sym_info": ts_sym_info,
        "go_symbols": go_symbols,
        "go_test_handlers": go_test_handlers,
        "swift_info": swift_info,
        "ts_projection": ts_projection,
        "use_server": sorted(use_server),
        "pending": {k: sorted(v) for k, v in pending.items()},
    }
