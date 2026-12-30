TS_GRAPH_NODE_SCRIPT = r"""
const fs = require("fs");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const ts = require(input.ts_js_path);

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

function isOrmTableDefInit(initNode) {
  if (!initNode) return false;
  let cur = initNode;
  while (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isSatisfiesExpression(cur)) {
    cur = cur.expression;
  }
  if (!ts.isCallExpression(cur)) return false;
  const ex = cur.expression;
  if (ts.isIdentifier(ex) && ORM_DEF_CALLEES.has(ex.text)) return true;
  if (ts.isPropertyAccessExpression(ex) && ORM_DEF_CALLEES.has(ex.name.text)) return true;
  return false;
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
  const exps = [];
  const apiRefs = [];
  const pushU = (arr, v, cap) => { if (v && !arr.includes(v) && arr.length < cap) arr.push(v); };
  const recordExt = (mod) => {
    if (mod && (mod.startsWith("@kj/") || mod.startsWith("@kjgryboski/"))) pushU(extPkgs, mod, 32);
  };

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
          pushU(exps, el.name.text, 64);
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
        pushU(exps, st.exportClause.name.text, 64);
      }
    } else if (ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st) || ts.isEnumDeclaration(st)) {
      const isExp = hasExport(st);
      const isDef = hasModifier(st, ts.SyntaxKind.DefaultKeyword);
      if (isExp) {
        if (st.name) pushU(exps, st.name.text, 64);
        if (!st.name || isDef) pushU(exps, "default", 64);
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
      if (st.name) pushU(exps, st.name.text, 64);
      if (!st.name || hasModifier(st, ts.SyntaxKind.DefaultKeyword)) pushU(exps, "default", 64);
    } else if (ts.isVariableStatement(st)) {
      const isExp = hasExport(st);
      for (const vd of st.declarationList.declarations) {
        if (isExp && ts.isIdentifier(vd.name)) pushU(exps, vd.name.text, 64);
        if (wantSyms) {
          const idents = new Set();
          collectBindingIdents(vd.name, idents);
          if (isOrmTableDefInit(vd.initializer)) {
            for (const nm of idents) drizzleDefSyms.add(nm);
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
      pushU(exps, "default", 64);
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

  // Walk AST for dynamic imports, require(), DDL, and test/client `/api/...` + `/v[1-9]/...` refs
  // Only the trusted TypeScript parser can certify tokens the graph does not
  // observe. Retain exact bytes for identifiers, strings, calls and delimiters.
  const projectionSpans = [];
  const recordSpans = !sf.parseDiagnostics.length && /^[\x00-\x7f]*$/.test(src);
  const arithmeticLeaf = n => ts.isIdentifier(n) || ts.isNumericLiteral(n);
  function walkGlobal(node, parent) {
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
    ts.forEachChild(node, (child) => walkGlobal(child, node));
  }
  walkGlobal(sf, null);

  const rec = {
    specs,
    type_specs: typeSpecs,
    ext_pkgs: extPkgs,
    exports: exps,
    api_refs: apiRefs,
    client_api_refs: clientApiRefs,
  };

  if (wantSyms) {
    // Walk each top-level declaration to record direct imported refs, sibling decl refs, and SQL .from()/.rpc()/inline refs
    const declImpRefs = new Map();  // dKey -> Set<"mod\0orig">
    const declSibRefs = new Map();  // dKey -> Set<otherDKey>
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
      const declSchemaVars = new Map(moduleSchemaVars);

      function walkDecl(node, parent) {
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
            if (sib && sib !== dKey) sRefs.add(sib);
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
        ts.forEachChild(node, (ch) => walkDecl(ch, node));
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
        for (const sib of sRefs) {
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
    const modDepMap = {};
    const sqlFromExp = {};
    const sqlRpcExp = {};
    for (const [dKey, dObj] of decls.entries()) {
      if (dObj.exportNames.size === 0) continue;
      const expList = Array.from(dObj.exportNames);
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
    rec.sql_from_exp = sqlFromOut;
    rec.sql_rpc_exp = sqlRpcOut;
    if (drizzleDefSyms.size > 0) rec.drizzle_def_syms = Array.from(drizzleDefSyms);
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


def _resolve_ts_runtime_trusted(root_res: Path | None = None) -> tuple[str, str] | None:
    """Resolve (canonical_node_bin, canonical_typescript_js) ONLY from trusted tool dirs."""
    node_bin = shutil.which("node")
    if not node_bin:
        return None
    try:
        real_node = Path(node_bin).resolve(strict=True)
        if _match_cleanroom(str(real_node)):
            _refuse(f"node runtime resolves to clean-room path: {real_node}")
        if root_res is not None:
            try:
                real_node.relative_to(root_res)
                return None
            except ValueError:
                pass
        if not stat.S_ISREG(os.stat(real_node).st_mode):
            return None
        node_bin = str(real_node)
    except (OSError, RuntimeError):
        return None

    candidates: list[Path] = []
    env_nm = os.environ.get("FLEET_CI_TOOLS_NODE_MODULES", "").strip()
    if env_nm:
        _check_path_cleanroom(env_nm, "env:FLEET_CI_TOOLS_NODE_MODULES")
        candidates.append(Path(env_nm))
    candidates.append(Path("/opt/fleet-ci-tools/node_modules"))
    try:
        candidates.append(Path.home() / ".local" / "lib" / "fleet-ci-tools" / "node_modules")
    except (RuntimeError, KeyError, OSError):
        pass
    candidates.append(Path(__file__).resolve().parent.parent / "node_modules")
    for base in candidates:
        ts_js = base / "typescript" / "lib" / "typescript.js"
        try:
            st_b = os.lstat(base)
            if not stat.S_ISDIR(st_b.st_mode):
                continue
            real_ts = ts_js.resolve(strict=True)
            if _match_cleanroom(str(real_ts)):
                _refuse(f"typescript runtime resolves to clean-room path: {real_ts}")
            if root_res is not None:
                try:
                    real_ts.relative_to(root_res)
                    continue
                except ValueError:
                    pass
            if not stat.S_ISREG(os.stat(real_ts).st_mode):
                continue
            return node_bin, str(real_ts)
        except (OSError, RuntimeError):
            continue
    return None


def _is_test_file(rel: str) -> bool:
    low = rel.lower()
    if low.startswith(("e2e/", "test/", "tests/", "__tests__/", "benchmarks/", "evals/")):
        return True
    if "/__tests__/" in low or "/__mocks__/" in low or "/fixtures/" in low:
        return True
    if "test" not in low and ".spec." not in low:
        return False
    if re.search(r"(?:^|/)[A-Za-z0-9_]+Tests\.[A-Za-z0-9]+$", rel):
        return True
    return bool(re.search(r"(?:^|/)(?:test_[^/]+|[^/]+\.(?:test|spec)|[^/]+[-_.]tests|[^/]+_test)\.[a-z0-9]+$", low))


def _is_nonprod_fixture_file(rel: str) -> bool:
    """Detect non-production test fixtures / synthetic local harnesses (never counted as prod SQL callers)."""
    low = rel.lower()
    if "fixture" not in low and "real-local" not in low and "src/test" not in low:
        return False
    if "/static-rule-fixtures/" in low or low.startswith("config/static-rule-fixtures/"):
        return True
    if "/__fixtures__/" in low or low.startswith("__fixtures__/"):
        return True
    if any(seg in low for seg in ("/e2e-fixtures/", "/test-fixtures/")) or low.startswith(("e2e-fixtures/", "test-fixtures/")):
        return True
    if "/real-local/" in low or ".real-local." in low:
        return True
    if low.startswith(("src/test/", "src/tests/")) or "/src/test/" in low:
        return True
    return bool(re.search(r"(?:^|/)[^/]+[-_.]fixture\.[a-z0-9]+$", low))


def _classify_file_kind(rel: str) -> str:
    if _is_test_file(rel):
        return "test"
    if rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")):
        return "workflow"
    if (
        rel.startswith(SQL_MIGRATION_ROOT_PREFIXES)
        or rel.startswith(("src/db/migrations/", "drizzle/"))
    ) and rel.lower().endswith(".sql"):
        return "sql-migration"
    if NEXT_API_ROUTE_RE.match(rel):
        return "api-route"
    if rel.startswith(("src/app/", "app/", "src/components/", "components/", "apps/")) and rel.endswith((".tsx", ".jsx")):
        return "ui"
    if rel.endswith(".md"):
        return "doc"
    if rel.startswith(("src/lib/", "lib/", "packages/", "api/internal/", "crates/")):
        return "lib"
    if rel.endswith((".json", ".toml", ".yml", ".yaml")):
        return "config"
    return "source"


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
    exts = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js", "/index.mjs")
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


TS_IMPORT_FALLBACK_RE = re.compile(
    r"""(?:import|export)\s+(?:type\s+)?(?:[\s\S]{0,160}?\s+from\s+)?['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\)"""
)
TS_EXPORT_FALLBACK_RE = re.compile(
    r"""(?m)^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let|var|type|interface|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)"""
)
GO_IMPORT_SINGLE_RE = re.compile(r'(?m)^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"')
GO_IMPORT_BLOCK_RE = re.compile(r'import\s*\(([\s\S]*?)\)')
GO_STR_RE = re.compile(r'"([^"]+)"')
GO_EXPORT_RE = re.compile(r'(?m)^(?:func\s+(?:\([^)]*\)\s*)?|type\s+)([A-Z][A-Za-z0-9_]*)')
RUST_USE_CRATE_RE = re.compile(r'(?m)^\s*(?:pub\s+)?use\s+crate::([A-Za-z0-9_:]+)')
RUST_MOD_RE = re.compile(r'(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z0-9_]+)\s*;')
RUST_PUB_RE = re.compile(r'(?m)^\s*pub(?:\([^)]*\))?\s+(?:async\s+)?(?:fn|struct|enum|trait|type)\s+([A-Za-z0-9_]+)')


def _is_generated_type_file(rel: str) -> bool:
    low = rel.lower()
    if not low.endswith(".ts"):
        return False
    base = low.rsplit("/", 1)[-1]
    return (
        base in ("database.types.ts", "database.ts", "schema.gen.ts", "openapi.gen.ts")
        and ("types/" in low or "supabase/" in low or base.endswith((".types.ts", ".gen.ts")))
    ) or low.endswith((".generated.ts", ".gen.ts", "database.types.ts"))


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
) -> dict:
    """Rank in lexicographic order, retaining the original IEEE-754 accumulation order."""
    names = sorted(f for f in languages if not _is_test_file(f))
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


def _strip_ts_comments_preserve_strings(src: str) -> str:
    """Strip JS/TS `//` and `/* */` comments while preserving string/template literals and line counts."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch in ("'", '"', "`"):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                c2 = src[i]
                out.append(c2)
                if c2 == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c2 == q:
                    break
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            i = min(n, i + 2)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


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


def _extract_code_graph(
    root_res: Path, files: list[str] | set[str], materialized_files: list[str] | set[str], *,
    only: set[str] | None = None, previous: dict | None = None, prior_nodes: dict | None = None,
) -> dict:
    """Extract polyglot module import graph, top exported symbols, and test->source/route refs."""
    files_set = files if isinstance(files, set) else set(files)
    mat_set = materialized_files if isinstance(materialized_files, set) else set(materialized_files)
    previous = previous or {}
    go_symbols: dict[str, list[str]] = {}
    use_server: set[str] = set()
    ts_projection: dict[str, str] = {}
    pending: dict[str, set[str]] = collections.defaultdict(set)
    edges: dict[str, set[str]] = collections.defaultdict(set)
    runtime_edges: dict[str, set[str]] = collections.defaultdict(set)
    type_edges: dict[str, set[str]] = collections.defaultdict(set)
    ext_pkg_imports: dict[str, list[str]] = {}
    exports_map: dict[str, list[str]] = {}
    lang_map: dict[str, str] = {}
    test_api_refs: dict[str, set[str]] = collections.defaultdict(set)
    client_api_refs: dict[str, set[str]] = collections.defaultdict(set)
    ts_sym_info: dict[str, dict] = {}
    truncated_files = 0

    # Filter code files safely (skip cleanroom, d.ts, vendor, huge files >512KB)
    ts_files: list[str] = []
    go_files: list[str] = []
    py_files: list[str] = []
    rs_files: list[str] = []
    swift_files: list[str] = []
    for rel in sorted(mat_set if only is None else only):
        if _match_cleanroom(rel):
            continue
        if rel.endswith(".d.ts") or rel.startswith(("vendor/", "public/", ".next/", "dist/", "build/")):
            continue
        if rel.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")):
            ts_files.append(rel)
            lang_map[rel] = "ts" if rel.endswith((".ts", ".tsx")) else "js"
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

    # Prioritize production files ahead of tests/fixtures if any ceiling is ever reached
    ts_files.sort(key=lambda p: (1 if _is_test_file(p) else 0, p))
    go_files.sort(key=lambda p: (1 if _is_test_file(p) else 0, p))
    py_files.sort(key=lambda p: (1 if _is_test_file(p) else 0, p))
    rs_files.sort(key=lambda p: (1 if _is_test_file(p) else 0, p))
    swift_files.sort(key=lambda p: (1 if _is_test_file(p) else 0, p))

    truncated_files = (
        max(0, len(ts_files) - TS_MAX_FILES)
        + max(0, len(go_files) - GO_MAX_FILES)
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
        for rel in ts_files[:TS_MAX_FILES]:
            txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
            if err == "too-large":
                skipped_large_paths.add(rel)
                continue
            if err or txt is None:
                continue
            if "use server" in txt and re.search(r"""['"]use server['"]""", _strip_ts_comments_preserve_strings(txt)):
                use_server.add(rel)
            # A token-value-only change can reuse the verified AST projection.
            # Changes to module membership always rerun resolution.
            signature = previous.get("ts_projection", {}).get(rel)
            if prior_nodes is not None and signature and _same_ts_projection(txt, signature):
                ts_parser = "typescript-ast"
                ts_projection[rel] = signature
                old = prior_nodes[rel]
                if old.get("imports"):
                    edges[rel].update(old["imports"])
                    type_edges[rel].update(old.get("type_imports", ()))
                    runtime_edges[rel].update(edges[rel] - type_edges[rel])
                for key, field in (("exports", exports_map), ("external_pkg_imports", ext_pkg_imports)):
                    if key in old:
                        field[rel] = old[key]
                for key, field in (("test_api_refs", test_api_refs), ("client_api_refs", client_api_refs),
                                   ("pending", pending), ("ts_symbols", ts_sym_info)):
                    if rel in previous.get(key, {}):
                        field[rel] = previous[key][rel]
                continue
            ts_sources[rel] = txt
            is_t_rel = _is_test_file(rel)
            rel_low = rel.lower()
            is_client_cand = (
                not is_t_rel
                and not _is_nonprod_fixture_file(rel)
                and not NEXT_API_ROUTE_RE.match(rel)
                and not rel_low.endswith((".d.ts", ".generated.ts", ".generated.js", ".generated.mjs", ".generated.cjs"))
                and "api-route-manifest" not in rel_low
            )
            ts_payload_files.append({"rel": rel, "src": txt, "is_test": is_t_rel, "is_client_candidate": is_client_cand})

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
            for chunk in ts_chunks:
                try:
                    proc = subprocess.run(
                        [node_bin, "-e", TS_GRAPH_NODE_SCRIPT],
                        input=json.dumps({"ts_js_path": ts_js, "files": chunk}),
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
                if rec.get("projection_spans"):
                    sig = _ts_projection_signature(txt, rec["projection_spans"])
                    if sig:
                        ts_projection[rel] = sig
                specs = rec.get("specs", [])
                type_specs = rec.get("type_specs", [])
                epkgs = rec.get("ext_pkgs", [])
                exps = rec.get("exports", [])
                api_refs = rec.get("api_refs", [])
                c_api_refs = rec.get("client_api_refs", [])
            else:
                txt_clean = _strip_ts_comments_preserve_strings(txt)
                type_specs = [m.group(1) for m in ts_type_imp_fb_re.finditer(txt_clean)]
                type_specs.extend(m.group(1) for m in ts_inline_type_imp_fb_re.finditer(txt_clean))
                txt_no_type = ts_inline_type_imp_fb_re.sub("", ts_type_imp_fb_re.sub("", txt_clean))
                specs = [m.group(1) or m.group(2) for m in TS_IMPORT_FALLBACK_RE.finditer(txt_no_type)]
                epkgs = sorted({x for x in (specs + type_specs) if x and (x.startswith("@kj/") or x.startswith("@kjgryboski/"))})
                exps = list(dict.fromkeys(m.group(1) for m in TS_EXPORT_FALLBACK_RE.finditer(txt_clean)))[:32]
                is_t_fb = _is_test_file(rel)
                rel_low_fb = rel.lower()
                is_c_fb = (
                    not is_t_fb
                    and not _is_nonprod_fixture_file(rel)
                    and not NEXT_API_ROUTE_RE.match(rel)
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
            if exps:
                exports_map[rel] = exps
            if epkgs:
                ext_pkg_imports[rel] = sorted(set(epkgs))
            for sp in specs:
                tgt = _resolve_ts_spec(rel, sp, files_set, ts_ctx)
                if tgt:
                    edges[rel].add(tgt)
                    runtime_edges[rel].add(tgt)
                if not tgt or not sp.startswith("."):
                    pending[rel].add(sp)
            for sp in type_specs:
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
                for sp_m, orig_map in (rec_s.get("mod_dep_map") or {}).items():
                    tgt_m = _resolve_ts_spec(rel, sp_m, files_set, ts_ctx)
                    if tgt_m:
                        for orig_k, exp_list in (orig_map or {}).items():
                            mod_dep_resolved[tgt_m][str(orig_k)].update(str(x) for x in (exp_list or []))
                ts_sym_info[rel] = {
                    "imp_syms": dict(imp_resolved),
                    "star_reexports": star_resolved,
                    "named_reexports": dict(named_resolved),
                    "mod_dep_map": {k: dict(v) for k, v in mod_dep_resolved.items()},
                    "sql_from_exp": {str(k): set(v) for k, v in (rec_s.get("sql_from_exp") or {}).items()},
                    "sql_rpc_exp": {str(k): set(v) for k, v in (rec_s.get("sql_rpc_exp") or {}).items()},
                    "drizzle_def_syms": set(rec_s.get("drizzle_def_syms") or []),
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
        go_pkg_rep: dict[str, str] = {}
        all_go = sorted(go_files) if only is None else sorted(
            f for f in mat_set if f.endswith(".go") and not f.startswith(("vendor/", "public/", ".next/", "dist/", "build/"))
        )
        for rel in all_go:
            if rel.endswith("_test.go"):
                continue
            d = str(Path(rel).parent).replace("\\", "/")
            if d not in go_pkg_rep:
                go_pkg_rep[d] = rel
        go_dir_non_test: dict[str, list[str]] = collections.defaultdict(list)
        go_sources: dict[str, str] = {}
        go_sym_to_file: dict[tuple[str, str], str] = {}
        go_func_all_re = re.compile(r"(?m)^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(")
        for rel in go_files[:GO_MAX_FILES]:
            txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
            if err == "too-large":
                skipped_large_paths.add(rel)
                continue
            if err or txt is None:
                continue
            go_sources[rel] = txt
            d = str(Path(rel).parent).replace("\\", "/")
            exps = list(dict.fromkeys(m.group(1) for m in GO_EXPORT_RE.finditer(txt)))[:16]
            if exps:
                exports_map[rel] = exps
            if not rel.endswith("_test.go"):
                names = {m.group(1) for m in go_func_all_re.finditer(txt) if len(m.group(1)) >= 4}
                go_symbols[rel] = sorted(names.union(exps))
            imps = [m.group(1) for m in GO_IMPORT_SINGLE_RE.finditer(txt)]
            for blk in GO_IMPORT_BLOCK_RE.finditer(txt):
                imps.extend(m.group(1) for m in GO_STR_RE.finditer(blk.group(1)))
            for imp in imps:
                for mod_p, bdir in go_mod_prefixes:
                    if imp == mod_p or imp.startswith(mod_p + "/"):
                        sub = imp[len(mod_p):].lstrip("/")
                        pkg_dir = f"{bdir}/{sub}".strip("/") if bdir else sub
                        tgt = go_pkg_rep.get(pkg_dir)
                        if tgt and tgt != rel:
                            edges[rel].add(tgt)
                            runtime_edges[rel].add(tgt)
        prior_symbols = previous.get("go_symbols", {})
        for rel in all_go:
            if rel.endswith("_test.go"):
                continue
            syms = go_symbols.get(rel, prior_symbols.get(rel))
            if syms is not None:
                d = os.path.dirname(rel) or "."
                go_dir_non_test[d].append(rel)
                for name in syms:
                    go_sym_to_file.setdefault((d, name), rel)
        # Same-package Go *_test.go linkage (stem match + prefix match + direct symbol call match)
        go_dir_stems: dict[str, list[tuple[str, str]]] = {
            d: sorted(((Path(f).stem, f) for f in flist), key=lambda kv: (-len(kv[0]), kv[0]))
            for d, flist in go_dir_non_test.items()
        }
        go_dir_syms: dict[str, dict[str, str]] = collections.defaultdict(dict)
        for (d, sym_name), f_rel in go_sym_to_file.items():
            go_dir_syms[d][sym_name] = f_rel
        go_ident_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{3,})\b")
        for rel, txt in go_sources.items():
            if not rel.endswith("_test.go"):
                continue
            d = str(Path(rel).parent).replace("\\", "/")
            sibs = go_dir_stems.get(d, [])
            if not sibs:
                continue
            tstem = Path(rel).stem[:-5]  # strip `_test`
            matched_any = False
            for sstem, sfile in sibs:
                if tstem == sstem or tstem.startswith(sstem + "_"):
                    edges[rel].add(sfile)
                    matched_any = True
                    if tstem == sstem:
                        break
            dsyms = go_dir_syms.get(d)
            if dsyms:
                seen_syms = set(go_ident_re.findall(txt))
                hits = 0
                for sym_name in sorted(seen_syms):
                    sf = dsyms.get(sym_name)
                    if sf:
                        edges[rel].add(sf)
                        matched_any = True
                        hits += 1
                        if hits >= 24:
                            break
            if not matched_any and len(sibs) <= 4:
                for _, sfile in sibs:
                    edges[rel].add(sfile)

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
            exps: list[str] = []
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if not node.name.startswith("_") and node.name not in exps and len(exps) < 16:
                        exps.append(node.name)
            if exps:
                exports_map[rel] = exps
            cur_pkg = str(Path(rel).parent).replace("\\", "/").replace("/", ".")
            if cur_pkg == ".":
                cur_pkg = ""
            for node in ast.walk(tree):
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

    # 4. Rust extraction
    if rs_files:
        for rel in rs_files[:RS_MAX_FILES]:
            txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
            if err == "too-large":
                skipped_large_paths.add(rel)
                continue
            if err or txt is None:
                continue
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
        swift_sources: dict[str, str] = {}
        swift_sym_to_file: dict[str, str] = {}
        for rel in swift_files[:SWIFT_MAX_FILES]:
            txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
            if err == "too-large":
                skipped_large_paths.add(rel)
                continue
            if err or txt is None:
                continue
            swift_sources[rel] = txt
            exps = list(dict.fromkeys(m.group(1) for m in swift_decl_re.finditer(txt)))[:24]
            if exps:
                exports_map[rel] = exps
                if not _is_test_file(rel):
                    for sym_s in exps:
                        swift_sym_to_file.setdefault(sym_s, rel)
        swift_ident_re = re.compile(r"\b([A-Z][A-Za-z0-9_]{2,})\b")
        for rel, txt in swift_sources.items():
            # Preserve string literals (e.g. "https://host/v1/...") while stripping // and /* */ comments
            clean_s = _strip_ts_comments_preserve_strings(txt)
            if swift_sym_to_file:
                for m in swift_ident_re.finditer(clean_s):
                    tgt = swift_sym_to_file.get(m.group(1))
                    if tgt and tgt != rel:
                        edges[rel].add(tgt)
            for m_api in re.finditer(r'"(?:[^"\\]|\\.)*?(/(?:api|v[1-9])/[A-Za-z0-9_.\-\[\]{}:\\()/*]+)(?:[?#][^"]*)?"', clean_s):
                norm_s = re.sub(r"\\\([^)]+\)", "*", m_api.group(1))
                norm_s = re.sub(r"\{[^}/]+\}", "*", norm_s).split("?")[0].split("#")[0].rstrip("/")
                if norm_s and norm_s != "/api" and not re.fullmatch(r"/v[1-9]", norm_s):
                    if _is_test_file(rel):
                        test_api_refs[rel].add(norm_s)
                    elif not _is_nonprod_fixture_file(rel):
                        client_api_refs[rel].add(norm_s)

    # Ensure Python/Rust/Swift edges are counted in runtime_edges too
    for f, tgts in edges.items():
        if lang_map.get(f) in ("python", "rust", "swift"):
            runtime_edges[f].update(tgts)

    ranking = _compute_hubs_and_cycles(lang_map, edges, type_edges, exports_map) if only is None else {}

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
        "ts_sym_info": ts_sym_info,
        "go_symbols": go_symbols,
        "ts_projection": ts_projection,
        "use_server": sorted(use_server),
        "pending": {k: sorted(v) for k, v in pending.items()},
    }
