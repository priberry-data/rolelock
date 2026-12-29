// A small scope walker over Babel trees (ARCHITECTURE A.5 step 3). It records const/let/var bindings, destructuring
// paths (including defaults and rest), function and import bindings, parameters, simple re-assignments and writes
// to object properties, plus a parent map so callers can walk upward (dominating guards).
//
// Binding: { name, kind: 'const'|'let'|'var'|'param'|'import'|'function'|'class'|'catch', id, init, path, declNode,
//            fnNode (for params: the function; for 'function': the function itself), paramIndex,
//            importSource, importName, assignments: [expr], scope }
// path: [{ key: 'userId' } | { index: 0 } | { rest: true }] from the declared value down to this name.

const SKIP_KEYS = new Set(["loc", "start", "end", "extra", "leadingComments", "trailingComments", "innerComments", "range", "typeAnnotation", "returnType", "typeParameters", "typeArguments", "superTypeParameters", "implements", "decorators"]);

export function isNode(x) {
  return x && typeof x === "object" && typeof x.type === "string";
}

// Children of a Babel node, skipping positions and type annotations. Kept per node: a parsed tree never changes, and
// the analysis walks the same functions many times. Callers must not change the list. It sits on the node under a symbol
// (much faster than a WeakMap on a big tree) and names the node it belongs to: flow.mjs makes stand-ins with
// Object.create(node), which would otherwise inherit the original's children.
const KIDS = Symbol("children");
export function children(node) {
  const known = node[KIDS];
  if (known !== undefined && known.of === node) return known.list;
  const out = [];
  for (const k of Object.keys(node)) {
    if (SKIP_KEYS.has(k)) continue;
    const v = node[k];
    if (Array.isArray(v)) {
      for (const x of v) if (isNode(x)) out.push(x);
    } else if (isNode(v)) out.push(v);
  }
  if (Object.isExtensible(node)) node[KIDS] = { of: node, list: out };
  return out;
}

export const isFunctionNode = (n) => n && (n.type === "FunctionDeclaration" || n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression" || n.type === "ObjectMethod" || n.type === "ClassMethod" || n.type === "ClassPrivateMethod");

const SCOPE_TYPES = new Set(["Program", "BlockStatement", "ForStatement", "ForInStatement", "ForOfStatement", "CatchClause", "SwitchStatement", "StaticBlock"]);

export function buildScopes(ast, { maxNodes = 300000 } = {}) {
  const parents = new Map();
  const scopes = new Map(); // node -> scope
  const all = [];
  const memberWrites = []; // { node (AssignmentExpression), object, property }
  let count = 0;
  let truncated = false;

  const newScope = (node, parent, kind) => {
    const s = { node, parent, kind, bindings: new Map() };
    scopes.set(node, s);
    all.push(s);
    return s;
  };
  const fnScopeOf = (s) => {
    let c = s;
    while (c && c.kind !== "function" && c.kind !== "module") c = c.parent;
    return c ?? s;
  };
  const declare = (scope, name, b) => {
    if (!name) return;
    const binding = { name, assignments: [], scope, ...b };
    scope.bindings.set(name, binding);
  };

  // Declare every name in a pattern, with its path from the declared value.
  const declarePattern = (scope, pattern, base) => {
    const stack = [[pattern, []]];
    while (stack.length) {
      const [p, path] = stack.pop();
      if (!p) continue;
      switch (p.type) {
        case "Identifier":
          declare(scope, p.name, { ...base, id: p, path });
          break;
        case "ObjectPattern":
          for (const prop of p.properties) {
            if (prop.type === "RestElement") stack.push([prop.argument, [...path, { rest: true }]]);
            else {
              const key = prop.computed ? (prop.key.type === "StringLiteral" ? prop.key.value : null) : prop.key.name ?? prop.key.value;
              stack.push([prop.value, [...path, key == null ? { dynamic: true } : { key: String(key) }]]);
            }
          }
          break;
        case "ArrayPattern":
          p.elements.forEach((el, i) => {
            if (!el) return;
            if (el.type === "RestElement") stack.push([el.argument, [...path, { rest: true }]]);
            else stack.push([el, [...path, { index: i }]]);
          });
          break;
        case "AssignmentPattern":
          stack.push([p.left, path]);
          if (base.defaults) base.defaults.push({ path, node: p.right });
          break;
        case "RestElement":
          stack.push([p.argument, [...path, { rest: true }]]);
          break;
        case "TSParameterProperty":
          stack.push([p.parameter, path]);
          break;
        default:
          break;
      }
    }
  };

  // Pass 1: scopes, declarations and parents.
  const root = newScope(ast.program, null, "module");
  const stack = [[ast.program, root]];
  while (stack.length) {
    const [node, scope] = stack.pop();
    if (++count > maxNodes) {
      truncated = true;
      break;
    }
    let inner = scope;
    if (isFunctionNode(node)) {
      if (node.type === "FunctionDeclaration" && node.id) declare(scope, node.id.name, { kind: "function", id: node.id, fnNode: node, init: null, path: [] });
      inner = newScope(node, scope, "function");
      if (node.type === "FunctionExpression" && node.id) declare(inner, node.id.name, { kind: "function", id: node.id, fnNode: node, init: null, path: [] });
      node.params.forEach((p, i) => declarePattern(inner, p, { kind: "param", fnNode: node, paramIndex: i, init: null, declNode: p, defaults: [] }));
    } else if (node !== ast.program && SCOPE_TYPES.has(node.type)) {
      inner = newScope(node, scope, "block");
      if (node.type === "CatchClause" && node.param) declarePattern(inner, node.param, { kind: "catch", init: null, declNode: node });
    }
    if (node.type === "VariableDeclaration") {
      const target = node.kind === "var" ? fnScopeOf(scope) : scope;
      for (const d of node.declarations) declarePattern(target, d.id, { kind: node.kind, init: d.init ?? null, declNode: d, defaults: [] });
    } else if (node.type === "ClassDeclaration" && node.id) {
      declare(scope, node.id.name, { kind: "class", id: node.id, init: null, path: [], declNode: node });
    } else if (node.type === "ImportDeclaration") {
      for (const s of node.specifiers) {
        const importName = s.type === "ImportDefaultSpecifier" ? "default" : s.type === "ImportNamespaceSpecifier" ? "*" : s.imported.type === "StringLiteral" ? s.imported.value : s.imported.name;
        declare(root, s.local.name, { kind: "import", id: s.local, init: null, path: [], importSource: node.source.value, importName, declNode: node });
      }
    }
    const kids = children(node);
    for (let i = kids.length - 1; i >= 0; i--) {
      parents.set(kids[i], node);
      stack.push([kids[i], inner]);
    }
  }

  const scopeFor = (node) => {
    let c = node;
    while (c) {
      const s = scopes.get(c);
      if (s && c !== node) return s;
      if (s && !isFunctionNode(c) && c.type !== "BlockStatement" && c.type !== "Program") return s;
      c = parents.get(c);
    }
    return root;
  };

  // Find the binding an identifier refers to, from the scope that encloses `node`.
  const lookup = (name, fromNode) => {
    let n = fromNode;
    // Start from the innermost scope node at or above fromNode.
    while (n && !scopes.has(n)) n = parents.get(n);
    let s = n ? scopes.get(n) : root;
    // A function's own params live in its scope; a block's in its own. Walk outward.
    while (s) {
      const b = s.bindings.get(name);
      if (b) return b;
      s = s.parent;
    }
    return null;
  };

  // Pass 2: re-assignments and property writes.
  for (const [node] of parents) {
    if (node.type !== "AssignmentExpression") continue;
    if (node.left.type === "Identifier") {
      const b = lookup(node.left.name, node);
      if (b) b.assignments.push(node.right);
    } else if (node.left.type === "MemberExpression") {
      memberWrites.push({ node, object: node.left.object, property: node.left.property, computed: node.left.computed });
    } else if (node.left.type === "ObjectPattern" || node.left.type === "ArrayPattern") {
      // ({ a } = expr): record as an assignment of expr to each name (path kept loose).
      const names = [];
      const st = [node.left];
      while (st.length) {
        const p = st.pop();
        if (!p) continue;
        if (p.type === "Identifier") names.push(p.name);
        else if (p.type === "ObjectPattern") for (const pr of p.properties) st.push(pr.type === "RestElement" ? pr.argument : pr.value);
        else if (p.type === "ArrayPattern") for (const el of p.elements) st.push(el);
        else if (p.type === "AssignmentPattern") st.push(p.left);
      }
      for (const nm of names) {
        const b = lookup(nm, node);
        if (b) b.assignments.push(node.right);
      }
    }
  }
  for (const [node] of parents) {
    if (node.type === "UpdateExpression" && node.argument.type === "Identifier") {
      const b = lookup(node.argument.name, node);
      if (b) b.assignments.push(node);
    }
  }

  return { root, scopes, parents, lookup, scopeFor, memberWrites, truncated, all };
}

// Walk every node once (iterative). visit(node, parent) may return false to skip children.
export function walkNodes(rootNode, visit, limit = 300000) {
  const nodes = [rootNode];
  const parentOf = [null]; // the parent of the node at the same position in nodes
  let n = 0;
  while (nodes.length) {
    const node = nodes.pop();
    const parent = parentOf.pop();
    if (++n > limit) return false;
    if (visit(node, parent) === false) continue;
    const kids = children(node);
    for (let i = kids.length - 1; i >= 0; i--) {
      nodes.push(kids[i]);
      parentOf.push(node);
    }
  }
  return true;
}
