/**
 * Zero-dependency JS/TS lexical scanner for build-time invariant enforcement (`scripts/build-worker.mjs`)
 * and token-aware ESM import rewriting (`scripts/build-dist.mjs`).
 *
 * Properly handles:
 * - Single-quoted and double-quoted string literals (with escapes and \uXXXX / \xXX decoding)
 * - Regex literals with `[...]` character classes (so quotes inside `/[\s:="']/` never desync!)
 * - Line (`//`), block (`/* ... *\/`), and shebang (`#!`) comments
 * - Template literals with balanced nested `${...}` expression stacks (preserving code inside `${...}`)
 * - Identifier Unicode escapes (`ev\u0061l` -> `eval`)
 */

const REGEX_PREFIX_KEYWORDS = new Set([
  'return',
  'throw',
  'case',
  'default',
  'delete',
  'void',
  'typeof',
  'in',
  'instanceof',
  'new',
  'of',
  'yield',
  'await',
  'else',
  'do',
  'export',
  'as',
  'satisfies',
  'extends',
  'keyof',
  'readonly',
  'asserts',
]);

const CONTROL_PAREN_KEYWORDS = new Set(['if', 'while', 'for', 'with', 'catch']);

const MULTI_CHAR_PUNCTUATORS = [
  '>>>=',
  '===',
  '!==',
  '>>>',
  '<<=',
  '>>=',
  '**=',
  '&&=',
  '||=',
  '??=',
  '...',
  '=>',
  '?.',
  '==',
  '!=',
  '<=',
  '>=',
  '&&',
  '||',
  '??',
  '++',
  '--',
  '**',
  '<<',
  '>>',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '&=',
  '|=',
  '^=',
];

function isAsciiIdentStart(code) {
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 95 || // _
    code === 36 || // $
    code >= 0x80
  );
}

function isAsciiIdentPart(code) {
  return isAsciiIdentStart(code) || (code >= 48 && code <= 57);
}

function isHexDigit(ch) {
  return (
    (ch >= '0' && ch <= '9') ||
    (ch >= 'a' && ch <= 'f') ||
    (ch >= 'A' && ch <= 'F')
  );
}

function decodeEscape(code, pos) {
  const len = code.length;
  if (pos >= len) return { ch: '', next: pos };
  const esc = code[pos];
  switch (esc) {
    case 'n':
      return { ch: '\n', next: pos + 1 };
    case 'r':
      return { ch: '\r', next: pos + 1 };
    case 't':
      return { ch: '\t', next: pos + 1 };
    case 'b':
      return { ch: '\b', next: pos + 1 };
    case 'f':
      return { ch: '\f', next: pos + 1 };
    case 'v':
      return { ch: '\v', next: pos + 1 };
    case '0':
      return { ch: '\0', next: pos + 1 };
    case '\n':
      return { ch: '', next: pos + 1 };
    case '\r':
      return { ch: '', next: code[pos + 1] === '\n' ? pos + 2 : pos + 1 };
    case 'x': {
      if (pos + 2 < len && isHexDigit(code[pos + 1]) && isHexDigit(code[pos + 2])) {
        const cp = Number.parseInt(code.slice(pos + 1, pos + 3), 16);
        return { ch: String.fromCharCode(cp), next: pos + 3 };
      }
      return { ch: 'x', next: pos + 1 };
    }
    case 'u': {
      if (code[pos + 1] === '{') {
        const close = code.indexOf('}', pos + 2);
        if (close !== -1 && close - (pos + 2) >= 1 && close - (pos + 2) <= 6) {
          const hex = code.slice(pos + 2, close);
          if (/^[0-9a-fA-F]+$/.test(hex)) {
            const cp = Number.parseInt(hex, 16);
            if (cp <= 0x10ffff) {
              return { ch: String.fromCodePoint(cp), next: close + 1 };
            }
          }
        }
      } else if (
        pos + 4 < len &&
        isHexDigit(code[pos + 1]) &&
        isHexDigit(code[pos + 2]) &&
        isHexDigit(code[pos + 3]) &&
        isHexDigit(code[pos + 4])
      ) {
        const cp = Number.parseInt(code.slice(pos + 1, pos + 5), 16);
        return { ch: String.fromCharCode(cp), next: pos + 5 };
      }
      return { ch: 'u', next: pos + 1 };
    }
    default:
      return { ch: esc, next: pos + 1 };
  }
}

function canStartRegex(prevToken, prevWasControlParenClose) {
  if (!prevToken) return true;
  if (prevToken.type === 'template') {
    return Boolean(prevToken.terminatedByExpr);
  }
  if (prevToken.type === 'punctuator') {
    const r = prevToken.raw;
    if (r === ')') return prevWasControlParenClose;
    if (r === ']' || r === '.' || r === '?.' || r === '++' || r === '--') return false;
    return true;
  }
  if (prevToken.type === 'identifier') {
    return !prevToken.isPropertyName && REGEX_PREFIX_KEYWORDS.has(prevToken.value);
  }
  return false;
}

/**
 * Tokenizes JS/TS source code into an array of non-whitespace tokens with exact offsets.
 * Comments are emitted with `type: 'comment'` (so callers can filter or inspect them).
 * Executable code inside template literal `${...}` expressions is emitted as real tokens,
 * while static template text is emitted as `type: 'template'` tokens.
 */
export function tokenizeJsTs(code) {
  const tokens = [];
  const len = code.length;
  let i = 0;
  let line = 1;
  let prevSignificant = null;
  let prevWasControlParenClose = false;
  const templateBraceStack = [];
  const parenStack = [];

  const pushToken = (tok) => {
    tokens.push(tok);
    if (tok.type !== 'comment') {
      prevSignificant = tok;
    }
  };

  // Handle shebang on line 1
  if (code.startsWith('#!')) {
    const nl = code.indexOf('\n');
    const end = nl === -1 ? len : nl;
    pushToken({ type: 'comment', raw: code.slice(0, end), start: 0, end, line });
    i = end;
  }

  const scanTemplateChunk = (startIdx, fromExprClose) => {
    let pos = startIdx + 1; // skip opening ` or }
    let value = '';
    const startLine = line;
    let terminatedByExpr = false;

    while (pos < len) {
      const ch = code[pos];
      if (ch === '\\') {
        if (pos + 1 < len) {
          if (code[pos + 1] === '\n') line += 1;
          else if (code[pos + 1] === '\r') {
            line += 1;
            if (code[pos + 2] === '\n') {
              pos += 3;
              continue;
            }
          }
          const dec = decodeEscape(code, pos + 1);
          value += dec.ch;
          pos = dec.next;
          continue;
        }
        pos += 1;
        break;
      }
      if (ch === '`') {
        pos += 1;
        break;
      }
      if (ch === '$' && pos + 1 < len && code[pos + 1] === '{') {
        terminatedByExpr = true;
        pos += 2;
        templateBraceStack.push(0);
        break;
      }
      if (ch === '\n') line += 1;
      value += ch;
      pos += 1;
    }

    pushToken({
      type: 'template',
      raw: code.slice(startIdx, pos),
      stringValue: value,
      start: startIdx,
      end: pos,
      line: startLine,
      terminatedByExpr,
      isNoSubstitution: !fromExprClose && !terminatedByExpr,
    });
    prevWasControlParenClose = false;
    return pos;
  };

  while (i < len) {
    const ch = code[i];
    const next = i + 1 < len ? code[i + 1] : '';

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\v' || ch === '\uFEFF') {
      if (ch === '\n') line += 1;
      i += 1;
      continue;
    }

    // Line comment
    if (ch === '/' && next === '/') {
      const start = i;
      const startLine = line;
      i += 2;
      while (i < len && code[i] !== '\n' && code[i] !== '\r') i += 1;
      pushToken({ type: 'comment', raw: code.slice(start, i), start, end: i, line: startLine });
      continue;
    }

    // Block comment
    if (ch === '/' && next === '*') {
      const start = i;
      const startLine = line;
      i += 2;
      while (i < len) {
        if (code[i] === '*' && code[i + 1] === '/') {
          i += 2;
          break;
        }
        if (code[i] === '\n') line += 1;
        i += 1;
      }
      pushToken({ type: 'comment', raw: code.slice(start, i), start, end: i, line: startLine });
      continue;
    }

    // Regex literal (with safe newline/EOF bailout back to division punctuator)
    if (ch === '/' && canStartRegex(prevSignificant, prevWasControlParenClose)) {
      const start = i;
      const startLine = line;
      let pos = i + 1;
      let inClass = false;
      let closed = false;

      while (pos < len) {
        const rc = code[pos];
        if (rc === '\n' || rc === '\r' || rc === '\u2028' || rc === '\u2029') {
          break;
        }
        if (rc === '\\') {
          if (pos + 1 >= len || code[pos + 1] === '\n' || code[pos + 1] === '\r') {
            break;
          }
          pos += 2;
          continue;
        }
        if (rc === '[') {
          inClass = true;
          pos += 1;
          continue;
        }
        if (rc === ']') {
          inClass = false;
          pos += 1;
          continue;
        }
        if (rc === '/' && !inClass) {
          pos += 1;
          while (pos < len && /[a-zA-Z]/.test(code[pos])) pos += 1;
          closed = true;
          break;
        }
        pos += 1;
      }

      if (closed) {
        pushToken({ type: 'regex', raw: code.slice(start, pos), start, end: pos, line: startLine });
        prevWasControlParenClose = false;
        i = pos;
        continue;
      }
      // Fall through to punctuator `/` or `/=` if unclosed on this line
    }

    // Single- or double-quoted string literal
    if (ch === "'" || ch === '"') {
      const quote = ch;
      const start = i;
      const startLine = line;
      let value = '';
      i += 1;
      while (i < len) {
        const sc = code[i];
        if (sc === '\\') {
          if (i + 1 < len) {
            if (code[i + 1] === '\n') line += 1;
            const dec = decodeEscape(code, i + 1);
            value += dec.ch;
            i = dec.next;
            continue;
          }
          i += 1;
          break;
        }
        if (sc === quote) {
          i += 1;
          break;
        }
        if (sc === '\n') line += 1;
        value += sc;
        i += 1;
      }
      pushToken({
        type: 'string',
        raw: code.slice(start, i),
        stringValue: value,
        quote,
        start,
        end: i,
        line: startLine,
      });
      prevWasControlParenClose = false;
      continue;
    }

    // Template literal start
    if (ch === '`') {
      i = scanTemplateChunk(i, false);
      continue;
    }

    // Closing `}` may terminate an active `${...}` template expression
    if (ch === '}' && templateBraceStack.length > 0) {
      const depth = templateBraceStack[templateBraceStack.length - 1];
      if (depth === 0) {
        templateBraceStack.pop();
        i = scanTemplateChunk(i, true);
        continue;
      }
      templateBraceStack[templateBraceStack.length - 1] = depth - 1;
      pushToken({ type: 'punctuator', raw: '}', start: i, end: i + 1, line });
      prevWasControlParenClose = false;
      i += 1;
      continue;
    }

    // Opening `{` inside an active `${...}` template expression
    if (ch === '{') {
      if (templateBraceStack.length > 0) {
        templateBraceStack[templateBraceStack.length - 1] += 1;
      }
      pushToken({ type: 'punctuator', raw: '{', start: i, end: i + 1, line });
      prevWasControlParenClose = false;
      i += 1;
      continue;
    }

    // Number literal
    const codeAt = ch.charCodeAt(0);
    if (
      (codeAt >= 48 && codeAt <= 57) ||
      (ch === '.' && next >= '0' && next <= '9')
    ) {
      const start = i;
      const startLine = line;
      if (ch === '0' && (next === 'x' || next === 'X' || next === 'b' || next === 'B' || next === 'o' || next === 'O')) {
        i += 2;
        while (i < len && /[0-9a-fA-F_]/.test(code[i])) i += 1;
      } else {
        while (i < len && /[0-9_]/.test(code[i])) i += 1;
        if (i < len && code[i] === '.' && code[i + 1] !== '.') {
          i += 1;
          while (i < len && /[0-9_]/.test(code[i])) i += 1;
        }
        if (i < len && (code[i] === 'e' || code[i] === 'E')) {
          i += 1;
          if (i < len && (code[i] === '+' || code[i] === '-')) i += 1;
          while (i < len && /[0-9_]/.test(code[i])) i += 1;
        }
      }
      if (i < len && code[i] === 'n') i += 1;
      pushToken({ type: 'number', raw: code.slice(start, i), start, end: i, line: startLine });
      prevWasControlParenClose = false;
      continue;
    }

    // Identifier (including Unicode escape sequences like `ev\u0061l`)
    if (isAsciiIdentStart(codeAt) || (ch === '\\' && next === 'u')) {
      const start = i;
      const startLine = line;
      let value = '';
      while (i < len) {
        if (code[i] === '\\' && code[i + 1] === 'u') {
          const dec = decodeEscape(code, i + 1);
          value += dec.ch;
          i = dec.next;
          continue;
        }
        if (isAsciiIdentPart(code.charCodeAt(i))) {
          value += code[i];
          i += 1;
          continue;
        }
        break;
      }
      const isPropertyName =
        prevSignificant !== null &&
        prevSignificant.type === 'punctuator' &&
        (prevSignificant.raw === '.' || prevSignificant.raw === '?.');
      pushToken({
        type: 'identifier',
        raw: code.slice(start, i),
        value,
        isPropertyName,
        start,
        end: i,
        line: startLine,
      });
      prevWasControlParenClose = false;
      continue;
    }

    // Punctuators (longest match first)
    let matchedPunct = '';
    for (const p of MULTI_CHAR_PUNCTUATORS) {
      if (code.startsWith(p, i)) {
        matchedPunct = p;
        break;
      }
    }
    const raw = matchedPunct || ch;
    const start = i;
    i += raw.length;

    if (raw === '(') {
      const isControl =
        prevSignificant !== null &&
        prevSignificant.type === 'identifier' &&
        !prevSignificant.isPropertyName &&
        CONTROL_PAREN_KEYWORDS.has(prevSignificant.value);
      parenStack.push(isControl);
      prevWasControlParenClose = false;
    } else if (raw === ')') {
      prevWasControlParenClose = parenStack.pop() ?? false;
    } else {
      prevWasControlParenClose = false;
    }

    pushToken({ type: 'punctuator', raw, start, end: i, line });
  }

  return tokens;
}
