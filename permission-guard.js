#!/usr/bin/env node
'use strict';

// Claude Code PreToolUse hook for the Bash tool.
// Prints {"hookSpecificOutput": {... "permissionDecision": "ask" ...}} for commands that need a human
// decision, and prints nothing (normal permission flow) for everything else. It never returns
// "allow" or "deny", so permission rules in settings.json keep full effect.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const STDIN_TIMEOUT_MS = 2000;
const MAX_PARSE_NEST = 24;
const MAX_WALK_DEPTH = 8;
const MAX_BLOCKS = 3;
const MAX_TARGET = 160;
const MAX_PARAM = 80;
const MAX_LOGGED_COMMAND = 2000;
// Longer commands are sent for confirmation without analysis, so a crafted command cannot push the
// analysis past the hook timeout (a timed-out hook falls back to the normal permission flow).
const MAX_COMMAND = 64 * 1024;
const DYN = '\u0000';

// ---------------------------------------------------------------------------
// Shell lexer: words, pipelines, redirections, here-documents and substitutions
// ---------------------------------------------------------------------------

class ParseError extends Error {}

function newWord(start) {
  return { value: '', lit: '', raw: '', start, quoted: false, expansion: false, glob: false, subs: [], procSub: null };
}

function newCommand(start) {
  return { words: [], redirects: [], heredocs: [], hereStrings: [], start, end: start, text: '' };
}

function addLit(w, s) {
  w.value += s;
  w.lit += s;
}

function addDyn(w, raw) {
  w.value += raw;
  w.lit += DYN;
  w.expansion = true;
}

const ANSI_C_ESCAPES = { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', v: '\v', '\\': '\\', "'": "'", '"': '"', '?': '?' };

class Parser {
  constructor(src, nest) {
    if (nest > MAX_PARSE_NEST) throw new ParseError('nested too deeply');
    this.src = src;
    this.i = 0;
    this.nest = nest;
    this.braces = 0;
    this.heredocs = [];
  }

  parseList(closer) {
    const src = this.src;
    const pipelines = [];
    let pipeline = [];
    let cmd = null;
    let parens = 0;
    const cur = () => {
      if (!cmd) cmd = newCommand(this.i);
      return cmd;
    };
    const endCmd = () => {
      if (cmd && (cmd.words.length || cmd.redirects.length || cmd.hereStrings.length || cmd.heredocs.length)) {
        cmd.text = src.slice(cmd.start, cmd.end);
        pipeline.push(cmd);
      }
      cmd = null;
    };
    const endPipeline = () => {
      endCmd();
      if (pipeline.length) pipelines.push(pipeline);
      pipeline = [];
    };

    while (this.i < src.length) {
      const c = src[this.i];
      const n = src[this.i + 1];
      if (c === ' ' || c === '\t' || c === '\r') { this.i++; continue; }
      if (c === '\\' && n === '\n') { this.i += 2; continue; }
      if (c === '#') {
        while (this.i < src.length && src[this.i] !== '\n') this.i++;
        continue;
      }
      if (c === '\n') { this.i++; endPipeline(); this.readHeredocBodies(); continue; }
      if (c === ';') {
        const caseItemEnd = n === ';' || n === '&';
        this.i += caseItemEnd ? 2 : 1;
        if (src[this.i] === '&') this.i++;
        endPipeline();
        if (caseItemEnd) {
          const pattern = this.readCasePattern();
          if (pattern) pipelines.push([pattern]);
        }
        continue;
      }
      if (c === '&') {
        if (n === '&') { this.i += 2; endPipeline(); continue; }
        if (n === '>') { this.readRedirect(cur()); continue; }
        this.i++;
        endPipeline();
        continue;
      }
      if (c === '|') {
        if (n === '|') { this.i += 2; endPipeline(); continue; }
        this.i += n === '&' ? 2 : 1;
        endCmd();
        continue;
      }
      if ((c === '<' || c === '>') && n === '(') {
        const k = cur();
        k.words.push(this.readProcSub());
        k.end = this.i;
        continue;
      }
      if (this.redirectAhead()) { this.readRedirect(cur()); continue; }
      if (c === '(') { this.i++; parens++; endCmd(); continue; }
      if (c === ')') {
        this.i++;
        if (parens > 0) { parens--; endCmd(); continue; }
        if (closer === ')') {
          if (this.heredocs.length) throw new ParseError('unterminated here-document');
          endPipeline();
          return pipelines;
        }
        endCmd();
        continue;
      }
      const k = cur();
      k.words.push(this.readWord());
      k.end = this.i;
      if (isCaseHeader(k.words)) {
        endPipeline();
        const pattern = this.readCasePattern();
        if (pattern) pipelines.push([pattern]);
      }
    }
    if (closer) throw new ParseError('unterminated substitution');
    endPipeline();
    if (this.heredocs.length) throw new ParseError('unterminated here-document');
    return pipelines;
  }

  redirectAhead() {
    return /^\d*(?:<<<|<<-|<<|<>|<&|>&|>>|>\||<|>)/.test(this.src.slice(this.i, this.i + 12));
  }

  // A case pattern list such as "a|b)" follows "case WORD in" and every ";;", ";&" or ";;&".
  // Its words are data (expansions in them still run), so it is returned as a separate command.
  readCasePattern() {
    const src = this.src;
    while (this.i < src.length) {
      const c = src[this.i];
      if (c === ' ' || c === '\t' || c === '\r') { this.i++; continue; }
      if (c === '\n') { this.i++; this.readHeredocBodies(); continue; }
      if (c === '\\' && src[this.i + 1] === '\n') { this.i += 2; continue; }
      if (c === '#') {
        while (this.i < src.length && src[this.i] !== '\n') this.i++;
        continue;
      }
      break;
    }
    if (/^esac(?![^\s;&|()<>])/.test(src.slice(this.i, this.i + 5))) return null;
    const cmd = newCommand(this.i);
    cmd.casePattern = true;
    if (src[this.i] === '(') this.i++;
    while (this.i < src.length) {
      const c = src[this.i];
      if (c === ' ' || c === '\t' || c === '|') { this.i++; continue; }
      if (c === ')') {
        this.i++;
        cmd.end = this.i;
        cmd.text = src.slice(cmd.start, cmd.end);
        return cmd;
      }
      if ('\r\n;&<>('.includes(c)) throw new ParseError('unsupported case pattern');
      cmd.words.push(this.readWord());
    }
    throw new ParseError('unterminated case pattern');
  }

  readRedirect(cmd) {
    const m = /^(\d+|&)?(<<<|<<-|<<|<>|<&|>&|>>|>\||<|>)/.exec(this.src.slice(this.i, this.i + 16));
    this.i += m[0].length;
    const op = m[2];
    while (this.src[this.i] === ' ' || this.src[this.i] === '\t') this.i++;
    const c = this.src[this.i];
    let target;
    if ((c === '<' || c === '>') && this.src[this.i + 1] === '(') {
      target = this.readProcSub();
    } else {
      if (c === undefined || /[\n;&|()<>]/.test(c)) throw new ParseError('missing redirection target');
      target = this.readWord();
    }
    if (op === '<<' || op === '<<-') {
      const hd = { delim: target.value, strip: op === '<<-', quoted: target.quoted, body: '', subs: [] };
      cmd.heredocs.push(hd);
      this.heredocs.push(hd);
    } else if (op === '<<<') {
      cmd.hereStrings.push(target);
    } else {
      cmd.redirects.push({ op, fd: m[1] || '', target });
    }
    cmd.end = this.i;
  }

  readHeredocBodies() {
    const src = this.src;
    for (const hd of this.heredocs) {
      let body = '';
      let found = false;
      while (this.i < src.length) {
        let e = src.indexOf('\n', this.i);
        if (e < 0) e = src.length;
        let line = src.slice(this.i, e);
        this.i = Math.min(e + 1, src.length);
        if (hd.strip) line = line.replace(/^\t+/, '');
        if (line === hd.delim) { found = true; break; }
        body += line + '\n';
      }
      if (!found) throw new ParseError('unterminated here-document');
      hd.body = body;
      if (!hd.quoted) hd.subs = scanExpansions(body, this.nest + 1);
    }
    this.heredocs = [];
  }

  readWord() {
    const src = this.src;
    const w = newWord(this.i);
    while (this.i < src.length) {
      const c = src[this.i];
      if (' \t\r\n;&|<>()'.includes(c)) break;
      if (c === '\\') {
        const n = src[this.i + 1];
        if (n === '\n') { this.i += 2; continue; }
        if (n === undefined) { this.i++; continue; }
        addLit(w, n);
        w.quoted = true;
        this.i += 2;
        continue;
      }
      if (c === "'") {
        const e = src.indexOf("'", this.i + 1);
        if (e < 0) throw new ParseError('unterminated quote');
        addLit(w, src.slice(this.i + 1, e));
        w.quoted = true;
        this.i = e + 1;
        continue;
      }
      if (c === '$' && src[this.i + 1] === "'") { this.readAnsiC(w); continue; }
      if (c === '"') { this.i++; this.readDquoted(w, '"'); w.quoted = true; continue; }
      if (c === '`') { this.readBacktick(w); continue; }
      if (c === '$' && this.readDollar(w)) continue;
      if (c === '*' || c === '?' || c === '[') w.glob = true;
      addLit(w, c);
      this.i++;
    }
    w.raw = src.slice(w.start, this.i);
    return w;
  }

  readAnsiC(w) {
    const src = this.src;
    this.i += 2;
    let s = '';
    while (this.i < src.length && src[this.i] !== "'") {
      if (src[this.i] === '\\' && this.i + 1 < src.length) {
        const n = src[this.i + 1];
        if (n in ANSI_C_ESCAPES) { s += ANSI_C_ESCAPES[n]; this.i += 2; continue; }
        let m;
        if (n === 'x' && (m = /^[0-9a-fA-F]{1,2}/.exec(src.slice(this.i + 2)))) {
          s += String.fromCharCode(parseInt(m[0], 16));
          this.i += 2 + m[0].length;
          continue;
        }
        if ((n === 'u' || n === 'U') && (m = /^[0-9a-fA-F]{1,8}/.exec(src.slice(this.i + 2)))) {
          const cp = parseInt(m[0], 16);
          s += cp <= 0x10ffff ? String.fromCodePoint(cp) : '\ufffd';
          this.i += 2 + m[0].length;
          continue;
        }
        if ((m = /^[0-7]{1,3}/.exec(src.slice(this.i + 1)))) {
          s += String.fromCharCode(parseInt(m[0], 8));
          this.i += 1 + m[0].length;
          continue;
        }
        s += '\\' + n;
        this.i += 2;
        continue;
      }
      s += src[this.i++];
    }
    if (this.i >= src.length) throw new ParseError('unterminated quote');
    this.i++;
    addLit(w, s);
    w.quoted = true;
  }

  readDquoted(w, term) {
    const src = this.src;
    while (this.i < src.length) {
      const c = src[this.i];
      if (term && c === term) { this.i++; return; }
      if (c === '\\') {
        const n = src[this.i + 1];
        if (n === '\n') { this.i += 2; continue; }
        if (n !== undefined && '$`"\\'.includes(n)) { addLit(w, n); this.i += 2; continue; }
        addLit(w, '\\');
        this.i++;
        continue;
      }
      if (c === '`') { this.readBacktick(w); continue; }
      if (c === '$' && this.readDollar(w)) continue;
      addLit(w, c);
      this.i++;
    }
    if (term) throw new ParseError('unterminated quote');
  }

  readDollar(w) {
    const src = this.src;
    const start = this.i;
    const n = src[this.i + 1];
    if (n === '(') {
      if (src[this.i + 2] === '(') { this.readArithmetic(w); return true; }
      this.i += 2;
      w.subs.push(this.parseNested());
      addDyn(w, src.slice(start, this.i));
      return true;
    }
    if (n === '{') {
      if (this.nest + this.braces >= MAX_PARSE_NEST) throw new ParseError('nested too deeply');
      this.braces++;
      this.i += 2;
      let depth = 1;
      const inner = newWord(this.i);
      while (this.i < src.length && depth > 0) {
        const c = src[this.i];
        if (c === '\\') { this.i += 2; continue; }
        if (c === "'") {
          const e = src.indexOf("'", this.i + 1);
          if (e < 0) throw new ParseError('unterminated quote');
          this.i = e + 1;
          continue;
        }
        if (c === '"') { this.i++; this.readDquoted(inner, '"'); continue; }
        if (c === '`') { this.readBacktick(inner); continue; }
        if (c === '$' && (src[this.i + 1] === '(' || src[this.i + 1] === '{')) { this.readDollar(inner); continue; }
        if (c === '{') depth++;
        else if (c === '}') depth--;
        this.i++;
      }
      if (depth > 0) throw new ParseError('unterminated parameter expansion');
      this.braces--;
      w.subs.push(...inner.subs);
      addDyn(w, src.slice(start, this.i));
      return true;
    }
    if (n !== undefined && /[A-Za-z0-9_@*#?$!-]/.test(n)) {
      this.i++;
      if (/[A-Za-z_]/.test(n)) {
        while (this.i < src.length && /[A-Za-z0-9_]/.test(src[this.i])) this.i++;
      } else {
        this.i++;
      }
      addDyn(w, src.slice(start, this.i));
      return true;
    }
    return false;
  }

  readArithmetic(w) {
    const src = this.src;
    const start = this.i;
    this.i += 3;
    const innerStart = this.i;
    let depth = 2;
    while (this.i < src.length && depth > 0) {
      if (src[this.i] === '(') depth++;
      else if (src[this.i] === ')') depth--;
      this.i++;
    }
    if (depth > 0) throw new ParseError('unterminated arithmetic expansion');
    // $(( can also open a command substitution that starts with a subshell, so the inner text
    // is classified as a script as well when it parses.
    try {
      const script = parse(src.slice(innerStart, this.i - 2), this.nest + 1);
      for (const pl of script) for (const c of pl) c.arithmetic = true;
      w.subs.push(script);
    } catch (e) {
      if (!(e instanceof ParseError)) throw e;
    }
    addDyn(w, src.slice(start, this.i));
  }

  readBacktick(w) {
    const src = this.src;
    const start = this.i;
    this.i++;
    let content = '';
    while (this.i < src.length && src[this.i] !== '`') {
      if (src[this.i] === '\\' && this.i + 1 < src.length && '`\\$'.includes(src[this.i + 1])) {
        content += src[this.i + 1];
        this.i += 2;
        continue;
      }
      content += src[this.i++];
    }
    if (this.i >= src.length) throw new ParseError('unterminated backquote');
    this.i++;
    w.subs.push(parse(content, this.nest + 1));
    addDyn(w, src.slice(start, this.i));
  }

  readProcSub() {
    const w = newWord(this.i);
    this.i += 2;
    const sub = this.parseNested();
    w.subs.push(sub);
    w.procSub = sub;
    addDyn(w, this.src.slice(w.start, this.i));
    w.raw = this.src.slice(w.start, this.i);
    return w;
  }

  parseNested() {
    const saved = this.heredocs;
    this.heredocs = [];
    this.nest++;
    if (this.nest > MAX_PARSE_NEST) throw new ParseError('nested too deeply');
    const script = this.parseList(')');
    this.nest--;
    this.heredocs = saved;
    return script;
  }
}

function parse(src, nest = 0) {
  return new Parser(src, nest).parseList(null);
}

function scanExpansions(text, nest) {
  const p = new Parser(text, nest);
  const w = newWord(0);
  p.readDquoted(w, null);
  return w.subs;
}

// ---------------------------------------------------------------------------
// Command resolution: strip assignments, keywords and wrappers to find the real program
// ---------------------------------------------------------------------------

const ASSIGNMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=/;
const CONTROL_WORDS = new Set(['if', 'then', 'else', 'elif', 'fi', 'while', 'until', 'for', 'do', 'done', 'esac', 'select', '!', '{', '}', 'coproc']);
const PRIVILEGED = new Set(['sudo', 'doas', 'pkexec', 'su', 'run0']);

function isCaseHeader(words) {
  let j = 0;
  while (j < words.length && CONTROL_WORDS.has(words[j].raw)) j++;
  return words.length === j + 3 && words[j].raw === 'case' && words[j + 2].raw === 'in';
}

function execName(w) {
  if (w.procSub) return null;
  const base = w.lit.slice(w.lit.lastIndexOf('/') + 1);
  if (base.includes(DYN)) return null;
  return base.toLowerCase();
}

function skipOptions(words, i, valueOpts = []) {
  while (i < words.length) {
    const v = words[i].value;
    if (v === '--') return i + 1;
    if (!v.startsWith('-') || v === '-') return i;
    i += valueOpts.includes(v) ? 2 : 1;
  }
  return i;
}

function payloadFrom(words, start, head) {
  return [head, ...words.slice(start).map((w) => w.raw)].filter((s) => s !== '').join(' ');
}

const RUNNERS = {
  uv: {
    verbs: ['run'],
    value: [
      '--with', '--with-requirements', '--with-editable', '--python', '-p', '--project', '--directory', '--package',
      '--extra', '--group', '--env-file', '--index', '--index-url',
    ],
  },
  poetry: { verbs: ['run'] },
  pipenv: { verbs: ['run'] },
  pdm: { verbs: ['run'] },
  hatch: { verbs: ['run'] },
  rye: { verbs: ['run'] },
  bundle: { verbs: ['exec'] },
  devbox: { verbs: ['run'] },
  pnpm: { verbs: ['exec'] },
  conda: { verbs: ['run'], value: ['-n', '--name', '-p', '--prefix'] },
  direnv: { verbs: ['exec'], skipPositional: 1 },
  mise: { verbs: ['exec', 'x'], untilDoubleDash: true },
  asdf: { verbs: ['exec'] },
};

function runnerWrapper(spec) {
  return (w, i) => {
    if (!w[i] || !spec.verbs.includes(w[i].value)) return { notWrapper: true };
    i++;
    if (spec.untilDoubleDash) {
      const dd = w.findIndex((x, k) => k >= i && x.value === '--');
      if (dd >= 0) return { next: dd + 1 };
    }
    i = skipOptions(w, i, spec.value || []);
    return { next: i + (spec.skipPositional || 0) };
  };
}

const SUDO_VALUE = [
  '-u', '-g', '-h', '-p', '-C', '-D', '-r', '-t', '-U', '-T', '-R', '--user', '--group', '--host', '--prompt',
  '--chdir', '--role', '--type', '--other-user', '--close-from', '--chroot', '--command-timeout',
];
const XARGS_VALUE = [
  '-I', '-L', '-n', '-P', '-s', '-d', '-E', '-a', '--max-args', '--max-procs', '--delimiter', '--arg-file',
  '--max-chars', '--eof', '--replace', '--max-lines', '--process-slot-var',
];
const PARALLEL_VALUE = [
  '-j', '--jobs', '-S', '--sshlogin', '--slf', '--sshloginfile', '-a', '--arg-file', '--colsep', '-C', '-d',
  '--delimiter', '-I', '--replace', '-n', '--max-args', '-N', '--joblog', '--results', '--res', '--tmpdir',
  '--timeout', '--delay', '-L', '--max-lines', '--load', '--memfree', '--tagstring', '--workdir', '--wd',
  '--basefile', '--bf', '--env', '--retries', '--halt', '-E', '--eof',
];

const WRAPPERS = {
  sudo: (w, i) => {
    const vals = w.slice(i).map((x) => x.value);
    if (vals.some((v) => ['-l', '-v', '-k', '-K', '-V', '--list', '--validate', '--version'].includes(v))) return { noop: true };
    const next = skipOptions(w, i, SUDO_VALUE);
    return { next, chdir: w.slice(i, next).some((x) => x.value === '-D' || x.value.startsWith('--chdir')) };
  },
  doas: (w, i) => ({ next: skipOptions(w, i, ['-u', '-C']) }),
  pkexec: (w, i) => ({ next: skipOptions(w, i, ['--user']) }),
  run0: (w, i) => ({ next: skipOptions(w, i, ['-u', '--user', '-D', '--chdir', '--description', '--slice', '--unit', '--property']) }),
  su: (w, i) => {
    for (let k = i; k < w.length; k++) {
      const v = w[k].value;
      if (v === '-c' || v === '--command' || /^-[a-z]*c$/.test(v)) return { payload: w[k + 1] ? w[k + 1].value : '' };
      if (v.startsWith('--command=')) return { payload: v.slice(10) };
      if (v === '-s' || v === '--shell' || v === '-g' || v === '-G' || v === '--group') k++;
    }
    return {};
  },
  env: (w, i) => {
    let chdir = false;
    while (i < w.length) {
      const v = w[i].value;
      if (v === '--') { i++; break; }
      if (v === '-S' || v === '--split-string') return { payload: payloadFrom(w, i + 2, w[i + 1] ? w[i + 1].value : '') };
      if (v.startsWith('--split-string=')) return { payload: payloadFrom(w, i + 1, v.slice(15)) };
      if (/^-[iv0]*S./.test(v)) return { payload: payloadFrom(w, i + 1, v.slice(v.indexOf('S') + 1)) };
      if (v === '-C' || v.startsWith('--chdir')) chdir = true;
      if (['-u', '--unset', '-C', '--chdir'].includes(v)) { i += 2; continue; }
      if (v.startsWith('-')) { i++; continue; }
      if (ASSIGNMENT_RE.test(w[i].raw)) { i++; continue; }
      break;
    }
    return { next: i, chdir };
  },
  nohup: (w, i) => ({ next: i }),
  busybox: (w, i) => ({ next: i }),
  arch: (w, i) => ({ next: skipOptions(w, i, ['-arch', '-e', '-d']) }),
  builtin: (w, i) => ({ next: i }),
  noglob: (w, i) => ({ next: i }),
  nocorrect: (w, i) => ({ next: i }),
  chronic: (w, i) => ({ next: i }),
  unbuffer: (w, i) => ({ next: i }),
  setsid: (w, i) => ({ next: skipOptions(w, i) }),
  time: (w, i) => ({ next: skipOptions(w, i, ['-f', '-o', '--format', '--output']) }),
  nice: (w, i) => ({ next: skipOptions(w, i, ['-n', '--adjustment']) }),
  ionice: (w, i) => ({ next: skipOptions(w, i, ['-c', '-n', '--class', '--classdata']) }),
  stdbuf: (w, i) => ({ next: skipOptions(w, i, ['-i', '-o', '-e', '--input', '--output', '--error']) }),
  caffeinate: (w, i) => ({ next: skipOptions(w, i, ['-t', '-w']) }),
  timeout: (w, i) => ({ next: skipOptions(w, i, ['-k', '-s', '--kill-after', '--signal']) + 1 }),
  command: (w, i) => {
    const j = skipOptions(w, i);
    if (w.slice(i, j).some((x) => /^-[a-zA-Z]*[vV]/.test(x.value))) return {};
    return { next: j };
  },
  exec: (w, i) => ({ next: skipOptions(w, i, ['-a']) }),
  xargs: (w, i) => ({ next: skipOptions(w, i, XARGS_VALUE) }),
  // GNU parallel: "parallel rm -rf ::: a b" or "parallel 'rm -rf {}' ::: a b".
  parallel: (w, i) => {
    const j = skipOptions(w, i, PARALLEL_VALUE);
    if (w[j] && /\s/.test(w[j].value)) {
      const end = w.findIndex((x, k) => k > j && /^:{3,4}\+?$/.test(x.value));
      return { payload: w.slice(j, end >= 0 ? end : w.length).map((x) => x.value).join(' ') };
    }
    return { next: j };
  },
  flock: (w, i) => {
    let sawFile = false;
    while (i < w.length) {
      const v = w[i].value;
      if (v === '-c' || v === '--command') return { payload: w[i + 1] ? w[i + 1].value : '' };
      if (['-w', '--timeout', '-E', '--conflict-exit-code'].includes(v)) { i += 2; continue; }
      if (v.startsWith('-')) { i++; continue; }
      if (!sawFile) { sawFile = true; i++; continue; }
      return { next: i };
    }
    return {};
  },
  watch: (w, i) => {
    let execMode = false;
    while (i < w.length) {
      const v = w[i].value;
      if (v === '--') { i++; break; }
      if (v === '-x' || v === '--exec') { execMode = true; i++; continue; }
      if (['-n', '--interval', '-q', '--equexit'].includes(v)) { i += 2; continue; }
      if (v.startsWith('-')) { i++; continue; }
      break;
    }
    if (execMode) return { next: i };
    return { payload: w.slice(i).map((x) => x.value).join(' ') };
  },
};
for (const [name, spec] of Object.entries(RUNNERS)) WRAPPERS[name] = runnerWrapper(spec);

function resolveHead(words) {
  const res = { privileged: [], viaXargs: false, chdir: false, exec: null, execWord: null, argv: [], dynamic: false, payload: undefined };
  let i = 0;
  while (i < words.length) {
    const w = words[i];
    if (ASSIGNMENT_RE.test(w.raw)) { i++; continue; }
    if (w.raw === 'function') { i += 2; continue; }
    // "case WORD in PATTERN" holds only data; the commands after "PATTERN)" are parsed separately.
    if (w.raw === 'case') return res;
    if (CONTROL_WORDS.has(w.raw)) { i++; continue; }
    const name = execName(w);
    if (name === null) { res.dynamic = true; return res; }
    const wrapper = Object.prototype.hasOwnProperty.call(WRAPPERS, name) ? WRAPPERS[name] : null;
    const r = wrapper ? wrapper(words, i + 1) : { notWrapper: true };
    if (r.notWrapper) {
      res.exec = name;
      res.execWord = w;
      res.argv = words.slice(i + 1);
      return res;
    }
    if (r.noop) return res;
    if (PRIVILEGED.has(name)) res.privileged.push(name);
    if (name === 'xargs') res.viaXargs = true;
    if (r.chdir) res.chdir = true;
    if (r.payload !== undefined) { res.payload = r.payload; return res; }
    if (r.next === undefined || r.next >= words.length) return res;
    i = r.next;
  }
  return res;
}

// ---------------------------------------------------------------------------
// Analysis
// ---------------------------------------------------------------------------

const SEVERITY = ['error', 'downloadExec', 'system', 'delete', 'network', 'git', 'permissions', 'cloud', 'install', 'opaque'];
const CATEGORY_KEYS = ['delete', 'network', 'downloadExec', 'install', 'git', 'permissions', 'cloud', 'system', 'opaque'];

const INVISIBLE_RANGES = [
  [0x00, 0x08], [0x0b, 0x1f], [0x7f, 0x9f], [0xad, 0xad], [0x61c, 0x61c], [0x180e, 0x180e], [0x200b, 0x200f],
  [0x2028, 0x202e], [0x2060, 0x206f], [0xfeff, 0xfeff], [0xfff9, 0xfffb],
];

function visible(ch) {
  const cp = ch.codePointAt(0);
  if (!INVISIBLE_RANGES.some(([a, b]) => cp >= a && cp <= b)) return ch;
  return `<U+${cp.toString(16).toUpperCase().padStart(4, '0')}>`;
}

// Control and bidirectional-format characters could hide or reorder text in the prompt.
// Only the head of a long string is converted, so the cost does not grow with the command length.
function displayText(s, max) {
  const str = String(s);
  const cut = str.length > max * 4;
  const head = cut ? str.slice(0, max * 4) : str;
  const t = Array.from(head.replace(/[\t\n\r]+/g, ' '), visible).join('').replace(/ {2,}/g, ' ').trim();
  const chars = Array.from(t);
  if (chars.length > max || (cut && chars.length >= max)) return chars.slice(0, max - 1).join('') + '…';
  return cut ? t + '…' : t;
}

function addFinding(ctx, category, key, target, params = {}) {
  const t = displayText(target || ctx.command, MAX_TARGET);
  const id = `${category}|${key}|${t}`;
  if (ctx.seen.has(id)) return;
  ctx.seen.add(id);
  const p = {};
  for (const [k, v] of Object.entries(params)) p[k] = typeof v === 'string' ? displayText(v, MAX_PARAM) : v;
  ctx.findings.push({ category, key, target: t, params: p });
}

function add(h, category, key, params) {
  if (h.target === undefined) {
    let target = h.cmd.text;
    if (h.index > 0) {
      const parts = [];
      let len = 0;
      for (let k = 0; k <= h.index && len <= MAX_TARGET * 4; k++) {
        parts.push(h.pipeline[k].text);
        len += h.pipeline[k].text.length + 3;
      }
      target = parts.join(' | ');
    }
    h.target = displayText(target, MAX_TARGET);
  }
  addFinding(h.ctx, category, key, h.target, params);
}

function analyze(command, options = {}) {
  const ctx = {
    command,
    config: options.config || defaultConfig(),
    cwd: options.cwd || '',
    gitInfo: options.gitInfo || gitPushInfo,
    findings: [],
    seen: new Set(),
    downloaded: new Set(),
    upstream: new Map(),
    cwdChanged: false,
    gitOverride: false,
  };
  if (command.length > MAX_COMMAND) {
    addFinding(ctx, 'opaque', 'too-long', command, { length: command.length });
    return ctx.findings;
  }
  walkString(command, ctx, 0, command);
  return ctx.findings;
}

function walkString(text, ctx, depth, target) {
  if (depth > MAX_WALK_DEPTH) { addFinding(ctx, 'opaque', 'too-deep', target); return; }
  let script;
  try {
    script = parse(text, depth);
  } catch (e) {
    if (!(e instanceof ParseError)) throw e;
    addFinding(ctx, 'opaque', 'unparsable', target);
    return;
  }
  walkScript(script, ctx, depth);
}

function commandWords(cmd) {
  return [...cmd.words, ...cmd.redirects.map((r) => r.target), ...cmd.hereStrings];
}

function walkScript(script, ctx, depth) {
  if (depth > MAX_WALK_DEPTH) { addFinding(ctx, 'opaque', 'too-deep', ''); return; }
  for (const pipeline of script) {
    pipeline.forEach((cmd, index) => {
      for (const w of commandWords(cmd)) for (const s of w.subs) walkScript(s, ctx, depth + 1);
      for (const hd of cmd.heredocs) for (const s of hd.subs) walkScript(s, ctx, depth + 1);
      classifyCommand(cmd, ctx, depth, pipeline, index, null);
    });
  }
}

function syntheticCommand(words) {
  const c = newCommand(0);
  c.words = words;
  c.text = words.map((w) => w.raw).join(' ');
  return c;
}

function classifyCommand(cmd, ctx, depth, pipeline, index, via) {
  if (cmd.casePattern) return;
  for (const r of cmd.redirects) checkRedirect(r, cmd, ctx);
  // GIT_DIR, GIT_CONFIG_* and similar change which repository or settings git push uses.
  if (cmd.words.some((w) => /^GIT_[A-Za-z0-9_]*=/.test(w.value))) ctx.gitOverride = true;
  const head = resolveHead(cmd.words);
  if (head.chdir) ctx.cwdChanged = true;
  if (head.privileged.length) addFinding(ctx, 'permissions', 'sudo', cmd.text, { name: head.privileged[0] });
  if (head.dynamic) {
    if (!cmd.arithmetic) addFinding(ctx, 'opaque', 'dynamic-exec', cmd.text);
    return;
  }
  if (head.payload !== undefined) { walkString(head.payload, ctx, depth + 1, cmd.text); return; }
  if (!head.exec) return;
  const h = { exec: head.exec, execWord: head.execWord, argv: head.argv, via: via || (head.viaXargs ? 'xargs' : null), cmd, ctx, depth, pipeline, index };
  if (h.exec === 'cd' || h.exec === 'pushd' || h.exec === 'popd') ctx.cwdChanged = true;
  if (DOWNLOADERS.has(h.exec) || upstream(h).downloader) recordSavedOutput(h);
  const handler = lookupHandler(h.exec);
  if (handler) handler(h);
  checkDownloadedExec(h);
}

// For each command in a pipeline: does an earlier command download or decode something?
// Computed once per pipeline so long pipelines stay linear.
function upstream(h) {
  if (h.index === 0 || !h.pipeline.length) return { downloader: false, decoder: false };
  let info = h.ctx.upstream.get(h.pipeline);
  if (!info) {
    info = [];
    let downloader = false;
    let decoder = false;
    for (const cmd of h.pipeline) {
      info.push({ downloader, decoder });
      const cmds = scriptCommands([[cmd]], []);
      downloader = downloader || anyHead(cmds, isDownloader);
      decoder = decoder || anyHead(cmds, isDecoder);
    }
    h.ctx.upstream.set(h.pipeline, info);
  }
  return info[h.index];
}

// "curl URL > x.sh" and "curl URL | tee x.sh" save a download just like "curl -o x.sh".
function recordSavedOutput(h) {
  for (const r of h.cmd.redirects) {
    if (['>', '>>', '>|'].includes(r.op) && ['', '1', '&'].includes(r.fd) && !r.target.procSub) h.ctx.downloaded.add(normPath(r.target.value));
  }
  if (h.exec === 'tee') for (const w of flagInfo(h.argv).positionals) h.ctx.downloaded.add(normPath(w.value));
}

function flagInfo(argv) {
  const shorts = new Set();
  const longs = new Set();
  const positionals = [];
  const flags = [];
  let endOpts = false;
  for (const w of argv) {
    const v = w.value;
    if (!endOpts && v === '--') { endOpts = true; continue; }
    if (!endOpts && v.startsWith('--')) { longs.add(v.split('=')[0]); flags.push(v); continue; }
    if (!endOpts && v.startsWith('-') && v.length > 1) {
      for (const ch of v.slice(1)) shorts.add(ch);
      flags.push(v);
      continue;
    }
    positionals.push(w);
  }
  return { shorts, longs, positionals, flags };
}

function normPath(p) {
  return String(p).replace(/^(\.\/)+/, '');
}

// ---- URLs and hosts ----

function hostOf(url) {
  const m = /^(?:[a-z][a-z0-9+.-]*:\/\/)?(?:[^@/?#]*@)?(\[[^\]]*\]|[^:/?#]*)/i.exec(url);
  if (!m) return '';
  return m[1].toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function isLoopbackHost(host) {
  if (!host || /[$`\u0000]/.test(host)) return false;
  return host === 'localhost' || host.endsWith('.localhost') || host === '::1' || host === '0.0.0.0' || /^127(\.\d{1,3}){1,3}$/.test(host);
}

function isLoopbackUrl(url) {
  return isLoopbackHost(hostOf(url));
}

function urlBasename(url) {
  const m = /^(?:[a-z][a-z0-9+.-]*:\/\/)?[^/?#]*(\/[^?#]*)?/i.exec(url);
  if (!m || !m[1]) return 'index.html';
  const base = m[1].slice(m[1].lastIndexOf('/') + 1);
  return base || 'index.html';
}

function isRemoteSpec(v) {
  if (v.startsWith('-') || v.startsWith('/') || v.startsWith('.')) return false;
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(v) || /^[^/\s:]+:/.test(v);
}

function remoteHost(v) {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return hostOf(v);
  return v.slice(0, v.indexOf(':')).replace(/^.*@/, '');
}

// ---- delete ----

function isRiskyTarget(w) {
  const v = w.value;
  return w.glob || w.expansion || w.lit.startsWith('~') || ['/', '.', '..', '*'].includes(v) || v.startsWith('../') || /^\/[^/]+\/?$/.test(v);
}

function hRm(h) {
  const fi = flagInfo(h.argv);
  if (h.via === 'xargs') return add(h, 'delete', 'xargs-rm');
  if (h.via === 'find') return add(h, 'delete', 'find-exec');
  if (fi.shorts.has('r') || fi.shorts.has('R') || fi.longs.has('--recursive')) {
    return add(h, 'delete', 'recursive', { flags: ['rm', ...fi.flags].join(' ') });
  }
  // rm only prompts when stdin is a terminal, which the Bash tool never is, so -f changes nothing here.
  if (fi.positionals.some(isRiskyTarget)) add(h, 'delete', 'risky-target');
}

function hFind(h) {
  const a = h.argv;
  for (let k = 0; k < a.length; k++) {
    const v = a[k].value;
    if (v === '-delete') add(h, 'delete', 'find-delete');
    if (['-exec', '-execdir', '-ok', '-okdir'].includes(v)) {
      let e = k + 1;
      while (e < a.length && a[e].value !== ';' && !(a[e].value === '+' && a[e - 1].value === '{}')) e++;
      const sub = a.slice(k + 1, e);
      if (sub.length) classifyCommand(syntheticCommand(sub), h.ctx, h.depth + 1, [], 0, 'find');
      k = e;
    }
  }
}

// fd -x / -X: every argument after the flag (up to ";") is the command to run.
function hFd(h) {
  const a = h.argv;
  for (let k = 0; k < a.length; k++) {
    if (!['-x', '--exec', '-X', '--exec-batch'].includes(a[k].value)) continue;
    let e = k + 1;
    while (e < a.length && a[e].value !== ';') e++;
    const sub = a.slice(k + 1, e);
    if (sub.length) classifyCommand(syntheticCommand(sub), h.ctx, h.depth + 1, [], 0, 'find');
    k = e;
  }
}

const RSYNC_VALUE = [
  '-e', '--rsh', '--exclude', '--include', '--exclude-from', '--include-from', '--files-from', '-f', '--filter',
  '--port', '--password-file', '--log-file', '--backup-dir', '--suffix', '--chmod', '--chown', '-T', '--temp-dir',
  '--link-dest', '--compare-dest', '--copy-dest', '--bwlimit', '--timeout', '--max-size', '--min-size',
  '--partial-dir', '--rsync-path',
];

function hRsync(h) {
  const pos = [];
  let del = false;
  for (let k = 0; k < h.argv.length; k++) {
    const v = h.argv[k].value;
    if (v === '--del' || v.startsWith('--delete') || v === '--remove-source-files') del = true;
    if (RSYNC_VALUE.includes(v)) { k++; continue; }
    if (v.startsWith('-')) continue;
    pos.push(v);
  }
  if (del) add(h, 'delete', 'rsync-delete');
  const remotes = pos.filter(isRemoteSpec);
  if (!remotes.length) return;
  const dest = pos[pos.length - 1];
  const sending = isRemoteSpec(dest);
  add(h, 'network', sending ? 'rsync-send' : 'rsync-receive', { host: remoteHost(sending ? dest : remotes[0]) });
}

// ---- network ----

const CURL_VALUE_SHORT = new Set('AbcCdDeEFHKmoPQrtTuUwxXyYz'.split(''));
const CURL_SEND_SHORT = new Set(['d', 'F', 'T']);
const CURL_SEND_LONG = new Set([
  '--data', '--data-ascii', '--data-binary', '--data-raw', '--data-urlencode', '--form', '--form-string',
  '--upload-file', '--json',
]);
const CURL_PROXY_LONG = new Set([
  '--proxy', '--preproxy', '--socks4', '--socks4a', '--socks5', '--socks5-hostname', '--connect-to', '--resolve',
  '--proxy1.0', '--doh-url',
]);
const CURL_VALUE_LONG = new Set([
  '--request', '--url', '--config', '--output', '--header', '--user', '--user-agent', '--referer', '--cookie',
  '--cookie-jar', '--write-out', '--max-time', '--connect-timeout', '--retry', '--retry-delay', '--retry-max-time',
  '--cacert', '--capath', '--cert', '--key', '--output-dir', '--range', '--limit-rate', '--max-filesize',
  '--interface', '--dump-header', '--trace', '--trace-ascii', '--stderr', '--proxy-user', '--oauth2-bearer',
  '--aws-sigv4', '--url-query', '--variable',
]);

function parseCurl(argv) {
  const r = { send: [], method: null, urls: [], proxy: false, config: false, outputs: [], remoteName: false, dynamic: false };
  const takeNext = (k) => {
    const nw = argv[k + 1];
    if (nw && nw.expansion) r.dynamic = true;
    return nw ? nw.value : '';
  };
  for (let k = 0; k < argv.length; k++) {
    const w = argv[k];
    const v = w.value;
    if (w.expansion) r.dynamic = true;
    if (v.startsWith('--') && v.length > 2) {
      const eq = v.indexOf('=');
      // curl 8.3+: "--expand-<option>" is <option> with {{variable}} expansion in its value.
      const name = (eq > 0 ? v.slice(0, eq) : v).replace(/^--expand-/, '--');
      let val = eq > 0 ? v.slice(eq + 1) : null;
      const takes = CURL_VALUE_LONG.has(name) || CURL_SEND_LONG.has(name) || CURL_PROXY_LONG.has(name);
      if (takes && val === null) { val = takeNext(k); k++; }
      if (CURL_SEND_LONG.has(name)) r.send.push(name);
      else if (name === '--request') r.method = (val || '').toUpperCase();
      else if (name === '--url') r.urls.push(val || '');
      else if (name === '--config') r.config = true;
      else if (CURL_PROXY_LONG.has(name)) r.proxy = true;
      else if (name === '--output') r.outputs.push(val || '');
      else if (name === '--remote-name' || name === '--remote-name-all') r.remoteName = true;
      continue;
    }
    if (v.startsWith('-') && v.length > 1) {
      for (let j = 1; j < v.length; j++) {
        const ch = v[j];
        if (CURL_VALUE_SHORT.has(ch)) {
          let val = v.slice(j + 1);
          if (val === '') { val = takeNext(k); k++; }
          if (CURL_SEND_SHORT.has(ch)) r.send.push('-' + ch);
          else if (ch === 'X') r.method = val.toUpperCase();
          else if (ch === 'K') r.config = true;
          else if (ch === 'x') r.proxy = true;
          else if (ch === 'o') r.outputs.push(val);
          break;
        }
        if (ch === 'O') r.remoteName = true;
      }
      continue;
    }
    r.urls.push(v);
  }
  if (r.remoteName) for (const u of r.urls) r.outputs.push(urlBasename(u));
  return r;
}

function hCurl(h) {
  const r = parseCurl(h.argv);
  for (const o of r.outputs) if (o && o !== '-') h.ctx.downloaded.add(normPath(o));
  if (r.urls.length && !r.proxy && r.urls.every(isLoopbackUrl)) return;
  const methodSends = r.method && !['GET', 'HEAD'].includes(r.method);
  if (r.send.length || methodSends || r.config) {
    const how = [...new Set(r.send)];
    if (methodSends) how.push(`-X ${r.method}`);
    if (r.config) how.push('-K');
    return add(h, 'network', 'http-send', { tool: 'curl', how: how.join(' '), dest: r.urls.join(' ') });
  }
  if (r.dynamic) add(h, 'network', 'http-dynamic', { tool: 'curl' });
}

const WGET_VALUE_SHORT = new Set('OoaPUeiBtTwQlARDIX'.split(''));
const WGET_VALUE_LONG = new Set([
  '--output-document', '--output-file', '--append-output', '--directory-prefix', '--user-agent', '--header',
  '--post-data', '--post-file', '--method', '--body-data', '--body-file', '--input-file', '--execute', '--timeout',
  '--tries', '--wait', '--user', '--password', '--http-user', '--http-password', '--referer', '--load-cookies',
  '--save-cookies', '--base', '--config',
]);
const WGET_SEND_LONG = new Set(['--post-data', '--post-file', '--body-data', '--body-file']);

function hWget(h) {
  const send = [];
  const urls = [];
  let output = null;
  let prefix = '';
  let dynamic = false;
  let proxy = false;
  const a = h.argv;
  const handle = (name, val) => {
    if (WGET_SEND_LONG.has(name)) send.push(name);
    else if (name === '--method' && !['GET', 'HEAD'].includes(String(val).toUpperCase())) send.push(`--method=${val}`);
    else if ((name === '-e' || name === '--execute') && /^\s*(post_data|post_file|body_data|body_file|method|http_proxy|https_proxy)\s*=/i.test(val)) send.push(`-e ${val}`);
    else if (name === '--config') send.push('--config');
    else if (name === '-O' || name === '--output-document') output = val;
    else if (name === '-P' || name === '--directory-prefix') prefix = val;
  };
  for (let k = 0; k < a.length; k++) {
    const v = a[k].value;
    if (a[k].expansion) dynamic = true;
    if (v.startsWith('--') && v.length > 2) {
      const eq = v.indexOf('=');
      const name = eq > 0 ? v.slice(0, eq) : v;
      let val = eq > 0 ? v.slice(eq + 1) : null;
      if (val === null && WGET_VALUE_LONG.has(name)) { val = a[k + 1] ? a[k + 1].value : ''; k++; }
      if (/^--(https?-)?proxy$/.test(name) && val !== 'off') proxy = true;
      handle(name, val);
      continue;
    }
    if (v.startsWith('-') && v.length > 1) {
      if (/^-n[a-zA-Z]$/.test(v)) continue;
      for (let j = 1; j < v.length; j++) {
        const ch = v[j];
        if (WGET_VALUE_SHORT.has(ch)) {
          let val = v.slice(j + 1);
          if (val === '') { val = a[k + 1] ? a[k + 1].value : ''; k++; }
          handle('-' + ch, val);
          break;
        }
      }
      continue;
    }
    urls.push(v);
  }
  if (output !== null) {
    if (output !== '-') h.ctx.downloaded.add(normPath(output));
  } else {
    for (const u of urls) h.ctx.downloaded.add(normPath(prefix ? `${prefix.replace(/\/$/, '')}/${urlBasename(u)}` : urlBasename(u)));
  }
  if (urls.length && !proxy && urls.every(isLoopbackUrl)) return;
  if (send.length) return add(h, 'network', 'http-send', { tool: 'wget', how: send.join(' '), dest: urls.join(' ') });
  if (dynamic) add(h, 'network', 'http-dynamic', { tool: 'wget' });
}

const HTTPIE_VALUE = [
  '-a', '--auth', '-A', '--auth-type', '-o', '--output', '--session', '--session-read-only', '--verify', '--cert',
  '--cert-key', '--proxy', '--timeout', '--max-redirects', '--pretty', '-s', '--style', '-p', '--print',
  '--format-options', '--default-scheme', '--boundary', '--raw',
];

// httpie (http, https) and xh: "http [METHOD] URL [ITEM ...]". Items such as k=v, k:=json and
// k@file are request data; "Header:value" and "k==v" are not.
function hHttpie(h) {
  const a = h.argv;
  const pos = [];
  const send = [];
  let proxy = false;
  let ignoreStdin = false;
  for (let k = 0; k < a.length; k++) {
    const v = a[k].value;
    if (v.startsWith('-') && v.length > 1) {
      const name = v.split('=')[0];
      if (name === '--raw') send.push('--raw');
      if (name === '--proxy') proxy = true;
      if (name === '--ignore-stdin' || name === '-I') ignoreStdin = true;
      if (HTTPIE_VALUE.includes(v)) k++;
      continue;
    }
    pos.push(v);
  }
  let urlAt = 0;
  if (pos.length > 1 && (/^[A-Z]+$/.test(pos[0]) || /^(get|post|put|patch|delete|head|options)$/.test(pos[0]))) {
    urlAt = 1;
    if (!['GET', 'HEAD', 'OPTIONS'].includes(pos[0].toUpperCase())) send.push(pos[0].toUpperCase());
  }
  const url = pos[urlAt] || '';
  for (const item of pos.slice(urlAt + 1)) {
    const m = /:=@|=@|:=|==|=|@|:/.exec(item);
    if (m && m[0] !== '==' && m[0] !== ':') { send.push(item); break; }
  }
  const stdin = h.index > 0 || h.cmd.redirects.some((r) => r.op === '<') || h.cmd.heredocs.length || h.cmd.hereStrings.length;
  if (stdin && !ignoreStdin) send.push('stdin');
  const local = url.startsWith(':') || isLoopbackUrl(url);
  if (send.length && !(local && !proxy)) add(h, 'network', 'http-send', { tool: h.exec, how: send.join(' '), dest: url });
}

function hScp(h) {
  const VALUE = 'cDFiJlLoPSX';
  const pos = [];
  const a = h.argv;
  for (let k = 0; k < a.length; k++) {
    const v = a[k].value;
    if (v === '--') { pos.push(...a.slice(k + 1).map((w) => w.value)); break; }
    if (v.startsWith('-') && v.length > 1) {
      const last = v[v.length - 1];
      if (VALUE.includes(last) && v.length === 2) k++;
      continue;
    }
    pos.push(v);
  }
  const remotes = pos.filter(isRemoteSpec);
  if (!remotes.length) return;
  const dest = pos[pos.length - 1];
  const sending = isRemoteSpec(dest);
  add(h, 'network', sending ? 'scp-send' : 'scp-receive', { host: remoteHost(sending ? dest : remotes[0]) });
}

function hRemoteSession(h) {
  if (h.argv.some((w) => ['-V', '--version', '--help', '-h'].includes(w.value))) return;
  add(h, 'network', 'remote-session', { tool: h.exec });
}

function hNetcat(h) {
  const VALUE = 'pswiqxXeOITVWMmc';
  const hosts = [];
  let exec = false;
  const a = h.argv;
  for (let k = 0; k < a.length; k++) {
    const v = a[k].value;
    if (v.startsWith('-') && v.length > 1) {
      const last = v[v.length - 1];
      if (/[ec]/.test(v.slice(1)) && h.exec !== 'telnet') exec = true;
      if (v.startsWith('--')) {
        if (/^--(exec|sh-exec|lua-exec)/.test(v)) exec = true;
        continue;
      }
      if (VALUE.includes(last)) k++;
      continue;
    }
    if (!/^\d+(-\d+)?$/.test(v)) hosts.push(v);
  }
  if (!exec && hosts.length && hosts.every(isLoopbackHost)) return;
  add(h, 'network', 'raw-connection', { tool: h.exec });
}

function hSocat(h) {
  let external = false;
  for (const w of h.argv) {
    const v = w.value;
    if (v.startsWith('-')) continue;
    if (/^(exec|system):/i.test(v)) external = true;
    const m = /^(?:tcp|tcp4|tcp6|udp|udp4|udp6|openssl|ssl|socks4|socks4a|socks5|proxy|sctp|dccp)(?:-connect)?:([^:,]+)/i.exec(v);
    if (m && !isLoopbackHost(m[1].toLowerCase().replace(/^\[|\]$/g, ''))) external = true;
  }
  if (external) add(h, 'network', 'raw-connection', { tool: 'socat' });
}

function hSsh(h) {
  const VALUE = 'BbcDEeFIiJLlmOoPpQRSWw';
  const a = h.argv;
  let k = 0;
  for (; k < a.length; k++) {
    const v = a[k].value;
    if (v === '--') { k++; break; }
    if (!v.startsWith('-') || v.length < 2) break;
    if (/^-[a-zA-Z]*[VGQ]/.test(v)) return;
    if (VALUE.includes(v[v.length - 1])) k++;
  }
  const host = a[k];
  if (!host) return;
  const rest = a.slice(k + 1);
  const remoteCmd = rest.map((w) => w.value).join(' ');
  const piped = h.index > 0 || h.cmd.redirects.some((r) => r.op === '<' || r.op === '<>') || h.cmd.heredocs.length > 0 || h.cmd.hereStrings.length > 0;
  const hostName = host.value.replace(/^.*@/, '');
  add(h, 'network', piped ? 'ssh-send' : remoteCmd ? 'ssh-exec' : 'ssh-login', { host: hostName });
  if (remoteCmd) walkString(remoteCmd, h.ctx, h.depth + 1, remoteCmd);
}

function checkRedirect(r, cmd, ctx) {
  const t = r.target.value;
  const m = /^\/dev\/(tcp|udp)\/([^/]+)\//.exec(t);
  if (m && !isLoopbackHost(m[2].toLowerCase())) addFinding(ctx, 'network', 'dev-tcp', cmd.text, { host: m[2] });
  const writes = ['>', '>>', '>|', '<>'].includes(r.op);
  if (writes && /^\/dev\/(r?disk\d|sd[a-z]|hd[a-z]|nvme\d|mmcblk\d|xvd[a-z]|vd[a-z]|md\d|dm-\d|mapper\/)/.test(t)) {
    addFinding(ctx, 'system', 'device-write', cmd.text);
  }
}

// ---- download and execute ----

const DOWNLOADERS = new Set(['curl', 'wget', 'fetch', 'http', 'https', 'xh', 'aria2c']);
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'mksh', 'ash', 'fish']);

function scriptCommands(script, out, depth = 0) {
  if (depth > MAX_WALK_DEPTH) return out;
  for (const pl of script) {
    for (const cmd of pl) {
      out.push(cmd);
      for (const w of commandWords(cmd)) for (const s of w.subs) scriptCommands(s, out, depth + 1);
    }
  }
  return out;
}

function anyHead(commands, pred) {
  return commands.some((c) => {
    const hd = resolveHead(c.words);
    return hd.exec !== null && pred(hd);
  });
}

function isDownloader(hd) {
  return DOWNLOADERS.has(hd.exec);
}

function isDecoder(hd) {
  const vals = hd.argv.map((w) => w.value);
  if (hd.exec === 'base64') return vals.some((v) => v === '--decode' || /^-[a-zA-Z]*[dD][a-zA-Z]*$/.test(v));
  if (hd.exec === 'xxd') return vals.some((v) => /^-[a-z]*r/.test(v));
  if (hd.exec === 'openssl') return vals.includes('-d') || vals.includes('-decode');
  return hd.exec === 'uudecode';
}

function checkFetched(h, scripts, key) {
  const cmds = [];
  for (const s of scripts) scriptCommands(s, cmds);
  if (anyHead(cmds, isDownloader)) { add(h, 'downloadExec', key); return true; }
  if (anyHead(cmds, isDecoder)) { add(h, 'opaque', 'decoded-exec'); return true; }
  return false;
}

function stdinProgram(h, kind) {
  const up = upstream(h);
  const cmds = [];
  for (const r of h.cmd.redirects) if ((r.op === '<' || r.op === '<>') && r.target.procSub) scriptCommands(r.target.procSub, cmds);
  if (up.downloader || anyHead(cmds, isDownloader)) return add(h, 'downloadExec', 'pipe');
  if (up.decoder || anyHead(cmds, isDecoder)) return add(h, 'opaque', 'decoded-exec');
  const file = h.cmd.redirects.find((r) => r.op === '<' && !r.target.procSub);
  if (file && h.ctx.downloaded.has(normPath(file.target.value))) return add(h, 'downloadExec', 'file', { file: file.target.value });
  if (kind === 'shell' && (h.index > 0 || cmds.length)) add(h, 'opaque', 'pipe-to-shell');
}

function stdinBodies(h) {
  return [...h.cmd.heredocs.map((d) => d.body), ...h.cmd.hereStrings.map((w) => w.value)];
}

function hShell(h) {
  const a = h.argv;
  let k = 0;
  let cFlag = false;
  let stdinFlag = false;
  while (k < a.length) {
    const v = a[k].value;
    if (v === '--' || v === '-') { if (v === '-') stdinFlag = true; k++; break; }
    if (v === '--command' && h.exec === 'fish') { cFlag = true; k++; break; }
    if (v.startsWith('--command=') && h.exec === 'fish') return runPayload(h, [a[k]], v.slice(10));
    if (/^[-+]/.test(v) && v.length > 1) {
      if (v.startsWith('--')) { k += ['--rcfile', '--init-file'].includes(v) ? 2 : 1; continue; }
      const letters = v.slice(1);
      // -n (noexec) only checks the syntax.
      if (v[0] === '-' && letters.includes('n')) return;
      if (letters.includes('c')) cFlag = true;
      if (letters.includes('s')) stdinFlag = true;
      k += /[oO]$/.test(letters) ? 2 : 1;
      continue;
    }
    break;
  }
  if (cFlag) {
    if (a[k]) runPayload(h, [a[k]], a[k].value);
    return;
  }
  const script = stdinFlag ? null : a[k];
  if (script) {
    if (script.procSub) checkFetched(h, [script.procSub], 'procsub');
    return;
  }
  const bodies = stdinBodies(h);
  for (const b of bodies) walkString(b, h.ctx, h.depth + 1, h.cmd.text);
  if (!bodies.length) stdinProgram(h, 'shell');
}

// A payload made only of command substitutions, such as eval "$(ssh-agent -s)", runs the output of
// commands that were already classified; only downloaded or decoded output is flagged for it.
function runPayload(h, words, text) {
  for (const w of words) checkFetched(h, w.subs, 'subst');
  const lit = words.map((w) => w.lit).join(' ');
  if (lit.trim() !== '' && lit.replace(/[\u0000\s]/g, '') === '') {
    if (!words.some((w) => w.subs.length)) add(h, 'opaque', 'dynamic-exec');
    return;
  }
  walkString(text, h.ctx, h.depth + 1, h.cmd.text);
}

function hEval(h) {
  if (h.argv.length) runPayload(h, h.argv, h.argv.map((w) => w.value).join(' '));
}

function hTrap(h) {
  const k = skipOptions(h.argv, 0);
  const action = h.argv[k];
  if (action && h.argv[k + 1] && action.value !== '-') runPayload(h, [action], action.value);
}

function hSource(h) {
  const f = h.argv[0];
  if (f && f.procSub) checkFetched(h, [f.procSub], 'procsub');
}

function checkDownloadedExec(h) {
  const d = h.ctx.downloaded;
  if (!d.size || !h.execWord) return;
  const ev = h.execWord.value;
  if (ev.includes('/') && d.has(normPath(ev))) return add(h, 'downloadExec', 'file', { file: ev });
  if (SHELLS.has(h.exec) || interpreterLang(h.exec) || h.exec === 'source' || h.exec === '.') {
    const first = h.argv.find((w) => !w.value.startsWith('-'));
    if (first && d.has(normPath(first.value))) add(h, 'downloadExec', 'file', { file: first.value });
  }
}

// ---- interpreters (python -c, node -e, ...) ----

const INLINE_DANGER_RE = new RegExp([
  /\b(?:os\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)|subprocess|pty\.spawn|shutil\.rmtree|child_process)\b/.source,
  /\b(?:execSync|execFileSync|spawnSync|Deno\.(?:Command|run)|Bun\.spawn|Open3|rmtree|remove_tree|rm_rf?)\b/.source,
  /\b(?:system|passthru|shell_exec|proc_open|popen)\s*\(|\bsystem\s+["'`]/.source,
  /rmSync\([^)]{0,200}recursive|\brm\s+-[a-zA-Z]*[rR]/.source,
].join('|'));

const INTERPRETERS = {
  python: { inline: ['-c'], value: ['-W', '-X', '-Q'] },
  node: {
    inline: ['-e', '--eval', '-p', '--print'],
    value: ['-r', '--require', '--import', '--loader', '--experimental-loader', '-C', '--conditions', '--input-type', '--env-file', '--title'],
  },
  perl: { inlineLetters: 'eE', value: ['-I', '-M', '-m'] },
  ruby: { inlineLetters: 'e', value: ['-I', '-r'] },
  php: { inline: ['-r'], value: ['-c', '-d'] },
};

function interpreterLang(name) {
  if (/^python[\d.]*$/.test(name)) return 'python';
  if (name === 'node' || name === 'nodejs') return 'node';
  if (/^perl[\d.]*$/.test(name)) return 'perl';
  if (/^ruby[\d.]*$/.test(name)) return 'ruby';
  if (/^php[\d.]*$/.test(name)) return 'php';
  return null;
}

function inlineCheck(h, code) {
  if (INLINE_DANGER_RE.test(code || '')) add(h, 'opaque', 'inline-code', { tool: h.exec });
}

function hInterpreter(h) {
  const lang = interpreterLang(h.exec);
  const spec = INTERPRETERS[lang];
  const a = h.argv;
  for (let k = 0; k < a.length; k++) {
    const v = a[k].value;
    if (v === '-') break;
    if (v === '--') {
      if (a[k + 1]) return;
      break;
    }
    if (lang === 'python' && v === '-m') {
      const mod = a[k + 1] ? a[k + 1].value : '';
      if (mod === 'pip' || mod === 'pip3') hPkg(h, 'pip', a.slice(k + 2));
      return;
    }
    if (spec.inline && spec.inline.includes(v)) return inlineCheck(h, a[k + 1] ? a[k + 1].value : '');
    if (spec.inline && v.startsWith('--') && spec.inline.includes(v.split('=')[0])) return inlineCheck(h, v.slice(v.indexOf('=') + 1));
    if (lang === 'python' && /^-[a-zA-Z]*c$/.test(v)) return inlineCheck(h, a[k + 1] ? a[k + 1].value : '');
    if (spec.inlineLetters && /^-[a-zA-Z0-9]+$/.test(v) && [...spec.inlineLetters].some((c) => v.includes(c))) {
      return inlineCheck(h, a[k + 1] ? a[k + 1].value : '');
    }
    if (v.startsWith('-')) {
      if (spec.value.includes(v)) k++;
      continue;
    }
    if (a[k].procSub) checkFetched(h, [a[k].procSub], 'procsub');
    return;
  }
  const bodies = stdinBodies(h);
  if (bodies.length) {
    for (const b of bodies) inlineCheck(h, b);
    return;
  }
  stdinProgram(h, 'interpreter');
}

// awk runs shell commands through system(), "cmd" | getline and print | "cmd".
function hAwk(h) {
  const a = h.argv;
  for (let k = 0; k < a.length; k++) {
    const v = a[k].value;
    if (v === '-f' || v === '--file') return;
    if (['-v', '-F', '--assign', '--field-separator'].includes(v)) { k++; continue; }
    if (v === '--') {
      k++;
    } else if (v.startsWith('-') && v.length > 1) {
      continue;
    }
    const code = a[k] ? a[k].value : '';
    if (/\bsystem\s*\(|\|\s*getline|\|&|\bprintf?\b[^;{}]*\|\s*"/.test(code)) add(h, 'opaque', 'inline-code', { tool: h.exec });
    return;
  }
}

function hOsascript(h) {
  const a = h.argv;
  for (let k = 0; k < a.length; k++) {
    if (a[k].value !== '-e' || !a[k + 1]) continue;
    const code = a[k + 1].value;
    if (/do\s*shell\s*script/i.test(code) || INLINE_DANGER_RE.test(code)) return add(h, 'opaque', 'inline-code', { tool: 'osascript' });
    k++;
  }
}

function hDeno(h) {
  const fi = flagInfo(h.argv);
  const pos = fi.positionals.map((w) => w.value);
  if (pos[0] === 'install' || pos[0] === 'add') {
    const pk = pos.slice(1);
    return add(h, 'install', pk.length ? 'packages' : 'manifest', { tool: 'deno', packages: pk.join(', '), file: '' });
  }
  if (pos[0] === 'run' && /^(https?:|npm:|jsr:)/.test(pos[1] || '')) add(h, 'downloadExec', 'remote-script', { tool: 'deno run' });
  if (pos[0] === 'eval') inlineCheck(h, pos[1]);
}

// ---- package managers ----

const PIP_VALUE = [
  '-i', '--index-url', '--extra-index-url', '-t', '--target', '--prefix', '--root', '-f', '--find-links',
  '--platform', '--python-version', '--implementation', '--abi', '--src', '--cache-dir', '--trusted-host',
  '--proxy', '--timeout', '--retries', '--progress-bar', '--upgrade-strategy', '--log', '--cert', '--client-cert',
  '--config-settings', '-C',
];
// "apt update" only refreshes the package index, while "dnf update" and "zypper update" upgrade packages.
const APT_PKG = { install: ['install', 'upgrade', 'dist-upgrade', 'full-upgrade', 'reinstall', 'build-dep'] };
const SYSTEM_PKG = { install: ['install', 'upgrade', 'dist-upgrade', 'full-upgrade', 'reinstall', 'update', 'up', 'in', 'dup'] };

// npm accepts its own abbreviations and misspellings ("isntall", "udpate") as install verbs.
const NPM_INSTALL = [
  'install', 'i', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isnta', 'isntal', 'isntall', 'add', 'ci',
  'clean-install', 'ic', 'install-clean', 'isntall-clean', 'update', 'up', 'upgrade', 'udpate', 'install-test', 'it',
  'install-ci-test', 'cit',
];
const PKG = {
  npm: { install: NPM_INSTALL, publish: ['publish'], value: ['--prefix', '-C', '--workspace', '-w', '--registry', '--userconfig', '--cache'] },
  pnpm: {
    install: ['add', 'install', 'i', 'update', 'up', 'upgrade'],
    run: ['dlx', 'create'],
    publish: ['publish'],
    value: ['--filter', '-F', '--dir', '-C', '--workspace-dir'],
  },
  yarn: { install: ['add', 'install', 'up', 'upgrade'], run: ['dlx', 'create'], publish: ['publish', 'npm publish'], bare: true, value: ['--cwd'] },
  bun: { install: ['add', 'a', 'install', 'i', 'update'], run: ['x', 'create'], publish: ['publish'], value: ['--cwd'] },
  pip: { install: ['install'], value: PIP_VALUE, files: ['-r', '--requirement', '-c', '--constraint', '-e', '--editable'] },
  pipx: { install: ['install', 'inject', 'upgrade', 'upgrade-all', 'reinstall', 'reinstall-all'], run: ['run'] },
  uv: {
    install: ['add', 'sync', 'pip install', 'pip sync', 'tool install', 'tool upgrade'],
    run: ['tool run'],
    publish: ['publish'],
    value: ['--directory', '--project'],
    files: ['-r', '--requirement'],
  },
  poetry: { install: ['add', 'install', 'update'], publish: ['publish'] },
  conda: { install: ['install', 'create', 'update', 'upgrade'] },
  mamba: { install: ['install', 'create', 'update', 'upgrade'] },
  micromamba: { install: ['install', 'create', 'update', 'upgrade'] },
  gem: { install: ['install', 'update'], publish: ['push'] },
  bundle: { install: ['install', 'add', 'update'] },
  cargo: { install: ['install', 'add'], publish: ['publish'] },
  go: { install: ['install', 'get'] },
  brew: { install: ['install', 'reinstall', 'upgrade', 'tap', 'bundle'] },
  apt: APT_PKG,
  'apt-get': APT_PKG,
  aptitude: APT_PKG,
  dnf: SYSTEM_PKG,
  yum: SYSTEM_PKG,
  zypper: SYSTEM_PKG,
  apk: { install: ['add', 'upgrade'] },
  port: { install: ['install', 'upgrade'] },
  snap: { install: ['install', 'refresh'] },
  flatpak: { install: ['install', 'update'] },
  composer: { install: ['require', 'install', 'update'] },
  docker: { install: [], publish: ['push', 'image push'] },
  podman: { install: [], publish: ['push', 'image push'] },
  twine: { install: [], publish: ['upload'] },
  flit: { install: [], publish: ['publish'] },
  vsce: { install: [], publish: ['publish'] },
};

function hPkg(h, name = h.exec, argv = h.argv) {
  const spec = PKG[name];
  const value = spec.value || [];
  let vi = 0;
  while (vi < argv.length) {
    const v = argv[vi].value;
    if (!v.startsWith('-')) break;
    vi += value.includes(v) ? 2 : 1;
  }
  const verb = argv[vi] ? argv[vi].value : '';
  const verb2 = argv[vi + 1] ? `${verb} ${argv[vi + 1].value}` : '';
  const has = (list) => (list || []).includes(verb2) ? 2 : (list || []).includes(verb) ? 1 : 0;
  const vals = argv.map((w) => w.value);
  if (has(spec.publish)) {
    if (!vals.includes('--dry-run')) add(h, 'network', 'publish', { tool: name, verb: has(spec.publish) === 2 ? verb2 : verb });
    return;
  }
  if (name === 'npm' && (verb === 'exec' || verb === 'x')) return hNpx(h, argv.slice(vi + 1), 'npm exec');
  // "npm init <name>" and "npm create <name>" run the package create-<name> fetched from the registry.
  if (name === 'npm' && ['init', 'create', 'innit'].includes(verb)) {
    const after = argv.slice(vi + 1);
    for (let k = 0; k < after.length; k++) {
      const v = after[k].value;
      if (value.includes(v)) { k++; continue; }
      if (v === '--') break;
      if (!v.startsWith('-')) return add(h, 'install', 'run-remote', { tool: `npm ${verb}`, packages: v });
    }
    return;
  }
  if (has(spec.run)) {
    const rest = argv.slice(vi + has(spec.run)).map((w) => w.value).filter((v) => !v.startsWith('-'));
    return add(h, 'install', 'run-remote', { tool: name, packages: rest[0] || '' });
  }
  if (name === 'go' && verb === 'run' && argv.slice(vi + 1).some((w) => /@/.test(w.value))) {
    return add(h, 'install', 'run-remote', { tool: 'go run', packages: argv.slice(vi + 1).find((w) => /@/.test(w.value)).value });
  }
  let rest;
  if (has(spec.install) === 2) rest = argv.slice(vi + 2);
  else if (has(spec.install) === 1) rest = argv.slice(vi + 1);
  else if (spec.bare && !verb) rest = [];
  else return;
  const files = [];
  const packages = [];
  let global = false;
  for (let k = 0; k < rest.length; k++) {
    const v = rest[k].value;
    if ((spec.files || []).includes(v)) { if (rest[k + 1]) files.push(rest[k + 1].value); k++; continue; }
    if (value.includes(v)) { k++; continue; }
    if (v === '-g' || v === '--global' || v === '--location=global') { global = true; continue; }
    if (v.startsWith('-')) continue;
    packages.push(v);
  }
  if (packages.length) {
    const shown = packages.slice(0, 5).join(', ') + (packages.length > 5 ? ', …' : '');
    add(h, 'install', 'packages', { tool: name, packages: shown, global });
  } else {
    add(h, 'install', 'manifest', { tool: name, file: files.join(', ') });
  }
}

// npx and npm exec run node_modules/.bin/<name> from the project (searching parent folders) when it
// exists. Otherwise they install the package from the registry first, and without a terminal on stdin
// (as in the Bash tool) they do so without asking: npm assumes --yes.
function hasLocalBin(ctx, name) {
  if (!ctx.cwd || ctx.cwdChanged || !/^[A-Za-z0-9._-]+$/.test(name)) return false;
  let dir = path.resolve(ctx.cwd);
  for (;;) {
    if (fs.existsSync(path.join(dir, 'node_modules', '.bin', name))) return true;
    const parent = path.dirname(dir);
    if (parent === dir) return false;
    dir = parent;
  }
}

function hNpx(h, argv = h.argv, tool = 'npx') {
  const pkgs = [];
  let no = false;
  for (let k = 0; k < argv.length; k++) {
    const w = argv[k];
    const v = w.value;
    if (v === '--no' || v === '--no-install' || v === '--yes=false') { no = true; continue; }
    if (v === '-p' || v === '--package') { if (argv[k + 1]) pkgs.push(argv[k + 1].value); k++; continue; }
    if (v.startsWith('--package=')) { pkgs.push(v.slice(10)); continue; }
    if (v === '-c' || v === '--call') {
      if (argv[k + 1]) runPayload(h, [argv[k + 1]], argv[k + 1].value);
      if (pkgs.length && !no) add(h, 'install', 'run-remote', { tool, packages: pkgs.join(', ') });
      return;
    }
    if (v === '--') continue;
    if (v.startsWith('-')) continue;
    if (no) return;
    if (pkgs.length) return add(h, 'install', 'run-remote', { tool, packages: pkgs.concat(v).join(', ') });
    if (w.expansion) return add(h, 'install', 'run-unlisted', { tool, packages: w.raw });
    if (!hasLocalBin(h.ctx, v)) add(h, 'install', 'run-unlisted', { tool, packages: v });
    return;
  }
}

function hRunRemote(h) {
  const first = h.argv.find((w) => !w.value.startsWith('-'));
  add(h, 'install', 'run-remote', { tool: h.exec, packages: first ? first.value : '' });
}

// Volumes hold data such as databases; images and stopped containers can be rebuilt, so only volume
// removal is reported.
function hDocker(h) {
  if (PKG[h.exec]) hPkg(h);
  const vals = h.argv.map((w) => w.value);
  const pos = flagInfo(h.argv).positionals.map((w) => w.value);
  const compose = h.exec === 'docker-compose' || pos[0] === 'compose';
  const down = vals.indexOf('down');
  const after = down >= 0 ? vals.slice(down + 1) : [];
  let cmd = null;
  if (compose && down >= 0 && after.some((v) => v === '--volumes' || /^-[a-zA-Z]*v[a-zA-Z]*$/.test(v))) cmd = 'compose down -v';
  else if (pos[0] === 'volume' && ['rm', 'remove', 'prune'].includes(pos[1])) cmd = `volume ${pos[1]}`;
  else if (pos[0] === 'system' && pos[1] === 'prune' && vals.includes('--volumes')) cmd = 'system prune --volumes';
  if (cmd) add(h, 'delete', 'docker-volume', { cmd: `${h.exec} ${cmd}` });
}

// Database clients: only SQL written on the command line or in a here-document is inspected.
const SQL_WRITE_RE = /\b(?:drop|delete|truncate|update|alter|merge)\b|\bcreate\s+or\s+replace\b/i;
const MONGO_WRITE_RE = /\.(?:drop\w*|delete\w*|remove|update\w*|replace\w*|findOneAnd\w+)\s*\(/i;
const REDIS_WRITE_RE = /^(?:flushall|flushdb|del|unlink)$/i;
const DB_INLINE = {
  psql: ['-c', '--command'],
  mysql: ['-e', '--execute'],
  mariadb: ['-e', '--execute'],
  mongosh: ['--eval'],
  mongo: ['--eval'],
  sqlite3: ['-cmd'],
};
const SQLITE_VALUE = ['-init', '-separator', '-newline', '-nullvalue', '-vfs', '-maxsize', '-mmap'];

function hDatabase(h) {
  const tool = h.exec;
  const texts = stdinBodies(h);
  if (tool === 'redis-cli') {
    const lines = texts.flatMap((t) => t.split('\n').map((l) => l.trim().split(/\s+/)[0]));
    if (h.argv.some((w) => REDIS_WRITE_RE.test(w.value)) || lines.some((c) => REDIS_WRITE_RE.test(c))) add(h, 'delete', 'database', { tool });
    return;
  }
  const inline = DB_INLINE[tool];
  let positional = 0;
  for (let k = 0; k < h.argv.length; k++) {
    const v = h.argv[k].value;
    const long = inline.find((o) => o.startsWith('--') && v.startsWith(o + '='));
    if (inline.includes(v)) { if (h.argv[k + 1]) texts.push(h.argv[k + 1].value); k++; continue; }
    if (long) { texts.push(v.slice(long.length + 1)); continue; }
    if (inline[0].length === 2 && v.startsWith(inline[0]) && v.length > 2) { texts.push(v.slice(2)); continue; }
    if (tool === 'sqlite3' && SQLITE_VALUE.includes(v)) { k++; continue; }
    if (tool === 'sqlite3' && !v.startsWith('-') && positional++ > 0) texts.push(v);
  }
  const re = tool.startsWith('mongo') ? MONGO_WRITE_RE : SQL_WRITE_RE;
  if (texts.some((t) => re.test(t))) add(h, 'delete', 'database', { tool });
}

function hPacman(h) {
  const op = h.argv.find((w) => /^-[A-Z]/.test(w.value));
  if (!op) return;
  const v = op.value;
  if ((/^-S/.test(v) && !/[silgpc]/.test(v.slice(2))) || /^-U/.test(v)) {
    add(h, 'install', 'packages', { tool: 'pacman', packages: flagInfo(h.argv).positionals.map((w) => w.value).join(', ') || v, global: false });
  }
}

// ---- git ----

const GIT_GLOBAL_VALUE = [
  '-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--config-env', '--super-prefix',
  '--list-cmds', '--attr-source',
];
const PUSH_SAFE_FLAGS = new Set([
  '--set-upstream', '--quiet', '--verbose', '--progress', '--no-progress', '--atomic', '--no-atomic', '--porcelain',
  '--ipv4', '--ipv6', '--no-verify', '--verify', '--signed', '--no-signed', '--thin', '--no-thin',
  '--recurse-submodules', '--no-recurse-submodules', '--push-option',
]);
// Settings that make git run another program, or (alias.*) replace a git command.
const GIT_EXEC_CONFIG_RE = new RegExp('^(?:' + [
  'alias\\.', 'core\\.(?:fsmonitor|sshcommand|pager|editor|hookspath|askpass|gitproxy)$', 'sequence\\.editor$',
  'credential\\.', 'diff\\.external$', 'diff\\.[^.]+\\.(?:textconv|command)$', 'merge\\.[^.]+\\.driver$', 'filter\\.',
  'gpg\\.', 'pager\\.', 'uploadpack\\.', 'remote\\.[^.]+\\.(?:receivepack|uploadpack)$', 'include\\.', 'includeif\\.',
  'protocol\\.(?:.+\\.)?allow$',
].join('|') + ')', 'i');
const GIT_PUSH_CONFIG_RE = /^(?:push\.default|remote\..+\.push|alias\..+)$/i;

function gitSetting(h, word, setting) {
  if (word && word.expansion) return add(h, 'opaque', 'git-config', { key: word.raw });
  const key = setting.split('=')[0];
  if (GIT_EXEC_CONFIG_RE.test(key)) add(h, 'opaque', 'git-config', { key });
}

function hGit(h) {
  const a = h.argv;
  let k = 0;
  let configOverride = false;
  while (k < a.length && a[k].value.startsWith('-')) {
    const v = a[k].value;
    const name = v.split('=')[0];
    if (['-C', '--git-dir', '--work-tree'].includes(name)) h.ctx.cwdChanged = true;
    if (v === '-c' || v === '--config-env') {
      configOverride = true;
      gitSetting(h, a[k + 1], a[k + 1] ? a[k + 1].value : '');
    } else if (name === '--config-env') {
      configOverride = true;
      gitSetting(h, a[k], v.slice(v.indexOf('=') + 1));
    }
    k += GIT_GLOBAL_VALUE.includes(v) ? 2 : 1;
  }
  const sub = a[k] ? a[k].value : '';
  const rest = a.slice(k + 1);
  const fi = flagInfo(rest);
  const pos = fi.positionals.map((w) => w.value);
  switch (sub) {
    case 'push':
      return gitPush(h, rest, configOverride);
    case 'config':
      return gitConfig(h, rest);
    case 'reset':
      if (fi.longs.has('--hard')) add(h, 'git', 'reset-hard');
      return;
    case 'clean':
      if (!fi.shorts.has('n') && !fi.longs.has('--dry-run')) add(h, 'delete', 'git-clean', { flags: fi.flags.join(' ') });
      return;
    case 'branch': {
      const del = fi.shorts.has('d') || fi.longs.has('--delete');
      const force = fi.shorts.has('f') || fi.longs.has('--force');
      if (fi.shorts.has('D') || (del && force)) add(h, 'git', 'branch-force-delete');
      return;
    }
    case 'checkout': {
      const dd = rest.findIndex((w) => w.value === '--');
      const names = rest.filter((w, i) => !w.value.startsWith('-') && !['-b', '-B', '--orphan'].includes((rest[i - 1] || {}).value));
      if (fi.shorts.has('f') || fi.longs.has('--force') || (dd >= 0 && dd < rest.length - 1) || pos.includes('.') || existingPath(h.ctx, names)) {
        add(h, 'git', 'discard', { cmd: 'git checkout' });
      }
      return;
    }
    case 'restore': {
      const staged = fi.shorts.has('S') || fi.longs.has('--staged');
      const worktree = fi.shorts.has('W') || fi.longs.has('--worktree');
      if (pos.length && (!staged || worktree)) add(h, 'git', 'discard', { cmd: 'git restore' });
      return;
    }
    case 'switch':
      if (fi.longs.has('--discard-changes') || fi.longs.has('--force') || fi.shorts.has('f')) add(h, 'git', 'discard', { cmd: 'git switch' });
      return;
    case 'stash':
      if (pos[0] === 'drop' || pos[0] === 'clear') add(h, 'git', 'stash-drop');
      return;
    case 'filter-branch':
    case 'filter-repo':
      add(h, 'git', 'rewrite-history', { cmd: `git ${sub}` });
      return;
    case 'reflog':
      if (pos[0] === 'expire' || pos[0] === 'delete') add(h, 'git', 'reflog-expire');
      return;
    default:
  }
}

// "git checkout <name>" switches branches, but discards changes when <name> is a file or folder.
function existingPath(ctx, words) {
  if (!ctx.cwd || ctx.cwdChanged) return false;
  return words.some((w) => !w.expansion && w.value !== '' && fs.existsSync(path.resolve(ctx.cwd, w.value)));
}

const GIT_CONFIG_VALUE = ['-f', '--file', '--blob', '--type', '--default', '--comment', '--value', '--url'];
const GIT_CONFIG_SUBCOMMANDS = ['get', 'list', 'unset', 'rename-section', 'remove-section', 'edit', 'set'];
const GIT_CONFIG_NOT_SET_RE = new RegExp('^(?:-l|-e|--(?:' + [
  'get', 'get-all', 'get-regexp', 'get-urlmatch', 'get-color', 'get-colorbool', 'list', 'unset', 'unset-all',
  'remove-section', 'rename-section', 'edit',
].join('|') + '))$');

function gitConfig(h, rest) {
  const pos = [];
  let reading = false;
  for (let k = 0; k < rest.length; k++) {
    const v = rest[k].value;
    if (GIT_CONFIG_VALUE.includes(v)) { k++; continue; }
    if (GIT_CONFIG_NOT_SET_RE.test(v)) reading = true;
    if (v.startsWith('-')) continue;
    pos.push(rest[k]);
  }
  const modern = pos.length > 0 && GIT_CONFIG_SUBCOMMANDS.includes(pos[0].value);
  const key = modern ? pos[1] : pos[0];
  const writes = modern ? pos[0].value === 'set' && pos.length >= 3 : !reading && pos.length >= 2;
  if (!writes || !key) return;
  if (key.expansion || GIT_PUSH_CONFIG_RE.test(key.value)) h.ctx.gitOverride = true;
  gitSetting(h, key, key.value);
}

function globMatch(pattern, s) {
  const re = new RegExp('^' + pattern.split('*').map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$');
  return re.test(s);
}

function gitPush(h, rest, configOverride = false) {
  const positionals = [];
  let force = null;
  let del = false;
  let broad = null;
  let dry = false;
  const unknown = [];
  for (let k = 0; k < rest.length; k++) {
    const w = rest[k];
    const v = w.value;
    if (v === '--') { positionals.push(...rest.slice(k + 1)); break; }
    if (v.startsWith('--')) {
      const name = v.split('=')[0];
      if (['--force', '--force-with-lease', '--force-if-includes'].includes(name)) force = force || v;
      else if (name === '--delete') del = true;
      else if (['--all', '--mirror', '--tags', '--follow-tags', '--prune', '--branches'].includes(name)) broad = broad || v;
      else if (name === '--dry-run') dry = true;
      else if (name === '--repo') { if (!v.includes('=')) k++; }
      else if (PUSH_SAFE_FLAGS.has(name)) { if (name === '--push-option' && !v.includes('=')) k++; }
      else unknown.push(v);
      continue;
    }
    if (v.startsWith('-') && v.length > 1) {
      for (const ch of v.slice(1)) {
        if (ch === 'f') force = force || v;
        else if (ch === 'd') del = true;
        else if (ch === 'n') dry = true;
        else if (ch === 'o') { k++; break; }
        else if (!'uqv46'.includes(ch)) { unknown.push(v); break; }
      }
      continue;
    }
    positionals.push(w);
  }
  if (dry) return;
  if (force) add(h, 'git', 'push-force', { flag: force });
  if (del) add(h, 'git', 'push-delete');
  if (broad) add(h, 'git', 'push-broad', { flag: broad });
  if (unknown.length) add(h, 'git', 'push-unknown-option', { flag: unknown.join(' ') });
  if (force || del || broad || unknown.length) return;

  // A refspec without ":dst" goes to the same name unless remote.<name>.push maps it elsewhere, and
  // with no refspec at all, remote.<name>.push and push.default decide. Both need the repository's
  // settings, which are only read when allowBranches could let the push through.
  const refspecs = positionals.slice(1);
  const named = [];
  let current = refspecs.length === 0;
  for (const rs of refspecs) {
    const v = rs.value;
    if (rs.expansion) { add(h, 'git', 'push-unknown-branch'); return; }
    if (v.startsWith('+')) { add(h, 'git', 'push-force', { flag: v }); return; }
    if (v.startsWith(':')) { add(h, 'git', 'push-delete'); return; }
    const colon = v.indexOf(':');
    let dst = colon >= 0 ? v.slice(colon + 1) : v;
    if (/^refs\/tags\//.test(dst) || dst.includes('*') || v === 'tag') { add(h, 'git', 'push-broad', { flag: v }); return; }
    dst = dst.replace(/^refs\/heads\//, '');
    if (dst === 'HEAD' || dst === '@') current = true;
    else named.push({ branch: dst, remappable: colon < 0 });
  }
  const ctx = h.ctx;
  const allow = ctx.config.gitPush.allowBranches;
  let info = null;
  if (allow.length && (current || named.some((n) => n.remappable)) && ctx.cwd && !ctx.cwdChanged && !ctx.gitOverride && !configOverride) {
    info = ctx.gitInfo(ctx.cwd);
  }
  const sameName = Boolean(info) && !info.remotePush;
  if (current) {
    const defaultOk = !info || !info.pushDefault || /^(simple|current)$/i.test(info.pushDefault);
    if (sameName && info.branch && defaultOk) named.push({ branch: info.branch, remappable: false });
    else add(h, 'git', 'push-unknown-branch');
  }
  for (const { branch, remappable } of named) {
    if (/^(main|master)$/i.test(branch)) add(h, 'git', 'push-main', { branch });
    else if (!allow.some((p) => globMatch(p, branch))) add(h, 'git', 'push-branch', { branch });
    else if (remappable && !sameName) add(h, 'git', 'push-unknown-branch');
  }
}

// Returns { branch, remotePush, pushDefault }, or null when the settings cannot be read.
function gitPushInfo(cwd) {
  const opts = { cwd, encoding: 'utf8', timeout: 1500, stdio: ['ignore', 'pipe', 'ignore'] };
  // symbolic-ref and config do not read the index, so repository hooks such as core.fsmonitor do not run.
  let branch = null;
  try {
    branch = execFileSync('git', ['symbolic-ref', '--short', '-q', 'HEAD'], opts).trim() || null;
  } catch (_) {
    branch = null;
  }
  let cfg;
  try {
    cfg = execFileSync('git', ['config', '--get-regexp', '^(push\\.default|remote\\..*\\.push)$'], opts);
  } catch (e) {
    // Exit status 1 only means that none of the keys is set.
    if (e && e.status === 1) cfg = '';
    else return null;
  }
  let remotePush = false;
  let pushDefault = null;
  for (const line of cfg.split('\n')) {
    const [key, val] = line.trim().split(/\s+/, 2);
    if (!key) continue;
    if (/^remote\..*\.push$/i.test(key)) remotePush = true;
    if (/^push\.default$/i.test(key)) pushDefault = val || '';
  }
  return { branch, remotePush, pushDefault };
}

// ---- permissions ----

function hChmod(h) {
  const fi = flagInfo(h.argv);
  if (fi.shorts.has('R') || fi.longs.has('--recursive')) add(h, 'permissions', h.exec === 'chmod' ? 'chmod-recursive' : 'chown-recursive', { tool: h.exec });
}

// ---- cloud and hosted services ----

const CLOUD_CLIS = [
  'gcloud', 'gsutil', 'bq', 'aws', 'az', 'firebase', 'kubectl', 'helm', 'terraform', 'tofu', 'pulumi', 'vercel',
  'netlify', 'wrangler', 'fly', 'flyctl', 'heroku', 'doctl', 'eksctl', 'sam', 'cdk', 'serverless', 'sls', 'railway',
  'supabase', 'gh',
];
const CLOUD_READ = [
  'list', 'ls', 'describe', 'get', 'show', 'info', 'version', 'help', 'read', 'tail', 'log', 'logs', 'search',
  'status', 'whoami', 'view', 'cat', 'du', 'stat', 'explain', 'top', 'history', 'diff', 'preview', 'plan',
  'validate', 'lint', 'template', 'can-i', 'current-context', 'get-contexts', 'events', 'checks', 'download',
  'clone', 'browse', 'output', 'providers', 'graph', 'inspect', 'query', 'scan', 'lookup', 'head', 'watch',
];
const CLOUD_WRITE = [
  'create', 'delete', 'deploy', 'update', 'put', 'set', 'unset', 'add', 'remove', 'rm', 'mv', 'cp', 'sync', 'apply',
  'destroy', 'import', 'patch', 'edit', 'replace', 'scale', 'restart', 'start', 'stop', 'enable', 'disable',
  'invoke', 'exec', 'run', 'submit', 'publish', 'promote', 'rollback', 'upgrade', 'install', 'uninstall', 'login',
  'logout', 'attach', 'detach', 'terminate', 'reboot', 'modify', 'upload', 'push', 'tag', 'untag', 'merge', 'close',
  'reopen', 'comment', 'approve', 'cancel', 'rerun', 'revoke', 'grant', 'reset', 'rotate', 'restore', 'copy',
  'move', 'rename', 'purge', 'drain', 'cordon', 'uncordon', 'taint', 'label', 'annotate', 'expose', 'port-forward',
  'proxy', 'resize', 'release', 'transfer', 'fork', 'archive', 'unarchive', 'lock', 'unlock', 'write', 'send',
  'trigger', 'batch-write', 'batch-delete',
];
const CLOUD_EXTRA_READ = { terraform: ['init', 'fmt', 'console'], tofu: ['init', 'fmt', 'console'], gh: ['checkout'] };
const CLOUD_LOCAL_FIRST = {
  firebase: ['emulators', 'serve'],
  supabase: ['start', 'stop', 'status', 'init'],
  wrangler: ['dev'],
  vercel: ['dev'],
  netlify: ['dev'],
};
// Command groups whose names look like verbs ("gh run list", "gcloud run services list").
const CLOUD_GROUPS = { gh: ['run', 'release', 'label', 'cache', 'secret', 'variable'], gcloud: ['run', 'deploy'], aws: ['deploy'] };
// Tools whose subcommands are written "topic:verb" (firebase hosting:disable, heroku apps:destroy).
const CLOUD_COLON = ['firebase', 'heroku'];
const CLOUD_VALUE = { heroku: ['-a', '--app', '-r', '--remote'] };

function verbMatch(token, list) {
  return list.some((v) => token === v || token.startsWith(v + '-'));
}

function hCloud(h) {
  const tool = h.exec;
  const vals = h.argv.map((w) => w.value);
  if (vals.includes('--help') || vals[0] === 'help') return;
  if (vals.some((v) => /^--dry-?run(=(client|server))?$/.test(v))) return;
  const tokens = [];
  for (let k = 0; k < h.argv.length && tokens.length < 6; k++) {
    const w = h.argv[k];
    const v = w.value;
    if ((CLOUD_VALUE[tool] || []).includes(v)) { k++; continue; }
    if (v.startsWith('-') || w.expansion) continue;
    if (CLOUD_COLON.includes(tool)) { tokens.push(...v.toLowerCase().split(':').filter(Boolean)); continue; }
    if (/[/=@.:]/.test(v)) continue;
    tokens.push(v.toLowerCase());
  }
  if (tool === 'gh' && tokens[0] === 'api') return ghApi(h);
  if (tool === 'bq' && tokens[0] === 'query') return bqQuery(h);
  if (!tokens.length) {
    if (tool === 'vercel' && !vals.includes('--version')) add(h, 'cloud', 'change', { tool, sub: 'deploy' });
    return;
  }
  if ((CLOUD_LOCAL_FIRST[tool] || []).includes(tokens[0])) return;
  const sub = tokens.join(' ');
  const verbs = tokens.length > 1 && (CLOUD_GROUPS[tool] || []).includes(tokens[0]) ? tokens.slice(1) : tokens;
  if (verbs.some((t) => verbMatch(t, CLOUD_WRITE))) return add(h, 'cloud', 'change', { tool, sub });
  if (verbs.some((t) => verbMatch(t, CLOUD_READ) || (CLOUD_EXTRA_READ[tool] || []).includes(t))) return;
  // A bare heroku topic ("heroku apps", "heroku config") lists or shows.
  if (tool === 'heroku' && tokens.length === 1) return;
  add(h, 'cloud', 'change', { tool, sub });
}

function bqQuery(h) {
  if (h.argv.some((w) => /^--(?:destination_table|replace|append_table)(?:=|$)/.test(w.value))) {
    return add(h, 'cloud', 'change', { tool: 'bq', sub: 'query --destination_table' });
  }
  const texts = [...h.argv.filter((w) => !w.value.startsWith('-')).map((w) => w.value), ...stdinBodies(h)];
  if (texts.some((t) => SQL_WRITE_RE.test(t))) add(h, 'delete', 'database', { tool: 'bq query' });
}

const GH_API_VALUE = ['-H', '--header', '-q', '--jq', '-t', '--template', '--hostname', '--cache', '-p', '--preview'];

function ghApi(h) {
  const a = h.argv;
  let method = null;
  let fields = false;
  let input = false;
  let endpoint = null;
  let query = null;
  const field = (f) => { fields = true; if (/^query=/.test(f)) query = f.slice(6); };
  for (let k = a.findIndex((w) => w.value === 'api') + 1; k < a.length; k++) {
    const v = a[k].value;
    if (v === '-X' || v === '--method') { method = (a[k + 1] ? a[k + 1].value : '').toUpperCase(); k++; continue; }
    if (/^-X./.test(v)) method = v.slice(2).toUpperCase();
    else if (v.startsWith('--method=')) method = v.slice(9).toUpperCase();
    else if (['-f', '-F', '--field', '--raw-field'].includes(v)) { field(a[k + 1] ? a[k + 1].value : ''); k++; }
    else if (/^--(field|raw-field)=/.test(v)) field(v.slice(v.indexOf('=') + 1));
    else if (v === '--input' || v.startsWith('--input=')) { fields = true; input = true; if (v === '--input') k++; }
    else if (GH_API_VALUE.includes(v)) k++;
    else if (!v.startsWith('-') && endpoint === null) endpoint = v;
  }
  // GraphQL reads are POST requests too; only a document without "mutation" is treated as a read.
  if (endpoint === 'graphql' && !method && !input && query !== null && !query.startsWith('@') && !/\bmutation\b/i.test(query)) return;
  const effective = method || (fields ? 'POST' : 'GET');
  if (effective !== 'GET' && effective !== 'HEAD') add(h, 'cloud', 'change', { tool: 'gh', sub: `api ${effective}` });
}

// ---- disks and the operating system ----

function hDisk(h) {
  add(h, 'system', 'disk', { tool: h.exec });
}

function hDiskutil(h) {
  const pos = flagInfo(h.argv).positionals.map((w) => w.value);
  const verb = (pos[0] || '').toLowerCase();
  if (!verb || ['list', 'info', 'activity', 'listfilesystems'].includes(verb)) return;
  if (verb === 'apfs' && /^list/i.test(pos[1] || '')) return;
  add(h, 'system', 'disk', { tool: `diskutil ${pos[0]}` });
}

function hPower(h) {
  add(h, 'system', 'power', { tool: h.exec });
}

function hInit(h) {
  const pos = flagInfo(h.argv).positionals.map((w) => w.value);
  if (pos[0] === '0' || pos[0] === '6') add(h, 'system', 'power', { tool: `${h.exec} ${pos[0]}` });
}

const SYSTEMCTL_POWER = ['poweroff', 'reboot', 'halt', 'suspend', 'hibernate', 'hybrid-sleep', 'kexec', 'soft-reboot', 'emergency', 'rescue'];
const SYSTEMCTL_CHANGE = [
  'start', 'stop', 'restart', 'reload', 'try-restart', 'reload-or-restart', 'enable', 'disable', 'mask', 'unmask',
  'kill', 'isolate', 'daemon-reload', 'set-default', 'edit', 'link', 'preset', 'revert', 'set-property',
];
const LAUNCHCTL_CHANGE = [
  'load', 'unload', 'bootstrap', 'bootout', 'enable', 'disable', 'kickstart', 'kill', 'remove', 'submit', 'start',
  'stop', 'setenv', 'unsetenv', 'config',
];

function hSystemctl(h) {
  const verb = (flagInfo(h.argv).positionals[0] || { value: '' }).value;
  if (SYSTEMCTL_POWER.includes(verb)) return add(h, 'system', 'power', { tool: `systemctl ${verb}` });
  if (SYSTEMCTL_CHANGE.includes(verb)) add(h, 'system', 'service', { tool: 'systemctl', verb });
}

function hLaunchctl(h) {
  const verb = (flagInfo(h.argv).positionals[0] || { value: '' }).value;
  if (verb === 'reboot') return add(h, 'system', 'power', { tool: 'launchctl reboot' });
  if (LAUNCHCTL_CHANGE.includes(verb)) add(h, 'system', 'service', { tool: 'launchctl', verb });
}

function hCrontab(h) {
  if (h.argv.some((w) => w.value === '-l')) return;
  add(h, 'system', 'crontab');
}

function hCsrutil(h) {
  const verb = (flagInfo(h.argv).positionals[0] || { value: '' }).value;
  if (verb && verb !== 'status') add(h, 'system', 'security', { tool: `csrutil ${verb}` });
}

function hSpctl(h) {
  const flag = h.argv.find((w) => /^--(master-disable|global-disable|master-enable|global-enable|add|remove|enable|disable)$/.test(w.value));
  if (flag) add(h, 'system', 'security', { tool: `spctl ${flag.value}` });
}

const HANDLERS = new Map(Object.entries({
  rm: hRm,
  find: hFind,
  fd: hFd,
  fdfind: hFd,
  shred: (h) => add(h, 'delete', 'shred'),
  rsync: hRsync,
  docker: hDocker,
  podman: hDocker,
  'docker-compose': hDocker,
  psql: hDatabase,
  mysql: hDatabase,
  mariadb: hDatabase,
  sqlite3: hDatabase,
  mongosh: hDatabase,
  mongo: hDatabase,
  'redis-cli': hDatabase,
  curl: hCurl,
  wget: hWget,
  http: hHttpie,
  https: hHttpie,
  xh: hHttpie,
  xhs: hHttpie,
  scp: hScp,
  sftp: hRemoteSession,
  ftp: hRemoteSession,
  lftp: hRemoteSession,
  tftp: hRemoteSession,
  smbclient: hRemoteSession,
  nc: hNetcat,
  ncat: hNetcat,
  netcat: hNetcat,
  telnet: hNetcat,
  socat: hSocat,
  ssh: hSsh,
  'ssh-copy-id': (h) => add(h, 'network', 'ssh-copy-id'),
  git: hGit,
  chmod: hChmod,
  chown: hChmod,
  chgrp: hChmod,
  dd: (h) => add(h, 'system', 'dd'),
  fdisk: hDisk,
  sfdisk: hDisk,
  gdisk: hDisk,
  cfdisk: hDisk,
  parted: hDisk,
  wipefs: hDisk,
  blkdiscard: hDisk,
  mke2fs: hDisk,
  diskutil: hDiskutil,
  shutdown: hPower,
  reboot: hPower,
  halt: hPower,
  poweroff: hPower,
  init: hInit,
  telinit: hInit,
  systemctl: hSystemctl,
  launchctl: hLaunchctl,
  crontab: hCrontab,
  csrutil: hCsrutil,
  spctl: hSpctl,
  eval: hEval,
  trap: hTrap,
  source: hSource,
  '.': hSource,
  npx: hNpx,
  bunx: hRunRemote,
  uvx: hRunRemote,
  deno: hDeno,
  pacman: hPacman,
  awk: hAwk,
  gawk: hAwk,
  mawk: hAwk,
  nawk: hAwk,
  osascript: hOsascript,
}));
for (const s of SHELLS) HANDLERS.set(s, hShell);
for (const name of Object.keys(PKG)) if (!HANDLERS.has(name)) HANDLERS.set(name, (h) => hPkg(h));
for (const name of CLOUD_CLIS) HANDLERS.set(name, hCloud);

function lookupHandler(name) {
  if (HANDLERS.has(name)) return HANDLERS.get(name);
  if (interpreterLang(name)) return hInterpreter;
  if (/^pip[\d.]*$/.test(name)) return (h) => hPkg(h, 'pip');
  if (/^mkfs(\..+)?$/.test(name) || /^newfs(_.+)?$/.test(name)) return hDisk;
  return null;
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

const MESSAGES = {
  ja: {
    head1: '[permission-guard] 確認が必要な操作があります。',
    headN: (n) => `[permission-guard] 確認が必要な操作が ${n} 件あります。`,
    labels: { what: '何をする', risk: 'リスク', target: '対象', ok: '許可してよい目安', stop: '止める目安' },
    more: (n, titles) => `ほかに ${n} 件: ${titles.join('、')}`,
    footer: '迷ったら許可せずに（No を選んで）、何のための操作かを Claude に説明させてください。',
    configWarning: (msg) => `注意: 設定ファイルに問題があります（${msg}）。問題のある項目は既定値で判定しています。`,
    categories: {
      delete: {
        title: '削除（元に戻せない）',
        risk: 'ごみ箱を通らずに消えます。対象を間違えると元に戻せません。',
        ok: '対象がビルド結果や一時ファイルなど、作り直せるものだと分かっている。',
        stop: '対象にホームフォルダ・ルート（/）・ワイルドカード・変数が含まれ、何が消えるか分からない。',
      },
      network: {
        title: '外部への送信・接続',
        risk: '送った内容は取り消せません。秘密の情報や個人情報が含まれると漏えいになります。',
        ok: '送り先が自分の管理するサーバーや知っているサービスで、送る中身も分かっている。',
        stop: '送り先に見覚えがない、または .env・鍵・認証情報のようなファイルが含まれている。',
      },
      downloadExec: {
        title: 'ダウンロードしてそのまま実行',
        risk: 'インターネットから取ってきたプログラムを、中身を確認しないまま手元で実行します。取得先が改ざんされていれば、そのまま被害につながります。',
        ok: '公式サイトに書かれたインストール手順そのもので、URL も公式のものと一致している。',
        stop: 'URL の出どころが分からない、または公式の手順と違う。',
      },
      install: {
        title: 'パッケージのインストール',
        risk: 'インストールのときに、パッケージに含まれるスクリプトが実行されることがあります。名前の似た偽物のパッケージも出回っています。',
        ok: 'パッケージ名が作業内容に合っていて、よく知られたものだ。',
        stop: '聞いたことのない名前、つづりが少し違う名前、作業と関係のなさそうなもの。',
      },
      git: {
        title: 'Git の履歴・変更の書き換え',
        risk: 'まだコミットしていない変更や、他の人の作業が失われることがあります。',
        ok: '自分だけが使う作業ブランチで、捨ててよい変更だと分かっている。',
        stop: 'main/master など共有のブランチ、または何が失われるか分からない。',
      },
      permissions: {
        title: '権限・所有者の変更',
        risk: '管理者権限ではシステム全体を変更できます。権限をまとめて変えると、他の人やプログラムに読まれたり書き換えられたりする恐れがあります。',
        ok: '管理者権限や権限の変更が必要な理由の説明があり、対象が分かっている。',
        stop: '理由の説明がない、または対象が / や /etc、/usr、ホームフォルダ全体など広い範囲。',
      },
      cloud: {
        title: 'クラウド・外部サービスの変更',
        risk: '本番環境の停止、データの削除、課金の発生、外部への公開につながることがあります。',
        ok: '対象のプロジェクトや環境（開発用か本番か）が分かっていて、作業の目的に合っている。',
        stop: '本番環境が対象か分からない、または delete・destroy などの削除の操作。',
      },
      system: {
        title: 'ディスク・システムの操作',
        risk: 'ディスクの中身が消えたり、パソコンが止まって作業中のものが失われたりします。',
        ok: '通常の開発作業ではまず必要ありません。自分で手順を理解しているときだけ。',
        stop: '対象のディスクやサービスが分からない、または今それが必要な理由が分からない。',
      },
      opaque: {
        title: '中身を確認できない実行',
        risk: '実際に何が実行されるのかを、事前に確かめられません。',
        ok: 'この書き方が必要な理由の説明があり、実行される中身を自分で確認できた。',
        stop: '説明がない、または読めない部分がある。',
      },
      error: {
        title: 'permission-guard の内部エラー',
        risk: '判定の途中でエラーが起きたため、安全のため確認に回しました。',
        ok: 'コマンドの内容を自分で読んで、問題ないと分かる。',
        stop: '内容が分からない。',
      },
    },
    what: {
      'delete.recursive': (p) => `フォルダを中身ごと削除します（${p.flags}）。`,
      'delete.risky-target': () => 'ワイルドカード・変数・ホームフォルダなどを含む対象を、確認なしで削除します（rm）。',
      'delete.xargs-rm': () => '前のコマンドが出力したファイルを、まとめて削除します（xargs rm）。',
      'delete.find-exec': () => 'find や fd で見つかったファイルを削除します（-exec rm など）。',
      'delete.find-delete': () => 'find で見つかったファイルを削除します（find -delete）。',
      'delete.git-clean': (p) => `Git で管理していないファイルを削除します（${['git clean', p.flags].filter(Boolean).join(' ')}）。`,
      'delete.rsync-delete': () => 'コピー先にしかないファイルや、コピー元のファイルを削除します（rsync --delete など）。',
      'delete.shred': () => 'ファイルを復元できないように上書きして消します（shred）。',
      'delete.docker-volume': {
        what: (p) => `Docker のボリュームを削除します（${p.cmd}）。`,
        risk: 'ボリュームに入っているデータベースやアップロードされたファイルなどが、まとめて消えます。元に戻せません。',
        ok: '開発用のコンテナで、ボリュームの中身を作り直せると分かっている。',
        stop: '本番や共有の環境、またはボリュームに何が入っているか分からない。',
      },
      'delete.database': {
        what: (p) => `${p.tool} で、データベースのデータや表を削除・変更する命令を実行します。`,
        risk: '消したり書き換えたりしたデータは、バックアップが無ければ元に戻せません。',
        ok: '接続先が開発用・テスト用のデータベースで、命令の対象（表や条件）が分かっている。',
        stop: '接続先が本番か分からない、または WHERE の条件が無いなど、影響する範囲が分からない。',
      },
      'network.http-send': (p) => `${p.tool} でデータを${p.dest ? ` ${p.dest} へ` : '外部へ'}送ります（${p.how}）。`,
      'network.http-dynamic': (p) => `${p.tool} の送り先や送る内容が、変数やコマンドの結果で決まります。`,
      'network.scp-send': (p) => `scp でファイルを別のマシン（${p.host}）へ送ります。`,
      'network.scp-receive': (p) => `scp で別のマシン（${p.host}）に接続し、ファイルを取ってきます。`,
      'network.rsync-send': (p) => `rsync でファイルを別のマシン（${p.host}）へ送ります。`,
      'network.rsync-receive': (p) => `rsync で別のマシン（${p.host}）に接続し、ファイルを取ってきます。`,
      'network.remote-session': (p) => `${p.tool} で別のマシンに接続します。`,
      'network.raw-connection': (p) => `${p.tool} でネットワークに直接つなぎます。`,
      'network.dev-tcp': (p) => `/dev/tcp を使って ${p.host} に直接つなぎます。`,
      'network.ssh-exec': (p) => `ssh で ${p.host} に接続し、そこでコマンドを実行します。`,
      'network.ssh-send': (p) => `手元のデータを ssh で ${p.host} へ送ります。`,
      'network.ssh-login': (p) => `ssh で ${p.host} に接続します。`,
      'network.ssh-copy-id': () => 'ssh の公開鍵を相手のマシンに登録します。',
      'network.publish': {
        what: (p) => `${p.tool} で公開します（${p.verb}）。`,
        risk: '公開したものは誰でも取得できるようになり、取り消しても複製が残ることがあります。',
        ok: '公開を頼んでいて、公開先・バージョン・中身を確認済み。',
        stop: '公開を頼んでいない、または秘密の情報が入っていないか確かめていない。',
      },
      'downloadExec.pipe': () => 'インターネットから取ってきた内容を、そのままシェルやインタープリタに渡して実行します。',
      'downloadExec.procsub': () => 'インターネットから取ってきた内容を、そのままスクリプトとして実行します。',
      'downloadExec.subst': () => 'インターネットから取ってきた内容を、そのままコマンドとして実行します。',
      'downloadExec.file': (p) => `ダウンロードしたファイル（${p.file}）を、そのまま実行します。`,
      'downloadExec.remote-script': (p) => `URL のプログラムを直接実行します（${p.tool}）。`,
      'install.packages': (p) => `${p.tool} でパッケージをインストールします: ${p.packages}${p.global ? '（パソコン全体に入れます）' : ''}。`,
      'install.manifest': (p) => `${p.tool} でパッケージをまとめてインストール・更新します${p.file ? `（${p.file}）` : ''}。`,
      'install.run-remote': (p) => `${p.tool} でパッケージを取ってきて、そのまま実行します${p.packages ? `: ${p.packages}` : ''}。`,
      'install.run-unlisted': (p) => `${p.tool} で ${p.packages} を実行します。このプロジェクトの node_modules/.bin に無いため、レジストリから取ってきて確認なしで実行されることがあります。`,
      'git.push-force': {
        what: (p) => `リモートの履歴を強制的に上書きします（${p.flag}）。`,
        risk: 'リモートにある他の人の変更や、以前のコミットが消えることがあります。',
        ok: '自分だけが使うブランチで、履歴を書き換える理由が分かっている。',
        stop: 'main/master など共有のブランチ、または強制 push を頼んでいない。',
      },
      'git.push-delete': {
        what: () => 'リモートのブランチやタグを削除します。',
        risk: '他の人が使っているブランチだと、その人の作業の土台がなくなります。',
        ok: '削除してよいブランチ・タグだと確認済み。',
        stop: '共有のブランチ、または削除を頼んでいない。',
      },
      'git.push-broad': {
        what: (p) => `複数のブランチやタグをまとめて push します（${p.flag}）。`,
        risk: 'タグの push がリリースやデプロイの合図になっていることがあります。意図しないブランチも送られます。',
        ok: 'まとめて送る対象を理解している。',
        stop: '何が送られるか分からない。',
      },
      'git.push-unknown-option': {
        what: (p) => `影響を判断できない push のオプションがあります（${p.flag}）。`,
        risk: 'オプションによっては、送り先や送る内容が大きく変わります。',
        ok: 'オプションの意味を理解している。',
        stop: 'オプションの意味が分からない。',
      },
      'git.push-main': {
        what: (p) => `共有のブランチ ${p.branch} に push します。`,
        risk: 'push した変更はすぐに他の人やデプロイの仕組みに届き、取り消しにくくなります。',
        ok: 'main/master への反映を頼んでいて、内容を確認済み。',
        stop: 'main/master への push を頼んでいない、またはレビュー前。',
      },
      'git.push-branch': {
        what: (p) => `ブランチ ${p.branch} をリモートへ push します。`,
        risk: 'push した内容は、リモートを見られる人全員に見えるようになります。',
        ok: 'push を頼んでいて、ブランチ名が作業内容と合っている。',
        stop: 'push を頼んでいない、または秘密の情報を含むファイルをコミットしたかもしれない。',
      },
      'git.push-unknown-branch': {
        what: () => 'push 先のブランチをコマンドから特定できません（現在のブランチなどに push します）。',
        risk: 'push した内容は、リモートを見られる人全員に見えるようになります。main/master に送られる可能性もあります。',
        ok: 'push を頼んでいて、今いるブランチが作業用のブランチだと分かっている。',
        stop: '今どのブランチにいるか分からない、または push を頼んでいない。',
      },
      'git.reset-hard': () => 'まだコミットしていない変更を捨てて、指定した状態に戻します（git reset --hard）。',
      'git.branch-force-delete': () => 'マージしていない変更があってもブランチを削除します（git branch -D）。',
      'git.discard': (p) => `作業中の変更を捨てます（${p.cmd}）。`,
      'git.stash-drop': () => '退避しておいた変更（stash）を削除します。',
      'git.rewrite-history': (p) => `リポジトリの履歴全体を書き換えます（${p.cmd}）。`,
      'git.reflog-expire': () => '操作履歴（reflog）を消します。消すと、失ったコミットを取り戻す手がかりがなくなります。',
      'permissions.sudo': (p) => `管理者権限（${p.name}）でコマンドを実行します。`,
      'permissions.chmod-recursive': () => 'フォルダの中のすべてのファイルの権限を、まとめて変えます（chmod -R）。',
      'permissions.chown-recursive': (p) => `フォルダの中のすべてのファイルの所有者を、まとめて変えます（${p.tool} -R）。`,
      'cloud.change': (p) => `${p.tool} で、状態を変える可能性のある操作をします（${p.sub}）。`,
      'system.dd': () => 'ディスクやファイルに直接書き込みます（dd）。',
      'system.disk': (p) => `ディスクを初期化・分割・消去します（${p.tool}）。`,
      'system.device-write': () => 'ディスク装置に直接書き込みます。',
      'system.power': (p) => `パソコンを停止・再起動します（${p.tool}）。`,
      'system.service': (p) => `システムのサービス設定を変えます（${p.tool} ${p.verb}）。`,
      'system.crontab': () => '定期実行の設定（crontab）を置き換えるか削除します。',
      'system.security': (p) => `OS の安全機能の設定を変えます（${p.tool}）。`,
      'opaque.unparsable': () => 'コマンドの形を解析できませんでした（引用符が閉じていない など）。',
      'opaque.too-deep': () => '入れ子が深すぎるため、解析を途中で打ち切りました。',
      'opaque.dynamic-exec': () => '実行するプログラム名が、変数やコマンドの結果で決まります。',
      'opaque.pipe-to-shell': () => '前のコマンドの出力を、そのままシェルでコマンドとして実行します。',
      'opaque.decoded-exec': () => 'エンコードされた内容を元に戻して、そのまま実行します。',
      'opaque.inline-code': (p) => `${p.tool} に渡すプログラムの中で、シェルコマンドの実行やフォルダの削除をしています。`,
      'opaque.git-config': (p) => `git の設定（${p.key}）で、別のプログラムを実行させたり、git のコマンドを置き換えたりできるようにします。`,
      'opaque.too-long': (p) => `コマンドが長すぎるため（${p.length} 文字）、中身を確かめずに確認に回しました。`,
      'error.internal': (p) => `判定の途中でエラーが起きました（${p.message}）。`,
    },
  },
  en: {
    head1: '[permission-guard] This command needs your decision.',
    headN: (n) => `[permission-guard] ${n} parts of this command need your decision.`,
    labels: { what: 'What it does', risk: 'Risk', target: 'Target', ok: 'Fine to allow if', stop: 'Stop it if' },
    more: (n, titles) => `${n} more: ${titles.join(', ')}`,
    footer: 'If unsure, choose "No" and ask Claude to explain what the command is for.',
    configWarning: (msg) => `Note: the config file has problems (${msg}). Defaults are used for those settings.`,
    categories: {
      delete: {
        title: 'Deletion (cannot be undone)',
        risk: 'Files are removed without going to the Trash. A wrong target cannot be recovered.',
        ok: 'the target is something that can be rebuilt, such as build output or temporary files.',
        stop: 'the target includes your home folder, the root (/), a wildcard or a variable and you cannot tell what will be removed.',
      },
      network: {
        title: 'Sending data or connecting outside',
        risk: 'Data that has been sent cannot be taken back. Secrets or personal data would be leaked.',
        ok: 'the destination is a server or service you know and you know what is being sent.',
        stop: 'you do not recognise the destination, or files such as .env, keys or credentials are involved.',
      },
      downloadExec: {
        title: 'Download and run',
        risk: 'A program fetched from the internet runs on your machine without anyone reading it first. If the source was tampered with, the damage happens right away.',
        ok: 'it is exactly the install command from the official site and the URL matches.',
        stop: 'you do not know where the URL comes from, or it differs from the official instructions.',
      },
      install: {
        title: 'Package installation',
        risk: 'Installing can run scripts shipped inside the package. Look-alike packages with similar names exist.',
        ok: 'the package name fits the task and is well known.',
        stop: 'the name is unfamiliar, slightly misspelled, or unrelated to the task.',
      },
      git: {
        title: 'Rewriting Git history or changes',
        risk: 'Uncommitted changes or other people\'s work can be lost.',
        ok: 'it is your own working branch and the changes are safe to throw away.',
        stop: 'it is a shared branch such as main/master, or you cannot tell what will be lost.',
      },
      permissions: {
        title: 'Changing permissions or ownership',
        risk: 'Administrator rights can change the whole system. Changing permissions in bulk can let other people or programs read or modify files.',
        ok: 'there is an explanation of why it is needed and the target is clear.',
        stop: 'there is no explanation, or the target is broad, such as /, /etc, /usr or your whole home folder.',
      },
      cloud: {
        title: 'Changing cloud or hosted services',
        risk: 'This can stop production, delete data, start billing or publish something.',
        ok: 'you know which project and environment (development or production) is affected and it fits the task.',
        stop: 'you are not sure whether production is affected, or it is a delete/destroy operation.',
      },
      system: {
        title: 'Disk or system operation',
        risk: 'A disk can be wiped, or the machine can shut down and lose unsaved work.',
        ok: 'normal development work rarely needs this; allow it only if you understand the steps.',
        stop: 'you do not know which disk or service is affected, or why it is needed now.',
      },
      opaque: {
        title: 'Execution that cannot be inspected',
        risk: 'There is no way to see in advance what will actually run.',
        ok: 'there is a reason for writing it this way and you have checked what will run.',
        stop: 'there is no explanation, or part of it is unreadable.',
      },
      error: {
        title: 'permission-guard internal error',
        risk: 'An error occurred while checking, so the command was sent for confirmation to be safe.',
        ok: 'you have read the command yourself and it is fine.',
        stop: 'you cannot tell what it does.',
      },
    },
    what: {
      'delete.recursive': (p) => `Deletes folders together with everything inside (${p.flags}).`,
      'delete.risky-target': () => 'Deletes targets that contain wildcards, variables or the home folder without asking (rm).',
      'delete.xargs-rm': () => 'Deletes every file listed by the previous command (xargs rm).',
      'delete.find-exec': () => 'Deletes the files that find or fd matches (-exec rm and similar).',
      'delete.find-delete': () => 'Deletes the files that find matches (find -delete).',
      'delete.git-clean': (p) => `Deletes files that Git does not track (${['git clean', p.flags].filter(Boolean).join(' ')}).`,
      'delete.rsync-delete': () => 'Deletes files that exist only at the destination, or the source files (rsync --delete and similar).',
      'delete.shred': () => 'Overwrites files so they cannot be recovered (shred).',
      'delete.docker-volume': {
        what: (p) => `Deletes Docker volumes (${p.cmd}).`,
        risk: 'Databases, uploaded files and anything else stored in the volumes are removed for good.',
        ok: 'it is a development container and the volume contents can be recreated.',
        stop: 'it is a production or shared environment, or you do not know what the volumes hold.',
      },
      'delete.database': {
        what: (p) => `Runs a statement with ${p.tool} that deletes or changes data or tables.`,
        risk: 'Deleted or overwritten data cannot be recovered without a backup.',
        ok: 'the target is a development or test database and you know which tables and rows are affected.',
        stop: 'you are not sure whether it is production, or the scope is unclear (for example, there is no WHERE clause).',
      },
      'network.http-send': (p) => `Sends data with ${p.tool} to ${p.dest || 'an external server'} (${p.how}).`,
      'network.http-dynamic': (p) => `The destination or the data for ${p.tool} is decided by variables or command output.`,
      'network.scp-send': (p) => `Copies files to another machine (${p.host}) with scp.`,
      'network.scp-receive': (p) => `Connects to another machine (${p.host}) with scp and copies files from it.`,
      'network.rsync-send': (p) => `Copies files to another machine (${p.host}) with rsync.`,
      'network.rsync-receive': (p) => `Connects to another machine (${p.host}) with rsync and copies files from it.`,
      'network.remote-session': (p) => `Connects to another machine with ${p.tool}.`,
      'network.raw-connection': (p) => `Opens a raw network connection with ${p.tool}.`,
      'network.dev-tcp': (p) => `Opens a direct connection to ${p.host} through /dev/tcp.`,
      'network.ssh-exec': (p) => `Connects to ${p.host} with ssh and runs a command there.`,
      'network.ssh-send': (p) => `Sends local data to ${p.host} over ssh.`,
      'network.ssh-login': (p) => `Connects to ${p.host} with ssh.`,
      'network.ssh-copy-id': () => 'Installs your ssh public key on another machine.',
      'network.publish': {
        what: (p) => `Publishes with ${p.tool} (${p.verb}).`,
        risk: 'Anyone can download what is published, and copies may remain even after it is withdrawn.',
        ok: 'you asked for a release and checked the destination, version and contents.',
        stop: 'you did not ask for a release, or nobody checked it for secrets.',
      },
      'downloadExec.pipe': () => 'Pipes content fetched from the internet straight into a shell or interpreter.',
      'downloadExec.procsub': () => 'Runs content fetched from the internet directly as a script.',
      'downloadExec.subst': () => 'Runs content fetched from the internet directly as a command.',
      'downloadExec.file': (p) => `Runs a file that was just downloaded (${p.file}).`,
      'downloadExec.remote-script': (p) => `Runs a program directly from a URL (${p.tool}).`,
      'install.packages': (p) => `Installs packages with ${p.tool}: ${p.packages}${p.global ? ' (system-wide)' : ''}.`,
      'install.manifest': (p) => `Installs or updates packages in bulk with ${p.tool}${p.file ? ` (${p.file})` : ''}.`,
      'install.run-remote': (p) => `Downloads a package with ${p.tool} and runs it right away${p.packages ? `: ${p.packages}` : ''}.`,
      'install.run-unlisted': (p) => `Runs ${p.packages} with ${p.tool}. It is not in this project's node_modules/.bin, so it may be downloaded from the registry and run without asking.`,
      'git.push-force': {
        what: (p) => `Overwrites the remote history (${p.flag}).`,
        risk: 'Other people\'s commits or earlier commits on the remote can disappear.',
        ok: 'it is a branch only you use and you know why history is being rewritten.',
        stop: 'it is a shared branch such as main/master, or you did not ask for a force push.',
      },
      'git.push-delete': {
        what: () => 'Deletes a branch or tag on the remote.',
        risk: 'If someone else uses that branch, their work loses its base.',
        ok: 'you confirmed the branch or tag can be deleted.',
        stop: 'it is a shared branch, or you did not ask for the deletion.',
      },
      'git.push-broad': {
        what: (p) => `Pushes several branches or tags at once (${p.flag}).`,
        risk: 'Pushing tags can trigger releases or deployments, and unintended branches may be sent.',
        ok: 'you understand what will be sent.',
        stop: 'you cannot tell what will be sent.',
      },
      'git.push-unknown-option': {
        what: (p) => `Uses push options whose effect cannot be judged (${p.flag}).`,
        risk: 'Some options change where data goes or what is sent.',
        ok: 'you understand the options.',
        stop: 'you do not know what the options do.',
      },
      'git.push-main': {
        what: (p) => `Pushes to the shared branch ${p.branch}.`,
        risk: 'The change reaches other people and deployment pipelines immediately and is hard to take back.',
        ok: 'you asked for it to land on main/master and the change has been reviewed.',
        stop: 'you did not ask for a push to main/master, or it has not been reviewed.',
      },
      'git.push-branch': {
        what: (p) => `Pushes branch ${p.branch} to the remote.`,
        risk: 'Everyone with access to the remote will see what is pushed.',
        ok: 'you asked for a push and the branch name matches the task.',
        stop: 'you did not ask for a push, or files with secrets may have been committed.',
      },
      'git.push-unknown-branch': {
        what: () => 'The destination branch cannot be determined from the command (it pushes the current branch or similar).',
        risk: 'Everyone with access to the remote will see what is pushed, and it might go to main/master.',
        ok: 'you asked for a push and know you are on a working branch.',
        stop: 'you do not know which branch is checked out, or you did not ask for a push.',
      },
      'git.reset-hard': () => 'Throws away uncommitted changes and resets to the given state (git reset --hard).',
      'git.branch-force-delete': () => 'Deletes a branch even if it has unmerged changes (git branch -D).',
      'git.discard': (p) => `Throws away changes in the working tree (${p.cmd}).`,
      'git.stash-drop': () => 'Deletes stashed changes.',
      'git.rewrite-history': (p) => `Rewrites the whole repository history (${p.cmd}).`,
      'git.reflog-expire': () => 'Deletes the reflog, which is the last way to recover lost commits.',
      'permissions.sudo': (p) => `Runs a command with administrator rights (${p.name}).`,
      'permissions.chmod-recursive': () => 'Changes permissions of every file in a folder at once (chmod -R).',
      'permissions.chown-recursive': (p) => `Changes the owner of every file in a folder at once (${p.tool} -R).`,
      'cloud.change': (p) => `Runs a ${p.tool} operation that may change something (${p.sub}).`,
      'system.dd': () => 'Writes directly to a disk or file (dd).',
      'system.disk': (p) => `Formats, partitions or erases a disk (${p.tool}).`,
      'system.device-write': () => 'Writes directly to a disk device.',
      'system.power': (p) => `Shuts down or restarts the machine (${p.tool}).`,
      'system.service': (p) => `Changes system services (${p.tool} ${p.verb}).`,
      'system.crontab': () => 'Replaces or removes scheduled jobs (crontab).',
      'system.security': (p) => `Changes an operating system security feature (${p.tool}).`,
      'opaque.unparsable': () => 'The command could not be parsed (for example, a quote is not closed).',
      'opaque.too-deep': () => 'The command is nested too deeply, so analysis stopped.',
      'opaque.dynamic-exec': () => 'The program to run is decided by a variable or command output.',
      'opaque.pipe-to-shell': () => 'Runs the output of the previous command as shell commands.',
      'opaque.decoded-exec': () => 'Decodes encoded content and runs it.',
      'opaque.inline-code': (p) => `The program passed to ${p.tool} runs shell commands or deletes folders.`,
      'opaque.git-config': (p) => `Sets a git option (${p.key}) that can make git run another program or replace a git command.`,
      'opaque.too-long': (p) => `The command is too long to analyse (${p.length} characters), so it was sent for confirmation without inspection.`,
      'error.internal': (p) => `An error occurred while checking (${p.message}).`,
    },
  },
};

function formatReason(findings, language, configWarning) {
  const M = MESSAGES[language] || MESSAGES.ja;
  const lines = [findings.length === 1 ? M.head1 : M.headN(findings.length)];
  for (const f of findings.slice(0, MAX_BLOCKS)) {
    const cat = M.categories[f.category];
    const entry = M.what[`${f.category}.${f.key}`];
    const e = typeof entry === 'function' ? { what: entry } : entry;
    lines.push('', `■ ${cat.title}`);
    lines.push(`${M.labels.what}: ${e.what(f.params)}`);
    lines.push(`${M.labels.risk}: ${e.risk || cat.risk}`);
    if (f.target) lines.push(`${M.labels.target}: ${f.target}`);
    lines.push(`${M.labels.ok}: ${e.ok || cat.ok}`);
    lines.push(`${M.labels.stop}: ${e.stop || cat.stop}`);
  }
  if (findings.length > MAX_BLOCKS) {
    const rest = findings.slice(MAX_BLOCKS);
    lines.push('', M.more(rest.length, [...new Set(rest.map((f) => M.categories[f.category].title))]));
  }
  if (configWarning) lines.push('', M.configWarning(displayText(configWarning, 300)));
  lines.push('', M.footer);
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Configuration and decision log
// ---------------------------------------------------------------------------

function defaultConfig() {
  return {
    language: 'ja',
    categories: Object.fromEntries(CATEGORY_KEYS.map((k) => [k, true])),
    gitPush: { allowBranches: [] },
    log: { enabled: false, path: '~/.claude/permission-guard.log.jsonl', maxBytes: 1048576, maxFiles: 3 },
  };
}

function expandHome(p, env = process.env) {
  const home = env.HOME || os.homedir();
  if (p === '~') return home;
  if (p.startsWith('~/')) return path.join(home, p.slice(2));
  return p;
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function normalizeConfig(data) {
  const cfg = defaultConfig();
  const problems = [];
  if (!isPlainObject(data)) return { config: cfg, error: 'the top level must be a JSON object' };
  for (const key of Object.keys(data)) {
    if (!['language', 'categories', 'gitPush', 'log'].includes(key)) problems.push(`unknown key "${key}"`);
  }
  if (data.language !== undefined) {
    if (data.language === 'ja' || data.language === 'en') cfg.language = data.language;
    else problems.push('language must be "ja" or "en"');
  }
  if (data.categories !== undefined) {
    if (!isPlainObject(data.categories)) {
      problems.push('categories must be an object');
    } else {
      for (const [k, v] of Object.entries(data.categories)) {
        if (!CATEGORY_KEYS.includes(k)) problems.push(`unknown category "${k}"`);
        else if (typeof v !== 'boolean') problems.push(`categories.${k} must be true or false`);
        else cfg.categories[k] = v;
      }
    }
  }
  if (data.gitPush !== undefined) {
    const b = isPlainObject(data.gitPush) ? data.gitPush.allowBranches : undefined;
    if (!isPlainObject(data.gitPush)) problems.push('gitPush must be an object');
    else if (b !== undefined && !(Array.isArray(b) && b.every((x) => typeof x === 'string' && x !== ''))) problems.push('gitPush.allowBranches must be a list of non-empty strings');
    else if (b !== undefined) cfg.gitPush.allowBranches = b.slice();
  }
  if (data.log !== undefined) {
    const l = data.log;
    if (!isPlainObject(l)) {
      problems.push('log must be an object');
    } else {
      if (l.enabled !== undefined) {
        if (typeof l.enabled === 'boolean') cfg.log.enabled = l.enabled;
        else problems.push('log.enabled must be true or false');
      }
      if (l.path !== undefined) {
        // A relative path would resolve against each project's folder and could end up committed.
        if (typeof l.path === 'string' && (l.path.startsWith('~/') || path.isAbsolute(l.path))) cfg.log.path = l.path;
        else problems.push('log.path must be an absolute path or start with ~/');
      }
      if (l.maxBytes !== undefined) {
        if (Number.isInteger(l.maxBytes) && l.maxBytes >= 1024) cfg.log.maxBytes = l.maxBytes;
        else problems.push('log.maxBytes must be an integer of at least 1024');
      }
      if (l.maxFiles !== undefined) {
        if (Number.isInteger(l.maxFiles) && l.maxFiles >= 1 && l.maxFiles <= 20) cfg.log.maxFiles = l.maxFiles;
        else problems.push('log.maxFiles must be an integer from 1 to 20');
      }
    }
  }
  return { config: cfg, error: problems.length ? problems.join('; ') : null };
}

function loadConfig(env = process.env) {
  const explicit = env.CLAUDE_PERMISSION_GUARD_CONFIG;
  const file = expandHome(explicit || '~/.claude/permission-guard.json', env);
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT' && !explicit) return { config: defaultConfig(), error: null };
    return { config: defaultConfig(), error: `cannot read ${file} (${e.code || e.message})` };
  }
  let data;
  try {
    data = JSON.parse(text);
  } catch (_) {
    return { config: defaultConfig(), error: `${file} is not valid JSON` };
  }
  return normalizeConfig(data);
}

function rotateLog(file, maxFiles) {
  try { fs.rmSync(`${file}.${maxFiles}`, { force: true }); } catch (_) { /* ignore */ }
  for (let k = maxFiles - 1; k >= 1; k--) {
    try { fs.renameSync(`${file}.${k}`, `${file}.${k + 1}`); } catch (_) { /* ignore */ }
  }
  try { fs.renameSync(file, `${file}.1`); } catch (_) { /* ignore */ }
}

function writeLog(config, record, env = process.env) {
  if (!config.log.enabled) return;
  try {
    const file = expandHome(config.log.path, env);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    let size = 0;
    try { size = fs.statSync(file).size; } catch (_) { size = 0; }
    if (size >= config.log.maxBytes) rotateLog(file, config.log.maxFiles);
    fs.appendFileSync(file, JSON.stringify(record) + '\n', { mode: 0o600 });
    // mode only applies when the file is created; a file that already existed keeps its permissions.
    fs.chmodSync(file, 0o600);
  } catch (_) {
    // Logging must never change the decision.
  }
}

// ---------------------------------------------------------------------------
// Hook entry point
// ---------------------------------------------------------------------------

function askOutput(reason) {
  return JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: reason } });
}

function run(raw, deps = {}) {
  const env = deps.env || process.env;
  const analyzeFn = deps.analyze || analyze;
  let input;
  try {
    input = JSON.parse(raw);
  } catch (_) {
    return { decision: 'skip' };
  }
  if (!isPlainObject(input) || input.tool_name !== 'Bash' || !isPlainObject(input.tool_input)) return { decision: 'skip' };
  const command = input.tool_input.command;
  if (typeof command !== 'string' || command.trim() === '') return { decision: 'skip' };

  let config = defaultConfig();
  let configError = null;
  try {
    ({ config, error: configError } = loadConfig(env));
  } catch (e) {
    configError = String((e && e.message) || e);
  }

  let findings;
  try {
    findings = analyzeFn(command, { cwd: typeof input.cwd === 'string' ? input.cwd : '', config })
      .filter((f) => config.categories[f.category] !== false)
      .sort((x, y) => SEVERITY.indexOf(x.category) - SEVERITY.indexOf(y.category));
  } catch (e) {
    findings = [{ category: 'error', key: 'internal', target: displayText(command, MAX_TARGET), params: { message: displayText((e && e.message) || String(e), MAX_PARAM) } }];
  }
  const decision = findings.length ? (findings[0].category === 'error' ? 'error' : 'ask') : 'pass';
  writeLog(config, {
    time: new Date().toISOString(),
    decision,
    categories: [...new Set(findings.map((f) => f.category))],
    command: command.slice(0, MAX_LOGGED_COMMAND),
    cwd: typeof input.cwd === 'string' ? input.cwd : '',
    permissionMode: typeof input.permission_mode === 'string' ? input.permission_mode : '',
    sessionId: typeof input.session_id === 'string' ? input.session_id : '',
  }, env);
  if (configError) process.stderr.write(`permission-guard: ${configError}\n`);
  if (!findings.length) return { decision, findings };
  return { decision, findings, output: askOutput(formatReason(findings, config.language, configError)) };
}

const FALLBACK_REASON = '[permission-guard] 内部エラーのため判定できませんでした。安全のため確認に回しています。 / Internal error; asking for confirmation to be safe.';

function readStdin(timeoutMs) {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) { resolve(''); return; }
    let data = '';
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve(data);
    };
    const timer = setTimeout(finish, timeoutMs);
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => { data += chunk; });
    process.stdin.on('end', finish);
    process.stdin.on('error', finish);
  });
}

async function main() {
  const raw = await readStdin(STDIN_TIMEOUT_MS);
  let out = null;
  try {
    out = run(raw).output || null;
  } catch (_) {
    out = askOutput(FALLBACK_REASON);
  }
  if (out) process.stdout.write(out + '\n', () => process.exit(0));
  else process.exit(0);
}

if (require.main === module) main();

module.exports = { analyze, run, normalizeConfig, formatReason, MESSAGES };
