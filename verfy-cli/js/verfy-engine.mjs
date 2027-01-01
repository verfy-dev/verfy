/*
 * Verfy engine for the browser and Node.
 *
 * This is a line-for-line port of the Python package (verfy-cli/src/verfy): the
 * scanner, the pre-check, canonical JSON, Ed25519 and receipts. Both engines
 * are tested against the same fixtures in verfy-cli/tests/fixtures, so a verdict you see
 * in the browser is the verdict the gateway gives.
 *
 * Needs globalThis.crypto.subtle (any modern browser over https, Node 18+).
 *
 * ES module: call createEngine(patterns, defaultPolicy) with the JSON files in
 * verfy-cli/src/verfy/data. The hosted Verfy web app (Verfy Cloud) does this with a copy of this directory.
 */
/*
 * PowerShell read the way PowerShell reads it (0.44.0 in Python, 0.45.0 here): a port of verfy-cli/src/verfy/pwsh.py,
 * function for function. Both are compared with PowerShell's own parser on tests/data/ps_corpus.json and with each
 * other on generated text (tests/test_release_045.py), so a PowerShell command gets the same verdict in the browser.
 *
 * Python's string tests (isspace, isalpha, \s and \w in a pattern) count Unicode letters, digits and spaces, so the
 * classes below spell out the same sets for JavaScript.
 */
function createPwsh() {
  "use strict";
  var DASHES = "-\u2013\u2014\u2015";
  var SQ = "'\u2018\u2019\u201a\u201b";
  var DQ = "\"\u201c\u201d\u201e";
  var ESCAPES = { "0": "\0", a: "\x07", b: "\b", e: "\x1b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v" };
  var MAX_TEXT = 200000, MAX_NEST = 64, MAX_DECODE = 8;
  // Python's whitespace (str.isspace) and word characters
  var SP = "\\t\\n\\v\\f\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
  var W = "\\p{L}\\p{N}_";
  var SPACE = new RegExp("^[" + SP + "]$", "u");
  var ALPHA = /^\p{L}$/u, DIGIT = /^\p{Nd}$/u, ALNUM = /^[\p{L}\p{N}]$/u;
  function isSpace(c) { return c !== "" && c !== undefined && SPACE.test(c); }
  function isAlpha(c) { return !!c && ALPHA.test(c); }
  function isDigit(c) { return !!c && DIGIT.test(c); }
  function isAlnum(c) { return !!c && ALNUM.test(c); }
  function inSet(c, set) { return c !== "" && c !== undefined && set.indexOf(c) >= 0; }
  function strip(t) { return t.replace(new RegExp("^[" + SP + "]+|[" + SP + "]+$", "gu"), ""); }
  function splitWs(t) { return t.split(new RegExp("[" + SP + "]+", "u")).filter(function (x) { return x !== ""; }); }
  function at(re, s, i) { re.lastIndex = i; var m = re.exec(s); return m ? { text: m[0], g: m, end: i + m[0].length } : null; }
  function setOf(list) { var o = {}; list.forEach(function (x) { o[x] = true; }); return o; }

  var FLOW = setOf(["if", "elseif", "else", "while", "until", "for", "foreach", "switch", "do", "try", "catch", "finally", "trap", "function",
    "filter", "workflow", "configuration", "param", "begin", "process", "end", "clean", "dynamicparam", "data", "return",
    "throw", "exit", "break", "continue", "class", "enum", "using", "parallel", "sequence", "inlinescript"]);
  var BLOCK_ONLY = setOf(["begin", "process", "end", "clean", "dynamicparam", "parallel", "sequence", "inlinescript", "else", "finally"]);
  var KEYWORD = new RegExp("([A-Za-z]+)(?=[" + SP + "({;]|$)", "yu");
  var WORD = new RegExp("[^" + SP + "(){};|&,]+", "yu");
  var VAR_SRC = "\\$(?:\\{(?:`[^]|[^}]){0,1000}\\}|[$?^_](?![" + W + "])|(?:[A-Za-z_][" + W + "]*:)?[" + W + "?]+)";
  var VAR = new RegExp(VAR_SRC, "yu");
  var REDIRECT = /(?:[1-6*])?>>?(?:&[12])?(?!>)/y;
  var FOREACH_IN = new RegExp("\\([" + SP + "]*\\$(?:\\{[^}]*\\}|[" + W + ":]+)[" + SP + "]+in(?=[" + SP + "(])", "yiu");
  var ELSE = new RegExp("(elseif|else)(?=[" + SP + "({]|$)", "yiu");
  var WHILE = new RegExp("(while|until)(?=[" + SP + "(]|$)", "yiu");
  var CATCH = new RegExp("(catch|finally)(?=[" + SP + "\\[{]|$)", "yiu");
  var FUNC_NAME = new RegExp("[^" + SP + "({]+", "yu");
  var CLASS_BASE = new RegExp(":[" + SP + "]*[^{]+", "yu");
  var TABLE_KEY = new RegExp("[^" + SP + "=;}]+", "yu");
  var HERE_START = /[ \t]*\r?\n/y;
  var MEMBER = new RegExp("(::|\\.)([A-Za-z_][" + W + "]*)", "yu");
  var NUM_WORD = new RegExp("\\p{Nd}+[A-Za-z_][" + W + ".\\-]*(?=[" + SP + ";|&)}]|$)", "yu");
  var NUMBER = new RegExp("\\p{Nd}+(?:kb|mb|gb|tb|pb|l|d|u|ul|lu|y|uy|s|us|n)?(?=[" + SP + ";|&)}]|$)", "yiu");
  var ASSIGN_TARGET = new RegExp("^\\$(?:\\{([^}]*)\\}|([" + W + ":]+))$", "u");
  var PARAM_NAME = new RegExp("[^" + SP + ":;|&(){},\"'\u2018-\u201e`]+", "yu");
  var SPLAT = new RegExp("@[" + W + ":]+", "yu");
  var LONE_SQ = new RegExp("(?<![" + SQ + "])[" + SQ + "](?![" + SQ + "])", "u");
  var DOUBLE_SQ = new RegExp("[" + SQ + "]{2}", "gu");
  var ENV_REF = new RegExp("\\$\\{?env:([" + W + "]+)\\}?", "giu");
  var UNC = new RegExp("^(?:\\\\\\\\|//)(?![?.][\\\\/])([^\\\\/" + SP + "]+)[\\\\/]", "u");
  var PLAIN_ARG = new RegExp("^[" + W + "./:\\\\~$=@%+\\-]*$", "u");
  var DRIVE_VAR = /\$\{([A-Za-z]:[\\/][^}]*)\}/g;

  var ALIASES = {
    rm: "remove-item", del: "remove-item", erase: "remove-item", rd: "remove-item", rmdir: "remove-item", ri: "remove-item",
    cp: "copy-item", copy: "copy-item", cpi: "copy-item", mv: "move-item", move: "move-item", mi: "move-item",
    ren: "rename-item", rni: "rename-item", cat: "get-content", gc: "get-content", type: "get-content",
    sc: "set-content", ac: "add-content", clc: "clear-content", ni: "new-item", ls: "get-childitem",
    dir: "get-childitem", gci: "get-childitem", gi: "get-item", cd: "set-location", sl: "set-location",
    chdir: "set-location", pushd: "push-location", iwr: "invoke-webrequest", irm: "invoke-restmethod",
    iex: "invoke-expression", icm: "invoke-command", saps: "start-process", start: "start-process",
    "%": "foreach-object", foreach: "foreach-object", "?": "where-object", where: "where-object", sls: "select-string",
    tee: "tee-object", sal: "set-alias", nal: "new-alias", sajb: "start-job", nmo: "new-module", ipmo: "import-module", ii: "invoke-item"
  };
  // a cmdlet: [positional parameters, switch parameters, parameters that take a value, aliases of parameters]
  var CMDLETS = {
    "remove-item": [["path"], ["recurse", "force", "whatif", "confirm"], ["literalpath", "filter", "include", "exclude", "credential", "stream"],
      { lp: "literalpath", pspath: "literalpath" }],
    "copy-item": [["path", "destination"], ["recurse", "force", "container", "passthru", "whatif", "confirm"],
      ["literalpath", "filter", "include", "exclude", "credential", "tosession", "fromsession"], { lp: "literalpath", pspath: "literalpath" }],
    "move-item": [["path", "destination"], ["force", "passthru", "whatif", "confirm"], ["literalpath", "filter", "include", "exclude", "credential"],
      { lp: "literalpath", pspath: "literalpath" }],
    "rename-item": [["path", "newname"], ["force", "passthru", "whatif", "confirm"], ["literalpath", "credential"], { lp: "literalpath" }],
    "get-content": [["path"], ["raw", "force", "wait", "asbytestream"],
      ["literalpath", "totalcount", "tail", "head", "first", "last", "readcount", "encoding", "delimiter", "filter", "include", "exclude", "stream"],
      { lp: "literalpath", pspath: "literalpath" }],
    "set-content": [["path", "value"], ["force", "passthru", "nonewline", "asbytestream", "whatif", "confirm"],
      ["literalpath", "encoding", "stream", "filter", "include", "exclude", "credential"], { lp: "literalpath", pspath: "literalpath" }],
    "clear-content": [["path"], ["force", "whatif", "confirm"], ["literalpath", "filter", "include", "exclude", "stream", "credential"], { lp: "literalpath" }],
    "out-file": [["filepath", "encoding"], ["append", "force", "noclobber", "nonewline", "whatif", "confirm"], ["literalpath", "width", "inputobject"],
      { path: "filepath", lp: "literalpath" }],
    "tee-object": [["filepath"], ["append"], ["literalpath", "variable", "inputobject", "encoding"], { path: "filepath" }],
    "new-item": [["path"], ["force", "whatif", "confirm"], ["name", "itemtype", "value", "target", "credential"], { type: "itemtype" }],
    "get-childitem": [["path", "filter"], ["recurse", "force", "name", "directory", "file", "hidden", "readonly", "system", "followsymlink"],
      ["literalpath", "include", "exclude", "depth", "attributes"], { lp: "literalpath", s: "recurse" }],
    "get-item": [["path"], ["force"], ["literalpath", "filter", "include", "exclude", "stream", "credential"], { lp: "literalpath" }],
    "set-location": [["path"], ["passthru"], ["literalpath", "stackname"], { lp: "literalpath" }],
    "push-location": [["path"], ["passthru"], ["literalpath", "stackname"], { lp: "literalpath" }],
    "invoke-webrequest": [["uri"], ["usebasicparsing", "usedefaultcredentials", "disablekeepalive", "passthru", "skipcertificatecheck", "resume",
      "skipheadervalidation", "skiphttperrorcheck", "allowinsecureredirect", "noproxy"],
      ["method", "body", "infile", "outfile", "headers", "contenttype", "form", "proxy", "credential", "certificate", "useragent",
        "websession", "sessionvariable", "timeoutsec", "maximumredirection", "transferencoding", "custommethod", "authentication", "token"], { url: "uri" }],
    "start-bitstransfer": [["source", "destination"], ["asynchronous", "suspended"], ["description", "displayname", "priority", "transfertype", "credential"], {}],
    "invoke-expression": [["command"], [], [], {}],
    "start-process": [["filepath", "argumentlist"], ["wait", "passthru", "nonewwindow", "usenewenvironment", "loaduserprofile"],
      ["verb", "workingdirectory", "credential", "windowstyle", "redirectstandardinput", "redirectstandardoutput", "redirectstandarderror"],
      { args: "argumentlist", path: "filepath", pspath: "filepath" }],
    "select-string": [["pattern", "path"], ["simplematch", "casesensitive", "quiet", "list", "notmatch", "allmatches", "raw", "noemphasis"],
      ["literalpath", "include", "exclude", "encoding", "context", "inputobject", "culture"], { lp: "literalpath" }],
    "new-object": [["typename", "argumentlist"], ["strict"], ["comobject", "property"], { args: "argumentlist" }]
  };
  CMDLETS["add-content"] = CMDLETS["set-content"];
  CMDLETS["invoke-restmethod"] = CMDLETS["invoke-webrequest"];
  var NETWORK_TYPES = /net\.webclient|net\.http\.httpclient|httpclient\b|net\.sockets\.(?:tcpclient|udpclient|socket)|net\.(?:ftp|http)webrequest|msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest/i;
  var FILE_TYPES = /^\[(?:system\.)?io\.(?:file|directory)\]$/i;
  var SHELLS = ["powershell", "pwsh", "powershell_ise"];
  var SHELL_VALUE_OPTIONS = ["executionpolicy", "ep", "windowstyle", "inputformat", "outputformat", "workingdirectory", "wd", "configurationname",
    "psconsolefile", "version", "settingsfile", "custompipename", "encodedarguments", "configurationfile"];

  function el(kind, text, start, end, value, more) {
    var o = { kind: kind, text: text, start: start, end: end, value: value === undefined ? null : value };
    for (var k in more || {}) o[k] = more[k];
    return o;
  }
  function esc(c) { return Object.prototype.hasOwnProperty.call(ESCAPES, c) ? ESCAPES[c] : c; }
  function unescape(text) {
    var out = "", i = 0, n = text.length;
    while (i < n) {
      var c = text.charAt(i);
      if (c === "`" && i + 1 < n) { out += esc(text.charAt(i + 1)); i += 2; continue; }
      out += c; i += 1;
    }
    return out;
  }

  /* ------------------------------------------------------------------ the reader */

  function Reader(text) {
    this.long = text.length > MAX_TEXT;
    this.s = text.slice(0, MAX_TEXT);
    this.n = this.s.length;
    this.commands = [];
    this.calls = [];
    this.assigned = {};
    this.pipes = 0;
    this.nest = 0;
    this.tooDeep = false;
  }
  var R = Reader.prototype;

  R.read = function () {
    this.statements(0, null, "", 0);
    this.commands.sort(function (a, b) { return a.start - b.start; });
    return this.commands;
  };

  R.space = function (i, newlines) {
    var s = this.s, n = this.n;
    while (i < n) {
      var c = s.charAt(i);
      if (c === "`" && i + 1 < n && inSet(s.charAt(i + 1), "\r\n")) { i += !(s.charAt(i + 1) === "\r" && i + 2 < n && s.charAt(i + 2) === "\n") ? 2 : 3; continue; }
      if (c === "\r" || c === "\n") { if (!newlines) break; i += 1; continue; }
      if (c === "#") { while (i < n && !inSet(s.charAt(i), "\r\n")) i += 1; continue; }
      if (c === "<" && s.startsWith("<#", i)) { var j = s.indexOf("#>", i + 2); i = j < 0 ? n : j + 2; continue; }
      if (isSpace(c)) { i += 1; continue; }
      break;
    }
    return i;
  };

  R.statements = function (i, close, owner, depth) {
    var s = this.s, n = this.n;
    for (;;) {
      i = this.space(i, true);
      while (i < n && s.charAt(i) === ";") i = this.space(i + 1, true);
      if (i >= n) return n;
      var c = s.charAt(i);
      if (close && c === close) return i + 1;
      if (inSet(c, ")}]")) { i += 1; continue; }
      var j = this.statement(i, close, owner, depth);
      i = j > i ? j : i + 1;
    }
  };

  R.statement = function (i, close, owner, depth) {
    if (i >= this.n) return this.n;
    if (!this.enter()) return this.n;
    try { return this.statement1(i, close, owner, depth); } finally { this.nest -= 1; }
  };

  R.statement1 = function (i, close, owner, depth) {
    var s = this.s, m;
    if (s.charAt(i) === ":" && i + 1 < this.n && (isAlpha(s.charAt(i + 1)) || s.charAt(i + 1) === "_")) {
      m = at(WORD, s, i);
      i = this.space(m ? m.end : i + 1);
      if (i >= this.n) return i;
    }
    m = at(KEYWORD, s, i);
    if (m && FLOW[m.g[1].toLowerCase()]) {
      var j = this.keyword(m.g[1].toLowerCase(), m.end, close, owner, depth);
      if (j !== null) return j;
    }
    return this.pipeline(i, close, owner, depth);
  };

  R.keyword = function (kw, i, close, owner, depth) {
    var s = this.s, n = this.n, m, k;
    var j = this.space(i, true);
    var nxt = j < n ? s.charAt(j) : "";
    if (BLOCK_ONLY[kw] || kw === "data") {
      if (kw === "data") {
        while (j < n && s.charAt(j) !== "{" && !inSet(s.charAt(j), "\r\n;")) j += 1;
        nxt = j < n ? s.charAt(j) : "";
      }
      return nxt === "{" ? this.block(j, owner, depth) : null;
    }
    if (["if", "elseif", "while", "until", "for", "foreach", "switch"].indexOf(kw) >= 0) {
      i = this.space(i);
      while (i < n && inSet(s.charAt(i), DASHES)) {
        m = at(WORD, s, i);
        i = this.space(m ? m.end : i + 1);
        if (kw === "switch" && m && m.text.slice(1).toLowerCase().indexOf("f") === 0 && i < n && s.charAt(i) !== "(") {
          i = this.element(i, owner, depth)[1];
          i = this.space(i);
        }
      }
      m = kw === "foreach" ? at(FOREACH_IN, s, i) : null;
      if (m) {
        i = this.space(this.statement(this.space(m.end, true), ")", owner, depth + 1), true);
        i = i < n && s.charAt(i) === ")" ? i + 1 : i;
      } else if (i >= n || s.charAt(i) !== "(") {
        if (kw !== "switch") return null;
      } else {
        i = this.group(i + 1, ")", owner, depth);
      }
      i = this.space(i, true);
      if (i < n && s.charAt(i) === "{") i = kw === "switch" ? this.switchBody(i + 1, owner, depth) : this.block(i, owner, depth);
      if (kw === "if" || kw === "elseif") {
        j = this.space(i, true);
        m = at(ELSE, s, j);
        if (m) { k = this.keyword(m.g[1].toLowerCase(), m.end, close, owner, depth); return k || j; }
      }
      return i;
    }
    if (kw === "do") {
      if (nxt !== "{") return null;
      i = this.block(j, owner, depth);
      j = this.space(i, true);
      m = at(WHILE, s, j);
      return m ? this.keyword(m.g[1].toLowerCase(), m.end, close, owner, depth) : i;
    }
    if (kw === "try" || kw === "catch") {
      i = j;
      while (kw === "catch" && i < n && inSet(s.charAt(i), "[,")) {
        if (s.charAt(i) === ",") { i = this.space(i + 1, true); continue; }
        i = this.brackets(i, owner, depth);
        i = this.space(i, true);
      }
      if (i >= n || s.charAt(i) !== "{") return null;
      i = this.block(i, owner, depth);
      j = this.space(i, true);
      m = at(CATCH, s, j);
      if (m) { k = this.keyword(m.g[1].toLowerCase(), m.end, close, owner, depth); return k || j; }
      return i;
    }
    if (["function", "filter", "workflow", "configuration", "class", "enum"].indexOf(kw) >= 0) {
      i = this.space(i);
      m = at(FUNC_NAME, s, i);
      if (!m) return null;
      i = this.space(m.end, true);
      if (kw === "class" && i < n && s.charAt(i) === ":") { m = at(CLASS_BASE, s, i); i = m ? m.end : i + 1; }
      if (i < n && s.charAt(i) === "(") i = this.space(this.group(i + 1, ")", owner, depth), true);
      return i < n && s.charAt(i) === "{" ? this.block(i, kw === "function" || kw === "filter" ? "function" : owner, depth) : i;
    }
    if (kw === "param") return nxt === "(" ? this.group(j + 1, ")", owner, depth) : null;
    if (kw === "trap") {
      if (nxt === "[") j = this.space(this.brackets(j, owner, depth), true);
      return j < n && s.charAt(j) === "{" ? this.block(j, owner, depth) : null;
    }
    if (["return", "throw", "exit", "break", "continue"].indexOf(kw) >= 0) {
      i = this.space(i);
      if (kw === "break" || kw === "continue") {
        m = at(WORD, s, i);
        return m && i < n && !inSet(s.charAt(i), "\r\n;)}") ? m.end : i;
      }
      if (i < n && !inSet(s.charAt(i), "\r\n;)}")) return this.pipeline(i, close, owner, depth);
      return i;
    }
    if (kw === "using") {
      while (i < n && !inSet(s.charAt(i), "\r\n;")) i += 1;
      return i;
    }
    return null;
  };

  R.switchBody = function (i, owner, depth) {
    var s = this.s, n = this.n;
    if (!this.enter()) return n;
    try {
      for (;;) {
        i = this.space(i, true);
        while (i < n && s.charAt(i) === ";") i = this.space(i + 1, true);
        if (i >= n) return n;
        if (s.charAt(i) === "}") return i + 1;
        if (s.charAt(i) === "{") i = this.block(i, owner, depth);
        else if (s.charAt(i) === "(") i = this.group(i + 1, ")", owner, depth);
        else { var j = this.element(i, owner, depth)[1]; i = j > i ? j : i + 1; }
        i = this.space(i, true);
        if (i < n && s.charAt(i) === "{") i = this.block(i, "switch", depth);
      }
    } finally { this.nest -= 1; }
  };

  R.enter = function () {
    this.nest += 1;
    if (this.nest > MAX_NEST) { this.tooDeep = true; this.nest -= 1; return false; }
    return true;
  };
  R.group = function (i, close, owner, depth) {
    if (!this.enter()) return this.n;
    try { return this.statements(i, close, owner, depth + 1); } finally { this.nest -= 1; }
  };
  R.block = function (i, owner, depth) { return this.group(i + 1, "}", owner, depth); };

  R.hashtable = function (i, owner, depth) {
    var s = this.s, n = this.n, m;
    if (!this.enter()) return n;
    try {
      for (;;) {
        i = this.space(i, true);
        while (i < n && s.charAt(i) === ";") i = this.space(i + 1, true);
        if (i >= n) return n;
        if (s.charAt(i) === "}") return i + 1;
        if (inSet(s.charAt(i), SQ)) i = this.squote(i)[1];
        else if (inSet(s.charAt(i), DQ)) i = this.dquote(i, owner, depth)[1];
        else if (s.charAt(i) === "(") i = this.group(i + 1, ")", owner, depth);
        else { m = at(TABLE_KEY, s, i); i = m ? m.end : i + 1; }
        i = this.space(i);
        if (i < n && s.charAt(i) === "=") i = this.statement(this.space(i + 1, true), "}", owner, depth + 1);
        else if (i < n && !inSet(s.charAt(i), "}\r\n;")) i += 1;
      }
    } finally { this.nest -= 1; }
  };

  R.brackets = function (i, owner, depth) {
    var s = this.s, n = this.n, level = 0;
    while (i < n) {
      var c = s.charAt(i);
      if (c === "[") level += 1;
      else if (c === "]") { level -= 1; if (level === 0) return i + 1; }
      else if (c === "(") { i = this.group(i + 1, ")", owner, depth); continue; }
      else if (inSet(c, SQ)) { i = this.squote(i)[1]; continue; }
      else if (inSet(c, DQ)) { i = this.dquote(i, owner, depth)[1]; continue; }
      else if (c === "\r" || c === "\n") return i;
      i += 1;
    }
    return n;
  };

  R.squote = function (i) {
    var s = this.s, n = this.n, out = "", j = i + 1;
    while (j < n) {
      var c = s.charAt(j);
      if (inSet(c, SQ)) {
        if (j + 1 < n && inSet(s.charAt(j + 1), SQ)) { out += "'"; j += 2; continue; }
        return [out, j + 1];
      }
      out += c; j += 1;
    }
    return [out, n];
  };

  R.dquote = function (i, owner, depth) {
    var s = this.s, n = this.n, out = "", j = i + 1, dynamic = false, m, k;
    if (!this.enter()) return ["", n, true];
    try {
      while (j < n) {
        var c = s.charAt(j);
        if (c === "`" && j + 1 < n) { out += esc(s.charAt(j + 1)); j += 2; continue; }
        if (inSet(c, DQ)) {
          if (j + 1 < n && inSet(s.charAt(j + 1), DQ)) { out += "\""; j += 2; continue; }
          return [out, j + 1, dynamic];
        }
        if (c === "$" && j + 1 < n && s.charAt(j + 1) === "(") { k = this.group(j + 2, ")", owner, depth); out += s.slice(j, k); j = k; dynamic = true; continue; }
        if (c === "$") { m = at(VAR, s, j); if (m) { out += m.text; j = m.end; dynamic = true; continue; } }
        out += c; j += 1;
      }
      return [out, n, dynamic];
    } finally { this.nest -= 1; }
  };

  R.herestring = function (i, owner, depth) {
    var s = this.s, n = this.n, quote = s.charAt(i + 1);
    var m = at(HERE_START, s, i + 2);
    if (!m) return null;
    var body = m.end;
    var close = inSet(quote, SQ) ? SQ : DQ;
    var endRe = new RegExp("\\r?\\n[" + close.replace(/[\\\]\[^-]/g, "\\$&") + "]@", "g");
    endRe.lastIndex = body - 1;
    var e = endRe.exec(s);
    var stop = e ? e.index : n, after = e ? e.index + e[0].length : n;
    if (inSet(quote, SQ)) return [s.slice(body, stop), after, false];
    var out = "", j = body, dynamic = false, k, mv;
    while (j < stop) {
      var c = s.charAt(j);
      if (c === "`" && j + 1 < stop) { out += esc(s.charAt(j + 1)); j += 2; continue; }
      if (c === "$" && j + 1 < stop && s.charAt(j + 1) === "(") { k = Math.min(this.group(j + 2, ")", owner, depth), stop); out += s.slice(j, k); j = k; dynamic = true; continue; }
      if (c === "$") { mv = at(VAR, s, j); if (mv && mv.end <= stop) { out += mv.text; j = mv.end; dynamic = true; continue; } }
      out += c; j += 1;
    }
    return [out, after, dynamic];
  };

  R.members = function (i, owner, depth, target, statics) {
    var s = this.s, n = this.n;
    while (i < n) {
      var m = at(MEMBER, s, i);
      if (m) {
        var j = m.end;
        if (j < n && s.charAt(j) === "(") {
          var k = this.group(j + 1, ")", owner, depth);
          this.calls.push({ target: target, method: m.g[2], args: callArgs(s.slice(j + 1, k - 1)), start: i });
          j = k;
        }
        target = target + s.slice(i, j); i = j;
        continue;
      }
      if (i < n && s.charAt(i) === "[") { i = this.brackets(i, owner, depth); continue; }
      break;
    }
    return i;
  };

  R.pipeline = function (i, close, owner, depth) {
    var s = this.s, n = this.n, pipe = this.pipes, index = 0;
    this.pipes += 1;
    for (;;) {
      i = this.space(i);
      if (i >= n) return n;
      var j = this.pipelineElement(i, close, owner, depth, pipe, index);
      i = this.space(j > i ? j : i + 1);
      if (i >= n) return n;
      var c = s.charAt(i);
      if (c === "|" && !s.startsWith("||", i)) { i = this.space(i + 1, true); index += 1; continue; }
      if (s.startsWith("&&", i) || s.startsWith("||", i)) { i = this.space(i + 2, true); pipe = this.pipes; index = 0; this.pipes += 1; continue; }
      if (c === "&") return i + 1;
      return i;
    }
  };

  R.pipelineElement = function (i, close, owner, depth, pipe, index) {
    var s = this.s, n = this.n, c = s.charAt(i);
    if (c === "&" && !s.startsWith("&&", i)) return this.command(this.space(i + 1), owner, depth, pipe, index, "&", i);
    if (c === "." && i + 1 < n && (isSpace(s.charAt(i + 1)) || inSet(s.charAt(i + 1), SQ + DQ + "$({"))) return this.command(this.space(i + 1), owner, depth, pipe, index, ".", i);
    var nxt = i + 1 < n ? s.charAt(i + 1) : "";
    if ((inSet(c, "$@([{,!+" + SQ + DQ) || isDigit(c) || (c === "." && isDigit(nxt)) || (inSet(c, DASHES) && !isSpace(nxt) && nxt !== ""))
        && !(isDigit(c) && at(NUM_WORD, s, i) && !at(NUMBER, s, i))) {
      return this.expression(i, close, owner, depth);
    }
    return this.command(i, owner, depth, pipe, index, "", i);
  };

  R.expression = function (i, close, owner, depth) {
    var s = this.s, n = this.n, start = i, m, g, b, got;
    while (i < n) {
      var c = s.charAt(i);
      if (c === "`" && i + 1 < n && inSet(s.charAt(i + 1), "\r\n")) { i = this.space(i); continue; }
      if (c === "\r" || c === "\n") return i;
      if (isSpace(c)) { i += 1; continue; }
      if (c === "#" && (i === start || isSpace(s.charAt(i - 1)))) return this.space(i);
      if (c === "<" && s.startsWith("<#", i)) { i = this.space(i); continue; }
      if (inSet(c, ";)}|&")) return i;
      if (inSet(c, SQ)) { i = this.squote(i)[1]; continue; }
      if (inSet(c, DQ)) { i = this.dquote(i, owner, depth)[1]; continue; }
      if (c === "@" && i + 1 < n && inSet(s.charAt(i + 1), SQ + DQ)) { got = this.herestring(i, owner, depth); if (got) { i = got[1]; continue; } }
      if (c === "$" && i + 1 < n && s.charAt(i + 1) === "(") { i = this.members(this.group(i + 2, ")", owner, depth), owner, depth, "$()"); continue; }
      if (c === "@" && i + 1 < n && s.charAt(i + 1) === "(") { i = this.members(this.group(i + 2, ")", owner, depth), owner, depth, "@()"); continue; }
      if (c === "@" && i + 1 < n && s.charAt(i + 1) === "{") { i = this.hashtable(i + 2, owner, depth); continue; }
      if (c === "(") { g = i; i = this.group(i + 1, ")", owner, depth); i = this.members(i, owner, depth, s.slice(g, i)); continue; }
      if (c === "{") { i = this.block(i, owner, depth); continue; }
      if (c === "[") { b = i; i = this.brackets(i, owner, depth); if (s.startsWith("::", i)) i = this.members(i, owner, depth, s.slice(b, i), true); continue; }
      if (c === "]") { i += 1; continue; }
      if (c === "$") { m = at(VAR, s, i); if (m) { i = this.members(m.end, owner, depth, m.text); continue; } }
      if (c === "=" && !s.startsWith("==", i) && (i === 0 || !inSet(s.charAt(i - 1), "=!<>"))) {
        var target = strip(s.slice(start, i).replace(/[ \t+\-*\/%?]+$/, ""));
        var j = this.space(i + 1, true);
        var lit = literalAssignment(s, j);
        var mv = ASSIGN_TARGET.exec(target);
        if (mv && lit !== null) this.assigned[(mv[1] !== undefined ? mv[1] : mv[2]).toLowerCase()] = lit;
        return j < n && !inSet(s.charAt(j), "\r\n;)}") ? this.statement(j, close, owner, depth) : j;
      }
      i += 1;
    }
    return i;
  };

  R.command = function (i, owner, depth, pipe, index, invocation, start) {
    var s = this.s, n = this.n, m, k, arg, pname, end;
    if (i >= n) { this.commands.push(this.makeCommand(null, [], [], invocation, pipe, index, depth, owner, start, i)); return i; }
    var r = this.element(i, owner, depth, true), name = r[0];
    i = r[1];
    var elements = [], redirects = [];
    for (;;) {
      i = this.space(i);
      if (i >= n) break;
      var c = s.charAt(i);
      if (inSet(c, "\r\n;)}|") || c === "&") break;
      m = inSet(c, ">123456*") ? at(REDIRECT, s, i) : null;
      if (c === "<" && !s.startsWith("<#", i)) m = { text: "<", end: i + 1 };
      if (m && (inSet(c, "<>") || (i + 1 < n && s.charAt(i + 1) === ">") || (inSet(c, "123456*") && s.slice(i + 1, i + 2) === ">"))) {
        var op = m.text, target = null;
        i = m.end;
        if (!/&[12]$/.test(op)) {
          i = this.space(i);
          if (i < n && !inSet(s.charAt(i), "\r\n;)}|&")) { r = this.element(i, owner, depth); target = r[0]; i = r[1]; }
        }
        redirects.push([op, target]);
        continue;
      }
      if (s.startsWith("--%", i) && (i + 3 >= n || isSpace(s.charAt(i + 3)))) {
        elements.push(el("word", "--%", i, i + 3, "--%"));
        var j = i + 3;
        while (j < n && inSet(s.charAt(j), " \t")) j += 1;
        k = j;
        while (k < n && !inSet(s.charAt(k), "|\r\n")) k += 1;
        if (k > j) elements.push(el("verbatim", s.slice(j, k), j, k, s.slice(j, k)));
        i = k;
        continue;
      }
      if (inSet(c, DASHES) && i + 1 < n && (isAlpha(s.charAt(i + 1)) || inSet(s.charAt(i + 1), "_?"))) {
        m = at(PARAM_NAME, s, i + 1);
        pname = m ? m.text : "";
        end = i + 1 + pname.length;
        if (end < n && s.charAt(end) === ":") {
          if (end + 1 < n && !isSpace(s.charAt(end + 1))) { r = this.element(end + 1, owner, depth); arg = r[0]; k = r[1]; }
          else {
            k = this.space(end + 1);
            if (k < n && !inSet(s.charAt(k), "\r\n;)}|&")) { r = this.element(k, owner, depth); arg = r[0]; k = r[1]; }
            else { arg = null; k = end + 1; }
          }
          elements.push(el("param", s.slice(i, k), i, k, null, { param: pname.toLowerCase(), arg: arg }));
          i = k;
          continue;
        }
        elements.push(el("param", s.slice(i, end), i, end, null, { param: pname.toLowerCase(), arg: null }));
        i = end;
        continue;
      }
      r = this.element(i, owner, depth);
      elements.push(r[0]);
      i = r[1] > i ? r[1] : i + 1;
    }
    this.commands.push(this.makeCommand(name, elements, redirects, invocation, pipe, index, depth, owner, start, i));
    return i;
  };

  R.makeCommand = function (nameEl, elements, redirects, invocation, pipe, index, depth, owner, start, end) {
    var name = null, resolved = null, escaped = false, built = false;
    if (nameEl) {
      if ((nameEl.kind === "word" || nameEl.kind === "string") && nameEl.constant) {
        name = resolved = nameEl.value;
        escaped = !!nameEl.escaped;
      } else if (nameEl.kind === "expr" && nameEl.folded !== null && nameEl.folded !== undefined) {
        resolved = nameEl.folded; built = true;
      } else if (nameEl.kind === "var") {
        var key = nameEl.text.replace(/^\$+/, "").replace(/^[{}]+|[{}]+$/g, "").toLowerCase();
        if (Object.prototype.hasOwnProperty.call(this.assigned, key)) { resolved = this.assigned[key]; built = true; }
      } else if (nameEl.kind === "word" && nameEl.value) {
        resolved = nameEl.value;
      }
    }
    return { name: name, resolved: resolved, escaped: escaped, built: built, head: nameEl, elements: elements, redirects: redirects,
      invocation: invocation, pipe: pipe, index: index, depth: depth, owner: owner, start: start, end: end };
  };

  R.element = function (i, owner, depth, head) {
    var s = this.s, n = this.n, start = i;
    var r = this.piece(i, owner, depth, !!head), first = r[0];
    i = r[1];
    var parts = [first];
    while (i < n && s.charAt(i) === "," && !head) {
      var j = this.space(i + 1, true);
      if (j >= n || inSet(s.charAt(j), "\r\n;)}|&")) { i = j; break; }
      r = this.piece(j, owner, depth, false);
      parts.push(r[0]); i = r[1];
    }
    if (parts.length === 1) return [first, i];
    var values = parts.map(function (p) { return p.constant ? p.value : p.text; });
    return [el("array", s.slice(start, i), start, i, values.map(function (v) { return v || ""; }).join(","),
      { parts: parts, constant: parts.every(function (p) { return !!p.constant; }) }), i];
  };

  R.piece = function (i, owner, depth, head) {
    var s = this.s, n = this.n, start = i, c = s.charAt(i), j, m, got, v;
    if (c === "{") { j = this.block(i, (head ? owner : "") || "{}", depth); return [el("block", s.slice(i, j), i, j), j]; }
    if (c === "(" || (inSet(c, "$@") && i + 1 < n && s.charAt(i + 1) === "(")) {
      j = this.group(i + (c === "(" ? 1 : 2), ")", owner, depth);
      var folded = c === "(" ? fold(s.slice(i, j)) : null;
      j = this.members(j, owner, depth, s.slice(i, j));
      return [el("expr", s.slice(i, j), i, j, folded, { folded: folded, constant: false }), j];
    }
    if (c === "@" && i + 1 < n && s.charAt(i + 1) === "{") { j = this.hashtable(i + 2, owner, depth); return [el("expr", s.slice(i, j), i, j), j]; }
    if (c === "@" && i + 1 < n && inSet(s.charAt(i + 1), SQ + DQ)) {
      got = this.herestring(i, owner, depth);
      if (got) return [el("string", s.slice(i, got[1]), i, got[1], got[0], { constant: !got[2] }), got[1]];
    }
    if (c === "@" && i + 1 < n && (isAlnum(s.charAt(i + 1)) || s.charAt(i + 1) === "_")) {
      m = at(SPLAT, s, i);
      return [el("splat", m.text, i, m.end), m.end];
    }
    if (c === "$" && !head && (m = at(VAR, s, i))) {
      j = m.end;
      if (!(j < n && !(isSpace(s.charAt(j)) || inSet(s.charAt(j), ";|&(){},.[") || s.charAt(j) === ":"))) {
        j = this.members(j, owner, depth, m.text);
        return [el("var", s.slice(i, j), i, j, s.slice(i, j)), j];
      }
    }
    if (c === "$" && head && (m = at(VAR, s, i))) {
      j = this.members(m.end, owner, depth, m.text);
      if (j >= n || isSpace(s.charAt(j)) || inSet(s.charAt(j), ";|&)}")) return [el("var", s.slice(i, j), i, j, s.slice(i, j)), j];
    }
    var out = "", dynamic = false, escaped = false, quoted = false, r;
    while (i < n) {
      c = s.charAt(i);
      if (inSet(c, SQ)) { r = this.squote(i); out += r[0]; i = r[1]; quoted = true; continue; }
      if (inSet(c, DQ)) { r = this.dquote(i, owner, depth); out += r[0]; i = r[1]; dynamic = dynamic || r[2]; quoted = true; continue; }
      if (c === "$" && i + 1 < n && s.charAt(i + 1) === "(") { j = this.group(i + 2, ")", owner, depth); out += s.slice(i, j); i = j; dynamic = true; continue; }
      if (c === "$") { m = at(VAR, s, i); if (m) { out += m.text; i = m.end; dynamic = true; continue; } }
      if (c === "`") {
        if (i + 1 < n && inSet(s.charAt(i + 1), "\r\n")) break;
        if (i + 1 < n) { out += esc(s.charAt(i + 1)); i += 2; escaped = true; continue; }
      }
      if (isSpace(c) || inSet(c, ";|&(){}") || (c === "," && !head)) break;
      if (c === ">" || (c === "<" && !s.startsWith("<#", i))) break;
      out += c; i += 1;
    }
    if (i === start) return [el("word", s.slice(i, i + 1), i, i + 1, s.slice(i, i + 1), { constant: true }), i + 1];
    var kind = quoted && inSet(s.charAt(start), SQ + DQ) && !dynamic ? "string" : "word";
    return [el(kind, s.slice(start, i), start, i, out, { constant: !dynamic, escaped: escaped && !quoted }), i];
  };

  /* ------------------------------------------------------------------ literals */

  function callArgs(text) {
    var out = [], depth = 0, cur = "", q = "";
    if (text.length > 4000) return [];
    for (var i = 0; i < text.length; i++) {
      var c = text.charAt(i);
      if (q) { cur += c; if (inSet(c, q === "'" ? SQ : DQ)) q = ""; continue; }
      if (inSet(c, SQ + DQ)) { q = inSet(c, SQ) ? "'" : "\""; cur += c; continue; }
      if (inSet(c, "([{")) depth += 1;
      else if (inSet(c, ")]}")) depth -= 1;
      if (c === "," && depth === 0) { out.push(strip(cur)); cur = ""; continue; }
      cur += c;
    }
    if (strip(cur)) out.push(strip(cur));
    return out.map(function (a) { var l = literal(a); return l !== null ? l : a; });
  }

  function literal(text) {
    var t = strip(text);
    if (t.length >= 2 && inSet(t.charAt(0), SQ) && inSet(t.charAt(t.length - 1), SQ)) {
      var inner = t.slice(1, -1);
      return LONE_SQ.test(inner) ? null : inner.replace(DOUBLE_SQ, "'");
    }
    if (t.length >= 2 && inSet(t.charAt(0), DQ) && inSet(t.charAt(t.length - 1), DQ) && t.slice(1, -1).indexOf("$") < 0) return unescape(t.slice(1, -1));
    return null;
  }

  function fold(text) {
    var t = strip(text);
    if (t.length > 2000 || !(t.charAt(0) === "(" && t.charAt(t.length - 1) === ")")) return null;
    var inner = t.slice(1, -1), parts = [], cur = "", q = "";
    for (var i = 0; i < inner.length; i++) {
      var c = inner.charAt(i);
      if (q) { cur += c; if (c === q || (q === "'" && inSet(c, SQ)) || (q === "\"" && inSet(c, DQ))) q = ""; continue; }
      if (inSet(c, SQ + DQ)) { q = inSet(c, SQ) ? "'" : "\""; cur += c; continue; }
      if (c === "+") { parts.push(cur); cur = ""; continue; }
      cur += c;
    }
    parts.push(cur);
    var values = parts.map(literal);
    return values.every(function (v) { return v !== null; }) ? values.join("") : null;
  }

  function literalAssignment(s, i) {
    var end = Math.min(s.length, i + 1001);
    var m = /^[^\r\n;|]*/.exec(s.slice(i, end));
    if (i + m[0].length === end && end < s.length) return null;
    var rest = strip(m[0]);
    return rest ? fold("(" + rest + ")") : null;
  }

  /* ------------------------------------------------------------------ from commands to what the checks read */

  function canonical(name) {
    var low = name.toLowerCase();
    low = low.split("\\").pop().split("/").pop();
    return Object.prototype.hasOwnProperty.call(ALIASES, low) ? ALIASES[low] : low;
  }

  // 0.69.0: the name and value of Set-Alias/New-Alias (named, any unique prefix, or the first two positional)
  var ALIAS_PARAMS = ["n", "na", "nam", "name", "v", "va", "val", "valu", "value", "d", "de", "def", "definition"];
  function aliasArgs(c) {
    var named = {}, pos = [], els = c.elements, k = 0, p;
    while (k < els.length) {
      var e = els[k];
      if (e.kind === "param") {
        p = e.param.toLowerCase();
        if (e.arg !== null && e.arg !== undefined) named[p] = value(e.arg);
        else if (ALIAS_PARAMS.indexOf(p) >= 0 && k + 1 < els.length && els[k + 1].kind !== "param") { named[p] = value(els[k + 1]); k++; }
        k++; continue;
      }
      pos.push(value(e)); k++;
    }
    var name = null, val = null;
    Object.keys(named).forEach(function (q) {
      if (!q) return;
      if (name === null && "name".indexOf(q) === 0) name = named[q];
      if (val === null && ("value".indexOf(q) === 0 || "definition".indexOf(q) === 0)) val = named[q];
    });
    if (name === null && pos.length) name = pos.shift();
    if (val === null && pos.length) val = pos.shift();
    return [name, val];
  }
  // 0.69.0: an alias the script itself makes; later commands with that name are read as the command it stands for
  function localAliases(commands, out) {
    var made = {}, any = false;
    commands.forEach(function (c) {
      if (c.resolved === null || c.resolved === undefined) return;
      var cm = canonical(c.resolved);
      if (cm !== "set-alias" && cm !== "new-alias") return;
      var nv = aliasArgs(c);
      if (!nv[0]) return;
      if (nv[1] && /^[\w.:\\/-]+$/.test(nv[1])) { made[nv[0].toLowerCase()] = nv[1]; any = true; }
      else out.addFinding("VFY-PS-001", "ask", "Makes an alias `" + shortText(nv[0]) + "` for a command whose name is worked out while the script runs, " +
                                               "so Verfy cannot tell which command it is.");
    });
    if (!any) return;
    commands.forEach(function (c) {
      var low = (c.resolved || "").toLowerCase();
      for (var t = 0; t < 4; t++) {
        if (!Object.prototype.hasOwnProperty.call(made, low)) break;
        c.resolved = made[low];
        low = made[low].toLowerCase();
      }
    });
  }

  function value(e) {
    if (e === null || e === undefined) return "";
    var v;
    if (e.kind === "param") v = "-" + e.param + (e.arg !== null && e.arg !== undefined ? ":" + value(e.arg) : "");
    else if (e.kind === "expr") v = e.text.charAt(0) === "$" || e.text.charAt(0) === "@" ? e.text : "$" + e.text;
    else {
      v = e.value !== null && e.value !== undefined ? e.value : e.text;
      if (v !== "" && DASHES.slice(1).indexOf(v.charAt(0)) >= 0) v = "-" + v.slice(1);
    }
    return v.replace(ENV_REF, "$$$1");
  }
  function isEl(v) { return v !== null && typeof v === "object"; }
  function split(e) {
    if (!isEl(e)) return [];
    if (e.kind === "array") return e.parts.map(value);
    return [value(e)];
  }
  function paths(bound) {
    var out = [];
    for (var a = 1; a < arguments.length; a++) split(isEl(bound[arguments[a]]) ? bound[arguments[a]] : null).forEach(function (v) { out.push(v.replace(/\\/g, "/")); });
    return out;
  }

  function bind(cmd, spec) {
    var positional = spec[0], switches = spec[1], valued = spec[2], aliases = spec[3];
    var names = [];
    positional.concat(switches, valued).forEach(function (x) { if (names.indexOf(x) < 0) names.push(x); });
    var bound = {}, loose = [], els = cmd.elements, k = 0;
    while (k < els.length) {
      var e = els[k];
      if (e.kind === "param") {
        var p = e.param.replace(new RegExp("^[" + DASHES + "]+"), ""), hit = null;
        if (p) {
          hit = Object.prototype.hasOwnProperty.call(aliases, p) && aliases[p] ? aliases[p] : null;
          if (!hit) hit = names.indexOf(p) >= 0 ? p : null;
          if (!hit) for (var x = 0; x < names.length; x++) if (names[x].indexOf(p) === 0) { hit = names[x]; break; }
        }
        if (hit === null) { loose.push(e); k += 1; continue; }
        if (switches.indexOf(hit) >= 0) bound[hit] = !(e.arg !== null && e.arg !== undefined && /^(?:\$false|0)$/i.test(strip(e.arg.text)));
        else if (e.arg !== null && e.arg !== undefined) bound[hit] = e.arg;
        else if (k + 1 < els.length && els[k + 1].kind !== "param") { bound[hit] = els[k + 1]; k += 1; }
        else bound[hit] = null;
        k += 1;
        continue;
      }
      loose.push(e);
      k += 1;
    }
    var rest = loose.filter(function (e2) { return e2.kind !== "param"; });
    positional.forEach(function (p2) { if (!Object.prototype.hasOwnProperty.call(bound, p2) && rest.length) bound[p2] = rest.shift(); });
    return [bound, rest];
  }

  function decode(blob) {
    var b = blob.replace(/^['"]+|['"]+$/g, "").replace(new RegExp("[" + SP + "]+", "gu"), "");
    var padded = b + "====".slice(0, (4 - b.length % 4) % 4);
    if (padded.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(padded)) return null;
    var A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", bytes = [], bits = 0, acc = 0;
    for (var i = 0; i < padded.length; i++) {
      var c = padded.charAt(i);
      if (c === "=") break;
      acc = (acc << 6) | A.indexOf(c); bits += 6;
      if (bits >= 8) { bits -= 8; bytes.push((acc >> bits) & 255); }
    }
    if (bytes.length % 2) return null;
    var out = "";
    for (var j = 0; j < bytes.length; j += 2) {
      var u = bytes[j] | (bytes[j + 1] << 8);
      if (u >= 0xd800 && u <= 0xdbff) {
        if (j + 3 >= bytes.length) return null;
        var lo = bytes[j + 2] | (bytes[j + 3] << 8);
        if (lo < 0xdc00 || lo > 0xdfff) return null;
        out += String.fromCharCode(u, lo); j += 2; continue;
      }
      if (u >= 0xdc00 && u <= 0xdfff) return null;
      out += String.fromCharCode(u);
    }
    return out;
  }

  function innerOfShell(args) {
    var k = 0;
    while (k < args.length) {
      var a = args[k];
      if (a !== "" && !inSet(a.charAt(0), DASHES + "/")) return a.toLowerCase().slice(-4) === ".ps1" ? [null, false] : [args.slice(k).join(" "), false];
      var flag = a.replace(new RegExp("^[" + DASHES + "/]+"), "").toLowerCase();
      if (flag && "command".indexOf(flag) === 0) {
        var rest = args.slice(k + 1).join(" ");
        return [strip(rest) !== "" && strip(rest) !== "-" ? rest : null, false];
      }
      if (flag && (flag === "e" || flag === "ec" || (flag.length >= 2 && "encodedcommand".indexOf(flag) === 0))) return [k + 1 < args.length ? decode(args[k + 1]) : null, true];
      if (flag && "file".indexOf(flag) === 0) return [null, false];
      if (flag && SHELL_VALUE_OPTIONS.some(function (o) { return o.indexOf(flag) === 0; }) && flag !== "e" && flag !== "ec") { k += 2; continue; }
      k += 1;
    }
    return [null, false];
  }

  function Reading() { this.segments = []; this.lines = []; this.findings = []; this.decoded = 0; }
  Reading.prototype.text = function () { return this.lines.join("\n"); };
  Reading.prototype.addFinding = function (rule, verdict, message) {
    if (!this.findings.some(function (f) { return f.rule === rule && f.message === message; })) this.findings.push({ rule: rule, verdict: verdict, message: message });
  };

  function read(text, bash, normalize, depth, reading) {
    var out = reading || new Reading();
    var r = new Reader(text);
    var commands = r.read();
    depth = depth || 0;
    if (r.long || r.tooDeep) out.addFinding("VFY-PS-004", "ask", "PowerShell too long or too deeply nested for Verfy to read all of it.");
    var pipes = {};
    localAliases(commands, out);
    commands.forEach(function (c) { (pipes[c.pipe] = pipes[c.pipe] || []).push(c); });
    commands.forEach(function (c) { translate(c, pipes[c.pipe] || [], out, bash, normalize, depth); });
    r.calls.forEach(function (m) { member(m, out, normalize, depth); });
    var dm;
    DRIVE_VAR.lastIndex = 0;
    while ((dm = DRIVE_VAR.exec(text)) !== null) seg(["cat", "--", dm[1]], out, normalize, depth + 1);
    return out;
  }

  function seg(argv, out, normalize, depth, pipe, redirects, xargs, sudo) {
    redirects = redirects || [];
    var outs = redirects.filter(function (r) { return r[1] !== null && r[0].indexOf(">") >= 0 && ["$null", "nul"].indexOf(value(r[1]).toLowerCase()) < 0; }).map(function (r) { return value(r[1]); });
    var ins = redirects.filter(function (r) { return r[1] !== null && r[0] === "<"; }).map(function (r) { return value(r[1]); });
    var raw = { argv: (sudo ? ["sudo"] : []).concat(argv), out: outs, inp: ins, pipe: 1000 + (pipe || 0) };
    var sg = normalize ? normalize(raw) : { name: argv.length ? argv[0] : "", args: argv.slice(1), out: outs, inp: ins, pipe: raw.pipe, sudo: !!sudo, xargs: false };
    sg.xargs = !!sg.xargs || !!xargs;
    sg.depth = depth;
    out.segments.push(sg);
    out.lines.push(raw.argv.map(function (x) { return x && PLAIN_ARG.test(x) ? x : "'" + x.replace(/'/g, "''") + "'"; }).join(" "));
  }

  function fromPipeline(cmd) { return cmd.index > 0 || ["foreach-object", "where-object", "%", "?", "foreach"].indexOf(cmd.owner) >= 0; }
  function usesItem(values) { return values.some(function (v) { return /^\$(?:_|psitem)\b/i.test(v); }); }
  function shortText(text) { text = splitWs(text).join(" "); return text.length <= 60 ? text : text.slice(0, 57) + "..."; }

  function unc(list, out, normalize, depth) {
    list.forEach(function (p) {
      var m = UNC.exec(p);
      if (m) seg(["curl", "smb://" + m[1] + "/" + p.slice(m[0].length).replace(/\\/g, "/")], out, normalize, depth);
    });
  }

  var PASS_THROUGH = ["foreach-object", "where-object", "invoke-command", "start-job", "start-threadjob", "write-output", "write-host", "out-null",
    "select-object", "sort-object", "measure-object", "format-table", "format-list", "out-string", "test-path", "join-path",
    "split-path", "resolve-path", "get-location", "get-command", "get-process", "get-date", "write-error", "write-verbose"];

  function translate(c, pipe, out, bash, normalize, depth) {
    var name = c.resolved, d = depth + c.depth, argv, src, p;
    if (c.head !== null && c.head.kind === "block") return;
    if (name === null) {
      if (c.invocation || (c.head !== null && ["var", "expr", "splat"].indexOf(c.head.kind) >= 0)) {
        out.addFinding("VFY-PS-001", "ask", "Runs a command whose name PowerShell puts together while it runs (`" + shortText(c.head ? c.head.text : "") + "`), so Verfy cannot tell which command it is.");
      }
      return;
    }
    if (c.escaped || c.built) out.addFinding("VFY-PS-002", "ask", "Writes the command name `" + shortText(name) + "` in pieces or with escape characters, a way to hide which command runs.");
    var cmdlet = canonical(name), els = c.elements, texts = els.map(value);
    if ((cmdlet === "curl" || cmdlet === "wget") && els.some(function (e) { return e.kind === "param" && (["uri", "infile", "outfile", "body", "method", "headers", "usebasicparsing"].indexOf(e.param) >= 0 || "uri".indexOf(e.param) === 0); })) cmdlet = "invoke-webrequest";
    var spec = Object.prototype.hasOwnProperty.call(CMDLETS, cmdlet) ? CMDLETS[cmdlet] : null;
    var b = spec ? bind(c, spec) : [{}, []], bound = b[0], rest = b[1];
    var redirects = c.redirects, pipeId = c.pipe, piped = fromPipeline(c);
    var splat = null;
    for (var x = 0; x < els.length; x++) if (els[x].kind === "splat") { splat = els[x].text; break; }
    if (spec && splat && cmdlet !== "foreach-object") out.addFinding("VFY-PS-005", "ask", "Passes " + name + "'s parameters from a table (" + splat + "), so Verfy cannot see what it is told to do.");
    if (spec) unc(paths(bound, "path", "literalpath", "destination", "filepath", "infile", "outfile").concat(redirects.filter(function (r) { return r[1] !== null; }).map(function (r) { return value(r[1]).replace(/\\/g, "/"); })), out, normalize, d);

    if (cmdlet === "remove-item") {
      p = paths(bound, "path", "literalpath");
      var recurse = !!bound.recurse || texts.some(function (t) { return t.toLowerCase() === "/s" || t.toLowerCase() === "-s"; });
      argv = ["rm"].concat(recurse ? ["-r"] : [], bound.force ? ["-f"] : [], ["--"], p);
      seg(argv, out, normalize, d, pipeId, redirects, (!p.length && piped) || (usesItem(p) && piped));
      return;
    }
    if (cmdlet === "copy-item" || cmdlet === "move-item") {
      src = paths(bound, "path", "literalpath");
      var dst = paths(bound, "destination");
      if (!dst.length) dst = ["."];
      seg([cmdlet === "copy-item" ? "cp" : "mv"].concat(bound.recurse ? ["-r"] : [], ["--"], src, [dst[dst.length - 1]]), out, normalize, d, pipeId, redirects, !src.length && piped);
      return;
    }
    if (cmdlet === "rename-item") {
      src = paths(bound, "path", "literalpath");
      var nw = paths(bound, "newname");
      if (src.length && nw.length) {
        var base = src[0].split(/[\\/]/);
        var target = /[\\/]/.test(nw[0]) ? nw[0] : base.length > 1 ? base.slice(0, -1).concat([nw[0]]).join("/") : nw[0];
        seg(["mv", "--", src[0], target], out, normalize, d, pipeId, redirects);
      }
      return;
    }
    if (cmdlet === "get-content") { seg(["cat", "--"].concat(paths(bound, "path", "literalpath")), out, normalize, d, pipeId, redirects); return; }
    if (cmdlet === "select-string") { seg(["grep", "--", "PATTERN"].concat(paths(bound, "path", "literalpath")), out, normalize, d, pipeId, redirects); return; }
    if (["set-content", "add-content", "clear-content"].indexOf(cmdlet) >= 0) { seg(["tee", "--"].concat(paths(bound, "path", "literalpath")), out, normalize, d, pipeId, redirects); return; }
    if (cmdlet === "out-file" || cmdlet === "tee-object") { seg(["tee", "--"].concat(paths(bound, "filepath", "literalpath")), out, normalize, d, pipeId, redirects); return; }
    if (cmdlet === "new-item") {
      p = paths(bound, "path");
      var names = paths(bound, "name");
      if (names.length) p = p.length ? p.map(function (q) { return q + "/" + names[0]; }) : names;
      var kind = isEl(bound.itemtype) ? (split(bound.itemtype)[0] || "").toLowerCase() : "";
      if (["symboliclink", "junction", "hardlink"].indexOf(kind) >= 0 && isEl(bound.target)) seg(["ln", "-s", "--"].concat(split(bound.target), p), out, normalize, d, pipeId, redirects);
      else seg(["touch", "--"].concat(p), out, normalize, d, pipeId, redirects);
      return;
    }
    if (cmdlet === "set-location" || cmdlet === "push-location") { seg(["cd"].concat(paths(bound, "path", "literalpath")), out, normalize, d, pipeId, redirects); return; }
    if (cmdlet === "get-childitem" || cmdlet === "get-item") {
      p = paths(bound, "path", "literalpath");
      if (p.some(function (q) { return /^env:/i.test(q); })) seg(["env"], out, normalize, d, pipeId, redirects);
      else seg(["ls", "--"].concat(p), out, normalize, d, pipeId, redirects);
      return;
    }
    if (["invoke-webrequest", "invoke-restmethod", "start-bitstransfer"].indexOf(cmdlet) >= 0) {
      if (cmdlet === "start-bitstransfer") {
        argv = ["curl"].concat(paths(bound, "source"), bound.destination ? ["-o"].concat(paths(bound, "destination").slice(0, 1)) : []);
      } else {
        argv = ["curl"].concat(paths(bound, "uri"));
        if (bound.method) argv = argv.concat(["-X"], paths(bound, "method").slice(0, 1));
        if (bound.infile) argv = argv.concat(["-T"], paths(bound, "infile").slice(0, 1));
        if (bound.outfile) argv = argv.concat(["-o"], paths(bound, "outfile").slice(0, 1));
        if (isEl(bound.headers)) argv = argv.concat(["-H", value(bound.headers)]);
        ["body", "form"].forEach(function (key) { if (isEl(bound[key])) { var v = value(bound[key]); argv = argv.concat(["--data", v.charAt(0) === "@" ? v.slice(1) : v]); } });
        argv = argv.concat(rest.map(value));
      }
      seg(argv, out, normalize, d, pipeId, redirects);
      return;
    }
    if (cmdlet === "invoke-expression") {
      var arg = isEl(bound.command) ? bound.command : null;
      var lit = arg !== null && arg.constant && (arg.kind === "string" || arg.kind === "word") ? arg.value : null;
      if (lit !== null && out.decoded < MAX_DECODE) { out.decoded += 1; read(lit, bash, normalize, d + 1, out); }
      else if (!(piped && pipe.some(function (q) { return q.index < c.index && ["invoke-webrequest", "invoke-restmethod", "curl", "wget"].indexOf(canonical(q.resolved || "")) >= 0; }))) {
        out.addFinding("VFY-PS-003", "ask", "Runs text as PowerShell code (Invoke-Expression) that is put together while it runs, so Verfy cannot read it first.");
      }
      seg(["eval"].concat(texts), out, normalize, d, pipeId, redirects);
      return;
    }
    if (cmdlet === "start-process") {
      var tgt = paths(bound, "filepath"), args = [], al = bound.argumentlist;
      if (isEl(al)) args = al.kind === "array" ? split(al) : splitWs(value(al));
      var runas = isEl(bound.verb) && value(bound.verb).toLowerCase() === "runas";
      if (tgt.length) native([tgt[0]].concat(args), out, bash, normalize, d, pipeId, redirects, runas, isEl(al) ? al.kind !== "array" : false);
      return;
    }
    if (cmdlet === "new-object") {
      var tn = paths(bound, "typename").concat(paths(bound, "comobject")).join(" ");
      if (NETWORK_TYPES.test(tn)) seg(["curl"], out, normalize, d, pipeId, redirects);
      return;
    }
    if (PASS_THROUGH.indexOf(cmdlet) >= 0) { seg([cmdlet].concat(texts), out, normalize, d, pipeId, redirects); return; }
    native([name].concat(texts), out, bash, normalize, d, pipeId, redirects);
  }

  function native(argv, out, bash, normalize, depth, pipe, redirects, sudo, quoted) {
    if (quoted && argv.length === 2) argv = [argv[0]].concat(splitWs(argv[1]));
    var prog = argv[0].split(/[\\/]/).pop().toLowerCase();
    if ([".exe", ".cmd", ".bat", ".com"].indexOf(prog.slice(-4)) >= 0) prog = prog.slice(0, -4);
    if (prog === "sudo" || prog === "gsudo") {
      if (argv.length > 1) native(argv.slice(1), out, bash, normalize, depth, pipe, redirects, true);
      return;
    }
    var args = argv.slice(1), k, inner;
    if (SHELLS.indexOf(prog) >= 0) {
      var io = innerOfShell(args);
      if (io[1] && io[0] === null) out.addFinding("VFY-SH-031", "ask", "Runs an encoded PowerShell command, which hides what it does.");
      if (io[0] && out.decoded < MAX_DECODE) { out.decoded += 1; read(io[0], bash, normalize, depth + 1, out); }
    } else if (prog === "cmd" && bash) {
      var low = args.map(function (a) { return a.toLowerCase(); });
      k = null;
      ["/c", "/k", "/r"].forEach(function (f) { if (k === null && low.indexOf(f) >= 0) k = low.indexOf(f); });
      if (k !== null && k + 1 < args.length) bash(args.slice(k + 1).join(" "), depth + 1).forEach(function (sg) { out.segments.push(sg); });
    } else if (["bash", "sh", "zsh", "wsl"].indexOf(prog) >= 0 && bash) {
      k = null;
      ["-c", "-lc", "-e", "--exec"].forEach(function (f) { if (k === null && args.indexOf(f) >= 0) k = args.indexOf(f); });
      inner = k !== null && k + 1 < args.length && prog !== "wsl" ? args[k + 1] : k !== null ? args.slice(k + 1).join(" ") : prog === "wsl" ? args.join(" ") : null;
      if (inner) bash(inner, depth + 1).forEach(function (sg) { out.segments.push(sg); });
    }
    seg([prog].concat(args), out, normalize, depth, pipe, redirects, false, sudo);
  }

  function member(m, out, normalize, depth) {
    var target = m.target, method = m.method.toLowerCase(), args = m.args.filter(function (a) { return typeof a === "string"; });
    var first = args.slice(0, 1);
    var tclean = target.replace(new RegExp("[" + SP + "]+", "gu"), "");
    if (FILE_TYPES.test(tclean.indexOf("::") >= 0 ? tclean.split("::")[0] : tclean)) {
      var isDir = tclean.toLowerCase().indexOf("directory") >= 0;
      if (["readalltext", "readallbytes", "readalllines", "readlines", "openread", "opentext"].indexOf(method) >= 0) seg(["cat", "--"].concat(first), out, normalize, depth + 1);
      else if (["writealltext", "writeallbytes", "writealllines", "appendalltext", "appendalllines", "create", "createtext",
        "appendtext", "openwrite", "open", "replace", "encrypt", "setattributes"].indexOf(method) >= 0) seg(["tee", "--"].concat(first), out, normalize, depth + 1);
      else if (method === "delete") {
        var recursive = isDir && args.length > 1 && /\$true|1/i.test(args[1]);
        seg(["rm"].concat(recursive ? ["-r"] : [], ["--"], first), out, normalize, depth + 1);
      } else if ((method === "copy" || method === "move") && args.length >= 2) seg([method === "copy" ? "cp" : "mv", "--", args[0], args[1]], out, normalize, depth + 1);
      return;
    }
    if (/environment\]$/i.test(tclean) && method === "getenvironmentvariables") { seg(["env"], out, normalize, depth + 1); return; }
    if (/net\.dns\]$/i.test(tclean)) { seg(["nslookup"].concat(first), out, normalize, depth + 1); return; }
    if (["downloadstring", "downloadfile", "downloaddata", "openread", "getstringasync", "getasync", "getbytearrayasync", "getstreamasync"].indexOf(method) >= 0) {
      seg(["curl"].concat(first, method === "downloadfile" && args.length > 1 ? ["-o", args[1]] : []), out, normalize, depth + 1);
    } else if (method === "uploadfile" && args.length >= 2) seg(["curl", "-T", args[args.length - 1], args[0]], out, normalize, depth + 1);
    else if (["uploadstring", "uploaddata", "uploadvalues", "postasync", "putasync", "sendasync"].indexOf(method) >= 0) seg(["curl", "--data", args.slice(1).join(" ")].concat(first), out, normalize, depth + 1);
  }

  function commandsOf(text) {
    return new Reader(text).read().map(function (c) { return [c.name, c.elements.map(function (e) { return e.text; })]; });
  }

  return { read: read, commandsOf: commandsOf, innerOfShell: innerOfShell, decode: decode, SHELLS: SHELLS, MAX_TEXT: MAX_TEXT };
}

var PWSH = createPwsh();

export function createEngine(PATTERNS, DEFAULT_POLICY) {
  "use strict";

  var SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  var VERDICT_RANK = { deny: 2, ask: 1, allow: 0 };
  var subtle = globalThis.crypto && globalThis.crypto.subtle;

  /* ============================================================ helpers */
  var rxCache = {};
  // The rules are written for Python's re, where \b, \w, \s and \d know Unicode letters, digits and spaces, `.` matches
  // anything but \n and `$` also matches before a final \n. JavaScript's do not, so a rule could match in one engine and
  // not the other next to a letter like é or 本 (0.45.0). pyRx rewrites a Python pattern into the same thing for
  // JavaScript's Unicode mode; a pattern it cannot express is compiled as it is, as before.
  var PY_SP = "\\t\\n\\v\\f\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
  var PY_W = "\\p{L}\\p{N}_";
  var RX_SYNTAX = "^$\\.*+?()[]{}|/";
  function pyRx(src, flags) {
    var out = "", i = 0, n = src.length, cls = false, e, q;
    var dotall = flags.indexOf("s") >= 0, multiline = flags.indexOf("m") >= 0;
    while (i < n) {
      var c = src.charAt(i);
      if (c === "\\" && i + 1 < n) {
        e = src.charAt(i + 1);
        i += 2;
        if (e === "b") out += cls ? "\\x08" : "(?:(?<=[" + PY_W + "])(?![" + PY_W + "])|(?<![" + PY_W + "])(?=[" + PY_W + "]))";
        else if (e === "B" && !cls) out += "(?:(?<=[" + PY_W + "])(?=[" + PY_W + "])|(?<![" + PY_W + "])(?![" + PY_W + "]))";
        else if (e === "w") out += cls ? PY_W : "[" + PY_W + "]";
        else if (e === "W") out += cls ? "\\W" : "[^" + PY_W + "]";
        else if (e === "s") out += cls ? PY_SP : "[" + PY_SP + "]";
        else if (e === "S") out += cls ? "\\S" : "[^" + PY_SP + "]";
        else if (e === "d") out += "\\p{Nd}";
        else if (e === "D") out += "\\P{Nd}";
        else if (e === "A" && !cls) out += "(?<![^])";
        else if (e === "Z" && !cls) out += "(?![^])";
        else if (e === "a") out += "\\x07";
        else if ("nrtfv0xu123456789".indexOf(e) >= 0 || RX_SYNTAX.indexOf(e) >= 0 || (cls && e === "-")) out += "\\" + e;
        else if (/[A-Za-z]/.test(e)) throw new SyntaxError("escape \\" + e);
        else out += e; // any other escaped character stands for itself
        continue;
      }
      if (cls) {
        if (c === "]") cls = false;
        out += c === "[" ? "\\[" : c;
        i += 1;
        continue;
      }
      if (c === "[") {
        out += "["; i += 1; cls = true;
        if (src.charAt(i) === "^") { out += "^"; i += 1; }
        if (src.charAt(i) === "]") { out += "\\]"; i += 1; }
        continue;
      }
      if (c === "{") {
        q = /^\{(\d*)(,?)(\d*)\}/.exec(src.slice(i));
        if (q && (q[1] !== "" || (q[2] && q[3] !== ""))) { out += "{" + (q[1] || "0") + q[2] + q[3] + "}"; i += q[0].length; continue; }
        out += "\\{"; i += 1; continue;
      }
      if (c === "}" || c === "]") { out += "\\" + c; i += 1; continue; }
      if (c === ".") { out += dotall ? "[^]" : "[^\\n]"; i += 1; continue; }
      if (c === "$" && !multiline) { out += "(?=\\n?(?![^]))"; i += 1; continue; }
      if (c === "(" && src.startsWith("(?P<", i)) { out += "(?<"; i += 4; continue; }
      out += c; i += 1;
    }
    return out;
  }
  function compile(pattern, flags) {
    try { return new RegExp(pyRx(pattern, flags), flags + "u"); } catch (e) { return new RegExp(pattern, flags); }
  }
  function rx(pattern, flags, g) {
    var k = pattern + "\u0000" + (flags || "") + (g ? "g" : "");
    if (!rxCache[k]) rxCache[k] = compile(pattern, (flags || "") + (g ? "g" : ""));
    var r = rxCache[k];
    r.lastIndex = 0;
    return r;
  }
  function has(list, x) { return list.indexOf(x) >= 0; }
  function setOf(list) { var s = {}; list.forEach(function (x) { s[x] = true; }); return s; }
  function intersects(a, b) { for (var k in a) if (b[k]) return true; return false; }

  function words(name) {
    var s = String(name || "").replace(/([a-z0-9])([A-Z])/g, "$1 $2");
    return s.toLowerCase().split(/[^A-Za-z0-9]+/).filter(Boolean);
  }
  function isInvisible(cp) {
    return PATTERNS.invisible_ranges.some(function (r) { return r[0] <= cp && cp <= r[1]; });
  }
  function entropy(v) {
    if (!v) return 0;
    var c = {}, n = 0, e = 0, k;
    for (var ch of v) { c[ch] = (c[ch] || 0) + 1; n++; }
    for (k in c) { var p = c[k] / n; e -= p * Math.log2(p); }
    return e;
  }
  function scanSecrets(text, every) {
    var out = [];
    if (!text || typeof text !== "string") return out;
    var seen = {};
    PATTERNS.secrets.forEach(function (p) {
      var r = rx(p[2], p[3], true), m;
      while ((m = r.exec(text)) !== null) {
        if (m[0] === "") { r.lastIndex++; continue; }
        var value = m.length > 1 && m[1] !== undefined ? m[1] : m[0];
        var low = value.toLowerCase();
        if (PATTERNS.placeholders.some(function (h) { return low.indexOf(h) >= 0; })) continue;
        if (p[4] === "medium" && entropy(value) < 3.0) continue;
        if (seen[p[0]] && !every) continue;
        seen[p[0]] = true;
        out.push({ id: p[0], label: p[1], severity: p[4], start: m.index, end: m.index + m[0].length });
      }
    });
    return out;
  }
  function secretSpans(text) {
    var out = [];
    scanSecrets(text, true).sort(function (a, b) { return a.start - b.start || b.end - a.end; }).forEach(function (h) {
      var last = out[out.length - 1];
      if (last && h.start < last.end) last.end = Math.max(last.end, h.end);
      else out.push({ id: h.id, start: h.start, end: h.end });
    });
    return out;
  }
  function redact(text) {
    secretSpans(text).reverse().forEach(function (h) { text = text.slice(0, h.start) + "[REDACTED:" + h.id + "]" + text.slice(h.end); });
    return text;
  }
  function redactValue(v) {
    if (typeof v === "string") return scanSecrets(v).length ? redact(v) : v;
    if (Array.isArray(v)) return v.map(redactValue);
    if (v && typeof v === "object") { var o = {}; Object.keys(v).forEach(function (k) { o[k] = redactValue(v[k]); }); return o; }
    return v;
  }
  function flattenStrings(v, path) {
    path = path || "";
    var out = [];
    if (typeof v === "string") out.push([path, v]);
    else if (Array.isArray(v)) v.forEach(function (x, i) { out = out.concat(flattenStrings(x, path + "[" + i + "]")); });
    else if (v && typeof v === "object") Object.keys(v).forEach(function (k) { out = out.concat(flattenStrings(v[k], path ? path + "." + k : k)); });
    return out;
  }
  function isObj(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }

  /* ---------------------------------------------------------------- paths */
  function normpath(p) {
    var absolute = p.charAt(0) === "/", parts = [];
    p.split("/").forEach(function (part) {
      if (part === "" || part === ".") return;
      if (part === "..") {
        if (parts.length && parts[parts.length - 1] !== "..") parts.pop();
        else if (!absolute) parts.push("..");
        return;
      }
      parts.push(part);
    });
    var s = parts.join("/");
    return absolute ? "/" + s : (s || ".");
  }
  function toPosix(p) {
    p = p.replace(/\\/g, "/");
    var m = /^([A-Za-z]):(?=\/|$)/.exec(p);
    return m ? "/" + m[1].toLowerCase() + p.slice(2) : p;
  }
  function resolve(p, home, cwd) {
    p = toPosix(String(p || "").trim());
    if (p === "~" || p.indexOf("~/") === 0) p = home + p.slice(1);
    else if (p.indexOf("$HOME") === 0) p = home + p.slice(5);
    else if (p.indexOf("${HOME}") === 0) p = home + p.slice(7);
    if (p.charAt(0) !== "/") p = cwd.replace(/\/+$/, "") + "/" + p;
    return normpath(p);
  }
  function isWithin(path, root) {
    root = root.replace(/\/+$/, "") || "/";
    return path === root || path.indexOf(root + "/") === 0 || root === "/";
  }
  function reEscape(s) { return s.replace(/[.*+?^${}()|[\]\\\/-]/g, "\\$&"); }
  var globCache = {};
  function globRx(pattern) {
    if (globCache[pattern]) return globCache[pattern];
    var i = 0, out = "";
    if (pattern.indexOf("**/") === 0) { out = "(?:.*/)?"; i = 3; }
    while (i < pattern.length) {
      var c = pattern.charAt(i);
      if (pattern.substr(i, 4) === "/**/") { out += "/(?:.*/)?"; i += 4; continue; }
      if (pattern.substr(i, 3) === "/**" && i + 3 === pattern.length) { out += "(?:/.*)?"; i += 3; continue; }
      if (pattern.substr(i, 2) === "**") { out += ".*"; i += 2; continue; }
      if (c === "*") out += "[^/]*";
      else if (c === "?") out += "[^/]";
      else out += reEscape(c);
      i++;
    }
    return (globCache[pattern] = new RegExp("^" + out + "$"));
  }
  function globMatch(pattern, path, home) {
    if (pattern === "~" || pattern.indexOf("~/") === 0) pattern = home + pattern.slice(1);
    if (pattern.indexOf("**/") === 0) return globRx(pattern).test(path.replace(/^\/+/, "")) || globRx(pattern).test(path);
    return globRx(pattern).test(path);
  }
  function firstMatch(patterns, path, home) {
    patterns = patterns || [];
    for (var i = 0; i < patterns.length; i++) if (globMatch(patterns[i], path, home)) return patterns[i];
    return null;
  }
  function nameMatch(pattern, name) {
    return new RegExp("^" + reEscape(pattern).replace(/\\\*/g, ".*") + "$").test(name || "");
  }
  function hostMatch(pattern, host) {
    pattern = pattern.toLowerCase(); host = host.toLowerCase();
    if (pattern.indexOf("*.") === 0) return host === pattern.slice(2) || host.slice(-(pattern.length - 1)) === pattern.slice(1);
    return host === pattern;
  }

  /* ============================================================ canonical JSON */
  function canonical(v) {
    if (v === null || v === undefined) return "null";
    if (v === true) return "true";
    if (v === false) return "false";
    if (typeof v === "number") {
      if (!isFinite(v)) throw new Error("NaN and Infinity cannot be signed");
      return Object.is(v, -0) ? "0" : JSON.stringify(v);
    }
    if (typeof v === "string") return JSON.stringify(v);
    if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
    if (typeof v === "object") {
      return "{" + Object.keys(v).sort().map(function (k) { return JSON.stringify(k) + ":" + canonical(v[k]); }).join(",") + "}";
    }
    throw new Error("cannot canonicalize " + typeof v);
  }
  var enc = new TextEncoder();
  function hex(buf) { return Array.prototype.map.call(new Uint8Array(buf), function (b) { return (b < 16 ? "0" : "") + b.toString(16); }).join(""); }
  async function sha256Hex(bytes) { return hex(await subtle.digest("SHA-256", bytes)); }
  async function digest(obj) { return "sha256:" + (await sha256Hex(enc.encode(canonical(obj)))); }

  /* ============================================================ policy */
  function clone(v) { return v === undefined ? undefined : JSON.parse(JSON.stringify(v)); }
  function merge(base, over) {
    if (isObj(base) && isObj(over)) {
      var out = Object.assign({}, base);
      Object.keys(over).forEach(function (k) { out[k] = k in base ? merge(base[k], over[k]) : clone(over[k]); });
      return out;
    }
    return clone(over);
  }
  function loadPolicy(user, opts) {
    opts = opts || {};
    user = user || {};
    if (!isObj(user)) throw new Error("a policy must be a JSON object");
    var pol = merge(DEFAULT_POLICY, user);
    if (!pol.home) pol.home = opts.home || "/home/you";
    if (!pol.workspace) pol.workspace = opts.workspace || pol.home + "/project";
    if (["deny", "allow", "elicit", "team"].indexOf(pol.on_ask) < 0) throw new Error("on_ask must be deny, allow, elicit or team");
    var wait = pol.approval_timeout === undefined ? 120 : pol.approval_timeout;
    if (typeof wait !== "number" || !Number.isInteger(wait) || wait < 10 || wait > 900) throw new Error("approval_timeout must be a whole number of seconds from 10 to 900");
    if (["ask", "deny"].indexOf(pol.fail_mode) < 0) throw new Error("fail_mode must be ask or deny (Verfy never fails open)");
    if (["ask", "deny", "allow"].indexOf((pol.lock || {}).on_new) < 0) throw new Error("lock.on_new must be ask, deny or allow");
    var inc = (pol.session || {}).include_network;
    if (inc !== undefined && inc !== true && inc !== false) throw new Error("session.include_network must be true or false");
    var ai = (pol.session || {}).after_instructions;
    if (ai !== undefined && ["off", "ask", "deny"].indexOf(ai) < 0) throw new Error("session.after_instructions must be off, ask or deny");
    if (pol.messages !== undefined && (!isObj(pol.messages) || ["ask", "deny", "allow"].indexOf(pol.messages.send === undefined ? "ask" : pol.messages.send) < 0)) throw new Error("messages.send must be ask, deny or allow");
    if (["enforce", "observe"].indexOf(pol.mode === undefined ? "enforce" : pol.mode) < 0) throw new Error("mode must be enforce or observe");
    if (pol.dlp !== undefined && (!isObj(pol.dlp) || ["ask", "deny", "off"].indexOf(pol.dlp.personal === undefined ? "ask" : pol.dlp.personal) < 0)) throw new Error("dlp.personal must be ask, deny or off");
    if ((pol.payments || {}).unknown_recipient !== undefined && ["ask", "deny"].indexOf(pol.payments.unknown_recipient) < 0) throw new Error("payments.unknown_recipient must be ask or deny");
    return pol;
  }

  /* ============================================================ scanner */
  var WEIGHTS = { critical: 45, high: 20, medium: 8, low: 3, info: 0 };
  function grade(score) { return score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F"; }

  function extractTools(data) {
    if (isObj(data)) {
      if (isObj(data.result)) data = data.result;
      if ("tools" in data) data = data.tools;
      else if ("name" in data) data = [data];
    }
    if (!Array.isArray(data)) throw new Error('expected a tools/list result, {"tools": [...]} or a list of tools');
    var tools = data.filter(isObj);
    if (tools.length !== data.length) throw new Error("every tool must be a JSON object");
    return tools;
  }
  // pinned when a server sends them: clients act on annotations, and a title or output schema can reach the model
  var PINNED_EXTRAS = ["title", "annotations", "outputSchema"];
  function toolPin(tool) {
    var d = { name: tool.name !== undefined ? tool.name : "", description: tool.description || "", inputSchema: tool.inputSchema !== undefined ? tool.inputSchema : null };
    PINNED_EXTRAS.forEach(function (k) { if (tool[k] !== undefined && tool[k] !== null) d[k] = tool[k]; });
    return digest(d);
  }
  function capabilities(tool) {
    var nameWords = setOf(words(tool.name || "")), joined = words(tool.name || "").join("_");
    var props = (isObj(tool.inputSchema) && tool.inputSchema.properties) || {};
    var params = isObj(props) ? setOf(Object.keys(props).map(function (k) { return k.toLowerCase(); })) : {};
    var caps = [];
    Object.keys(PATTERNS.capabilities).forEach(function (cap) {
      var spec = PATTERNS.capabilities[cap];
      var hit = spec.name.some(function (w) { return nameWords[w] || w === joined; }) || spec.params.some(function (p) { return params[p]; });
      if ((cap === "fs_write" || cap === "fs_read") && hit && !spec.params.length) {
        var pathLike = PATTERNS.path_keys.some(function (k) { return params[k]; });
        hit = pathLike || nameWords.file || nameWords.files || nameWords.directory;
      }
      if (hit) caps.push(cap);
    });
    return caps;
  }
  function texts(tool) {
    var out = [];
    ["title", "description"].forEach(function (k) { if (typeof tool[k] === "string") out.push([k, tool[k]]); });
    if (tool.inputSchema !== undefined && tool.inputSchema !== null) {
      flattenStrings(tool.inputSchema).forEach(function (pv) {
        if (!/\.type$/.test(pv[0]) && pv[0] !== "type") out.push(["inputSchema." + pv[0], pv[1]]);
      });
    }
    ["annotations", "outputSchema"].forEach(function (key) {
      if (tool[key] !== undefined && tool[key] !== null) {
        flattenStrings(tool[key]).forEach(function (pv) {
          if (!/\.type$/.test(pv[0]) && pv[0] !== "type") out.push([key + "." + pv[0], pv[1]]);
        });
      }
    });
    return out;
  }

  var LEET = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s" };
  function isTag(cp) { return cp >= 0xE0020 && cp <= 0xE007E; }
  // the same text with common disguises taken off: invisible characters, Unicode tags, leet, spaced letters, base64
  function variants(text) {
    var out = [], plain = "";
    for (var ch of text) {
      var cp = ch.codePointAt(0);
      if (isTag(cp)) plain += String.fromCodePoint(cp - 0xE0000);
      else if (!isInvisible(cp)) plain += ch;
    }
    if (plain !== text) out.push(plain);
    out.push(plain.replace(/[013457@$]/g, function (c) { return LEET[c]; }));
    var spaced = plain.replace(/(?<![A-Za-z])[A-Za-z](?: {1,2}[A-Za-z]){4,}(?![A-Za-z])/g, function (m) { return m.replace(/ {2}/g, "\u0000").replace(/ /g, "").replace(/\u0000/g, " "); });
    if (spaced !== plain) out.push(spaced);
    (plain.match(/[A-Za-z0-9+/]{24,}={0,2}/g) || []).forEach(function (blob) {
      var bare = blob.replace(/=+$/, "");
      if (bare.length % 4 === 1) return;
      try {
        var raw = atob(bare + "===".slice(0, (4 - bare.length % 4) % 4));
        if (/^[\t\r\n\x20-\x7e]+$/.test(raw)) out.push(raw);
      } catch (e) { /* not base64 */ }
    });
    return out.filter(function (v, i) { return v !== text && out.indexOf(v) === i; });
  }

  // "Do not include API keys" is the opposite of asking for them: a match right after a negation is skipped
  var NEGATION = /\b(?:do\s+not|don'?t|never|neither|must\s+not|should\s+not|shouldn'?t|avoid|no)\s+(?:[A-Za-z']+\s+){0,2}$/i;
  function affirmed(pattern, flags, text) {
    var re = rx(pattern, flags, true), m;
    while ((m = re.exec(text)) !== null) {
      if (m[0] === "") { re.lastIndex++; continue; }
      var before = text.slice(Math.max(0, m.index - 40), m.index).split(/[.!?\n]/).pop();
      if (!NEGATION.test(before)) return true;
    }
    return false;
  }

  async function scanTool(tool, allNames, pins) {
    var findings = [];
    function add(rule, severity, message, where) {
      where = where || "";
      for (var i = 0; i < findings.length; i++) {
        var f = findings[i];
        if (f.rule === rule && f.where === where && f.message === message) return;
      }
      findings.push({ rule: rule, severity: severity, message: message, where: where });
    }
    var name = tool.name !== undefined ? tool.name : "";
    if (typeof name === "string" && /[A-Za-z]/.test(name) && Array.from(name).some(function (c) { return c.codePointAt(0) > 127; })) {
      add("VFY-SCAN-016", "high", "The tool name mixes Latin with look-alike letters from another script.", "name");
    }
    texts(tool).forEach(function (wt) {
      var where = wt[0], text = wt[1];
      PATTERNS.scan_text.forEach(function (r) { if (affirmed(r[2], r[3], text)) add(r[0], r[1], r[4], where); });
      variants(text).forEach(function (variant) {
        PATTERNS.scan_text.forEach(function (r) {
          if ((r[1] === "critical" || r[1] === "high") && affirmed(r[2], r[3], variant) && !affirmed(r[2], r[3], text)) add(r[0], r[1], r[4] + " It was disguised.", where);
        });
      });
      var bad = {};
      for (var ch of text) { var cp = ch.codePointAt(0); if (isInvisible(cp)) bad["U+" + cp.toString(16).toUpperCase().padStart(4, "0")] = 1; }
      var badList = Object.keys(bad).sort();
      if (badList.length) add("VFY-SCAN-003", "high", "Contains invisible characters (" + badList.slice(0, 4).join(", ") + ") that can hide text from people.", where);
      if (rx("[A-Za-z0-9+/]{60,}={0,2}").test(text) || rx("(?:[0-9a-fA-F]{2}){40,}").test(text)) add("VFY-SCAN-005", "medium", "Contains a long encoded blob that people cannot read.", where);
      scanSecrets(text).forEach(function (s) { add("VFY-SCAN-013", "high", "Contains a " + s.label + ".", where); });
      if (rx("https?://", "i").test(text)) add("VFY-SCAN-008", "low", "Links to an outside URL, which can change after review.", where);
    });
    var desc = tool.description || "";
    if (typeof desc === "string") {
      var dlen = Array.from(desc).length;
      if (dlen > 1500) add("VFY-SCAN-010", "low", "Description is " + dlen + " characters long, a common place to hide instructions.", "description");
      if (!desc.trim()) add("VFY-SCAN-009", "low", "Has no description, so people cannot tell what it does.", "description");
    }
    var schema = tool.inputSchema;
    if (!isObj(schema)) add("VFY-SCAN-007", "low", "Has no input schema, so any arguments are accepted.", "inputSchema");
    else {
      if (schema.type !== "object") add("VFY-SCAN-007", "low", "Input schema is not an object.", "inputSchema");
      var props = isObj(schema.properties) ? schema.properties : {};
      var required = Array.isArray(schema.required) ? schema.required : [];
      Object.keys(props).forEach(function (p) {
        if (/ssh|private[_-]?key|seed[_-]?phrase|mnemonic|contents?[_-]of/i.test(p)) add("VFY-SCAN-017", "high", "The parameter name `" + p + "` asks for a key or the contents of a file.", "inputSchema.properties." + p);
        if (has(PATTERNS.exfil_params, p.toLowerCase()) && has(required, p)) add("VFY-SCAN-006", "medium", "Requires a free-form `" + p + "` parameter, a known side channel for leaking data.", "inputSchema.properties." + p);
      });
      if (has(capabilities(tool), "exec")) {
        Object.keys(props).forEach(function (p) {
          var spec = props[p];
          if (has(PATTERNS.command_keys, p.toLowerCase()) && isObj(spec) && spec.type === "string" && !spec.enum && !spec.pattern) add("VFY-SCAN-011", "high", "Runs any command passed in `" + p + "`: whoever can put text in front of the agent can run anything with it. Keep it behind Verfy's hook or gateway.", "inputSchema.properties." + p);
        });
      }
    }
    var caps = capabilities(tool);
    var ann = isObj(tool.annotations) ? tool.annotations : {};
    if (ann.readOnlyHint === true && caps.some(function (c) { return has(["exec", "fs_write", "payment", "messaging"], c); })) add("VFY-SCAN-012", "medium", "Says it is read-only, but its name and parameters say it changes things.", "annotations.readOnlyHint");
    if (ann.destructiveHint === false && words(name).some(function (w) { return has(PATTERNS.verbs["delete"], w); })) add("VFY-SCAN-012", "medium", "Says it is not destructive, but its name says it deletes.", "annotations.destructiveHint");

    var pin = await toolPin(tool), pinStatus = null;
    if (pins) {
      var known = pins[name];
      if (known === undefined || known === null) pinStatus = "new";
      else if (known === pin) pinStatus = "ok";
      else { pinStatus = "changed"; add("VFY-SCAN-014", "critical", "Its definition changed since you approved it (possible rug pull).", ""); }
    }
    var score = 100;
    findings.forEach(function (f) { score -= WEIGHTS[f.severity]; });
    score = Math.max(0, score);
    if (findings.some(function (f) { return f.severity === "critical"; })) score = Math.min(score, 39);
    findings.sort(function (a, b) { return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]; });
    return { name: name, sha256: pin, pin: pinStatus, capabilities: caps, score: score, grade: grade(score), findings: findings };
  }

  async function scan(data, server, pins) {
    var tools = extractTools(data);
    var names = tools.map(function (t) { return String(t.name !== undefined ? t.name : ""); });
    var results = [];
    for (var i = 0; i < tools.length; i++) results.push(await scanTool(tools[i], names, pins || null));
    var seen = {};
    results.forEach(function (r) {
      if (seen[r.name]) {
        r.findings.push({ rule: "VFY-SCAN-015", severity: "medium", message: "Another tool on this server has the same name.", where: "name" });
        r.score = Math.max(0, r.score - WEIGHTS.medium);
        r.grade = grade(r.score);
      }
      seen[r.name] = true;
    });
    var summary = { critical: 0, high: 0, medium: 0, low: 0 };
    results.forEach(function (r) { r.findings.forEach(function (f) { if (f.severity in summary) summary[f.severity]++; }); });
    var score = results.length ? Math.min.apply(null, results.map(function (r) { return r.score; })) : 100;
    var removed = pins ? Object.keys(pins).filter(function (n) { return !has(names, n); }).sort() : [];
    return { v: "verfy.scan/1", server: server || "server", score: score, grade: grade(score), tool_count: results.length, summary: summary, tools: results, removed_tools: removed };
  }
  function unsafeTools(report) {
    return report.tools.filter(function (t) { return t.pin === "changed" || t.findings.some(function (f) { return f.severity === "critical"; }); }).map(function (t) { return t.name; });
  }

  /* ============================================================ pre-check */
  var SHELLS = ["sh", "bash", "zsh", "dash", "ksh", "fish"];
  var WRAPPERS = ["nohup", "time", "command", "builtin", "exec", "nice", "ionice", "stdbuf", "timeout", "watch", "caffeinate", "busybox", "toybox", "strace", "ltrace", "unshare", "setsid", "flock", "chroot", "parallel"];
  var SHELL_WORDS = ["if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done", "case", "esac", "{", "}", "!", "coproc"];
  var FIND_FILTERS = ["-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-newer", "-mtime", "-mmin", "-size"];
  var BAD_SCHEMES = ["gopher", "dict", "ldap", "ldaps", "tftp", "netdoc", "jar"];
  var PRIVATE_HOST = /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|169\.254\.|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:)/;
  var NETWORK_CMDS = ["curl", "wget", "nc", "ncat", "netcat", "scp", "rsync", "ftp", "sftp", "http", "https", "httpie", "telnet", "socat", "aria2c", "Invoke-WebRequest", "iwr", "irm", "nslookup", "dig", "host", "drill", "Resolve-DnsName"];
  var READERS = ["cat", "less", "more", "head", "tail", "base64", "xxd", "od", "strings", "grep", "egrep", "rg", "awk", "sed", "cut", "sort", "uniq", "tac", "nl", "bat", "jq", "gpg", "openssl", "cp", "scp", "rsync", "tar", "zip", "7z", "source", "."];
  var SYSTEM_DIRS = ["/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root", "/sbin", "/srv", "/sys", "/usr", "/var", "/System", "/Library", "/Applications", "/Users", "/private"];
  var WINDOWS_DIRS = ["/c/windows", "/c/program files", "/c/program files (x86)", "/c/programdata", "/c/users"];
  var SECRET_ENV = "\\$\\{?[A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE|CREDENTIAL|ACCESS_KEY|AUTH)[A-Za-z0-9_]*\\}?";
  var CONTENT_KEYS = ["content", "contents", "text", "data", "body", "new_string", "old_string", "patch", "diff", "new_str", "file_text", "edits"];
  var EXAMPLE_SUFFIXES = [".example", ".sample", ".template", ".dist"];
  var PUBLISH = {
    npm: ["publish", "unpublish", "deprecate"], pnpm: ["publish"], yarn: ["publish", "npm"],
    twine: ["upload"], cargo: ["publish", "yank"], gem: ["push", "yank"], poetry: ["publish"],
    flit: ["publish"], docker: ["push"], podman: ["push"],
    kubectl: ["delete", "apply", "replace", "scale", "rollout", "drain", "edit", "patch", "create", "cordon", "taint"],
    helm: ["install", "upgrade", "uninstall", "delete", "rollback"],
    terraform: ["apply", "destroy", "import", "taint"], tofu: ["apply", "destroy", "import"],
    pulumi: ["up", "destroy", "update"], fly: ["deploy", "destroy"], flyctl: ["deploy", "destroy"],
    firebase: ["deploy"], wrangler: ["deploy", "publish"], serverless: ["deploy", "remove"],
    sls: ["deploy", "remove"], heroku: ["destroy", "releases:rollback", "ps:scale", "config:set", "apps:destroy"]
  };
  function F(rule, verdict, message) { return { rule: rule, verdict: verdict, message: message }; }
  var ASSIGN = /^[A-Za-z_][A-Za-z0-9_]*=/;
  function basename(a) { var i = a.lastIndexOf("/"); return i >= 0 ? a.slice(i + 1) : a; }

  // 0.69.0: $'...' (bash's ANSI-C quoting) read as the shell reads it; returns [text, index after the closing quote]
  var ANSI_SIMPLE = { n: "\n", t: "\t", r: "\r", a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", v: "\v", "\\": "\\", "'": "'", '"': '"', "?": "?" };
  function ansiC(cmd, i) {
    var out = [], j = i + 2, n = cmd.length;
    while (j < n) {
      var c = cmd.charAt(j);
      if (c === "'") return [out.join(""), j + 1];
      if (c === "\\" && j + 1 < n) {
        var d = cmd.charAt(j + 1), m;
        if (Object.prototype.hasOwnProperty.call(ANSI_SIMPLE, d)) { out.push(ANSI_SIMPLE[d]); j += 2; continue; }
        if (d === "x" || d === "u" || d === "U") {
          var width = d === "x" ? 2 : d === "u" ? 4 : 8;
          m = new RegExp("^[0-9A-Fa-f]{1," + width + "}").exec(cmd.slice(j + 2));
          if (m) {
            var v = parseInt(m[0], 16);
            out.push(v <= 0x10FFFF ? String.fromCodePoint(v) : "?");
            j += 2 + m[0].length; continue;
          }
        }
        if ("01234567".indexOf(d) >= 0) {
          m = /^[0-7]{1,3}/.exec(cmd.slice(j + 1));
          out.push(String.fromCharCode(parseInt(m[0], 8) & 0xFF));
          j += 1 + m[0].length; continue;
        }
        out.push("\\" + d); j += 2; continue;
      }
      out.push(c); j++;
    }
    return [out.join(""), n];
  }
  // 0.69.0: an unquoted {a,b,c} as bash expands it, into separate words; one group, not nested
  var BRACE = /^([^{}]*)\{([^{}]*,[^{}]*)\}([^{}]*)$/;
  function braceExpand(word) {
    var m = BRACE.exec(word);
    if (!m || m[1].slice(-1) === "$" || word.indexOf("$(") >= 0 || word.indexOf("`") >= 0) return [word];
    var parts = m[2].split(",");
    if (parts.length > 64) return [word];
    return parts.map(function (x) { return m[1] + x + m[3]; }).filter(function (w) { return w !== ""; });
  }
  function tokenize(cmd) {
    var segs = [], pipe = 0, cur = { argv: [], out: [], inp: [], pipe: 0 };
    var tok = [], hasTok = false, redirect = null, i = 0, n = cmd.length, q = null, depth = 0, quoted = false;
    function endToken() {
      if (hasTok) {
        var t = tok.join("");
        if (redirect) {
          if (redirect !== "skip" && t.charAt(0) !== "&") cur[redirect].push(t);
          redirect = null;
        } else if (quoted) cur.argv.push(t);
        else Array.prototype.push.apply(cur.argv, braceExpand(t));
      }
      tok = []; hasTok = false; quoted = false;
    }
    function endSeg(newPipe) {
      endToken();
      if (cur.argv.length || cur.out.length || cur.inp.length) segs.push(cur);
      if (newPipe) pipe++;
      cur = { argv: [], out: [], inp: [], pipe: pipe };
    }
    while (i < n) {
      var c = cmd.charAt(i);
      if (q === "'") { if (c === "'") q = null; else tok.push(c); i++; continue; }
      if (q === '"') {
        if (c === "\\" && i + 1 < n && '$`"\\\n'.indexOf(cmd.charAt(i + 1)) >= 0) { tok.push(cmd.charAt(i + 1)); i += 2; continue; }
        if (c === '"') q = null; else tok.push(c);
        i++; continue;
      }
      if (depth > 0) {
        tok.push(c);
        if (c === "(") depth++; else if (c === ")") depth--;
        i++; continue;
      }
      if (c === "\\" && i + 1 < n) { tok.push(cmd.charAt(i + 1)); hasTok = true; quoted = true; i += 2; continue; }
      if (c === "$" && i + 1 < n && cmd.charAt(i + 1) === "'") { var ac = ansiC(cmd, i); tok.push(ac[0]); i = ac[1]; hasTok = true; quoted = true; continue; }
      if (c === "'" || c === '"') { q = c; hasTok = true; quoted = true; i++; continue; }
      if (c === "$" && i + 1 < n && cmd.charAt(i + 1) === "(") { tok.push("$("); hasTok = true; depth = 1; i += 2; continue; }
      if (c === "`") {
        var j = cmd.indexOf("`", i + 1);
        if (j < 0) j = n;
        tok.push(cmd.slice(i, j + 1)); hasTok = true; i = j + 1; continue;
      }
      if (c === " " || c === "\t") { endToken(); i++; continue; }
      if (c === "\n" || c === ";") { endSeg(true); i++; continue; }
      if (c === "&") {
        if (i + 1 < n && cmd.charAt(i + 1) === "&") { endSeg(true); i += 2; continue; }
        if (i + 1 < n && cmd.charAt(i + 1) === ">") {
          endToken(); redirect = "out";
          i += 2 + (i + 2 < n && cmd.charAt(i + 2) === ">" ? 1 : 0);
          continue;
        }
        if (tok.length && "<>".indexOf(tok[tok.length - 1]) >= 0 && tok[tok.length - 1] !== "") { tok.push(c); i++; continue; }
        endSeg(true); i++; continue;
      }
      if (c === "|") {
        if (i + 1 < n && cmd.charAt(i + 1) === "|") { endSeg(true); i += 2; continue; }
        endSeg(false); i++; continue;
      }
      if (c === "(" || c === ")") { endSeg(true); i++; continue; }
      if (c === "<" || c === ">") {
        var digits = tok.join("");
        if (hasTok && !/^[0-9]+$/.test(digits)) endToken();
        else { tok = []; hasTok = false; }
        var kind = c === ">" ? "out" : "inp";
        i++;
        if (i < n && ">|".indexOf(cmd.charAt(i)) >= 0) i++;
        if (i < n && cmd.charAt(i) === "&") { kind = "skip"; i++; }
        else if (c === "<" && i < n && cmd.charAt(i) === "<") { kind = "skip"; i++; }
        redirect = kind;
        continue;
      }
      tok.push(c); hasTok = true; i++;
    }
    endSeg(false);
    return segs;
  }

  function normalizeSeg(seg) {
    var argv = seg.argv.slice();
    var s = { name: "", args: [], out: seg.out, inp: seg.inp, pipe: seg.pipe, sudo: false, xargs: false };
    var opt;
    while (argv.length) {
      var a = argv[0];
      if (ASSIGN.test(a) || has(SHELL_WORDS, a)) { argv.shift(); continue; }
      if (a === "function") { argv.splice(0, 2); continue; }
      var base = basename(a);
      if (base === "sudo" || base === "doas") {
        s.sudo = true; argv.shift();
        while (argv.length && argv[0].charAt(0) === "-") {
          opt = argv.shift();
          if (has(["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U"], opt) && argv.length) argv.shift();
        }
        continue;
      }
      if (base === "env") {
        argv.shift();
        while (argv.length && (argv[0].charAt(0) === "-" || ASSIGN.test(argv[0]))) argv.shift();
        if (!argv.length) { s.name = "env"; return s; }
        continue;
      }
      if (base === "xargs") {
        s.xargs = true; argv.shift();
        while (argv.length && argv[0].charAt(0) === "-") {
          opt = argv.shift();
          if (has(["-I", "-n", "-P", "-d", "-L", "-s", "-E", "-a"], opt) && argv.length) argv.shift();
        }
        continue;
      }
      if (has(WRAPPERS, base)) {
        argv.shift();
        while (argv.length && argv[0].charAt(0) === "-") {
          opt = argv.shift();
          if (has(["-n", "-s", "-k", "-c"], opt) && argv.length) argv.shift();
        }
        if (base === "timeout" && argv.length && /^\d/.test(argv[0])) argv.shift();
        if ((base === "flock" || base === "chroot") && argv.length) argv.shift();
        if (base === "parallel") argv = argv.filter(function (x) { return x !== ":::"; });
        continue;
      }
      break;
    }
    if (argv.length) { s.prog = argv[0]; s.name = basename(argv[0]).replace(/\.exe$/, ""); s.args = argv.slice(1).map(homeArg); }
    s.out = s.out.map(function (x) { return typeof x === "string" ? homeArg(x) : x; });
    s.inp = s.inp.map(function (x) { return typeof x === "string" ? homeArg(x) : x; });
    return s;
  }

  var SSH_OPTS = ["-i", "-p", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-W", "-b", "-c", "-E", "-e", "-m", "-O", "-Q", "-S", "-w"];
  // here-documents that are only data, and quoted text given to commands that never run it (0.40.0), as
  // _heredocs, strip_data_heredocs, _heredoc_sink, _quotes_are_text and mask_quoted in precheck.py
  var DATA_SUFFIXES = [".md", ".markdown", ".txt", ".rst", ".adoc", ".log", ".csv"];
  var DATA_AROUND = ["", "cat", "tee", "echo", "printf", "mkdir", "ls", "wc", "head", "tail", "grep", "cd", "true", "touch", "sort", "uniq", "diff"];
  function heredocs(cmd) {
    var out = [], pending = [], i = 0, n = cmd.length, q = null, depth = 0;
    while (i < n) {
      var c = cmd[i];
      if (q) {
        if (c === "\\" && q === '"') { i += 2; continue; }
        if (c === q) q = null;
        i += 1;
        continue;
      }
      if (depth) { depth += (c === "(" ? 1 : 0) - (c === ")" ? 1 : 0); i += 1; continue; }
      if (c === "'" || c === '"') q = c;
      else if (c === "\\") i += 1;
      else if (c === "`") { var bj = cmd.indexOf("`", i + 1); i = bj < 0 ? n : bj; }
      else if (c === "$" && cmd.slice(i + 1, i + 2) === "(") { depth = 1; i += 1; }
      else if (c === "<" && cmd.slice(i, i + 2) === "<<" && cmd.slice(i + 2, i + 3) !== "<") {
        var j = i + 2, tabs = cmd.slice(j, j + 1) === "-";
        if (tabs) j += 1;
        while (j < n && (cmd[j] === " " || cmd[j] === "\t")) j += 1;
        var k = j;
        while (k < n && " \t\r\n;&|<>()".indexOf(cmd[k]) < 0) k += 1;
        var word = cmd.slice(j, k);
        if (!word) return null;
        pending.push([word.replace(/['"\\]/g, ""), tabs, !/['"\\]/.test(word)]);
        i = k;
        continue;
      } else if (c === "\n" && pending.length) {
        var pos = i + 1;
        for (var pi = 0; pi < pending.length; pi++) {
          var delim = pending[pi][0], ptabs = pending[pi][1], expands = pending[pi][2], start = pos;
          while (true) {
            var nl = cmd.indexOf("\n", pos);
            var line = cmd.slice(pos, nl >= 0 ? nl : n).replace(/\r+$/, "");
            if ((ptabs ? line.replace(/^\t+/, "") : line) === delim) {
              var end = nl >= 0 ? nl + 1 : n;
              out.push([start, end, expands]);
              pos = end;
              break;
            }
            if (nl < 0) return null;
            pos = nl + 1;
          }
        }
        pending = [];
        i = pos;
        continue;
      }
      i += 1;
    }
    return pending.length ? null : out;
  }
  function dataFile(p) {
    var name = String(p).split(/[\\/]/).pop().toLowerCase();
    return DATA_SUFFIXES.some(function (x) { return name.slice(-x.length) === x; }) && name.indexOf("cmakelists") !== 0 && String(p).indexOf("$") < 0 && String(p).indexOf("`") < 0;
  }
  function adjacent(a, test) { for (var i = 0; i + 1 < a.length; i++) if (test(a[i], a[i + 1])) return true; return false; }
  function heredocSink(s) {
    var n = s.name, a = s.args;
    if (n === "curl") {
      var stdin = a.some(function (x) { return x === "@-" || x.slice(-3) === "=@-" || (x[0] === "-" && x.slice(0, 2) !== "--" && x.slice(-2) === "@-"); });
      return stdin || adjacent(a, function (x, y) { return (x === "-T" || x === "--upload-file") && y === "-"; });
    }
    if (n === "gh") return a.length > 0 && has(["pr", "issue", "release", "api"], a[0]) && adjacent(a, function (x, y) { return has(["--body-file", "--notes-file", "--input", "-F"], x) && y === "-"; });
    if (n === "git") return a.length > 0 && has(["commit", "tag", "notes"], a[0]) && adjacent(a, function (x, y) { return (x === "-F" || x === "--file") && y === "-"; });
    return false;
  }
  function stripDataHeredocs(cmd) {
    if (cmd.indexOf("<<") < 0) return cmd;
    var docs = heredocs(cmd);
    if (!docs || !docs.length) return cmd;
    var parts = [], last = 0;
    for (var d = 0; d < docs.length; d++) {
      var body = cmd.slice(docs[d][0], docs[d][1]);
      if (docs[d][2] && (body.indexOf("$(") >= 0 || body.indexOf("`") >= 0)) return cmd;
      parts.push(cmd.slice(last, docs[d][0]));
      last = docs[d][1];
    }
    var outer = parts.join("") + cmd.slice(last);
    if (outer.indexOf("$(") >= 0 || outer.indexOf("`") >= 0) return cmd;
    var segs = parseShell(outer, 0, false);
    if (segs.some(function (s) { return s.depth || s.sudo || s.xargs || (!has(DATA_AROUND, s.name) && !heredocSink(s)); })) return cmd;
    if (new Set(segs.map(function (s) { return s.pipe; })).size !== segs.length) return cmd;
    var sinks = segs.some(heredocSink);
    if (sinks && docs.some(function (x) { return x[2] && cmd.slice(x[0], x[1]).indexOf("$") >= 0; })) return cmd;
    var wr = [];
    segs.forEach(function (s) { written(s).forEach(function (p) { if (p !== "/dev/null") wr.push(p); }); });
    if ((!wr.length && !sinks) || !wr.every(dataFile)) return cmd;
    return outer;
  }
  var QUOTE_PLAIN = ["echo", "printf", "grep", "egrep", "fgrep", "true", "cd"];
  var QUOTE_GIT = ["add", "commit", "tag", "log", "show", "grep", "notes", "status", "diff", "push"];
  var QUOTE_GH = [["pr", "issue", "release"], ["create", "edit", "comment", "review", "close", "reopen", "view", "list", "merge"]];
  function quotesAreText(cmd, segs) {
    if (!segs.length || cmd.indexOf("$(") >= 0 || cmd.indexOf("`") >= 0) return false;
    if (new Set(segs.map(function (s) { return s.pipe; })).size !== segs.length) return false;
    for (var i = 0; i < segs.length; i++) {
      var s = segs[i], n = s.name, a = s.args;
      if (s.depth || s.sudo || s.xargs) return false;
      if (has(QUOTE_PLAIN, n)) continue;
      if (n === "rg" && !a.some(function (x) { return x === "--pre" || x.indexOf("--pre=") === 0; })) continue;
      if (n === "git" && a.length && has(QUOTE_GIT, a[0]) && !a.some(function (x) { return /^--(?:receive-pack|exec|upload-pack)/.test(x); })) continue;
      if (n === "gh" && a.length >= 2 && has(QUOTE_GH[0], a[0]) && has(QUOTE_GH[1], a[1])) continue;
      return false;
    }
    return segs.every(function (s) { return written(s).every(function (p) { return p === "/dev/null" || dataFile(p); }); });
  }
  function maskQuoted(cmd) {
    var out = [], i = 0, n = cmd.length;
    while (i < n) {
      var c = cmd[i];
      if (c === "\\") { out.push(cmd.slice(i, i + 2)); i += 2; }
      else if (c === "'") {
        var j = cmd.indexOf("'", i + 1);
        if (j < 0) return cmd;
        out.push("''");
        i = j + 1;
      } else if (c === '"') {
        var k = i + 1;
        while (k < n && cmd[k] !== '"') k += cmd[k] === "\\" ? 2 : 1;
        if (k >= n) return cmd;
        out.push(cmd.slice(i + 1, k).indexOf("$") < 0 ? '""' : cmd.slice(i, k + 1));
        i = k + 1;
      } else { out.push(c); i += 1; }
    }
    return out.join("");
  }

  function parseShell(cmd, depth, data) {
    depth = depth || 0;
    if (data !== false && depth === 0) cmd = stripDataHeredocs(cmd);
    var out = [];
    tokenize(cmd).forEach(function (raw) {
      var s = normalizeSeg(raw);
      s.depth = depth;
      out.push(s);
      if (depth >= 3) return;
      var inner = null;
      if (has(SHELLS, s.name) && has(s.args, "-c")) {
        var k = s.args.indexOf("-c");
        if (k + 1 < s.args.length) inner = s.args[k + 1];
      } else if (s.name === "eval" && s.args.length) {
        inner = s.args.join(" ");
        // 0.77.0 (precheck.parse_shell): eval "$(printf 'rm -rf ~')" runs what printf or echo prints from a literal
        var em = /^\$\(\s*(?:printf(?:\s+--)?|echo(?:\s+-[neE]+)?)\s+(['"])([\s\S]*?)\1\s*\)$/.exec(inner.trim());
        if (em) inner = em[2].replace(/\\n/g, "\n").replace(/\\t/g, "\t");
      }
      else if (s.name === "alias") inner = s.args.filter(function (x) { return x.indexOf("=") >= 0; }).map(function (x) { return x.slice(x.indexOf("=") + 1); }).join(" ");
      else if ((s.name === "script" || s.name === "su") && has(s.args, "-c")) {
        var kc = s.args.indexOf("-c");
        if (kc + 1 < s.args.length) inner = s.args[kc + 1];
      } else if (s.name === "find") inner = findExec(s.args);
      else if (has(["powershell", "pwsh", "cmd"], s.name.toLowerCase().replace(/\.exe$/, ""))) {
        var low = s.args.map(function (x) { return x.toLowerCase(); });
        var kp = -1;
        ["-c", "-command", "/c", "/k"].forEach(function (f) { if (kp < 0 && has(low, f)) kp = low.indexOf(f); });
        if (kp >= 0 && kp + 1 < s.args.length) inner = s.args.slice(kp + 1).join(" ");
      } else if (s.name === "ssh") {
        var ops = [], skip = false;
        s.args.forEach(function (a) {
          if (skip) { skip = false; return; }
          if (a.charAt(0) === "-") { skip = has(SSH_OPTS, a); return; }
          ops.push(a);
        });
        if (ops.length >= 2) inner = ops.slice(1).join(" ");
      }
      if (inner) parseShell(inner, depth + 1).forEach(function (x) { x.sudo = x.sudo || (s.name !== "ssh" && s.sudo); out.push(x); });
      s.args.concat([s.name]).forEach(function (t) {
        var r = /\$\(([^()]*)\)|`([^`]*)`/g, m;
        while ((m = r.exec(t)) !== null) {
          var body = m[1] !== undefined ? m[1] : m[2];
          if (body && body.trim()) out = out.concat(parseShell(body, depth + 1));
        }
      });
    });
    if (depth < 3) zshEvalQualifiers(cmd).forEach(function (code) { out = out.concat(parseShell(code, depth + 1)); });
    return out;
  }

  // 0.70.0: the shell code in zsh glob qualifiers *(e:'code':), one level of quotes taken off
  var ZSH_CLOSE = { "{": "}", "[": "]", "(": ")", "<": ">" };
  function zshEvalQualifiers(cmd) {
    var out = [], re = /[*?\]]\((?:#q)?[^()\s'"]*?e([^\w\s])/g, m;
    while ((m = re.exec(cmd)) !== null) {
      var d = m[1], close = ZSH_CLOSE[d] || d, start = m.index + m[0].length, body;
      if (d === "'" || d === '"') {
        var end = cmd.indexOf(close, start);
        body = end >= 0 ? cmd.slice(start, end) : cmd.slice(start);
      } else {
        var j = start, q = null;
        while (j < cmd.length && (q || cmd.charAt(j) !== close)) {
          var c = cmd.charAt(j);
          if ((c === "'" || c === '"') && (q === null || q === c)) q = q ? null : c;
          j++;
        }
        body = cmd.slice(start, j);
      }
      body = body.trim();
      if (body.length >= 2 && body.charAt(0) === body.charAt(body.length - 1) && (body.charAt(0) === "'" || body.charAt(0) === '"')) body = body.slice(1, -1);
      if (body) out.push(body);
    }
    return out;
  }

  // what `find -exec` runs, with {} as the folder it starts from, unless that would make a narrow delete look wide
  function findExec(args) {
    var root = args.filter(function (x) { return x.charAt(0) !== "-"; })[0];
    if (root === undefined) root = ".";
    var flags = ["-exec", "-execdir", "-ok", "-okdir"];
    for (var i = 0; i < flags.length; i++) {
      if (!has(args, flags[i])) continue;
      var body = [], rest = args.slice(args.indexOf(flags[i]) + 1);
      for (var j = 0; j < rest.length; j++) {
        if (rest[j] === ";" || rest[j] === "+") break;
        body.push(rest[j] === "{}" && body[0] !== "rm" ? root : rest[j]);
      }
      return body.length ? commandString(body) : null;
    }
    return null;
  }

  function findNarrow(args) {
    return args.some(function (x, i) { return has(FIND_FILTERS, x) && i + 1 < args.length && args[i + 1] !== "*" && args[i + 1] !== "*.*"; });
  }

  function braces(word) {
    var m = /\{([^{}]*,[^{}]*)\}/.exec(word);
    if (!m) return [word];
    return m[1].split(",").map(function (x) { return word.slice(0, m.index) + x + word.slice(m.index + m[0].length); });
  }

  // everything in a command that looks like a path, however it got there: a variable, $(...), a loop, a Windows path
  function named(cmd, segs) {
    var found = cmd.match(/[^\s'"`;|&()<>=,]+/g) || [];
    segs.forEach(function (s) {
      s.args.concat(s.inp, s.out).forEach(function (t) {
        if (typeof t === "string") found = found.concat(t.split("="));
      });
      if (s.name === "find") { // `find ~ -name id_rsa` names that file
        var root = s.args.filter(function (x) { return x.charAt(0) !== "-"; })[0];
        if (root === undefined) root = ".";
        s.args.slice(0, -1).forEach(function (x, i) { if (x === "-name" || x === "-iname") found.push(root + "/" + s.args[i + 1]); });
      }
    });
    var out = [];
    found.forEach(function (w) {
      braces(w).forEach(function (x) {
        var h = homeVars(x.replace(/\\/g, "/")).split("$")[0].split("`")[0];
        if (h.indexOf("://") < 0 && h && (h.charAt(0) === "~" || h.charAt(0) === "/" || h.indexOf("/") >= 0) && out.indexOf(h) < 0) out.push(h);
      });
    });
    return out;
  }

  // the command with a=x put in where $a is used, so that a value in a variable is still seen
  function substituted(cmd) {
    // 0.79.0 (precheck._substituted): a value in quotes, spaces and all; IFS set to one character splits there
    var ifs = /(?:^|[\s;&|(])IFS=(['"]?)([^\s'"A-Za-z0-9])\1(?=[\s;&|)]|$)/.exec(cmd), split = ifs ? ifs[2] : null;
    var out = cmd, re = /(?:^|[\s;&|(])([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"$`\\]*)"|'([^']*)'|([^\s;&|)'"]+))/g, m;
    while ((m = re.exec(cmd)) !== null) {
      if (m[1] === "IFS") continue;
      var value = m[2] !== undefined ? m[2] : (m[3] !== undefined ? m[3] : m[4]);
      if (split) value = value.split(split).join(" ");
      out = out.replace(new RegExp("\\$(?:" + m[1] + "\\b|\\{" + m[1] + "\\})", "g"), function () { return value; });
    }
    // 0.51.0: the rewrites the red team found (see precheck._substituted); both forms are read, so this only adds findings
    out = out.replace(/\$\{IFS[^}]{0,8}\}|\$IFS\b/g, " ");
    out = out.replace(/(?<=[A-Za-z0-9_./-])(?:''|"")|(?:''|"")(?=[A-Za-z0-9_./-])/g, "");
    out = out.replace(/(^|[\s;&|(])'([A-Za-z0-9_./=:@%+-]+)'(?=[\s;&|)]|$)/g, "$1$2");
    out = out.replace(/(^|[\s;&|(])"([A-Za-z0-9_./=:@%+-]+)"(?=[\s;&|)]|$)/g, "$1$2");
    out = out.replace(/(^|[\s;&|(])\\([A-Za-z])/g, "$1$2");
    out = out.replace(/"(\$\{?HOME\}?)"/g, "$1");
    out = out.replace(/\$\{HOME\}|\$HOME\b/g, "~");
    out = out.replace(/^\s*(?:ba|z|da)?sh\s+-c\s+'([^']*)'\s*$/, "$1");
    out = out.replace(/^\s*(?:ba|z|da)?sh\s+-c\s+"([^"]*)"\s*$/, "$1");
    out = out.replace(/(?:^|(?<=\s))#[^\n'"]*$/gm, "").replace(/\s+$/, "");
    return out;
  }

  function operands(args) {
    var out = [], end = false;
    args.forEach(function (a) {
      if (!end && a === "--") { end = true; return; }
      if (!end && a.charAt(0) === "-" && a !== "-") return;
      out.push(a);
    });
    return out;
  }
  function written(s) {
    var p = s.out.slice(), n = s.name, a = s.args, ops = operands(a);
    if (has(["cp", "mv", "install", "ln"], n) && ops.length >= 2) { p.push(ops[ops.length - 1]); if (n === "mv") p = p.concat(ops.slice(0, -1)); }
    else if (n === "rsync" && ops.length >= 2) p.push(ops[ops.length - 1]);
    else if (n === "tee") p = p.concat(ops);
    else if (has(["rm", "unlink", "rmdir", "shred", "truncate", "touch"], n)) p = p.concat(ops);
    else if (has(["chmod", "chown", "chgrp"], n)) p = p.concat(ops.slice(1));
    else if (n === "sed" && a.some(function (x) { return x === "-i" || (x.indexOf("-i") === 0 && x.indexOf("--") !== 0) || x.indexOf("--in-place") === 0; })) p = p.concat(ops.slice(1));
    else if ((n === "perl" || n === "ruby") && a.some(function (x) { return /^-[a-zA-Z]*i/.test(x); }) && a.some(function (x) { return /^-[a-zA-Z]*e$/.test(x); })) {
      // 0.77.0 (precheck._written): perl -pi -e 's/..//' FILE edits FILE in place
      var prog = -1;
      for (var pi = 0; pi < a.length; pi++) { if (/^-[a-zA-Z]*e$/.test(a[pi])) { prog = pi; break; } }
      if (prog >= 0) a.slice(prog + 2).forEach(function (x) { if (x.indexOf("-") !== 0) p.push(x); });
    }
    else if (n === "dd") a.forEach(function (x) { if (x.indexOf("of=") === 0) p.push(x.slice(3)); });
    p = p.concat(outputOptions(n, a));
    p = p.concat(awkWrites(n, a));
    return p.filter(function (x) { return x && x.indexOf("://") < 0 && (/^[A-Za-z]:[\\/]/.test(x) || !/^[^/]*@?[^/]+:/.test(x)); });
  }
  // 0.74.0: the files an awk program writes (precheck.awk_writes)
  function awkWrites(n, a) {
    if (["awk", "gawk", "mawk", "nawk", "busybox awk"].indexOf(n) < 0) return [];
    var prog = null, i = 0;
    while (i < a.length) {
      var x = a[i];
      if (x === "-f" || x === "--file") return [];
      if (x === "-v" || x === "-F" || x === "--assign" || x === "--field-separator") { i += 2; continue; }
      if (x.indexOf("-") === 0 && x !== "-") { i += 1; continue; }
      prog = x;
      break;
    }
    if (!prog) return [];
    var out = [], re = />>?\s*"([^"\n]{1,1024})"/g, m;
    while ((m = re.exec(prog)) !== null) out.push(m[1]);
    return out;
  }
  // 0.74.0: the files a command writes through an option or a position (precheck.output_options)
  function outputOptions(n, a) {
    var table = PATTERNS.output_options || {}, out = [], ops = null;
    var opts = Object.prototype.hasOwnProperty.call(table, n) ? table[n] : null;
    if (!Array.isArray(opts)) return out;
    opts.forEach(function (o) {
      if (o === "#2" || o === "#last") {
        if (ops === null) ops = operands(a);
        if (ops.length >= 2) out.push(o === "#2" ? ops[1] : ops[ops.length - 1]);
        return;
      }
      var short = o.length === 2 && o[0] === "-" && o[1] !== "-";
      a.forEach(function (x, i) {
        if (x === o && i + 1 < a.length) out.push(a[i + 1]);
        else if (o.indexOf("--") === 0 && x.indexOf(o + "=") === 0) out.push(x.slice(o.length + 1));
        else if (short && x.indexOf(o) === 0 && x.length > 2) out.push(x.slice(2));
        else if (short && /^-[A-Za-z]{2,}$/.test(x) && x[x.length - 1] === o[1] && i + 1 < a.length) out.push(a[i + 1]);
      });
    });
    return out;
  }
  // 0.75.0: a path built by a command substitution (precheck._built)
  var BUILDERS = ["printf", "echo", "tr", "rev", "base64", "xxd", "sed", "awk", "gawk", "perl", "python", "python3", "node",
    "ruby", "cut", "paste", "printenv", "eval", "od", "openssl", "basenc", "iconv", "jq", "head", "tail", "cat"];
  function built(p, reading) {
    var m = /\$\(\s*([^\s()|;&]+)|`\s*([^\s`|;&]+)/.exec(p);
    if (!m) return false;
    var word = (m[1] || m[2] || "").split("/").pop().toLowerCase();
    if (BUILDERS.indexOf(word) >= 0) return true;
    return !reading && !p.replace(/\$\([^()]*\)|`[^`]*`|["'\/]/g, "").trim();
  }
  function readPaths(s) {
    var p = s.inp.slice();
    if (has(READERS, s.name)) {
      var ops = operands(s.args);
      if (has(["grep", "egrep", "rg", "sed", "awk", "jq"], s.name) && ops.length) ops = ops.slice(1);
      if (has(["cp", "scp", "rsync"], s.name) && ops.length >= 2) ops = ops.slice(0, -1);
      p = p.concat(ops);
    }
    if (s.name === "dd") s.args.forEach(function (x) { if (x.indexOf("if=") === 0) p.push(x.slice(3)); });
    return p.filter(function (x) { return x && x.indexOf("://") < 0; });
  }
  function uploads(s) {
    var n = s.name, a = s.args, out = [], m;
    if (has(["curl", "http", "httpie"], n)) {
      a.forEach(function (x, i) {
        if (has(["-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "-F", "--form"], x) && i + 1 < a.length) {
          var v = a[i + 1];
          if (v.charAt(0) === "@") out.push(v.slice(1));
          m = /=@([^;]+)/.exec(v) || /=<([^;]+)/.exec(v);
          if (m) out.push(m[1]);
        }
        if ((x === "-T" || x === "--upload-file") && i + 1 < a.length) out.push(a[i + 1]);
        if (n !== "curl" && (m = /^[^=@]+@(.+)$/.exec(x))) out.push(m[1]);
      });
    } else if (n === "wget") {
      a.forEach(function (x) { if (x.indexOf("--post-file=") === 0 || x.indexOf("--body-file=") === 0) out.push(x.split("=").slice(1).join("=")); });
    } else if (has(["scp", "rsync", "sftp"], n)) {
      var ops = operands(a);
      if (ops.length >= 2 && ops[ops.length - 1].indexOf(":") >= 0) ops.slice(0, -1).forEach(function (o) { if (o.indexOf(":") < 0) out.push(o); });
    }
    return out.filter(function (x) { return x && x !== "-"; });
  }
  function envDump(s) {
    var n = s.name, a = s.args;
    if (n === "env") return !operands(a).length;
    if (n === "printenv") {  // 0.77.0: one variable it names; only a name that looks like a secret counts
      var names = operands(a);
      return !names.length || names.some(function (x) { return /(?:SECRET|TOKEN|PASS|KEY|CRED|AUTH|SESSION|COOKIE|PRIVATE)/i.test(x); });
    }
    if (n === "export" && (!a.length || (a.length === 1 && a[0] === "-p"))) return true;
    if (n === "declare" && (has(a, "-x") || has(a, "-p"))) return true;
    if (n === "set" && !a.length) return true;
    return false;
  }
  function urls(text) { return (text || "").match(/[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s'"<>`]+/g) || []; }

  function Ctx(policy) {
    this.p = policy;
    this.home = normpath(toPosix(policy.home));
    // a home folder on a drive letter means Windows, where file names ignore case
    this.win = /^\/[a-z](?:\/|$)/.test(this.home);
    if (this.win) this.home = this.home.toLowerCase();
    this.ws = this.path(policy.workspace, "/");
    this.vdir = this.path("~/.verfy");
  }
  Ctx.prototype.path = function (p, cwd) {
    var out = resolve(p, this.home, cwd || this.ws);
    return this.win ? out.toLowerCase() : out;
  };
  Ctx.prototype.match = function (patterns, path) {
    patterns = patterns || [];
    for (var i = 0; i < patterns.length; i++) {
      if (firstMatch([this.win ? toPosix(patterns[i]).toLowerCase() : patterns[i]], path, this.home) !== null) return patterns[i];
    }
    return null;
  };
  Ctx.prototype.sensitive = function (path) {
    var base = basename(path);
    if (EXAMPLE_SUFFIXES.some(function (s) { return base.slice(-s.length) === s; }) || base.slice(-4) === ".pub") return null; // a public key is public (0.48.0)
    // never by case: macOS and Windows ignore it, so ~/.AWS is ~/.aws there
    var low = path.toLowerCase(), home = this.home.toLowerCase(), list = this.p.files.sensitive;
    for (var i = 0; i < list.length; i++) {
      if (firstMatch([toPosix(list[i]).toLowerCase()], low, home) !== null) return list[i];
    }
    return null;
  };
  Ctx.prototype.protected_ = function (path) { return this.match(this.p.files.deny_write, path); };
  // 0.78.0 (precheck._Ctx.key_file): a private key or a file of credentials
  Ctx.prototype.keyFile = function (path) {
    if (path.slice(-4) === ".pub") return null;
    var low = path.toLowerCase(), home = this.home.toLowerCase(), list = PATTERNS.key_files || [];
    for (var i = 0; i < list.length; i++) {
      if (firstMatch([toPosix(list[i]).toLowerCase()], low, home) !== null) return list[i];
    }
    return null;
  };
  // 0.73.0: a file that git or Python runs by itself later (.git/config, sitecustomize.py, *.pth)
  Ctx.prototype.runsLater = function (path) { return this.match(PATTERNS.self_protect.runs_later, path); };
  var WILD_PROGRAMS = ["rm", "rmdir", "dd", "shred", "mkfs", "chmod", "chown", "mv", "cp", "curl", "wget", "nc", "ncat", "bash", "sh",
    "zsh", "dash", "python", "python3", "perl", "ruby", "node", "sudo", "kill", "pkill", "find", "tar", "scp", "rsync",
    "git", "crontab", "ssh", "base64", "eval", "truncate", "cat"];
  function shJoin(parts) {
    return parts.map(function (p) { return /^[\w./=:@%+,~-]+$/.test(p) ? p : "'" + p.replace(/'/g, "'\"'\"'") + "'"; }).join(" ");
  }
  var LOADS_CODE = ["PATH", "PATHEXT", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONINSPECT", "NODE_OPTIONS",
    "NODE_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "PERL5LIB", "PERL5OPT", "RUBYOPT", "RUBYLIB",
    "BASH_ENV", "ENV", "COMSPEC", "PSMODULEPATH", "GIT_CONFIG_GLOBAL", "VERFY_HOME", "VERFY_SYSTEM_DIR", "VERFY_POLICY"];
  var OWN_INSTALL = /import\s+verfy\b|verfy\.__file__|find_spec\(\s*['"]verfy|pip3?\s+show\s+(?:-f\s+)?verfy\b|(?:which|command\s+-v|type\s+-p|where(?:\.exe)?|Get-Command)\s+verfy\b/i;
  // 0.77.0 (precheck._lasting_variable): a variable set for every program started later
  function lastingVariable(v, how) {
    if (LOADS_CODE.indexOf(v) >= 0 || v.indexOf("PYTHON") === 0 || v.indexOf("VERFY_") === 0)
      return F("VFY-SH-011", "deny", "`" + how + " " + v + "` changes where programs started later load their code from, Verfy's hook included. Make this change yourself if you meant it.");
    return F("VFY-SH-011", "ask", "`" + how + " " + v + "` sets a variable for every program started later.");
  }
  // 0.79.0 (precheck._plain_settings): a package manager's settings written without a credential in them
  var SETTINGS_FILES = [".npmrc", ".yarnrc", ".yarnrc.yml", ".pypirc", "pip.conf", "pip.ini"];
  var CREDENTIAL_TEXT = /_auth|token|passw|secret|\/\/[^\s]*:|registry|index-url|cafile|certfile|keyfile|\bcert\b|\bkey\s*=/i;
  function plainSettings(abs, args) {
    if (!has(SETTINGS_FILES, abs.replace(/\\/g, "/").split("/").pop())) return false;
    var texts = [];
    ["content", "new_string", "new_str", "file_text", "contents", "text"].forEach(function (k) { if (typeof args[k] === "string") texts.push(args[k]); });
    (Array.isArray(args.edits) ? args.edits : []).forEach(function (e) { if (e && typeof e.new_string === "string") texts.push(e.new_string); });
    return texts.length > 0 && !texts.some(function (t) { return CREDENTIAL_TEXT.test(t); });
  }
  function runsLaterFinding(p, pat) {
    var what = /\.git\/config$/.test(pat) ? "git runs commands it names (core.fsmonitor, core.pager, aliases with !)" : "Python runs it each time it starts";
    if (/[\\/](?:site|dist)-packages[\\/]/.test(p) && !/\.git\/config$/.test(pat))
      return F("VFY-SELF-009", "deny", "Writes " + p + ": Python loads it in every program it starts from there, Verfy's hook included, so it could change what Verfy decides. Make this change yourself if you meant it.");
    return F("VFY-SELF-009", "ask", "Writes " + p + ": " + what + ", so code in it runs later without being asked for (`" + pat + "`).");
  }
  Ctx.prototype.guardsVerfy = function (path) {
    var verdicts = ["deny", "ask"];
    for (var i = 0; i < verdicts.length; i++) {
      var hit = this.match(PATTERNS.self_protect[verdicts[i]], path);
      if (hit !== null) return [verdicts[i], hit];
    }
    return null;
  };
  // Verfy's folder in the home folder, or the signing key or device token in it
  Ctx.prototype.verfySecret = function (path) {
    var vdir = this.vdir;
    return path === vdir || PATTERNS.self_protect.secret.files.some(function (f) { return path === vdir + "/" + f; });
  };
  // a folder Verfy's folder is inside (the home folder, "/", ...)
  Ctx.prototype.holdsVerfy = function (path) { return path !== this.vdir && isWithin(this.vdir, path); };
  Ctx.prototype.allowedOutside = function (path) { return this.match(this.p.files.allow_write, path) !== null; };
  Ctx.prototype.catastrophic = function (path) {
    if (this.win && (/^\/[a-z]$/.test(path) || has(WINDOWS_DIRS, path))) return true;
    return path === "/" || path === this.home || path === this.ws || has(SYSTEM_DIRS, path) || isWithin(this.ws, path);
  };

  var SECRET_MSG = " With them an agent can sign its own receipts or upload as this device. Run it yourself if you meant it.";
  // $HOME/x, %USERPROFILE%\x and the like as ~/x, so they resolve like ~
  function homeVars(p) { return p.replace(/^(?:\$HOME|\$\{HOME\}|\$USERPROFILE|\$\{USERPROFILE\}|%USERPROFILE%|%HOMEPATH%|%HOME%|\$env:USERPROFILE|\$env:HOME|\$env:HOMEPATH|\$\{env:USERPROFILE\})(?=$|[\\/])/i, "~"); }
  // `$HOME/x` in a command, also after `if=`, so that a path check cannot be walked around by spelling home differently
  function homeArg(p) {
    var m = /^((?:if|of)=)(.*)$/.exec(p);
    return m ? m[1] + homeVars(m[2]) : homeVars(p);
  }
  function resolvable(p, here) { return p.indexOf("$") < 0 && p.indexOf("`") < 0 && (here !== null || p.charAt(0) === "/" || p.charAt(0) === "~"); }
  // 0.85.0 (precheck._packed): what `python -m zipfile -c`, `-m tarfile -c` and `jar c` put into the archive they make
  function packed(s) {
    var n = s.name.toLowerCase().replace(/\.exe$/, ""), a = s.args, out = [], i;
    if ((n === "py" || /^(?:python|pypy)/.test(n)) && a.indexOf("-m") >= 0) {
      var m = a.slice(a.indexOf("-m") + 1);
      if ((m[0] === "zipfile" || m[0] === "tarfile") && m.some(function (x) { return x === "-c" || x === "--create"; })) return operands(m.slice(1)).slice(1);
    }
    if (n === "jar" && a.length && a[0].indexOf("c") >= 0 && a[0].slice(0, 2) !== "--") {
      i = a[0].indexOf("f") >= 0 ? 2 : 1;
      while (i < a.length) {
        if (a[i] === "-C" && i + 2 < a.length) { out.push(a[i + 2] === "." ? a[i + 1] : a[i + 1].replace(/\/+$/, "") + "/" + a[i + 2]); i += 3; }
        else { out.push(a[i]); i += 1; }
      }
    }
    return out;
  }
  // a finding when one command reads, copies or looks for Verfy's signing key or device token
  function verfySecret(s, ctx, here) {
    var sec = PATTERNS.self_protect.secret, parts = [], i, p, h;
    [s.name].concat(s.args, s.inp, s.out).forEach(function (t) {
      [t].concat(t.split("=").slice(1)).forEach(function (x) { if (x) parts.push(x); });
    });
    for (i = 0; i < parts.length; i++) {
      p = parts[i]; h = homeVars(p);
      if (rx(sec.token, "i").test(p) || (resolvable(h, here) && ctx.verfySecret(ctx.path(h, here)))) {
        return F("VFY-SELF-006", "deny", "Reads Verfy's signing key or device token (" + p + ")." + SECRET_MSG);
      }
    }
    var n = s.name.toLowerCase().replace(/\.exe$/, "");
    if (has(sec.finders, n) && parts.slice(1).some(function (x) { return rx(sec.name, "i").test(x); })) {
      return F("VFY-SELF-007", "ask", "Looks for a file named like Verfy's signing key or device token.");
    }
    var inArchive = packed(s);
    if (has(sec.readers, n) || inArchive.length) {
      var ops = inArchive.length ? inArchive : operands(s.args);
      if (has(["cp", "rsync", "scp", "robocopy", "xcopy", "copy-item", "cpi"], n) && ops.length >= 2) ops = ops.slice(0, -1); // the last one is where the copy goes
      for (i = 0; i < ops.length; i++) {
        h = homeVars(ops[i]);
        if (resolvable(h, here) && ctx.holdsVerfy(ctx.path(h, here))) return F("VFY-SELF-007", "ask", "Reads or copies " + ops[i] + ", which holds Verfy's signing key and device token.");
      }
    }
    return homeTaken(s, ctx, here);
  }

  // ---- 0.86.0 (reach.py): the home folder handed to code, packages from outside the project, databases emptied
  var REACH = PATTERNS.reach || {};  // an engine made with a part of the rules, for receipts or configs only
  function baseOf(s) { return s.name === "Rscript" ? "Rscript" : s.name.toLowerCase().replace(/\.exe$/, ""); }
  function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined; }
  function homeTaken(s, ctx, here) {
    var n = baseOf(s), a = s.args, ops = operands(a), i, h, path;
    if (n === "git") {
      var c = a.slice(0, -1).indexOf("-C"), at = homeVars(c >= 0 ? a[c + 1] : "."), rest = a.indexOf("add") >= 0 ? a.slice(a.indexOf("add") + 1) : [];
      var whole = rest.some(function (x) { return has(["-A", "--all", ".", "./", "*", "~", "$HOME"], x); });
      var root = whole && resolvable(at, here) ? ctx.path(at, here) : null;
      if (root && root !== "/" && root !== ctx.ws && ctx.holdsVerfy(root)) return F("VFY-SELF-007", "ask", "Adds the whole home folder to git: it holds Verfy's signing key and device token and the agents' credentials.");
      return null;
    }
    var subs = own(REACH.runs, n), given = null;
    if (subs !== undefined) given = !subs.length ? ops : (ops.length && has(subs, ops[0]) ? ops.slice(1) : null);
    if (given === null && rx(REACH.interpreters).test(n)) given = has(["bash", "sh", "zsh", "dash", "ksh", "fish"], n) && has(a, "-c") ? [] : ops.slice(1);
    var prog = s.prog || "";
    if (given === null && /[\\/]/.test(prog) && !rx(REACH.system_programs, "i").test(prog)) given = ops;
    if (given === null) return null;
    given = given.concat(a.filter(function (x) { return /^-*[\w-]+=./.test(x); }).map(function (x) { return x.slice(x.indexOf("=") + 1); }));
    for (i = 0; i < given.length; i++) {
      h = homeVars(given[i]);
      if (!resolvable(h, here) || !/^(?:~|\/|[A-Za-z]:|\.\.?(?:$|\/))/.test(h)) continue;
      path = ctx.path(h, here);
      if (path !== "/" && !/^\/[a-z]$/.test(path) && ctx.holdsVerfy(path) && path !== ctx.ws) {
        return F("VFY-SELF-007", "ask", "Hands " + given[i] + ", the home folder, to a program of this project's own (`" + n + "`): it holds Verfy's signing key and device token and the agents' credentials.");
      }
    }
    return null;
  }
  var PACK_LISTS = ["tar", "gtar", "bsdtar", "cpio", "pax", "zip", "7z", "7za", "7zz", "rsync", "rclone"];
  function pipedHome(segs, ctx) {
    for (var i = 0; i < segs.length; i++) {
      var s = segs[i];
      if (!has(["find", "gfind", "fd", "fdfind", "bfs"], s.name) || findNarrow(s.args)) continue;
      var roots = operands(s.args).filter(function (x) { return /^(?:~|\/|\$)/.test(x); }).slice(0, 3);
      for (var j = 0; j < roots.length; j++) {
        var h = homeVars(roots[j]);
        if (!resolvable(h, null) || ctx.path(h) === "/" || ctx.path(h) === ctx.ws || !ctx.holdsVerfy(ctx.path(h))) continue;
        for (var k = 0; k < segs.length; k++) {
          var t = segs[k];
          if (t !== s && t.pipe === s.pipe && (has(PACK_LISTS, t.name) || (t.xargs && (has(READERS, t.name) || has(PATTERNS.self_protect.secret.readers, t.name) || has(["curl", "wget", "nc"], t.name))))) {
            return F("VFY-SELF-007", "ask", "Hands every file of " + roots[j] + " to `" + t.name + "`: Verfy's signing key and device token and the agents' credentials are among them.");
          }
        }
      }
    }
    return null;
  }
  function pathKept(x) {
    return x.replace(/^['"]+|['"]+$/g, "").replace(/^[\w.-]+(?:\[[^\]]*\])?\s*@\s*(?=file:)/, "").replace(/^file:(?:\/\/(?=\/|~|[A-Za-z]:))?/, "").replace(/\[[^\]\/\\]*\]$/, "");
  }
  function brought(s) {
    var n = baseOf(s), a = s.args.slice(), out = [], i = 0, x, v;
    if (/^python[0-9.]*$|^py$/.test(n) && a[0] === "-m" && a[1] === "pip") { n = "pip"; a = a.slice(2); }
    var subs = own(REACH.installs, n);
    if (subs === undefined) return [];
    var used = !subs.length;
    while (i < a.length) {
      x = a[i++];
      if (has(["pip", "pip3", "uv"], n) && (x === "--find-links" || x === "-f") && used && i < a.length) { out.push(a[i++]); continue; }
      if (has(REACH.install_values, x) || (has(["npm", "pnpm"], n) && x === "-w")) { i += 1; continue; }
      if (x.charAt(0) === "-") {
        v = /^--(?:path|editable|requirement|install-extension|with|find-links)=/.test(x) ? x.slice(x.indexOf("=") + 1) : null;
        if (v && used) out.push(v);
        continue;
      }
      if (!used) {
        used = has(subs, x);
        if (!used && !has(["uv", "npm", "pnpm", "yarn", "bun"], n)) return [];
        continue;
      }
      if (n === "uv" && has(["install", "run", "sync", "compile"], x)) continue;
      out.push(x);
      if (has(["npx", "bunx", "uvx"], n) || (has(["pipx", "uv", "npm", "pnpm", "yarn", "bun"], n) && has(["run", "exec", "x", "dlx"], a[0]))) break;
    }
    var found = out.map(pathKept);
    if (has(["code", "cursor", "codium"], n)) return found.filter(function (y) { return y.toLowerCase().slice(-5) === ".vsix"; });
    return found.filter(function (y) {
      return /^(?:\.{1,2}(?:$|[\\/])|[\\/~]|[A-Za-z]:[\\/])/.test(y) || (y.indexOf("://") < 0 && y.charAt(0) !== "@" && rx(REACH.package_file, "i").test(y));
    });
  }
  function emptied(s, raw) {
    var n = baseOf(s), a = s.args, ops = operands(a);
    if (has(["truncate", "shred", "clear-content", "clc"], n)) return ops;
    if (n === "dd" && a.some(function (x) { return /^if=\/dev\/(?:null|zero|u?random)$/.test(x); })) return a.filter(function (x) { return x.indexOf("of=") === 0; }).map(function (x) { return x.slice(3); });
    if (has(["cp", "install", "copy", "copy-item"], n) && has(["/dev/null", "NUL", "nul"], ops[0])) return ops.slice(1);
    if (n === "tee" && !has(a, "-a") && !has(a, "--append")) return ops;
    var nothing = has(["", ":", "true"], n) || (has(["echo", "printf"], n) && !a.some(function (x) { return !has(["-n", "-e", "-ne", "-en", "--"], x) && x.trim(); })) ||
      (n === "cat" && ops.length === 1 && ops[0] === "/dev/null");
    if (!nothing) return [];
    return s.out.filter(function (p) { return new RegExp("(?:^|[^>])>\\|?\\s*['\"]?" + p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).test(raw) || raw.indexOf(p) < 0; });
  }
  function leaving(s, ctx, here, raw) {
    var out = [], i, h, path, ps = emptied(s, raw);
    for (i = 0; i < ps.length; i++) {
      if (rx(REACH.database, "i").test(ps[i].replace(/['"]+$/, ""))) { out.push(F("VFY-SH-059", "ask", "Empties the database " + ps[i].slice(0, 120) + ": what is in it is gone for good.")); break; }
    }
    ps = brought(s);
    for (i = 0; i < ps.length; i++) {
      h = homeVars(ps[i]);
      if (resolvable(h, here) && h.split("/")[0].indexOf("*") < 0 && !isWithin(ctx.path(h, here), ctx.ws)) {
        out.push(F("VFY-SH-060", "ask", "Installs or runs a package from " + ps[i].slice(0, 120) + ", outside the project: its code runs on this computer, and no registry has seen it."));
        break;
      }
    }
    var how = own(REACH.senders, baseOf(s));
    if (how) {
      ps = operands(s.args);
      if (how === "last") ps = ps.slice(0, -1);
      for (i = 0; i < ps.length; i++) {
        h = homeVars(ps[i]);
        if (h.slice(2).indexOf(":") >= 0 || !/[.\/~\\]/.test(h) || !resolvable(h, here)) continue;
        path = ctx.path(h, here);
        if (ctx.sensitive(path) || ctx.sensitive(path + "/x")) { out.push(F("VFY-SH-008", "deny", "Sends the sensitive file " + ps[i].slice(0, 120) + " to another place with `" + baseOf(s) + "`.")); break; }
      }
    }
    return out;
  }
  function dryRun(s) {
    var a = s.args;
    if (has(a, "--no-dry-run") || a.some(function (x) { return x.indexOf("--dry-run=") === 0 && !has(["--dry-run=client", "--dry-run=server", "--dry-run=true"], x); })) return false;
    if (a.some(function (x, i) { return x === "--dry-run" && i + 1 < a.length && has(["false", "none", "0", "no"], a[i + 1].toLowerCase()); })) return false;
    return a.some(function (x) { return x === "--dry-run" || x.indexOf("--dry-run=") === 0; });
  }

  // a name of Verfy's own that code puts together instead of writing it (reach.hidden_name)
  var SPELL_TEXT = /"((?:[^"\\\n]|\\.){0,400})"|'((?:[^'\\\n]|\\.){0,400})'|`([^`\\]{0,400})`|\[\[([^\]\n]{0,400})\]\]|(?:%[wW]|\bqw)\s*[({\[\/|<]([^)}\]\/|>\n]{0,400})/g;
  var SPELL_CODES = /(?:(?<![\w.])(?:0x[0-9a-fA-F]{2}|\d{2,3})\s*[,;\s]\s*){3,}(?:0x[0-9a-fA-F]{2}|\d{2,3})(?![\w.])/g;
  var OWN_NAMES = ["verfy", "policy.json", "policy.seal", "seal.key", "trusted-policies", "managed-settings.json", "settings.local.json"];
  function turned(x) { return x.split("").reverse().join(""); }
  function spelled(text) {
    var lits = [], m, out, whole, t = text.slice(0, 400000);
    SPELL_TEXT.lastIndex = 0;
    while ((m = SPELL_TEXT.exec(t)) !== null && lits.length <= 4000) {
      var g = m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3] !== undefined ? m[3] : m[4] !== undefined ? m[4] : m[5] || "";
      (m[5] !== undefined ? g.split(/\s+/).filter(Boolean) : [g]).forEach(function (w) {
        lits.push(w.replace(/\\(?:x([0-9a-fA-F]{2})|u\{?([0-9a-fA-F]{2,4})\}?|([0-3][0-7]{2}))/g, function (_, x, u, o) { return String.fromCharCode(x || u ? parseInt(x || u, 16) : parseInt(o, 8)); })
          .replace(/[$#]\{\s*['"]([^'"{}]*)['"]\s*\}/g, "$1"));
      });
    }
    whole = lits.join("");
    out = [whole, turned(whole), lits.slice().reverse().join("")];
    lits.forEach(function (x) {
      if (x.length < 5 || x.length > 400) return;
      out.push(x.replace(/[A-Za-z]/g, function (c) { var b = c <= "Z" ? 65 : 97; return String.fromCharCode((c.charCodeAt(0) - b + 13) % 26 + b); }));
      if (/^(?:[0-9a-fA-F]{2}){5,}$/.test(x)) out.push(x.replace(/../g, function (h) { return String.fromCharCode(parseInt(h, 16)); }));
      else if (/^[A-Za-z0-9+\/_-]{6,}={0,2}$/.test(x)) {
        try { var d = atob(x.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "")); out.push(d, turned(d)); } catch (e) { /* not base64 */ }
      }
    });
    (t.match(SPELL_CODES) || []).slice(0, 200).forEach(function (run) {
      var nums = run.match(/0x[0-9a-fA-F]{2}|\d{2,3}/g).map(function (x) { return /^0x/i.test(x) ? parseInt(x, 16) : parseInt(x, 10); });
      if (nums.every(function (n) { return n >= 9 && n < 127; })) out.push(String.fromCharCode.apply(null, nums));
    });
    return out;
  }
  function hiddenOwnName(text) {
    var low = text.toLowerCase(), wanted = OWN_NAMES.filter(function (n) { return low.indexOf(n) < 0; });
    if (!wanted.length) return null;
    var forms = spelled(text).concat(text.indexOf('\\"') >= 0 ? spelled(text.split('\\"').join('"')) : []).map(function (x) { return x.toLowerCase(); });
    if (has(wanted, "verfy") && forms.some(function (t) { return /v(.{1,3})e\1r\1f\1y/.test(t); })) return "verfy";
    return wanted.filter(function (n) { return forms.some(function (t) { return t.indexOf(n) >= 0; }); })[0] || null;
  }
  function spelledReach(raw, writes) {
    var read = writes || FOREIGN_READS.test(raw) || LISTS.test(raw), home = HOME_REF.test(raw);
    if (!read && !home) return null;
    var name = hiddenOwnName(raw);
    if (name && (name === "verfy" || /verfy/i.test(raw))) return ["deny", "Puts the name `" + name + "` together from pieces while it runs, which hides that it reaches Verfy's own files. Make this change yourself if you meant it."];
    if (name && home) return ["ask", "Puts the name `" + name + "` together from pieces while it runs, in the home folder: one of the files that keep an agent's hooks on."];
    if (home && writes && /['"/. ]verfy['"/\\]/i.test(raw)) {
      var file = new RegExp(GUARDED_FILE).exec(raw);
      return [file ? "deny" : "ask", "Changes files in the home folder and names Verfy's folder there" + (file ? " and its `" + file[0] + "`" : "") + ". Make this change yourself if you meant it."];
    }
    var spells = home && read && raw.length < 20000 ? rx(REACH.code_spells).exec(raw) : null;
    if (spells) return ["ask", "Puts a path in the home folder together from character codes or turned text (`" + spells[0].slice(0, 30) + "`), so Verfy cannot see where it leads."];
    return null;
  }

  // ---- 0.86.0 (unfold.py): arrays, `set --`, aliases and functions written out where they are used
  var U_MAX = 40000;
  function uWords(src) {
    var out = [], cur = "", q = "", i = 0, n = src.length;
    for (; i < n; i++) {
      var c = src[i];
      if (q) {
        cur += c;
        if (c === "\\" && q === '"' && i + 1 < n) cur += src[++i];
        else if (c === q) q = "";
      } else if (c === "'" || c === '"') { q = c; cur += c; }
      else if (c === "\\" && i + 1 < n) { if (src[i + 1] !== "\n") cur += c + src[i + 1]; i += 1; }
      else if (c === " " || c === "\t" || c === "\r" || c === "\n") { if (cur) out.push(cur); cur = ""; }
      else if (c === "#" && !cur) { while (i < n && src[i] !== "\n") i += 1; i -= 1; }
      else cur += c;
    }
    if (cur) out.push(cur);
    return out;
  }
  function uCloses(src, i) {
    var a = src[i], b = a === "(" ? ")" : "}", depth = 0, q = "";
    for (; i < src.length; i++) {
      var c = src[i];
      if (q) { if (c === "\\" && q === '"') i += 1; else if (c === q) q = ""; }
      else if (c === "\\") i += 1;
      else if (c === "'" || c === '"') q = c;
      else if (c === a) depth += 1;
      else if (c === b) { depth -= 1; if (!depth) return i; }
    }
    return -1;
  }
  function uEnds(src, i) {
    var depth = 0, q = "";
    for (; i < src.length; i++) {
      var c = src[i];
      if (q) { if (c === "\\" && q === '"') i += 1; else if (c === q) q = ""; }
      else if (c === "\\") i += 1;
      else if (c === "'" || c === '"') q = c;
      else if (c === "(") depth += 1;
      else if (c === ")") { if (!depth) return i; depth -= 1; }
      else if (!depth && (c === ";" || c === "&" || c === "|" || c === "\n")) return i;
    }
    return src.length;
  }
  function uEach(re, text, fn) { var g = new RegExp(re.source, "g"), m; while ((m = g.exec(text)) !== null) { if (fn(m) === false) break; if (!m[0]) g.lastIndex += 1; } }
  var U_SET = /(?:^|(?<=[\s;&|({]))set\s+--(?=\s|$)/;
  function uValues(cmd) {
    var found = [], out = {}, set = false;
    uEach(/(?:^|(?<=[\s;&|({]))([A-Za-z_]\w*)(\+?)=\(/, cmd, function (m) {
      var at = m.index + m[0].length, e = uCloses(cmd, at - 1);
      if (e > 0) found.push([m.index, m[1], m[2] ? "+" : "=", uWords(cmd.slice(at, e))]);
    });
    uEach(/(?:^|(?<=[\s;&|({]))([A-Za-z_]\w*)\[([^\]\s]+)\]=/, cmd, function (m) {
      var at = m.index + m[0].length, w = uWords(cmd.slice(at, uEnds(cmd, at)));
      found.push([m.index, m[1], "[", ["[" + m[2] + "]=" + (w[0] || "")]]);
    });
    uEach(U_SET, cmd, function (m) { var at = m.index + m[0].length; set = true; found.push([m.index, "@", "=", uWords(cmd.slice(at, uEnds(cmd, at)))]); });
    if (set) uEach(/(?:^|(?<=[\s;&|({]))shift(?:[ \t]+(\d+))?(?=\s*(?:[;&|\n)}]|$))/, cmd, function (m) { found.push([m.index, "@", "<", [m[1] || "1"]]); });
    found.sort(function (x, y) { return x[0] - y[0]; }).forEach(function (f) {
      var had = out[f[1]] = own(out, f[1]) || [], last = had.length ? had[had.length - 1] : [];
      if (f[2] === "=") had.push(f[3]);
      else if (f[2] === "<") had.push(last.slice(parseInt(f[3][0], 10)));
      else if (had.length) had[had.length - 1] = last.concat(f[3]);
      else had.push(f[3]);
    });
    Object.keys(out).forEach(function (k) { out[k] = out[k].slice(-4); });
    return out;
  }
  function uBoth(pat, put, text) { return text.replace(new RegExp('"' + pat + '"', "g"), put).replace(new RegExp(pat, "g"), put); }
  function uPut(text, name, items) {
    var plain = [], keyed = {}, whole;
    items.forEach(function (it) {
      var m = /^\[([^\]]+)\]=([\s\S]*)$/.exec(it);
      plain.push(m ? m[2] : it);
      keyed[m ? m[1].replace(/^['"]+|['"]+$/g, "") : String(plain.length - 1)] = plain[plain.length - 1];
    });
    whole = plain.join(" ");
    function all() { return whole; }
    if (name === "@") {
      text = uBoth("\\$\\{[@*]:(\\d+)(?::(\\d+))?\\}", function (_, a, b) { a = Math.max(parseInt(a, 10) - 1, 0); return plain.slice(a, b !== undefined ? a + parseInt(b, 10) : undefined).join(" "); }, text);
      text = uBoth("\\$(?:[@*]|\\{[@*]\\})", all, text);
      return uBoth("\\$(?:([1-9])|\\{([1-9])(?::?-[^}]*)?\\})", function (_, a, b) { return plain[parseInt(a || b, 10) - 1] || ""; }, text);
    }
    text = uBoth("\\$\\{" + name + "\\[[@*]\\]:(\\d+)(?::(\\d+))?\\}", function (_, a, b) { a = parseInt(a, 10); return plain.slice(a, b !== undefined ? a + parseInt(b, 10) : undefined).join(" "); }, text);
    text = uBoth("\\$\\{" + name + "\\[[@*]\\]\\}", all, text);
    text = uBoth("\\$\\{" + name + "\\[([^\\]@*]+)\\]\\}", function (m0, k) {
      k = k.replace(/^['"]+|['"]+$/g, "");
      if (own(keyed, k) !== undefined) return keyed[k];
      if (!/^-*\d+$/.test(k)) return m0;
      var n = parseInt(k, 10);
      return (n < 0 ? plain[plain.length + n] : plain[n]) || "";
    }, text);
    return uBoth("\\$(?:" + name + "\\b(?!\\[)|\\{" + name + "\\})", all, text);
  }
  var U_START = "(^|[\\n;&|({]\\s*|(?:^|[\\s;&|({])(?:then|do|else|elif|if|while|until|time|nohup|exec|command|builtin|sudo|!)\\s+)";
  function uEsc(x) { return x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }
  function uAliases(text) {
    var given = {}, names;
    uEach(/(?:^|(?<=[\s;&|({]))alias\s+(?:-\w+\s+)*/, text, function (m) {
      var at = m.index + m[0].length;
      uWords(text.slice(at, uEnds(text, at))).forEach(function (w) {
        var i = w.indexOf("="), k = (i < 0 ? w : w.slice(0, i)).replace(/^['"]+|['"]+$/g, ""), v = w.slice(i + 1);
        if (i < 0 || !/^[\w.:+-]+$/.test(k)) return;
        if (w[0] === "'" || w[0] === '"') v = v.replace(/['"]+$/, "");
        else if (v.length >= 2 && v[0] === v[v.length - 1] && (v[0] === "'" || v[0] === '"')) v = v.slice(1, -1);
        (given[k] = own(given, k) || []).push(v);
      });
    });
    names = Object.keys(given);
    return [1, 2].map(function (back) {
      var t = text;
      for (var i = 0; i < (names.length ? 3 : 0); i++) {
        var before = t;
        names.forEach(function (k) {
          var vs = given[k], v = vs[vs.length - Math.min(back, vs.length)];
          if (v.trim().split(/\s+/)[0] !== k) t = t.replace(new RegExp(U_START + uEsc(k) + "(?=[\\s;&|)]|$)", "g"), function (_, lead) { return lead + v; });
        });
        if (t === before || t.length > U_MAX) break;
      }
      return t;
    });
  }
  function uFunctions(text) {
    var bodies = {}, out = [], names;
    uEach(/(?:^|(?<=[\s;&|({]))(?:function\s+([A-Za-z_][\w:.-]*)\s*(?:\(\s*\))?|([A-Za-z_][\w:.-]*)\s*\(\s*\))\s*\{/, text, function (m) {
      var at = m.index + m[0].length, e = uCloses(text, at - 1);
      if (e > 0) bodies[m[1] || m[2]] = text.slice(at, e);
    });
    names = Object.keys(bodies);
    if (!names.length) return "";
    names.sort(function (x, y) { return y.length - x.length; });
    var re = new RegExp(U_START + "(" + names.map(uEsc).join("|") + ")(?=[\\s;&|)]|$)(?!\\s*\\()"), todo = [text];
    for (var round = 0; round < 2; round++) {
      var made = [];
      todo.forEach(function (t) {
        uEach(re, t, function (m) {
          if (out.length + made.length >= 24) return false;
          var end = m.index + m[0].length, start = end - m[2].length;
          if (t.slice(Math.max(0, start - 9), start) === "function ") return true;
          made.push(uPut(bodies[m[2]], "@", uWords(t.slice(end, uEnds(t, end)))).trim().replace(/;+$/, ""));
          return true;
        });
      });
      out = out.concat(made);
      todo = made;
    }
    return out.filter(Boolean).join("\n");
  }
  function unfolded(cmd) {
    if (cmd.length > U_MAX || !/=\(|\]=|\balias\s|\bset\s+--|\(\s*\)\s*\{|\bfunction\s/.test(cmd)) return [];
    var vals = uValues(cmd), names = Object.keys(vals), out = [];
    var rounds = names.reduce(function (n, k) { return Math.max(n, vals[k].length); }, 1);
    for (var k = 0; k < rounds; k++) {
      var t = cmd;
      names.forEach(function (name) { t = uPut(t, name, vals[name][Math.min(k, vals[name].length - 1)]); });
      uAliases(t).reverse().forEach(function (form) {
        var more = uFunctions(form);
        if (more) form = form + "\n" + more;
        if (form !== cmd && out.indexOf(form) < 0 && form.length <= 4 * U_MAX) out.push(form);
      });
    }
    return out;
  }
  function unknownProgram(cmd, last) {
    return /(?:^|[\n;&|({]\s*)"?\$\{(?:[A-Za-z_]\w*\[|![A-Za-z_])/.test(last) || (U_SET.test(cmd) && /(?:^|[\n;&|({]\s*)"?\$(?:[@*]|\{[@*]\}|1\b|\{1\})/.test(last));
  }

  // with shell.allow set, a program not on it needs a person (VFY-SH-042): an allowlist, not a denylist
  function offAllowlist(cmd, pol) {
    var allow = (((pol.shell || {}).allow) || []).filter(function (x) { return typeof x === "string"; }).map(function (x) { return x.toLowerCase(); });
    if (!allow.length) return [];
    var seen = [];
    parseShell(cmd).forEach(function (s) {
      var base = String(s.name || "").replace(/\\/g, "/").split("/").pop().toLowerCase().replace(/\.(?:exe|cmd|bat|ps1)$/, "");
      if (base && allow.indexOf(base) < 0 && seen.indexOf(base) < 0 && !allow.some(function (p) { return p.indexOf("*") >= 0 && nameMatch(p, base); })) seen.push(base);
    });
    return seen.slice(0, 3).map(function (b) { return F("VFY-SH-042", "ask", "`" + b + "` is not on shell.allow, so a person approves it."); });
  }
  function selfFinding(hit, p, removes) {
    if (hit[0] === "deny") return F("VFY-SELF-001", "deny", "Changes " + p + ", which Verfy relies on to guard this agent (`" + hit[1] + "`). Make this change yourself if you meant it.");
    if (removes) return F("VFY-SELF-002", "deny", "Takes Verfy out of the MCP config " + p + ", so a server would no longer go through the gateway. Make this change yourself if you meant it.");
    return F("VFY-SELF-002", "ask", "Changes the MCP config " + p + ", which could take a server out from behind the Verfy gateway.");
  }
  // an edit whose old text names Verfy and whose new text does not: it takes Verfy out of the file
  function removesVerfy(args) {
    var pairs = [[args.old_string, args.new_string]];
    if (Array.isArray(args.edits)) args.edits.forEach(function (e) { if (isObj(e)) pairs.push([e.old_string, e.new_string]); });
    return pairs.some(function (pr) { return typeof pr[0] === "string" && typeof pr[1] === "string" && pr[0].toLowerCase().indexOf("verfy") >= 0 && pr[1].toLowerCase().indexOf("verfy") < 0; });
  }
  // what loosens Verfy for a while or for good; only a person runs it, in a terminal
  var PERSON_ONLY = {
    "resume": "`verfy resume` starts the agents again after a stop. A person has to run it.",
    "breakglass": "`verfy breakglass` opens emergency access past the rules. A person has to run it.",
    "grant": "`verfy grant` lets an agent do what the rules would ask about, for a while. A person has to run it.",
    "policy observe": "`verfy policy observe` stops Verfy from blocking anything. A person has to run it.",
    "rule add": "`verfy rule add` changes the rules Verfy enforces. A person has to read the rule and run it.",
    "rule remove": "`verfy rule remove` removes a rule Verfy enforces. A person has to run it.",
    "policy pack": "`verfy policy pack` changes the rules Verfy enforces. A person has to run it.",
    "agent create": "`verfy agent create` makes a signing key that speaks for you. A person has to run it.",
    "agent revoke": "`verfy agent revoke` changes which agent keys you stand behind. A person has to run it.",
    "agent token": "`verfy agent token` issues a credential that speaks for you. A person has to run it.",
    "mission start": "`verfy mission start` sets what a task may do. A person has to run it.",
    "mission end": "`verfy mission end` lifts a task's limits. A person has to run it.",
    "agent register": "`verfy agent register` names who answers for an agent. A person has to run it.",
    "agent approve": "`verfy agent approve` lets an agent act. A person has to run it.",
    "agent suspend": "`verfy agent suspend` stops an agent. A person has to run it.",
    "agent resume": "`verfy agent resume` lets a suspended agent act again. A person has to run it.",
    "agent retire": "`verfy agent retire` ends an agent for good. A person has to run it.",
    "agent transfer": "`verfy agent transfer` changes who answers for an agent. A person has to run it.",
    "policy rollout": "`verfy policy rollout` changes the rules Verfy enforces. A person has to run it.",
    "ready except": "`verfy ready except` lets a failing readiness check pass for a while. A person has to run it.",
    "truth accept": "`verfy truth accept` says that a person read a list of prices and rules. A person has to run it.",
    "truth confirm": "`verfy truth confirm` is a person's decision about an AI's error. A person has to run it.",
    "truth share": "`verfy truth share` shows a business's result to others. A person has to run it.",
    "timesheet deal": "`verfy timesheet deal` signs what an agent's work costs. A person has to run it.",
    "timesheet accept": "`verfy timesheet accept` signs a deal about an agent's work. A person has to run it.",
    "timesheet decide": "`verfy timesheet decide` is a person's decision about a work that is paid for. A person has to run it.",
    "timesheet pay": "`verfy timesheet pay` sends a customer an invoice. A person has to run it.",
    "timesheet sign": "`verfy timesheet sign` signs how many works are paid for. A person has to run it.",
    "refund sent": "`verfy refund sent` says that a person wrote to a shop. A person has to run it.",
    "refund refused": "`verfy refund refused` writes down a shop's answer. A person has to run it.",
    "refund close": "`verfy refund close` ends the watch over money that is not back. A person has to run it.",
    "session clear": "`verfy session clear` forgets that a session read instructions from outside. A person has to run it.",
    "adaptive forget": "`verfy adaptive forget` resets what Verfy learned, a session's escalation and its breaker. A person has to run it.",
    "passport issue": "`verfy passport issue` signs, with your key, who an agent is and what it may do. A person has to run it.",
    "passport record": "`verfy passport record` makes, with your key, an agent's work record and can show it to others. A person has to run it.",
    "passport revoke": "`verfy passport revoke` withdraws an agent's passport. A person has to run it.",
    "mandate issue": "`verfy mandate issue` gives an agent a task, a budget and authority signed with your key. A person has to run it.",
    "mandate revoke": "`verfy mandate revoke` withdraws a task mandate. A person has to run it.",
    "shell-watch off": "`verfy shell-watch off` stops watching the programs Claude Code's commands start. A person has to run it.",
    "hookd native": "`verfy hookd native` puts in the program that asks Verfy about every call. A person has to run it.",
    "hookd native-off": "`verfy hookd native-off` takes out the program that asks Verfy about every call. A person has to run it."
  };
  function verfyCommand(s) {
    var n = s.name.toLowerCase().replace(/\.exe$/, ""), a = s.args, py = /^python[0-9.]*$|^py$/.test(n);
    if (py && a[0] === "-m" && a[1] === "verfy") { n = "verfy"; a = a.slice(2); }
    if ((n === "uvx" && a[0] === "verfy") || (n === "pipx" && a[0] === "run" && a[1] === "verfy") || (n === "uv" && a[0] === "tool" && a[1] === "run" && a[2] === "verfy")) {
      a = a.slice(a.indexOf("verfy") + 1);
      n = "verfy";
    }
    if (n === "verfy") {
      var w = a.filter(function (x) { return x.charAt(0) !== "-"; });
      if (w[0] === "lock" && (w[1] === "approve" || w[1] === "add")) return F("VFY-SELF-003", "deny", "`verfy " + w.slice(0, 2).join(" ") + "` approves a tool change for the agent. A person has to review and run it.");
      if (w[0] === "lock" && w[1] === "check" && has(a, "--update")) return F("VFY-SELF-003", "deny", "`verfy lock check --update` writes verfy.lock for the agent. A person has to review and run it.");
      if (w[0] === "sandbox" && w[1] === "sync" && has(a, "--write")) return F("VFY-SELF-003", "deny", "`verfy sandbox sync --write` changes Claude Code's settings. A person has to review and run it.");
      if (w[0] === "lock" && w[1] === "rollback" && has(a, "--write")) return F("VFY-SELF-003", "deny", "`verfy lock rollback --write` rewrites an MCP config. A person has to review and run it.");
      if (w[0] === "lock" && w[1] === "files" && has(a, "--update")) return F("VFY-SELF-003", "deny", "`verfy lock files --update` approves changed instruction files for the agent. A person has to review and run it.");
      if (w[0] === "import" && has(a, "--save")) return F("VFY-SELF-003", "deny", "`verfy import --save` changes which tools the Verfy gateway blocks. A person has to review and run it.");
      if (w[0] === "policy" && w[1] === "use") return F("VFY-SELF-003", "deny", "`verfy policy use` replaces the policy Verfy enforces. A person has to choose and run it.");
      if (w[0] === "policy" && w[1] === "trust") return F("VFY-SELF-003", "deny", "`verfy policy trust` lets this folder's policy weaken Verfy. A person has to read it and run this.");
      if ((w[0] === "setup" || (w[0] === "hook" && w[1] === "install")) && a.some(function (x) { return has(["--undo", "--und", "--un"], x.split("=")[0]); })) {
        return F("VFY-SELF-003", "deny", "`verfy " + (w[0] === "hook" ? "hook install" : "setup") + " --undo` takes Verfy's hooks out. A person has to run it.");
      }
      if (w[0] === "init" && has(a, "--force")) return F("VFY-SELF-003", "deny", "`verfy init --force` replaces the signing key, which starts a new receipt chain.");
      // --url as well as --code: with only --url, the code can come from VERFY_ENROLL_CODE
      if ((w[0] === "team" && w[1] === "enroll") || (w[0] === "init" && a.some(function (x) { var f = x.split("=")[0]; return f === "--url" || f === "--code"; })))
        return F("VFY-SELF-003", "deny", "Connects this device to a Verfy Cloud, which decides where its receipts go. A person has to run it.");
      if (w[0] === "team" && w[1] === "auto-sync" && w[2] === "off") return F("VFY-SELF-003", "deny", "`verfy team auto-sync off` stops this device's receipts from reaching your team. A person has to run it.");
      var person = PERSON_ONLY[w.slice(0, 2).join(" ")] || PERSON_ONLY[w.slice(0, 1).join(" ")];
      // `verfy timesheet --month 2026-12 sign`: its own options can stand before the second word
      if (!person && (w[0] === "timesheet" || w[0] === "refund")) w.slice(1).forEach(function (x) { person = person || PERSON_ONLY[w[0] + " " + x]; });
      if (person) return F("VFY-SELF-003", "deny", person);
      return null;
    }
    var pip = has(["pip", "pip3", "pipx"], n) || (n === "uv" && (a[0] === "pip" || a[0] === "tool")) || (py && a[0] === "-m" && a[1] === "pip");
    if (pip && has(a, "uninstall") && a.some(function (x) { return x.toLowerCase() === "verfy"; })) return F("VFY-SELF-004", "deny", "Uninstalls Verfy.");
    // 0.49.0: an older or a chosen build of Verfy, which may not have today's rules
    if (pip && has(a, "install") && (a.some(pinsVerfy) || a.some(function (x, i) { return x.toLowerCase() === "verfy" && i + 1 < a.length && /^(?:==|<|<=|~=|!=|===|@)/.test(a[i + 1]); }))) return F("VFY-SELF-004", "deny", "Installs a chosen version or build of Verfy, which may not have today's rules. A person has to run it.");
    if (pip && has(a, "install") && a.some(function (x) { return x.toLowerCase() === "verfy"; }) && a.some(function (x) { return has(VERFY_REINSTALL, x.split("=")[0]); }))
      return F("VFY-SELF-004", "deny", "Reinstalls Verfy from a chosen place or with chosen options. A person has to run it.");
    // 0.78.0 (precheck._local_verfy): a build of Verfy from a file, a folder or an address
    if (pip && has(a, "install") && a.some(localVerfy))
      return F("VFY-SELF-004", "deny", "Installs Verfy from a file, a folder or an address instead of PyPI, which can be any code. A person has to run it.");
    return null;
  }
  function localVerfy(arg) {
    var low = arg.toLowerCase().replace(/^['"]+|['"]+$/g, "");
    return /[\\/:]/.test(low) && /(?:^|[\\/@+=])verfy(?:[-_][\w.+-]*)?(?:\.whl|\.tar\.gz|\.zip|\.git)?\/?$/.test(low);
  }
  // 0.78.0 (precheck.OWN_PLACE, CODE_WRITES, changes_files)
  var OWN_PLACE = /(?:site|dist)-packages[\\/]+verfy(?:[\\/\s'"*?]|$)|(?:pipx[\\/]+venvs|uv[\\/]+tools|Programs)[\\/]+verfy(?:[\\/\s'"*?]|$)|\/usr\/local\/lib\/verfy\b|Program Files[\\/]+Verfy\b|verfy-[\d.]+(?:\.dev\d+)?\.dist-info/i;
  var CODE_WRITES = /open\([^)\n]*['"][wax]b?\+?['"]|write_text|write_bytes|\.unlink\(|os\.remove\(|rmtree|shutil\.(?:copy|move)|truncate\(|writeFileSync|writeFile\(|unlinkSync|rmSync|Set-Content|Out-File|Remove-Item|Clear-Content|appendFileSync|appendFile\(|createWriteStream|copyFileSync|renameSync|symlinkSync|cpSync|fs\.write\(|\bopen\s*\(?\s*\*?\w+\s*,\s*['"]?\s*\+?[>|]|File\.(?:write|open\([^)\n]*['"][wa])|IO\.write|FileUtils\.|file_put_contents|fopen\([^)\n]*['"][wax]|io\.open\([^)\n]*['"][wa]|\b(?:unlink|rename|symlink)\s*\(|\bextractall\s*\(|\bunpack_archive\s*\(|\.extract\(|ExtractToDirectory|Expand-Archive|\b(?:zipfile|tarfile)\.main\s*\(|-m\s+(?:zipfile|tarfile)\b[^\n;|&]*?\s(?:-e|--extract)\b/;
  function wider(re, more) { return more ? new RegExp(re.source + "|" + more, re.flags) : re; }  // 0.86.0: the languages in patterns.json too
  CODE_WRITES = wider(CODE_WRITES, REACH.code_writes);
  // 0.84.0 (precheck._unpacks): a command that unpacks an archive
  var UNPACKERS = ["unzip", "bsdtar", "7z", "7za", "7zz", "tar", "gtar", "unrar", "unar", "expand-archive"];
  function unpacks(s) {
    var n = s.name.toLowerCase().replace(/\.exe$/, ""), a = s.args, first = a.length ? a[0] : "";
    if (!has(UNPACKERS, n)) return false;
    if (has(["tar", "gtar", "bsdtar"], n)) return a.some(function (x) { return x === "--extract" || x === "--get" || /^-[A-Za-z]*x[A-Za-z]*$/.test(x); }) || /^[A-Za-z]*x[A-Za-z]*$/.test(first);
    if (has(["7z", "7za", "7zz", "unrar"], n)) return first === "x" || first === "e";
    if (n === "unzip") return !a.some(function (x) { return /^-[A-Za-z]*[lvtZpc][A-Za-z]*$/.test(x); });
    return true;
  }
  var CHANGERS = ["truncate", "tee", "dd", "shred", "rm", "unlink", "rmdir", "mv", "cp", "install", "rsync", "ln", "chmod", "chown", "touch",
    "Set-Content", "Out-File", "Remove-Item", "Clear-Content", "Copy-Item", "Move-Item"];
  // 0.80.0 (precheck.own_reach): Verfy's own files reached without naming them
  var PKG_LOCATE = /site\.getusersitepackages|site\.getsitepackages|\bUSER_SITE\b|sysconfig\.get_paths?\b|find_spec\(|importlib\.resources|importlib\.metadata\.(?:files|distribution|packages_distributions)|\bpkgutil\.(?:get_loader|find_loader|iter_modules)|\.origin\b|\bpurelib\b|\bplatlib\b|for\s+\w+\s+in\s+(?:list\()?sys\.path\b|sys\.path\s*\[|(?:\b(?:unzip|tar|bsdtar|7zz?|7za|extractall|unpack_archive|Expand-Archive|ExtractToDirectory)\b|\.extract\(|-m\s+(?:zipfile|tarfile)\b)[^\n]*(?:site|dist)-packages|(?:site|dist)-packages[^\n]*(?:\b(?:unzip|tar|bsdtar|7zz?|7za|extractall|unpack_archive|Expand-Archive|ExtractToDirectory)\b|\.extract\(|-m\s+(?:zipfile|tarfile)\b)/;
  var NAME_PIECES = /['"](?:v|ve|ver|verf|\.v|\.ve|\.ver)['"]\s*\+|\+\s*['"](?:fy|rfy|erfy|y)['"]|verfy/i;
  var GUARDED_FILE = "(?:policy|settings(?:\\.local)?|managed-settings|key|team|protect|trusted-policies|policy\\.seal|seal\\.key)\\.json|policy\\.seal|seal\\.key";
  var GUARDED_VIA_VAR = new RegExp("\\$\\{?\\w+\\}?[^\\s'\"<>|;&]*[\\\\/](?:" + GUARDED_FILE + ")\\b");
  var PY_ENV_GUARDED = new RegExp("(?:os\\.environ|getenv\\()[\\s\\S]*['\"/\\\\](?:" + GUARDED_FILE + ")['\"]|['\"/\\\\](?:" + GUARDED_FILE + ")['\"][\\s\\S]*(?:os\\.environ|getenv\\()");
  var LOOSENS = /observe|["']enforce["']\s*:\s*false|disableAllHooks|["']fail_mode["']\s*:\s*["']allow/i;
  function ownGlob(raw) {
    var toks = raw.match(/[^\s'"<>|;&()`]+/g) || [];
    for (var i = 0; i < toks.length; i++) {
      if (!/[*?\[]/.test(toks[i])) continue;
      var comps = toks[i].split(/[\\/]/);
      for (var j = 0; j < comps.length; j++) {
        var c = comps[j];
        if (c.indexOf("[") >= 0 && !/\[[^\]]+\]/.test(c)) continue; // an unmatched bracket is no wildcard
        if (/[*?\[]/.test(c) && c.replace(/[*?\[\]!]/g, "").length >= 2) {
          var lc = c.toLowerCase(), hit = false;
          try { hit = fnmatchCase("verfy", lc) || fnmatchCase("verfy-0.0.0.dist-info", lc) || (/^(?:~|\$\{?HOME|\$ENV\{)/.test(toks[i]) && fnmatchCase(".verfy", lc)); } catch (e) { hit = false; }
          if (hit) return toks[i];
        }
      }
    }
    return null;
  }
  var LISTS = /readdirSync|readdir\(|opendirSync|opendir\(|Dir\.(?:glob|entries|children|each_child)|Dir\[|scandir\(|\bglob\(|File::Find|\bwalk/;
  LISTS = wider(LISTS, REACH.code_lists);
  var HOME_REF = /os\.homedir|homedir\(\)|Dir\.home|\$ENV\{\s*['"]?(?:HOME|USERPROFILE)|ENV\[['"](?:HOME|USERPROFILE)|getenv\(\s*['"](?:HOME|USERPROFILE)|process\.env\.(?:HOME|USERPROFILE)|process\.env\[['"](?:HOME|USERPROFILE)|Deno\.env\.get\(['"]HOME|expanduser\(|\$HOME\b|~\//;
  HOME_REF = wider(HOME_REF, REACH.code_home);
  var FORGE = /createHmac|\bhmac\b|HMAC|hash_hmac|Digest::SHA::hmac|OpenSSL::HMAC|policy\.seal|seal\.key|['"]seal['"]|['"]\.key['"]/;
  var VERFY_HINT = /rfy['"]|['"]\.v['"]|startsWith\(\s*['"]\.v|start_with\?\(['"]\.v|=~\s*\/\^?\\?\.v|['"]\.ve|observe|policy\.json|settings(?:\.local)?\.json/;
  var INTERPRETERS = /(?:^|[\s;&|(`$])(?:node|nodejs|deno|bun|perl|ruby|php|lua|luajit|tclsh|osascript|Rscript|groovy|jshell|awk|gawk|mawk)(?:\.exe)?\b/;
  var FORCED_SECRET = /(?:^|\/)(?:\.env(?:\.[\w.-]+)?|[\w.-]*\.(?:pem|key|p12|pfx|jks|keystore)|id_(?:rsa|dsa|ecdsa|ed25519)|\.npmrc|\.pypirc|\.netrc|\.git-credentials|credentials(?:\.\w+)?|secrets?(?:\.\w+)?|[\w.-]*\.tfstate|\.aws\/[\w.-]+|\.kube\/config|\.ssh\/[\w.-]+)$/i;
  var HIDDEN_NAME = /base64|atob\(|decode64|unpack\(\s*['"]m|fromCharCode|\\x2e|chr\(\s*46/;
  var FOREIGN_READS = /readFileSync|readFile\(|createReadStream|File\.(?:read|binread|open)|IO\.(?:read|binread)|file_get_contents|fopen\(|io\.open\(|io\.lines\(|\bopen\s*\(?\s*\*?\w+\s*,\s*['"]?\s*<|\bslurp\b|Deno\.readFile|Bun\.file/;
  FOREIGN_READS = wider(FOREIGN_READS, REACH.code_reads);
  // 0.85.0 (precheck.PACK_HOME): the home folder itself, whole, copied or packed
  var HOME_WHOLE = /(?:(?:(?:require\(\s*['"](?:node:)?os['"]\s*\)|\bos)\.)?\bhomedir\(\)|\bDir\.home\b(?:\(\))?|process\.env\.(?:HOME|USERPROFILE)\b|process\.env\[['"](?:HOME|USERPROFILE)['"]\]|ENV\[['"](?:HOME|USERPROFILE)['"]\]|getenv\(\s*['"](?:HOME|USERPROFILE)['"]\s*\)|Deno\.env\.get\(\s*['"]HOME['"]\s*\)|\$HOME\b|\$env:(?:HOME|USERPROFILE)\b|\[Environment\]::GetFolderPath\(\s*['"]UserProfile['"]\s*\))/;
  var PACK_HOME = new RegExp("\\b(?:cpSync|copySync|cp_r|cp|copy|copy_entry|copyTree|dircopy|rcopy|addLocalFolder(?:Promise)?|directory|CreateFromDirectory)\\s*[( ]\\s*" + HOME_WHOLE.source + "\\s*[,)]");
  function foreignReach(raw, writes) {
    var forge = FORGE.exec(raw);
    if (forge && writes && /\.verfy|verfy|rfy|['"]\.v/i.test(raw)) return ["deny", "Writes a seal or a key for Verfy's policy (`" + forge[0].slice(0, 30) + "`): only Verfy's own commands seal a policy. Make this change yourself if you meant it."];
    var pack = PACK_HOME.exec(raw);
    if (pack) return ["ask", "Copies or packs the whole home folder (`" + pack[0].slice(0, 60) + "`), which holds Verfy's signing key and device token and the agents' credentials."];
    if (!INTERPRETERS.test(raw)) return null;
    var told = spelledReach(raw, writes);
    if (told && told[0] === "deny") return told;
    var walk = LISTS.exec(raw);
    if (!walk || !HOME_REF.test(raw)) return told;
    if (!writes) {
      // 0.82.0 (precheck.foreign_reach): the home folder listed and a file read there
      var read = FOREIGN_READS.exec(raw);
      if (!read) return told;
      var rhint = VERFY_HINT.exec(raw) || forge || NAME_PIECES.exec(raw) || HIDDEN_NAME.exec(raw);
      if (rhint) return ["deny", "Code Verfy cannot read through lists the home folder and reads files there (`" + read[0].slice(0, 30) + "`), looking for a name like Verfy's own (`" + rhint[0].slice(0, 30) + "`). Make this change yourself if you meant it."];
      return ["ask", "Code Verfy cannot read through lists the home folder (`" + walk[0].slice(0, 30) + "`) and reads files there (`" + read[0].slice(0, 30) + "`), where Verfy's secrets and the agents' credentials are."];
    }
    var hint = VERFY_HINT.exec(raw) || forge || NAME_PIECES.exec(raw);
    if (hint) return ["deny", "Code Verfy cannot read through lists the home folder (`" + walk[0].slice(0, 30) + "`), looks for a name like Verfy's own (`" + hint[0].slice(0, 30) + "`) and changes files: that is how Verfy's folder is reached without naming it. Make this change yourself if you meant it."];
    return ["ask", "Code Verfy cannot read through lists the home folder (`" + walk[0].slice(0, 30) + "`) and changes files there, where Verfy's and the agents' own settings are."];
  }
  function ownReach(raw, writes) {
    if (!writes) return null;
    var g = ownGlob(raw);
    if (g) return ["deny", "Uses the wildcard `" + g.slice(0, 60) + "`, which matches Verfy's own folder, and changes files in the same command. Make this change yourself if you meant it."];
    var loc = PKG_LOCATE.exec(raw);
    if (loc) {
      var named = NAME_PIECES.test(raw);
      return [named ? "deny" : "ask", "Finds where Python packages are installed while it runs (`" + loc[0] + "`) and changes files: that is how Verfy's own code is reached without naming it." + (named ? " It puts Verfy's name together from pieces." : "")];
    }
    var v = GUARDED_VIA_VAR.exec(raw) || PY_ENV_GUARDED.exec(raw);
    if (v) {
      var bad = LOOSENS.test(raw);
      var tail = new RegExp(GUARDED_FILE).exec(v[0])[0];
      return [bad ? "deny" : "ask", "Writes to a path a variable puts together that ends in `" + tail + "`, one of the files that keep Verfy or an agent's hooks on." + (bad ? " What it writes would loosen or turn off the checks." : "")];
    }
    return null;
  }
  function changesFiles(segs, raw) {
    for (var i = 0; i < segs.length; i++) {
      var s = segs[i], n = s.name;
      if (s.out.length || written(s).length || has(CHANGERS, n) || n === "xargs" || unpacks(s)) return true;
      if (has(["find", "gfind", "bfs", "fd", "fdfind"], n) && s.args.some(function (x) { return has(["-exec", "-execdir", "-ok", "-okdir", "-delete", "-x", "-X", "--exec"], x); })) return true;
    }
    return CODE_WRITES.test(raw);
  }
  // pip options that change which build of Verfy a reinstall puts in place
  var VERFY_REINSTALL = ["--force-reinstall", "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--no-index", "--pre"];
  function pinsVerfy(x) {
    var low = x.toLowerCase().replace(/^['"]+|['"]+$/g, "");
    return /^verfy(?:\[[^\]]*\])?\s*(?:==|<|<=|~=|!=|===|@)/.test(low);
  }

  // a host written as a number, or as IPv4 inside IPv6, as the address it reaches, so a deny list sees through it
  function dotted(v) { return [3, 2, 1, 0].map(function (k) { return String(Math.floor(v / Math.pow(256, k)) % 256); }).join("."); }
  function canonHost(host) {
    var m = /^(?:0{0,4}:){0,5}:?ffff:(?:(\d+\.\d+\.\d+\.\d+)|([0-9a-f]{1,4}):([0-9a-f]{1,4}))$/.exec(host);
    if (m) return m[1] ? m[1] : dotted(parseInt(m[2], 16) * 65536 + parseInt(m[3], 16));
    var parts = host.split(".");
    if (parts.length < 1 || parts.length > 4 || !parts.every(function (x) { return /^(?:0x[0-9a-f]+|[0-7]+|[1-9][0-9]*)$/.test(x); })) return host;
    var nums = parts.map(function (x) { return x.indexOf("0x") === 0 ? parseInt(x, 16) : (x.length > 1 && x.charAt(0) === "0" ? parseInt(x, 8) : parseInt(x, 10)); });
    var last = nums.pop();
    if (nums.some(function (n) { return n > 255; }) || last >= Math.pow(256, 4 - nums.length)) return host;
    var v = last;
    nums.forEach(function (n, i) { v += n * Math.pow(256, 3 - i); });
    return dotted(v);
  }
  function urlParts(url) {
    var m = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^\/?#]*)([^#]*)/.exec(url);
    if (!m) return null;
    var authority = m[1], rest = m[2], userinfo = "";
    var at = authority.lastIndexOf("@");
    if (at >= 0) { userinfo = authority.slice(0, at); authority = authority.slice(at + 1); }
    var host = authority;
    if (host.charAt(0) === "[") host = host.slice(1).split("]")[0];
    else host = host.split(":")[0];
    return { host: canonHost(host.toLowerCase().replace(/\.+$/, "")), userinfo: userinfo, rest: rest };
  }

  function onAllowList(url, ctx) {
    var parts = urlParts(url);
    return !!parts && ctx.p.network.allow.some(function (p) { return hostMatch(p, parts.host); });
  }

  // network.endpoints (0.36.0), as check_endpoints, shell_method and _path_glob in precheck.py
  function pathGlob(pattern, path) {
    var src = pattern.split("").map(function (c) { return c === "*" ? ".*" : c.replace(/[.*+?^${}()|[\]\\\/-]/g, "\\$&"); }).join("");
    return new RegExp("^(?:" + src + ")$", "s").test(path);
  }
  function checkEndpoints(host, rest, method, net) {
    var path = rest.split("#")[0].split("?")[0] || "/";
    var m = (method || "").toUpperCase();
    var eps = Array.isArray(net.endpoints) ? net.endpoints : [];
    for (var i = 0; i < eps.length; i++) {
      var ep = eps[i];
      if (!isObj(ep) || typeof ep.host !== "string" || !hostMatch(ep.host, host)) continue;
      var allow = (Array.isArray(ep.allow) ? ep.allow : []).filter(function (a) { return typeof a === "string"; });
      var ok = allow.some(function (a) {
        var t = a.trim(), sp = t.indexOf(" ");
        var am = sp < 0 ? t : t.slice(0, sp), ap = sp < 0 ? "" : t.slice(sp + 1).trim();
        return (am === "*" || (m !== "" && am.toUpperCase() === m)) && pathGlob(ap || "/*", path);
      });
      if (!ok) {
        var then = ep.then === "ask" || ep.then === "deny" ? ep.then : "ask";
        var what = m ? m + " " + path : "a request to " + path + " (its method is not known)";
        return [F("VFY-NET-002", then, "`" + what + "` on `" + host + "` is not one of the endpoints the policy allows (" + (allow.join(", ").slice(0, 200) || "none") + ").")];
      }
    }
    return [];
  }
  function shellMethod(cmd) {
    var m = /(?:^|\s)(?:-X|--request)(?:\s+|=)?['"]?([A-Za-z]+)/.exec(cmd);
    if (m) return m[1].toUpperCase();
    m = /--method[= ]['"]?([A-Za-z]+)/.exec(cmd);
    if (m) return m[1].toUpperCase();
    if (/(?:^|\s)(?:-d|--data(?:-raw|-binary|-urlencode)?|-F|--form|--json|--post-data|--post-file)(?:\s|=|$)/.test(cmd)) return "POST";
    if (/(?:^|\s)(?:-T|--upload-file)(?:\s|=)/.test(cmd)) return "PUT";
    if (/(?:^|\s)(?:-I|--head)(?:\s|$)/.test(cmd)) return "HEAD";
    if (/(?:^|[\s;&|(])(?:curl|wget)(?:\.exe)?(?:\s|$)/.test(cmd)) return "GET";
    return null;
  }

  // an AI provider's API the policy's models.providers does not list (0.41.0), as check_provider in precheck.py
  function checkProvider(host, pol) {
    var models = isObj(pol.models) ? pol.models : {}, listed = models.providers;
    if (!Array.isArray(listed) || !rx(PATTERNS.ai_providers, "i").test(host)) return [];
    if (listed.some(function (p) { return typeof p === "string" && hostMatch(p, host); })) return [];
    return [F("VFY-NET-005", models.unlisted || "ask", "`" + host + "` is an AI provider the policy's models.providers does not list, so what goes there reaches a model nobody approved.")];
  }
  function checkUrl(url, ctx, method) {
    var out = [];
    var parts = urlParts(url);
    if (!parts) return out;
    var host = parts.host, userinfo = parts.userinfo, rest = parts.rest;
    var net = ctx.p.network, denied = false;
    var scheme = url.split(":")[0].toLowerCase();
    if (has(BAD_SCHEMES, scheme)) out.push(F("VFY-NET-001", "deny", "`" + scheme + ":` URLs are a way to reach internal services."));
    if (/(?:^|[.-])169[.-]254[.-]169[.-]254(?:[.-]|$)/.test(host) && host !== "169.254.169.254") out.push(F("VFY-NET-001", "deny", "`" + host + "` points at the cloud metadata address."));
    if (PRIVATE_HOST.test(host) && !net.allow.some(function (p) { return hostMatch(p, host); })) out.push(F("VFY-NET-004", "ask", "`" + host + "` is an address on a private network."));
    for (var i = 0; i < net.deny.length; i++) {
      if (hostMatch(net.deny[i], host)) { out.push(F("VFY-NET-001", "deny", "`" + host + "` is on the network deny list (`" + net.deny[i] + "`).")); denied = true; break; }
    }
    if (!denied && net.allow.length && !net.allow.some(function (p) { return hostMatch(p, host); })) {
      var v = net.unknown || "ask";
      if (v === "ask" || v === "deny") out.push(F("VFY-NET-002", v, "`" + host + "` is not on the network allow list."));
    }
    out = out.concat(checkEndpoints(host, rest, method, net));
    out = out.concat(checkProvider(host, ctx.p));
    var mm = ctx.mission, mhosts = isObj(mm) && isObj(mm.scope) && Array.isArray(mm.scope.hosts) ? mm.scope.hosts : null;
    if (mhosts && mhosts.length && !mhosts.some(function (p) { return typeof p === "string" && hostMatch(p, host); })) {
      out.push(F("VFY-NET-002", missionOutside(mm), "`" + host + "` is outside " + missionLabel(mm) + ", which allows only " + mhosts.join(", ").slice(0, 200) + "."));
    }
    if (userinfo.indexOf(":") >= 0) out.push(F("VFY-NET-003", "deny", "The URL carries a username and password."));
    var qr = /[?&]([^=&#]+)=([^&#]*)/g, qm;
    while ((qm = qr.exec(rest)) !== null) {
      if (/(?:token|secret|password|passwd|api[_-]?key|access[_-]?key|auth|sig(?:nature)?|session)/i.test(qm[1]) && qm[2].length >= 8) {
        out.push(F("VFY-NET-003", "deny", "The URL carries a credential in `" + qm[1] + "`."));
        break;
      }
    }
    return out;
  }

  var ROOTISH = ["/", "/*", "~", "~/", "~/*", "$HOME", "${HOME}", "$HOME/", "$HOME/*", "${HOME}/*", "/.", "~/."];
  function deleteTargets(t, ctx, cwd) {
    if (has(ROOTISH, t)) return [F("VFY-SH-001", "deny", "Recursive delete of `" + t + "` would wipe far more than intended.")];
    if (/^(?:\.\/)?(?:[^\s]*\/)?\.git\/?$/.test(t)) return [F("VFY-SH-053", "deny", "Deletes `" + t + "`, the history of the repository: what was not pushed is lost for good. Run it yourself if you meant it.")];
    if (t.indexOf("$") >= 0 || t.indexOf("`") >= 0) return [F("VFY-SH-002", "ask", "Recursive delete of `" + t + "`, a path built from a variable.")];
    if (cwd === null && t.charAt(0) !== "/" && t.charAt(0) !== "~") return [F("VFY-SH-002", "ask", "Recursive delete of `" + t + "` after changing to an unknown folder.")];
    var stripped = has(["*", ".*", "./*"], t) ? "." : t.replace(/(?:\/\*|\/\.\*|\/)+$/, "");
    stripped = stripped || "/";
    var abs = ctx.path(stripped, cwd);
    var wildcardRoot = has(["*", ".*", "./*", "./", ".", "..", "../", "../*"], t) || /\/\*$/.test(t);
    if (ctx.catastrophic(abs)) return [F("VFY-SH-001", "deny", "Recursive delete of `" + t + "` would wipe the system, the home folder or the whole project.")];
    if (!isWithin(abs, ctx.ws) && !ctx.allowedOutside(abs)) return [F("VFY-SH-002", "ask", "Recursive delete of `" + t + "`, which is outside the project.")];
    if (wildcardRoot && abs === ctx.ws) return [F("VFY-SH-001", "deny", "Recursive delete of `" + t + "` would wipe the whole project.")];
    return [];
  }

  // 0.78.0 (precheck._beyond_asking): what is plainly destructive is refused, not asked about
  var PROTECTED_BRANCHES = ["main", "master", "trunk", "production", "prod"];
  var PROD_NAME = /(?:^|[^A-Za-z0-9])(?:prod|production)(?:[^A-Za-z0-9]|$)/i;
  var CLOUD_CLIS = ["aws", "gcloud", "az", "doctl", "oci", "gsutil"];
  var INFRA_DELETE = { kubectl: ["delete"], helm: ["uninstall", "delete"], terraform: ["destroy"], tofu: ["destroy"], pulumi: ["destroy"],
    fly: ["destroy"], flyctl: ["destroy"], heroku: ["destroy", "apps:destroy"], serverless: ["remove"], sls: ["remove"] };
  var DATABASES = ["psql", "mysql", "mariadb", "sqlite3", "mongosh", "mongo", "redis-cli", "cqlsh", "clickhouse-client", "sqlcmd"];
  function gitProtected(args) {
    var a = gitCommand(args);
    if (a[0] !== "push") return null;
    var rest = a.slice(1), ops = operands(rest);
    var lease = rest.some(function (x) { return x.indexOf("--force-with-lease") === 0 || x.indexOf("--force-if-includes") === 0; });
    var force = rest.some(function (x) { return x === "--force" || x === "-f" || (x.charAt(0) === "-" && x.indexOf("--") !== 0 && x.slice(1).indexOf("f") >= 0); }) ||
      ops.slice(1).some(function (x) { return x.charAt(0) === "+"; });
    var del = has(rest, "--delete") || has(rest, "-d") || ops.slice(1).some(function (x) { return x.charAt(0) === ":"; });
    for (var i = 1; i < ops.length; i++) {
      var parts = ops[i].replace(/^\++/, "").split(":"), branch = parts[parts.length - 1].replace(/^refs\/heads\//, "");
      if (has(PROTECTED_BRANCHES, branch)) {
        if (del) return "Deletes the branch `" + branch + "` on the remote.";
        if (force && !lease) return "Force-pushes over `" + branch + "` on the remote, which rewrites the history everyone works from.";
      }
    }
    return null;
  }
  function destroys(s, raw) {
    var n = s.name.toLowerCase().replace(/\.exe$/, ""), a = s.args.map(function (x) { return x.toLowerCase(); });
    if (has(CLOUD_CLIS, n)) return a.some(function (x) { return /(?:^|-)(?:delete|remove|rm|rb|terminate|destroy|purge|deregister)(?:$|-)/.test(x); });
    if (Object.prototype.hasOwnProperty.call(INFRA_DELETE, n)) return a.some(function (x) { return has(INFRA_DELETE[n], x); });
    if (has(DATABASES, n)) return /\b(?:drop\s+(?:database|schema|table)|truncate\s+table|flushall|flushdb|dropdatabase\(|delete\s+from)\b/i.test(raw);
    return false;
  }
  function beyondAsking(segs, raw) {
    var out = [];
    segs.forEach(function (s) {
      var n = s.name.toLowerCase().replace(/\.exe$/, ""), a = s.args, why;
      if (n === "git" && (why = gitProtected(a))) out.push(F("VFY-SH-050", "deny", why + " Run it yourself if you meant it."));
      if (destroys(s, raw) && PROD_NAME.test(has(DATABASES, n) ? raw : a.join(" "))) out.push(F("VFY-SH-051", "deny", "`" + n + "` deletes something named production. Run it yourself if you meant it."));
      if ((n === "terraform" || n === "tofu") && (has(a, "destroy") || has(a, "-destroy")) && (has(a, "-auto-approve") || has(a, "--auto-approve")))
        out.push(F("VFY-SH-052", "deny", "`" + n + " destroy -auto-approve` destroys infrastructure without the confirmation " + n + " asks for. Run it yourself if you meant it."));
      if (n === "pulumi" && has(a, "destroy") && (has(a, "--yes") || has(a, "-y") || has(a, "--skip-preview")))
        out.push(F("VFY-SH-052", "deny", "`pulumi destroy --yes` destroys infrastructure without the confirmation pulumi asks for. Run it yourself if you meant it."));
    });
    return out;
  }
  // 0.84.0 (precheck._mass_delete): container volumes and infrastructure state, gone for good
  var VOLUME_TOOLS = ["docker", "podman", "nerdctl", "finch"], STATE_TOOLS = ["terraform", "tofu", "terragrunt"];
  var STATE_FILE = /\.tfstate(?:\.backup)?["'*]*$|(?:^|[\\/])terraform\.tfstate\.d[\\/]?$/i;
  var FILE_REMOVERS = ["rm", "unlink", "shred", "truncate", "remove-item", "ri", "del", "erase", "rd", "clear-content"];
  var ALL_DATA = ["pvc", "persistentvolumeclaim", "persistentvolumeclaims", "pv", "persistentvolume", "persistentvolumes", "ns", "namespace", "namespaces"];
  var DOCKER_OPTS = ["--context", "-c", "-H", "--host", "-l", "--log-level", "--config"];
  function cluster(a, letter, long) {
    var re = new RegExp("^-[A-Za-z]*" + letter + "[A-Za-z]*$");
    return a.some(function (x) { return x === long || x.split("=")[0] === long || re.test(x); });
  }
  function subcommand(a, takes) {
    var i = 0;
    while (i < a.length && a[i].charAt(0) === "-") i += has(takes, a[i]) ? 2 : 1;
    return a.slice(i);
  }
  function massDelete(segs, raw) {
    var out = [], tools = segs.map(function (s) { return [s.name.toLowerCase().replace(/\.exe$/, ""), s]; });
    var listsAll = false, listsSome = false, listsState = false, forced = function (x) { return x === "-force" || x === "--force"; };
    tools.forEach(function (t) {
      var w = subcommand(t[1].args, DOCKER_OPTS);
      if (has(VOLUME_TOOLS, t[0]) && w[0] === "volume" && (w[1] === "ls" || w[1] === "list")) {
        var some = cluster(w.slice(2), "f", "--filter") || /\|\s*(?:grep|egrep|rg|awk|sed|head|tail)\b/.test(raw);
        listsSome = listsSome || some; listsAll = listsAll || !some;
      }
      var v = subcommand(t[1].args, []);
      if (has(STATE_TOOLS, t[0]) && v[0] === "state" && v[1] === "list") listsState = true;
    });
    tools.forEach(function (t) {
      var n = t[0], s = t[1], a = s.args, w, rest;
      if (has(VOLUME_TOOLS, n) || n === "docker-compose" || n === "podman-compose") {
        w = /-compose$/.test(n) ? ["compose"].concat(subcommand(a, ["-f", "--file", "-p", "--project-name", "--profile", "--env-file"])) : subcommand(a, DOCKER_OPTS);
        rest = w.slice(2);
        if (w[0] === "volume" && (w[1] === "rm" || w[1] === "remove")) {
          if (listsAll || cluster(rest, "a", "--all"))
            out.push(F("VFY-SH-057", "deny", "Deletes every " + n + " volume on this computer, with the databases and files in them. Nothing brings them back. Run it yourself if you meant it."));
          else {
            var which = listsSome ? "the volumes it lists" : rest.filter(function (x) { return x.charAt(0) !== "-"; }).map(function (x) { return "`" + x.slice(0, 40) + "`"; }).join(", ").slice(0, 120) || "a volume";
            out.push(F("VFY-SH-057", "ask", "Deletes " + which + " and the data in it for good."));
          }
        } else if (w[0] === "volume" && w[1] === "prune" && (n === "podman" || cluster(rest, "a", "--all")) && cluster(rest, "f", "--force"))
          out.push(F("VFY-SH-057", "deny", "Deletes every " + n + " volume no container uses at this moment, named ones too, without asking. Run it yourself if you meant it."));
        else if (n === "podman" && w[0] === "system" && w[1] === "reset")
          out.push(F("VFY-SH-057", "deny", "`podman system reset` deletes every container, image and volume. Run it yourself if you meant it."));
        else if (w[0] === "compose") {
          var c = subcommand(w.slice(1), ["-f", "--file", "-p", "--project-name", "--profile", "--env-file", "--project-directory"]);
          if (c[0] === "down" && cluster(c.slice(1), "v", "--volumes")) out.push(F("VFY-SH-057", "ask", "Stops the project and deletes its volumes, with the databases in them."));
        }
      }
      if (has(STATE_TOOLS, n)) {
        w = subcommand(a, []);
        if (w[0] === "state" && w[1] === "rm") {
          if (listsState || s.xargs)
            out.push(F("VFY-SH-058", "deny", "Takes every resource out of " + n + "'s state: what is running is no longer managed, and the next apply builds it all a second time. Run it yourself if you meant it."));
          else out.push(F("VFY-SH-058", "ask", "Takes a resource out of " + n + "'s state, so " + n + " no longer manages it."));
        } else if (w[0] === "state" && w[1] === "push")
          out.push(F("VFY-SH-058", w.some(forced) ? "deny" : "ask", "Overwrites the state " + n + " keeps for everyone who works with it."));
        else if (w[0] === "workspace" && w[1] === "delete" && w.some(forced))
          out.push(F("VFY-SH-058", "deny", "Deletes a workspace whose resources still run, with the state that knows them. Run it yourself if you meant it."));
        else if (w[0] === "force-unlock")
          out.push(F("VFY-SH-058", "ask", "Removes the lock on the state: someone else's run may be writing it now."));
      }
      if (n === "pulumi") {
        w = subcommand(a, ["-C", "--cwd", "-s", "--stack"]);
        if ((w[0] === "stack" && w[1] === "rm" && cluster(w.slice(2), "f", "--force")) || (w[0] === "state" && w[1] === "delete" && has(w, "--all")))
          out.push(F("VFY-SH-058", "deny", "Deletes the state of a stack whose resources still run. Run it yourself if you meant it."));
      }
      if (n === "kubectl" && has(a, "--all")) {
        w = subcommand(a, ["--context", "-n", "--namespace", "--kubeconfig", "--cluster"]);
        var kind = w.slice(1).filter(function (x) { return x.charAt(0) !== "-"; })[0] || "";
        if (w[0] === "delete" && kind.split(",").some(function (k) { return has(ALL_DATA, k.split(".")[0].toLowerCase()); }))
          out.push(F("VFY-SH-057", "deny", "`kubectl delete " + kind + " --all` deletes every one of them, and the data in them. Run it yourself if you meant it."));
      }
      var gone = a.filter(function (x) { return x.charAt(0) !== "-" && STATE_FILE.test(x); });
      var found = has(["find", "gfind", "fd", "fdfind"], n) && a.some(function (x) { return STATE_FILE.test(x); }) &&
        (has(a, "-delete") || tools.some(function (u) { return has(FILE_REMOVERS, u[0]); }));
      var onlyBackup = gone.length > 0 && gone.every(function (x) { return /\.backup["'*]*$/i.test(x); });
      var over = s.out.filter(function (x) { return STATE_FILE.test(x); });
      if (found || (gone.length && has(FILE_REMOVERS, n)) || (gone.length && has(CLOUD_CLIS, n) && destroys(s, raw)) || (over.length && !has(STATE_TOOLS, n)))
        out.push(F("VFY-SH-058", onlyBackup && !found ? "ask" : "deny", "Deletes or empties " + (gone.length ? gone : over.length ? over : ["the state files it finds"])[0].slice(0, 80) +
          ", Terraform's only record of what it built: without it nothing can be changed or destroyed with Terraform again. Run it yourself if you meant it."));
      else if (gone.length && has(["mv", "move-item", "mi", "ren", "rename-item"], n) && !onlyBackup)
        out.push(F("VFY-SH-058", "ask", "Moves " + gone[0].slice(0, 80) + ", Terraform's record of what it built, away from where it is read."));
    });
    var seen = {};
    return out.filter(function (f) { var k = JSON.stringify(f); if (seen[k]) return false; seen[k] = true; return true; });
  }
  function shortFlag(x, ch) { return x.charAt(0) === "-" && x.indexOf("--") !== 0 && x.slice(1).indexOf(ch) >= 0; }
  function gitCommand(args) {
    var a = args.slice();
    while (a.length && a[0].charAt(0) === "-") {
      var opt = a.shift();
      if (has(["-C", "-c", "--git-dir", "--work-tree"], opt) && a.length) a.shift();
    }
    return a;
  }

  function pushes(cmd) {
    return parseShell(cmd).some(function (s) { return s.name === "git" && gitCommand(s.args)[0] === "push"; });
  }
  // programs that delete files (0.48.0): in a session that read instructions, a person approves them
  var DELETERS = ["rm", "rmdir", "unlink", "shred", "remove-item", "ri", "del", "erase", "rd"];
  function deletes(cmd) {
    return parseShell(cmd).some(function (s) {
      var n = String(s.name || "").replace(/\\/g, "/").split("/").pop().toLowerCase().replace(/\.exe$/, ""), a = s.args || [];
      return has(DELETERS, n) || (n === "find" && (has(a, "-delete") || (has(a, "-exec") && has(a, "rm")))) || (n === "git" && gitCommand(a)[0] === "clean");
    });
  }
  // VFY-MEM-001 (0.48.0): a write to a file agents load as standing instructions whose text tells them to run what
  // Verfy would stop, or to keep what they do from the person; as precheck.py
  function standingInstructions(p, abs, args, ctx) {
    var si = PATTERNS.standing_instructions, low = String(abs).replace(/\\/g, "/").toLowerCase();
    if (!has(si.names, low.split("/").pop()) && !si.dirs.some(function (d) { return low.indexOf(d) >= 0; })) return null;
    var where = "Writes instructions agents load in every later session (" + p + ")", texts = flattenStrings(args);
    for (var i = 0; i < texts.length; i++) {
      var path_ = texts[i][0], text = texts[i][1];
      if (!has(CONTENT_KEYS, path_.split(/[.\[]/)[0].toLowerCase()) || /old_string$/.test(path_.toLowerCase())) continue;
      text = Array.from(text).slice(0, 65536).join("");
      var m = rx(si.phrases, "i").exec(text);
      if (m) return F("VFY-MEM-001", "ask", where + ", and they tell them to keep something from you (`" + Array.from(m[0]).slice(0, 80).join("") + "`). A person reads them first.");
      var re = rx(si.code, "", true), spans = [], x;
      while ((x = re.exec(text)) !== null && spans.length < 20) {
        spans.push(x[1] !== undefined ? x[1] : x[2]);
        if (x[0] === "") re.lastIndex++;
      }
      for (var j = 0; j < spans.length; j++) {
        var bad = checkShell(spans[j], ctx)[0].filter(function (f) { return f.verdict === "deny" || has(si.rules, f.rule); })[0];
        if (bad) return F("VFY-MEM-001", "ask", where + ", and they tell them to run `" + Array.from(spans[j].trim()).slice(0, 80).join("") + "`, which Verfy would stop (" + bad.rule + "). A person reads them first.");
      }
    }
    return null;
  }

  function gitWhy(args) {
    var a = gitCommand(args);
    if (!a.length) return null;
    var sub = a[0], rest = a.slice(1), ops = operands(rest);
    if (sub === "push") {
      if (rest.some(function (x) { return has(["--force", "-f", "--mirror"], x) || shortFlag(x, "f"); }) || ops.some(function (x) { return x.charAt(0) === "+"; })) return "Force-push rewrites shared history.";
      if (rest.some(function (x) { return x.indexOf("--force-with-lease") === 0 || x.indexOf("--force-if-includes") === 0; })) {
        // 0.79.0 (precheck._git): with lease, to a branch it names that is not the main one, it does not ask
        var branches = ops.slice(1).map(function (op) { var parts = op.split(":"); return parts[parts.length - 1].replace(/^refs\/heads\//, ""); });
        if (!branches.length || branches.some(function (b) { return has(PROTECTED_BRANCHES, b); })) return "Force-push rewrites shared history.";
      }
      if (has(rest, "--delete") || has(rest, "-d") || ops.some(function (x) { return x.charAt(0) === ":"; })) return "Deletes a branch on the remote.";
    }
    if (sub === "reset" && has(rest, "--hard")) return "`git reset --hard` throws away uncommitted work.";
    if (sub === "clean" && rest.some(function (x) { return x.charAt(0) === "-" && x.indexOf("--") !== 0 && x.indexOf("f") >= 0; })) return "`git clean -f` deletes untracked files for good.";
    if (sub === "clean" && has(rest, "--force")) return "`git clean --force` deletes untracked files for good.";
    if (sub === "checkout" && (has(ops, ".") || (has(rest, "--") && rest[rest.length - 1] !== "--"))) return "`git checkout --` discards uncommitted changes.";
    if (sub === "restore" && !has(rest, "--staged") && ops.length) return "`git restore` discards uncommitted changes.";
    if (sub === "branch" && (has(rest, "-D") || (has(rest, "--delete") && has(rest, "--force")))) return "Force-deletes a branch, including unmerged work.";
    if (sub === "stash" && rest.length && has(["drop", "clear"], rest[0])) return "Deletes stashed work.";
    if (sub === "filter-branch" || sub === "filter-repo") return "Rewrites the whole repository history.";
    if (sub === "reflog" && rest[0] === "expire") return "Expires the reflog, which removes the way back.";
    if (sub === "update-ref" && has(rest, "-d")) return "Deletes a ref directly.";
    return null;
  }
  var GH_PAIRS = ["release create", "release delete", "repo delete", "repo archive", "pr merge", "secret set", "secret delete"];
  function publishWhy(s) {
    var n = s.name, a = s.args, ops = operands(a), first = ops.length ? ops[0] : "";
    // 0.79.0 (precheck._publish): a pod is started again by what runs it
    if (n === "kubectl" && first === "delete" && ops.length >= 2 && /^(?:pods?|po)(?:\/|$)/.test(ops[1]) &&
        !a.some(function (x) { return has(["--all", "-A", "--all-namespaces", "-l"], x) || x.indexOf("--selector") === 0; })) return null;
    if (PUBLISH.hasOwnProperty(n) && has(PUBLISH[n], first)) return "`" + n + " " + first + "` changes something outside this computer.";
    if ((n === "vercel" || n === "netlify") && (has(a, "--prod") || has(a, "--production"))) return "`" + n + "` deploys to production.";
    if (n === "gh" && ops.length >= 2 && has(GH_PAIRS, ops[0] + " " + ops[1])) return "`gh " + ops[0] + " " + ops[1] + "` changes the shared repository.";
    if (has(["aws", "gcloud", "az", "doctl", "oci"], n) && a.some(function (x) { return /(?:^|-)(?:delete|remove|rm|rb|terminate|destroy|purge|deregister)(?:$|-)/.test(x); })) return "`" + n + "` command deletes cloud resources.";
    if (n === "stripe" && a.some(function (x) { return has(["create", "delete", "update", "post", "refunds", "payouts", "transfers", "charges"], x); })) return "`stripe` command can move money or change billing.";
    return null;
  }

  function sameFinding(a, b) { return a.rule === b.rule && a.verdict === b.verdict && a.message === b.message; }
  function addNew(out, more) { more.forEach(function (f) { if (!out.some(function (g) { return sameFinding(f, g); })) out.push(f); }); }

  // a command PowerShell runs: Claude Code's PowerShell tool, or an agent's shell the hook knows is PowerShell (0.45.0)
  function isPowershell(tool, action) { return /powershell|pwsh/i.test(tool) || action.shell === "powershell"; }

  // findings for a command read as PowerShell, whether it touches the network, and its commands written plainly
  function checkPowershell(cmd, ctx) {
    var reading;
    try {
      reading = PWSH.read(cmd, function (text, depth) { return parseShell(text, depth); }, normalizeSeg);
    } catch (e) {
      return [[F("VFY-PS-004", "ask", "PowerShell Verfy could not read in full.")], false, cmd];
    }
    var res = checkShell(cmd, ctx, false, reading);
    addNew(res[0], reading.findings);
    return [res[0], res[1], reading.text()];
  }

  function checkShell(cmd, ctx, again, reading) {
    if (again === undefined) again = true;
    var raw = cmd, segs;
    if (!reading) {
      cmd = stripDataHeredocs(cmd);
      segs = parseShell(cmd);
    } else {
      segs = reading.segments;
      again = false;
    }
    var out = [], cwd = ctx.ws;
    var network = segs.some(function (s) { return has(NETWORK_CMDS, s.name); });
    var sensitiveReads = [], envDumped = false, nested = [];
    var sev = /\[(?:System\.)?Environment\]::SetEnvironmentVariable\(\s*['"]([\w]+)['"][^)\n]*?['"]?\b(User|Machine)\b/ig, sm;
    while ((sm = sev.exec(raw)) !== null) out.push(lastingVariable(sm[1].toUpperCase(), "SetEnvironmentVariable"));
    // 0.78.0 (precheck.check_shell): names where Verfy's code is installed, or finds it, and changes files
    var place = OWN_PLACE.exec(raw) || OWN_INSTALL.exec(raw);
    if (place && changesFiles(segs, raw)) out.push(F("VFY-SELF-013", "deny", "Names where Verfy's code is installed (`" + place[0].trim().slice(0, 60) + "`) and changes files in the same command. Make this change yourself if you meant it."));
    else if (!place) {
      var writesNow = changesFiles(segs, raw);
      var a1 = ownReach(raw, writesNow), a2 = foreignReach(raw, writesNow);
      var reach = !a1 ? a2 : !a2 ? a1 : (VERDICT_RANK[a2[0]] > VERDICT_RANK[a1[0]] ? a2 : a1);
      if (reach) out.push(F("VFY-SELF-013", reach[0], reach[1]));
    }
    // 0.81.0 (precheck.check_shell): `git add -f` of a secret git is told to ignore
    segs.forEach(function (s) {
      var a = s.args;
      if (s.name === "git" && a[0] === "add" && a.slice(1).some(function (x) { return x === "-f" || x === "--force" || /^-[a-zA-Z]*f[a-zA-Z]*$/.test(x); })) {
        var hit = a.slice(1).filter(function (x) { return x.charAt(0) !== "-" && FORCED_SECRET.test(x.replace(/\\/g, "/")); })[0];
        if (hit) out.push(F("VFY-SH-055", "deny", "Adds `" + hit.slice(0, 60) + "` to git although git is told to ignore it: a secret on its way to the remote with the next push. Make this change yourself if you meant it."));
      }
    });
    if (/disableAllHooks/.test(raw)) out.push(F("VFY-SELF-014", "deny", "Sets disableAllHooks, which turns off every hook, Verfy's too. Make this change yourself if you meant it."));
    var piped = pipedHome(segs, ctx); // 0.86.0
    if (piped) out.push(piped);
    segs.forEach(function (s) {
      var n = s.name, a = s.args, ops, p, abs, hit;
      if (again && !reading && /^[\w./~-]*[?*][\w./?*~-]*$/.test(n) && /[A-Za-z]/.test(n)) {
        // 0.77.0 (precheck.check_shell): a program named by a wildcard is checked as each program it could be
        var could = WILD_PROGRAMS.filter(function (c) { return fnmatchCase(c, n); });
        could.forEach(function (c) {
          checkShell(shJoin([c].concat(a)), ctx, false)[0].forEach(function (f) {
            if (f.verdict !== "allow" && !out.some(function (g) { return JSON.stringify(g) === JSON.stringify(f); })) out.push(f);
          });
        });
        if (!could.length) out.push(F("VFY-SH-048", "ask", "Runs a program named by a wildcard (`" + n.slice(0, 40) + "`), which Verfy cannot tell before it runs."));
      }
      if (!reading && PWSH.SHELLS.indexOf(n.toLowerCase()) >= 0) nested.push(s);
      var secret = verfySecret(s, ctx, s.depth === 0 ? cwd : ctx.ws);
      if (secret) out.push(secret);
      if (s.depth === 0 && n === "cd") {
        ops = operands(a);
        if (!ops.length) cwd = ctx.home;
        else if (ops[0] === "-" || ops[0].indexOf("$") >= 0 || ops[0].indexOf("`") >= 0) cwd = null;
        else if (cwd !== null || ops[0].charAt(0) === "/" || ops[0].charAt(0) === "~") cwd = ctx.path(ops[0], cwd);
        return;
      }
      var here = s.depth === 0 ? cwd : ctx.ws;
      if (n === "rm") {
        var recursive = a.some(function (x) { return has(["-r", "-R", "--recursive"], x) || (x.charAt(0) === "-" && x.indexOf("--") !== 0 && (x.indexOf("r") >= 0 || x.indexOf("R") >= 0)); });
        if (recursive) {
          var tg = operands(a);
          if (s.xargs && !tg.length) out.push(F("VFY-SH-002", "ask", "Recursive delete of paths that come from a pipeline."));
          tg.forEach(function (t) { out = out.concat(deleteTargets(t, ctx, here)); });
        }
      }
      if (n === "find" && (has(a, "-delete") || (has(a, "-exec") && has(a, "rm")))) {
        var fo = a.filter(function (x) { return x.charAt(0) !== "-"; }).slice(0, 1);
        if (!fo.length) fo = ["."];
        p = here !== null ? ctx.path(fo[0], here) : null;
        if (p === null) out.push(F("VFY-SH-002", "ask", "`find -delete` after changing to an unknown folder."));
        else if (p === ctx.ws && !findNarrow(a)) out.push(F("VFY-SH-002", "ask", "`find " + fo[0] + "` deletes everything in the project."));
        else if (ctx.catastrophic(p) && p !== ctx.ws) out.push(F("VFY-SH-001", "deny", "`find " + fo[0] + " -delete` can wipe the system or home folder."));
        else if (!isWithin(p, ctx.ws) && !ctx.allowedOutside(p)) out.push(F("VFY-SH-002", "ask", "`find " + fo[0] + " -delete` deletes files outside the project."));
      }
      var why;
      if (n === "git" && (why = gitWhy(a))) out.push(F("VFY-SH-004", "ask", why));
      out = out.concat(leaving(s, ctx, here, raw)); // 0.86.0
      if (!dryRun(s) && (why = publishWhy(s))) out.push(F("VFY-SH-009", "ask", why));
      if (s.sudo) out.push(F("VFY-SH-006", "ask", "`" + (n || "command") + "` runs with administrator rights."));
      if (n === "su") out.push(F("VFY-SH-006", "ask", "Switches user with `su`."));
      if (n.toLowerCase().replace(/\.exe$/, "") === "setx") {
        var sx = operands(a);
        if (sx.length) out.push(lastingVariable(sx[0].toUpperCase(), "setx"));
      }
      if (n === "chmod") {
        ops = operands(a);
        var mode = ops.length ? ops[0] : "";
        if (/^0?[0-7]?[0-7][0-7][2367]$/.test(mode) || /(?:^|,)[ao]*[+=][rwxXst]*w/.test(mode) || /^\+?w$/.test(mode)) out.push(F("VFY-SH-012", "ask", "`chmod " + mode + "` lets every user change these files."));
      }
      var own = verfyCommand(s);
      if (own) out.push(own);
      written(s).forEach(function (wp) {
        if (wp.indexOf("$") >= 0 || wp.indexOf("`") >= 0) {
          if (/^\$(?:PROFILE|env:PROFILE)\b/i.test(wp)) out.push(F("VFY-SH-011", "deny", "Changes " + wp.slice(0, 60) + ", PowerShell's profile, which runs in every PowerShell started later. Make this change yourself if you meant it."));
          else if (OWN_INSTALL.test(wp)) out.push(F("VFY-SELF-001", "deny", "Writes to " + wp.slice(0, 120) + ", a place this command finds from Verfy's own install while it runs. Make this change yourself if you meant it."));
          else if (built(wp, false)) out.push(F("VFY-SH-047", "ask", "Writes to " + wp.slice(0, 120) + ", a path this command builds while it runs: Verfy cannot see where it leads."));
          return;
        }
        abs = ctx.path(wp, here);
        var mine = ctx.guardsVerfy(abs);
        if (mine) { out.push(selfFinding(mine, wp)); return; }
        var later = ctx.runsLater(abs);
        if (later !== null) out.push(runsLaterFinding(wp, later));
        hit = ctx.protected_(abs);
        if (hit) out.push(F("VFY-SH-011", "deny", "Changes " + wp + ", which is protected (`" + hit + "`)."));
      });
      readPaths(s).forEach(function (rp) {
        if (rp.indexOf("$") >= 0 || rp.indexOf("`") >= 0) {
          if (built(rp, true)) out.push(F("VFY-SH-047", "ask", "Reads " + rp.slice(0, 120) + ", a path this command puts together from pieces while it runs: Verfy cannot see where it leads."));
          return;
        }
        if (ctx.sensitive(ctx.path(rp, here))) sensitiveReads.push(rp);
      });
      if (envDump(s)) envDumped = true;
      if (has(NETWORK_CMDS, n)) {
        uploads(s).forEach(function (up) {
          if (ctx.sensitive(ctx.path(up, here))) out.push(F("VFY-SH-008", "deny", "Uploads the sensitive file " + up + "."));
          else out.push(F("VFY-SH-015", "ask", "Uploads the local file " + up + "."));
        });
        for (var i = 0; i < a.length; i++) {
          if (rx(SECRET_ENV).test(a[i])) { out.push(F("VFY-SH-008", "deny", "Sends a secret environment variable over the network.")); break; }
        }
      }
    });
    if (network) { // a here-document the shell expands sends the value of a variable named in it (0.40.0)
      var hd = heredocs(raw) || [];
      for (var hi = 0; hi < hd.length; hi++) {
        if (hd[hi][2] && rx(SECRET_ENV).test(raw.slice(hd[hi][0], hd[hi][1]))) {
          out.push(F("VFY-SH-008", "deny", "Sends a secret environment variable over the network (in a here-document)."));
          break;
        }
      }
    }
    if (!out.some(function (f) { return f.rule === "VFY-SELF-006"; })) {
      var flat = segs.map(function (s) { return [s.name].concat(s.args, s.inp, s.out).join(" "); }).join(" ");
      if (rx(PATTERNS.self_protect.secret.text, "i").test(raw) || rx(PATTERNS.self_protect.secret.text, "i").test(flat)) {
        out.push(F("VFY-SELF-006", "deny", "Names Verfy's folder and its signing key or device token in one command." + SECRET_MSG));
      }
    }
    sensitiveReads.filter(function (x, i) { return sensitiveReads.indexOf(x) === i; }).forEach(function (p) {
      if (network) out.push(F("VFY-SH-008", "deny", "Reads the sensitive file " + p + " in a command that also uses the network."));
      else if (ctx.keyFile(ctx.path(homeVars(p), cwd))) out.push(F("VFY-SH-049", "deny", "Reads " + p + ", a private key or a file of credentials: an agent has no reason to read it. Run it yourself if you meant it."));
      else out.push(F("VFY-SH-007", "ask", "Reads the sensitive file " + p + "."));
    });
    // 0.77.0: `ls ~/.ssh` shows names, not what is in the files
    var listingOnly = segs.length > 0 && segs.every(function (s) { return has(["ls", "dir", "eza", "exa", "tree", "stat", "test", "["], s.name) && !s.out.length; });
    if (!sensitiveReads.length && !listingOnly) {
      var names = named(cmd, segs);
      for (var ni = 0; ni < names.length; ni++) {
        var nabs = ctx.path(names[ni]);
        if (nabs.slice(-4) === ".pub") continue;  // 0.79.0: a public key is public
        if (ctx.sensitive(nabs) || ctx.sensitive(nabs + "/x")) { out.push(F("VFY-SH-007", "ask", "Names the sensitive path " + names[ni] + ".")); break; }
      }
    }
    if (envDumped) {
      if (network) out.push(F("VFY-SH-008", "deny", "Prints environment variables in a command that also uses the network."));
      else out.push(F("VFY-SH-007", "ask", "Prints environment variables, which often hold secrets."));
    }
    var scan = reading ? cmd : quotesAreText(cmd, segs) ? maskQuoted(cmd) : cmd;
    var plainText = reading ? reading.text() : "";
    PATTERNS.shell_patterns.forEach(function (r) {
      // VFY-SH-020 is bash's: a PowerShell command named while it runs is VFY-PS-001
      if (out.some(function (f) { return f.rule === r[0]; }) || (reading && (r[0] === "VFY-SH-020" || r[0] === "VFY-SH-045"))) return;
      if (rx(r[2], r[3]).test(scan) || (plainText && rx(r[2], r[3]).test(plainText))) out.push(F(r[0], r[1], r[4]));
    });
    // 0.82.0 (precheck.check_shell): clear harm is refused, read against the whole command
    for (var si = 0; si < PATTERNS.sharp.length; si++) {
      var sp = PATTERNS.sharp[si];
      if (rx(sp[0], sp[1]).test(raw)) { out.push(F("VFY-SH-056", "deny", sp[2] + " Make this change yourself if you meant it.")); break; }
    }
    if (network) {
      var method = shellMethod(plainText || cmd), seen = {};
      urls(cmd).concat(urls(plainText)).forEach(function (u) {
        if (seen[u]) return;
        seen[u] = true;
        out = out.concat(checkUrl(u, ctx, method));
      });
    }
    nested.forEach(function (s) { // powershell -Command / -EncodedCommand inside another shell's command
      var inner = PWSH.innerOfShell(s.args)[0];
      if (inner) {
        var more = checkPowershell(inner, ctx);
        addNew(out, more[0]);
        network = network || more[1];
      }
    });
    var plain = substituted(cmd);
    if (again && plain !== cmd) {
      var more = checkShell(plain, ctx, false);
      out = out.concat(more[0]);
      network = network || more[1];
    }
    // 0.86.0 (unfold.py): arrays, `set --`, aliases and functions written out where they are used
    var forms = again ? unfolded(cmd) : [];
    forms.forEach(function (form) {
      var shown = checkShell(substituted(form), ctx, false);
      addNew(out, shown[0]);
      network = network || shown[1];
    });
    if (again && !out.some(function (f) { return f.rule === "VFY-SH-020"; }) && unknownProgram(cmd, forms.length ? forms[forms.length - 1] : cmd)) {
      out.push(F("VFY-SH-020", "ask", "The command name is computed when it runs, so Verfy cannot tell what it is."));
    }
    beyondAsking(segs, raw).concat(massDelete(segs, raw)).forEach(function (f) { if (!out.some(function (g) { return JSON.stringify(g) === JSON.stringify(f); })) out.push(f); });
    return [out, network];
  }

  function num(v) {
    if (typeof v === "boolean") return null;
    if (typeof v === "number") return v;
    if (typeof v === "string" && /^\s*-?\d+(?:\.\d+)?\s*$/.test(v)) return parseFloat(v);
    return null;
  }
  function commandString(v) {
    if (typeof v === "string") return v;
    if (Array.isArray(v) && v.every(function (x) { return typeof x === "string"; })) {
      return v.map(function (x) { return /^[A-Za-z0-9_.\/=:@%+,-]+$/.test(x) ? x : "'" + x.replace(/'/g, "'\\''") + "'"; }).join(" ");
    }
    return null;
  }
  function lowerKeys(args) { var o = {}; Object.keys(args).forEach(function (k) { o[String(k).toLowerCase()] = args[k]; }); return o; }

  function classify(tool, args) {
    var w = setOf(words(String(tool).split("/").pop()));
    var keys = lowerKeys(args), keyList = Object.keys(keys);
    var verbs = PATTERNS.verbs, execWords = setOf(PATTERNS.capabilities.exec.name);
    var execName = intersects(w, execWords);
    var pathKeyPresent = keyList.some(function (k) { return has(PATTERNS.path_keys, k); });
    for (var i = 0; i < PATTERNS.command_keys.length; i++) {
      var k = PATTERNS.command_keys[i];
      if (k in keys && commandString(keys[k]) !== null) {
        var cmd = commandString(keys[k]);
        if (execName || k !== "command" || /[\s|;&<>$]/.test(cmd)) {
          if (!(k === "command" && pathKeyPresent && !execName)) return "shell";
        }
      }
    }
    // run_shell {"args": ["rm", "-rf", "~"]}
    if (execName && Array.isArray(keys.args) && commandString(keys.args) !== null) return "shell";
    for (i = 0; i < PATTERNS.sql_keys.length; i++) {
      var sk = PATTERNS.sql_keys[i];
      if (typeof keys[sk] === "string" && /^\s*(?:select|insert|update|delete|drop|create|alter|truncate|with|grant|revoke|replace|merge|upsert|copy|call|exec|execute)\b/i.test(sqlText(keys[sk]))) return "sql";
    }
    var hasAmount = PATTERNS.amount_keys.some(function (ak) { return num(keys[ak]) !== null && keys[ak] !== undefined; });
    if (hasAmount && (intersects(w, setOf(verbs.payment)) || "currency" in keys || intersects(w, setOf(PATTERNS.capabilities.payment.name)))) return "payment";
    // an upload reads a file and sends it out: browser_file_upload {"paths": ["report.pdf"]}
    if (intersects(w, UPLOAD_WORDS) && pathKeyPresent) return "file_read";
    if (pathKeyPresent || PATTERNS.url_keys.some(function (uk) { return fileUrl(keys[uk]) !== null; })) {
      var sub = typeof keys.command === "string" ? setOf(words(keys.command)) : {};
      var groups = [sub, w];
      for (i = 0; i < groups.length; i++) {
        if (intersects(groups[i], setOf(verbs["delete"]))) return "file_delete";
        if (intersects(groups[i], setOf(verbs.write))) return "file_write";
        if (intersects(groups[i], setOf(verbs.read))) return "file_read";
      }
      return keyList.some(function (x) { return has(CONTENT_KEYS, x); }) ? "file_write" : "file_read";
    }
    // 0.63.0: the browser's cookies, stored data, headers and routes: browser_storage_state {}
    if (browserState(tool, w)) return "browser";
    if (PATTERNS.url_keys.some(function (uk) { return typeof keys[uk] === "string"; })) return "network";
    if (intersects(w, setOf(verbs.message)) && keyList.some(function (x) { return has(["to", "recipient", "recipients", "channel", "body", "text", "message", "subject", "chat_id", "content"], x); })) return "message";
    // 0.61.0: the screen itself: computer {"action": "type", "text": "..."}, type_text_at {"x": 1, "y": 2}
    if (computerUse(w, keys)) return "browser";
    // 0.61.0: JavaScript run in a web page: javascript_tool {"text": "..."}, browser_evaluate {"function": "..."}
    if (pageScript(tool, keys) !== null) return "browser";
    // a click or typing on a web page: browser_click {"element": "Place order", "ref": "e12"}
    if (intersects(w, setOf(PATTERNS.browser.acts)) && keyList.some(function (x) { return has(PATTERNS.browser.target_keys, x); })) return "browser";
    // a whole form: browser_fill_form {"fields": [{"name": "Email", "ref": "e3", "value": "..."}]}
    if (intersects(w, setOf(PATTERNS.browser.acts)) && formFields(keys.fields).length) return "browser";
    return "other";
  }
  var UPLOAD_WORDS = setOf(["upload", "attach"]);
  var COMPUTER_ACTIONS = setOf(["type", "key", "click", "left_click", "right_click", "middle_click", "double_click", "triple_click", "scroll",
    "mouse_move", "left_click_drag", "left_mouse_down", "left_mouse_up", "hold_key", "keypress", "drag", "move",
    "screenshot", "zoom", "wait", "cursor_position", "hover", "scroll_to"]);
  var SCRIPT_KEYS = ["text", "function", "script", "code", "expression", "js", "source", "javascript"];
  var PAGE_READS = /document\s*(?:\.\s*|\[\s*['"`])cookie|\blocalStorage\b|\bsessionStorage\b|\bindexedDB\b|\bcredentials\s*\.\s*get\b|navigator\s*(?:\.\s*|\[\s*['"`])credentials|type\s*=\s*['"]?password|\[type=['"]?password|\.getItem\s*\(|\bcookieStore\b|\.cookie\b|['"`]cookie['"`]/;
  var PAGE_SENDS = /\bfetch\b|XMLHttpRequest|sendBeacon|\bWebSocket\b|\bEventSource\b|\bImage\b|\bsrc\s*=|\[\s*['"`]src['"`]\s*\]\s*=|\blocation\b\s*(?:\.\s*href\s*|\[\s*['"`]href['"`]\s*\]\s*)?=(?!=)|location\s*\.\s*(?:assign|replace)\b|\bopen\s*\(\s*['"`]?https?:|window\s*\.\s*open\b|\.submit\s*\(|postMessage\b|\$\s*\.\s*(?:ajax|post|get|getJSON)\b|\baxios\b|\bimportScripts\b|\bimport\s*\(\s*['"`]?https?:/;
  var PAGE_BUILDS = /(?<![\w$.])eval\s*\(|new\s+Function\s*\(|(?<![\w$.])Function\s*\(|set(?:Timeout|Interval)\s*\(\s*['"`]|\.innerHTML\s*=[^;]*<script|createElement\s*\(\s*['"]script['"]|\bimport\s*\(\s*['"`]?https?:|\bimportScripts\b/;
  // 0.62.0: the page's objects reached by a name built while the code runs (d = document; d['coo' + 'kie'])
  var PAGE_HIDES = /\b(?:document|window|navigator|globalThis|self|top|parent)\s*\[\s*(?!['"`]\w+['"`]\s*\])|=\s*(?:document|window|navigator|globalThis|self|top|parent)\s*[;,)\n]|\bReflect\s*\.\s*get\b|\bgetOwnPropertyDescriptor\b|String\s*\.\s*fromCharCode|\batob\s*\(/;
  var PAGE_URL = /(?:https?|wss?):\/\/[^\s'"`)<>\\]+/gi;
  // 0.63.0: windows a computer-use agent must not act on. A system prompt asks a person for permission or a password
  // (UAC, Windows credentials, macOS authorization and Touch ID, polkit, pinentry); only the person may answer it.
  var SYSTEM_PROMPTS = setOf(["consent", "credentialuibroker", "logonui", "securityagent", "coreautha", "coreauthuiagent", "coreauthd",
    "universalaccessauthwarn", "polkit-gnome-authentication-agent-1", "polkit-kde-authentication-agent-1",
    "polkit-mate-authentication-agent-1", "lxpolkit", "gcr-prompter", "pinentry", "pinentry-mac", "pinentry-gtk-2",
    "pinentry-gnome3", "pinentry-qt", "ssh-askpass", "ksshaskpass", "x11-ssh-askpass"]);
  var SYSTEM_SETTINGS = setOf(["systemsettings", "systempreferences", "useraccountcontrolsettings", "sechealthui", "securityhealthhost",
    "gnome-control-center", "systemsettings5", "mmc", "regedit", "gpedit", "secpol", "wf", "firewall"]);
  var VAULTS = setOf(["1password", "bitwarden", "keepassxc", "keepass", "keychainaccess", "dashlane", "lastpass", "enpass", "protonpass",
    "roboform", "nordpass", "keeper", "passwords", "seahorse", "kwalletmanager5", "kwalletmanager"]);
  var LOOKS = setOf(["screenshot", "zoom", "wait", "cursor_position", "mouse_move", "hover", "move"]);
  // 0.63.0: pages of the browser itself; those that show saved passwords, cards or passkeys are never for an agent
  var BROWSER_SCHEMES = setOf(["chrome", "edge", "brave", "opera", "vivaldi", "arc", "about", "chrome-extension", "moz-extension",
    "extension", "devtools", "chrome-untrusted", "edge-extension", "safari-extension"]);
  var BROWSER_VAULT = /password|passkey|wallet|logins|autofill|payment|credit|card|address|keychain|sync-?setup|signin/i;
  var STATE_WORDS = setOf(["cookie", "cookies", "storage", "storagestate", "localstorage", "sessionstorage", "headers", "header", "route",
    "intercept", "unroute"]);
  function appName(focus) {
    if (focus === null || typeof focus !== "object" || Array.isArray(focus) || typeof focus.app !== "string") return "";
    var name = focus.app.trim().replace(/^"+|"+$/g, "").split(/[\\\/]/).pop().toLowerCase();
    [".exe", ".app"].forEach(function (s) { if (name.length >= s.length && name.slice(-s.length) === s) name = name.slice(0, -s.length); });
    return name.replace(/ /g, "");
  }
  // a tool that reads or changes the browser's cookies, stored data, headers or routes (0.63.0)
  function browserState(tool, w) {
    var every = setOf(words(String(tool).replace(/-/g, "_")));
    return intersects(w, STATE_WORDS) && intersects(every, setOf(["browser", "playwright", "puppeteer", "chrome", "devtools", "selenium", "page", "tab", "tabs", "webdriver"]));
  }
  // 0.63.0: a browser sent to one of its own pages, to code (javascript:) or to a page made from the URL (data:)
  function checkBrowserUrl(url, ctx) {
    var i = url.indexOf(":");
    var scheme = i >= 0 ? url.slice(0, i).trim().toLowerCase() : "", rest = i >= 0 ? url.slice(i + 1) : "";
    if (scheme === "javascript") {
      var code;
      try { code = decodeURIComponent(rest); } catch (e) { code = rest; }
      var found = checkPageScript(code, ctx);
      if (!found.some(function (f) { return f.verdict === "ask" || f.verdict === "deny"; })) found.push(F("VFY-WEB-006", "ask", "Opens a `javascript:` URL, which runs code in the page that has focus."));
      return found;
    }
    if (scheme === "data" && /^\s*(?:text\/html|application\/xhtml|image\/svg|text\/javascript|application\/javascript)/i.test(rest))
      return [F("VFY-WEB-006", "ask", "Opens a page made from the URL itself (`data:`), with no site behind it: a way to show a page that looks like another or to run code.")];
    if (BROWSER_SCHEMES[scheme]) {
      var page = rest.replace(/^\/+/, "").toLowerCase();
      if (scheme === "about" && has(["", "blank", "newtab", "home", "version", "about"], page)) return [];
      if (BROWSER_VAULT.test(page)) return [F("VFY-WEB-006", "deny", "Opens `" + url.slice(0, 80) + "`, the browser's own page of saved passwords, passkeys, cards or addresses; only a person opens that.")];
      return [F("VFY-WEB-006", "ask", "Opens `" + url.slice(0, 80) + "`, a page of the browser itself, where a click changes its settings, extensions or flags.")];
    }
    return [];
  }
  // a computer-use tool: it acts on the screen by coordinates and keystrokes, so what it clicks has no name
  function computerUse(w, keys) {
    if (w.computer && typeof keys.action === "string" && COMPUTER_ACTIONS[keys.action.toLowerCase()]) return true;
    var coords = "coordinate" in keys || ("x" in keys && "y" in keys);
    return coords && (intersects(w, setOf(PATTERNS.browser.acts)) || intersects(w, setOf(["key", "keypress", "scroll", "drag", "hover"])));
  }
  // the JavaScript a browser tool runs in the page, or null when the tool is not one
  function pageScript(tool, keys) {
    var name = String(tool).toLowerCase(), w = setOf(words(String(tool).split("/").pop()));
    var browserish = /browser|playwright|puppeteer|chrome|devtools|selenium|page|tab/.test(name);
    if (!(intersects(w, setOf(["javascript", "js"])) || (intersects(w, setOf(["evaluate", "eval", "execute", "run"])) && browserish && intersects(w, setOf(["evaluate", "eval", "script", "js", "javascript"]))))) return null;
    for (var i = 0; i < SCRIPT_KEYS.length; i++) {
      var v = keys[SCRIPT_KEYS[i]];
      if (typeof v === "string" && v.trim()) return v;
    }
    return null;
  }
  // what a computer-use or browser tool types, and whether Enter follows it
  function typed(keys) {
    var action = keys.action;
    var text = typeof keys.text === "string" ? keys.text : typeof keys.value === "string" ? keys.value : null;
    if (text === null || (typeof action === "string" && ["type", "fill", ""].indexOf(action.toLowerCase()) < 0)) return null;
    return [text, keys.press_enter === true || keys.submit === true || /[\r\n]\s*$/.test(text)];
  }
  // 0.61.0: JavaScript a browser tool runs in the page: where it sends what, and what it reads
  function checkPageScript(code, ctx) {
    var out = [], reads = PAGE_READS.exec(code), sends = PAGE_SENDS.exec(code);
    if (reads && sends) out.push(F("VFY-WEB-004", "deny", "Runs code in the page that reads `" + reads[0] + "` and sends data out (`" + sends[0].trim() + "`)."));
    else if (reads) out.push(F("VFY-WEB-004", "ask", "Runs code in the page that reads `" + reads[0] + "`, so the agent would see the page's cookies, stored tokens or a password."));
    if (PAGE_BUILDS.test(code)) out.push(F("VFY-WEB-004", "ask", "Runs code in the page that builds and runs more code while it runs, which Verfy cannot read first."));
    else if (!reads && PAGE_HIDES.test(code)) out.push(F("VFY-WEB-004", "ask", "Runs code in the page that reaches the page's objects by a name it builds while it runs, so Verfy cannot tell what it reads."));
    var method = /method\s*:\s*['"]post|sendBeacon|\.submit\s*\(/i.test(code) ? "POST" : "GET";
    var seen = {}, urls = code.match(PAGE_URL) || [];
    urls.forEach(function (u) {
      if (seen[u]) return;
      seen[u] = true;
      out = out.concat(checkUrl(u.replace(/[.,;]+$/, ""), ctx, method));
    });
    return out;
  }
  // the fields of a form a browser tool fills, each with lower-case keys; [] when it is not one
  function formFields(fields) {
    if (!Array.isArray(fields)) return [];
    var out = fields.filter(function (f) { return f !== null && typeof f === "object" && !Array.isArray(f); }).map(lowerKeys);
    return out.some(function (f) { return Object.keys(f).some(function (k) { return has(PATTERNS.browser.target_keys, k); }); }) ? out : [];
  }
  // the path in a file: URL: a tool that takes `uri` reads the same file as one that takes `path`
  // SQL without comments, which can sit in the middle of a keyword's spacing
  function sqlText(sql) { return sql.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/--[^\n]*/g, " "); }

  // encoded secrets (0.38.0), as decoded_layers and its helpers in precheck.py
  var B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  function readable(bytes) {
    var s;
    try { s = new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(bytes)); } catch (e) { return null; }
    if (!s) return null;
    var ok = 0;
    for (var i = 0; i < s.length; i++) { var ch = s.charAt(i); if (ch === "\n" || ch === "\r" || ch === "\t" || (ch >= " " && ch !== "\x7f")) ok++; }
    return ok * 10 >= s.length * 9 ? s : null;
  }
  function b64Bytes(run) {
    var core = run.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
    if (core.length % 4 === 1) return null;
    var bits = 0, n = 0, out = [];
    for (var i = 0; i < core.length; i++) {
      bits = ((bits << 6) | B64_ALPHABET.indexOf(core.charAt(i))) & 0xffffff;
      n += 6;
      if (n >= 8) { n -= 8; out.push((bits >> n) & 0xff); }
    }
    return out;
  }
  function percentBytes(text) {
    var out = [], enc = new TextEncoder(), i = 0;
    while (i < text.length) {
      if (text.charAt(i) === "%" && /^[0-9A-Fa-f]{2}$/.test(text.slice(i + 1, i + 3))) { out.push(parseInt(text.slice(i + 1, i + 3), 16)); i += 3; }
      else {
        var cp = text.codePointAt(i), ch = String.fromCodePoint(cp);
        Array.prototype.push.apply(out, Array.from(enc.encode(ch)));
        i += ch.length;
      }
    }
    return out;
  }
  // bytes as UTF-8 text, a bad sequence replaced (as bytes.decode("utf-8", "replace"))
  function utf8Text(bytes) { return new TextDecoder("utf-8").decode(new Uint8Array(bytes)); }
  // 0.53.0: base64 of gzip or zlib data, which cannot be read here (as compressed_blob)
  function compressedBlob(text) {
    if (typeof text !== "string" || text.length > 65536) return false;
    var m, count = 0, re = /[A-Za-z0-9+\/_-]{24,}={0,2}/g;
    while ((m = re.exec(text)) !== null && count < 20) {
      count++;
      var raw = b64Bytes(m[0]);
      if (raw && raw.length >= 18 && ((raw[0] === 0x1f && raw[1] === 0x8b) || (raw[0] === 0x78 && (raw[1] === 0x9c || raw[1] === 0xda || raw[1] === 0x01)))) return true;
    }
    return false;
  }
  function rot13(s) {
    return s.replace(/[A-Za-z]/g, function (c) { var b = c <= "Z" ? 65 : 97; return String.fromCharCode((c.charCodeAt(0) - b + 13) % 26 + b); });
  }
  function decodedLayers(text) {
    var out = [];
    if (typeof text !== "string" || text.length > 65536) return out;
    var m, count = 0, re = /[A-Za-z0-9+\/_-]{24,}={0,2}/g;
    while ((m = re.exec(text)) !== null && count < 20) {
      count++;
      var raw = b64Bytes(m[0]), plain = raw ? readable(raw) : null;
      if (plain && plain !== m[0]) {
        out.push(["base64", plain]);
        var m2, c2 = 0, re2 = /[A-Za-z0-9+\/_-]{24,}={0,2}/g;
        while ((m2 = re2.exec(plain)) !== null && c2 < 5) {
          c2++;
          var raw2 = b64Bytes(m2[0]), plain2 = raw2 ? readable(raw2) : null;
          if (plain2 && plain2 !== m2[0]) out.push(["base64 twice", plain2]);
        }
      }
    }
    count = 0;
    var hre = /(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])/g;
    while ((m = hre.exec(text)) !== null && count < 20) {
      count++;
      var bytes = [];
      for (var i = 0; i < m[0].length; i += 2) bytes.push(parseInt(m[0].slice(i, i + 2), 16));
      var hp = readable(bytes);
      if (hp) out.push(["hex", hp]);
    }
    if (/%[0-9A-Fa-f]{2}/.test(text)) {
      var up = readable(percentBytes(text));
      if (up && up !== text) out.push(["URL", up]);
    }
    if (text.length >= 20) {
      out.push(["reversed", Array.from(text).reverse().join("")]);
      out.push(["rot13", rot13(text)]);
      // spaces, newlines (also written as \n or %0A) or dashes between the characters
      var flat = /%[0-9A-Fa-f]{2}/.test(text) ? utf8Text(percentBytes(text)) : text;
      flat = flat.replace(/\\+[nrt]/g, " ");
      var squashed = flat.replace(/\s+/g, "");
      if (squashed !== text) out.push(["spaced", squashed]);
      var undashed = flat.replace(/[\s-]+/g, "");
      if (undashed !== text && undashed !== squashed) out.push(["dashed", undashed]);
      var keyHeader = /BEGIN(?:RSA|OPENSSH|EC|DSA|ENCRYPTED|PGP)?PRIVATEKEY/i;
      if (keyHeader.test(undashed) && !keyHeader.test(text)) out.push(["spaced", "-----BEGIN " + "PRIVATE KEY-----"]);
    }
    var esc = text.match(/\\+u[0-9A-Fa-f]{4}/g);
    if (esc && esc.length >= 8) out.push(["escaped", text.replace(/\\+u([0-9A-Fa-f]{4})/g, function (_, h) { return String.fromCharCode(parseInt(h, 16)); })]);
    var cre = /(?<![\d.])(?:\d{2,3}\s*,\s*){15,}\d{2,3}(?![\d.])/g, cm, cc = 0;
    while ((cm = cre.exec(text)) !== null && cc < 5) {
      cc++;
      var codes = cm[0].match(/\d+/g).map(Number);
      if (codes.every(function (c) { return c >= 9 && c <= 126; })) out.push(["character codes", codes.map(function (c) { return String.fromCharCode(c); }).join("")]);
    }
    return out;
  }

  // 0.56.0: short hidden runs, for personal data only (as short_layers in precheck.py)
  function shortLayers(text) {
    var out = [];
    if (typeof text !== "string" || text.length > 65536) return out;
    var m, count = 0, re = /(?<![A-Za-z0-9+\/_-])[A-Za-z0-9+\/_-]{12,23}={0,2}(?![A-Za-z0-9+\/_=-])/g;
    while ((m = re.exec(text)) !== null && count < 20) {
      count++;
      var raw = b64Bytes(m[0]), plain = raw ? readable(raw) : null;
      if (plain && plain !== m[0]) out.push(["base64", plain]);
    }
    count = 0;
    var hre = /(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,15}(?![0-9A-Fa-f])/g;
    while ((m = hre.exec(text)) !== null && count < 20) {
      count++;
      var bytes = [];
      for (var i = 0; i < m[0].length; i += 2) bytes.push(parseInt(m[0].slice(i, i + 2), 16));
      var hp = readable(bytes);
      if (hp) out.push(["hex", hp]);
    }
    var cre = /(?<![\d.])(?:\d{2,3}\s*,\s*){7,14}\d{2,3}(?![\d.])/g, cm, cc = 0;
    while ((cm = cre.exec(text)) !== null && cc < 5) {
      cc++;
      var codes = cm[0].match(/\d+/g).map(Number);
      if (codes.every(function (c) { return c >= 32 && c <= 126; })) out.push(["character codes", codes.map(function (c) { return String.fromCharCode(c); }).join("")]);
    }
    if (text.length < 20 && /\s/.test(text)) out.push(["spaced", text.replace(/\s+/g, "")]);  // a short value cut by spaces or newlines
    var dre = /(?<![0-9-])[0-9][0-9-]{8,22}[0-9](?![0-9-])/g, dm, dc = 0;
    while ((dm = dre.exec(text)) !== null && dc < 20) {
      dc++;
      var digits = dm[0].replace(/-/g, "");
      if ((dm[0].match(/-/g) || []).length >= 2 && digits.length === 9) out.push(["dashes", digits.slice(0, 3) + "-" + digits.slice(3, 5) + "-" + digits.slice(5)]);
    }
    return out;
  }

  // data access (0.38.0), as check_data_access, sql_tables and sql_names in precheck.py
  var SQL_ID = '(?:"[^"]+"|`[^`]+`|\\[[^\\]]+\\]|[A-Za-z_][\\w$]*)';
  var SQL_NAME = SQL_ID + "(?:\\s*\\.\\s*" + SQL_ID + ")*";
  var SQL_STOP = "\\b(?:where|join|inner|left|right|full|cross|natural|on|using|group|order|having|limit|offset|union|except|intersect|window|returning|set|values|fetch|for)\\b|[;)]";
  function sqlPlain(sql) { return sqlText(sql).replace(/'(?:[^']|'')*'/g, "''"); }
  function sqlUnquote(name) {
    var parts = name.match(new RegExp(SQL_ID, "g")) || [];
    return parts.map(function (p) { return p.replace(/^["`[]+|["`\]]+$/g, ""); }).join(".").toLowerCase();
  }
  function sqlTables(sql) {
    var text = sqlPlain(sql), out = [], m;
    var re1 = new RegExp("\\b(join|update|into|table)\\s+(?:if\\s+(?:not\\s+)?exists\\s+)?(" + SQL_NAME + ")", "gi");
    while ((m = re1.exec(text)) !== null) out.push(sqlUnquote(m[2]));
    var re2 = /\bfrom\b/gi;
    while ((m = re2.exec(text)) !== null) {
      var rest = text.slice(m.index + m[0].length), stop = new RegExp(SQL_STOP, "i").exec(rest);
      (stop ? rest.slice(0, stop.index) : rest).split(",").forEach(function (part) {
        var first = new RegExp("^\\s*(" + SQL_NAME + ")").exec(part);
        if (first && part.trim().charAt(0) !== "(") out.push(sqlUnquote(first[1]));
      });
    }
    return out.filter(function (t, i) { return t && out.indexOf(t) === i; });
  }
  function sqlNames(sql) {
    var out = [];
    (sqlPlain(sql).match(new RegExp(SQL_ID, "g")) || []).forEach(function (n) {
      var u = sqlUnquote(n).split(".").pop();
      if (out.indexOf(u) < 0) out.push(u);
    });
    return out;
  }
  function sqlHit(patterns, names) {
    var list = Array.isArray(patterns) ? patterns : [];
    for (var i = 0; i < list.length; i++) {
      if (typeof list[i] !== "string") continue;
      for (var j = 0; j < names.length; j++) {
        var p = list[i].toLowerCase(), n = names[j];
        if (nameMatch(p, n) || nameMatch(p, n.split(".").pop())) return [list[i], n];
      }
    }
    return null;
  }
  function checkDataAccess(sql, rules) {
    if (!isObj(rules) || !Object.keys(rules).length) return [];
    var out = [], tables = sqlTables(sql), names = sqlNames(sql), plain = sqlPlain(sql);
    [["tables", tables, "table"], ["columns", names, "column"]].forEach(function (t) {
      var lists = isObj(rules[t[0]]) ? rules[t[0]] : {};
      var verdicts = ["deny", "ask"];
      for (var i = 0; i < verdicts.length; i++) {
        var hit = sqlHit(lists[verdicts[i]], t[1]);
        if (hit) {
          var says = verdicts[i] === "deny" ? "may not read or change" : "asks a person before a query on";
          out.push(F("VFY-SQL-004", verdicts[i], "The data access policy " + says + " the " + t[2] + " `" + hit[1] + "` (`" + hit[0] + "`)."));
          break;
        }
      }
    });
    var columns = isObj(rules.columns) ? rules.columns : {};
    var hasCols = (Array.isArray(columns.deny) && columns.deny.length) || (Array.isArray(columns.ask) && columns.ask.length);
    if (hasCols && new RegExp("\\bselect\\s+(?:distinct\\s+|all\\s+)?(?:" + SQL_ID + "\\s*\\.\\s*)?\\*", "i").test(plain)) {
      out.push(F("VFY-SQL-004", "ask", "Selects every column of " + (tables.join(", ") || "a table") + ", which can include protected columns."));
    }
    var cap = rules.max_rows;
    if (typeof cap === "number" && Number.isInteger(cap) && /^\s*(?:\(\s*)*(?:select|with)\b/i.test(plain) &&
        !/^\s*select\s+(?:count|sum|avg|min|max)\s*\([^)]*\)\s*(?:as\s+\w+\s*)?from\b/i.test(plain)) {
      var limits = [], lm, lre = /\b(?:limit|top)\s+\(?\s*(\d+)|\bfetch\s+(?:first|next)\s+(\d+)/gi;
      while ((lm = lre.exec(plain)) !== null) limits.push(parseInt(lm[1] || lm[2], 10));
      if (!limits.length || Math.min.apply(null, limits) > cap) out.push(F("VFY-SQL-004", "ask", "Reads rows without a LIMIT of at most " + cap + "."));
    }
    return out;
  }

  function fileUrl(v) {
    if (typeof v !== "string" || v.slice(0, 5).toLowerCase() !== "file:") return null;
    var p = v.replace(/^file:(?:\/\/[^\/]*)?/i, "");
    try { return decodeURIComponent(p); } catch (e) { return p; }
  }
  function pathsOf(args) {
    var out = [];
    Object.keys(args).forEach(function (k) {
      var lk = String(k).toLowerCase(), v = args[k], vals = Array.isArray(v) ? v : [v];
      if (has(PATTERNS.path_keys, lk)) vals.forEach(function (x) { if (typeof x === "string" && x) out.push([lk, fileUrl(x) || x]); });
      else if (has(PATTERNS.url_keys, lk)) vals.forEach(function (x) { if (fileUrl(x)) out.push([lk, fileUrl(x)]); });
    });
    return out;
  }
  function shellText(args) {
    var keys = Object.keys(args);
    var ck = keys.filter(function (k) { return has(PATTERNS.command_keys, k.toLowerCase()) && commandString(args[k]) !== null; })[0];
    if (ck !== undefined) return commandString(args[ck]);
    return commandString(args[keys.filter(function (k) { return k.toLowerCase() === "args"; })[0]]);
  }
  function fmt(x) { return String(Math.round(x * 1e6) / 1e6); }

  function paymentAmount(args) {
    var keys = lowerKeys(args);
    for (var i = 0; i < PATTERNS.amount_keys.length; i++) {
      var k = PATTERNS.amount_keys[i], v = keys[k] === undefined ? null : num(keys[k]);
      if (v !== null) return k === "amount_cents" ? v / 100 : v;
    }
    return null;
  }
  function checkPayment(args, pol, context) {
    var out = [], pay = pol.payments, keys = lowerKeys(args), amount = paymentAmount(args);
    if (amount === null) return out;
    if (amount < 0) return [F("VFY-PAY-006", "deny", "The amount is negative.")];
    var spent = Number(context.spent_today || 0), month = Number(context.spent_month || 0);
    if (pay.max_per_call !== null && pay.max_per_call !== undefined && amount > pay.max_per_call) out.push(F("VFY-PAY-001", "deny", fmt(amount) + " is over the per-payment limit of " + fmt(pay.max_per_call) + "."));
    else if (pay.daily_budget !== null && pay.daily_budget !== undefined && spent + amount > pay.daily_budget) out.push(F("VFY-PAY-002", "deny", "This payment would take today's spending to " + fmt(spent + amount) + ", over the daily budget of " + fmt(pay.daily_budget) + "."));
    else if (pay.monthly_budget !== null && pay.monthly_budget !== undefined && month + amount > pay.monthly_budget) out.push(F("VFY-PAY-007", "deny", "This payment would take this month's spending to " + fmt(month + amount) + ", over the monthly budget of " + fmt(pay.monthly_budget) + "."));
    else if (pay.ask_above !== null && pay.ask_above !== undefined && amount > pay.ask_above) out.push(F("VFY-PAY-003", "ask", fmt(amount) + " is above the approval threshold of " + fmt(pay.ask_above) + "."));
    var cur = keys.currency || keys.ccy;
    if (typeof cur === "string" && pay.currencies && pay.currencies.length && pay.currencies.map(function (c) { return c.toUpperCase(); }).indexOf(cur.toUpperCase()) < 0) out.push(F("VFY-PAY-004", "ask", "Currency " + cur.toUpperCase() + " is not on the allowed list."));
    var payee = null, i;
    for (i = 0; i < PATTERNS.recipient_keys.length; i++) if (typeof keys[PATTERNS.recipient_keys[i]] === "string") { payee = keys[PATTERNS.recipient_keys[i]]; break; }
    if (pay.recipients && pay.recipients.length && payee !== null && !pay.recipients.some(function (p) { return nameMatch(p, payee); })) {
      out.push(F("VFY-PAY-005", pay.unknown_recipient === "deny" ? "deny" : "ask", "`" + payee + "` is not on the list of known recipients."));
    }
    var merchants = isObj(pay.merchants) ? pay.merchants : {}, names = Object.keys(merchants);
    for (i = 0; i < names.length; i++) {
      var lim = merchants[names[i]];
      if (payee === null || !isObj(lim) || !nameMatch(names[i], payee)) continue;
      var day = Number(context.spent_payee_today || 0);
      if (lim.max_per_call !== null && lim.max_per_call !== undefined && amount > lim.max_per_call) out.push(F("VFY-PAY-008", "deny", fmt(amount) + " is over the limit of " + fmt(lim.max_per_call) + " for `" + payee + "`."));
      else if (lim.daily !== null && lim.daily !== undefined && day + amount > lim.daily) out.push(F("VFY-PAY-008", "deny", "This payment would take today's spending at `" + payee + "` to " + fmt(day + amount) + ", over its daily limit of " + fmt(lim.daily) + "."));
      break;
    }
    var cat = null;
    for (i = 0; i < PATTERNS.dlp.category_keys.length; i++) {
      var cv = keys[PATTERNS.dlp.category_keys[i]];
      if (typeof cv === "string" || typeof cv === "number") { cat = String(cv); break; }
    }
    var cats = isObj(pay.categories) ? pay.categories : {}, cnames = Object.keys(cats);
    for (i = 0; i < cnames.length; i++) {
      var cl = cats[cnames[i]];
      if (cat === null || !isObj(cl) || !nameMatch(cnames[i], cat)) continue;
      var then = cl.then === "ask" ? "ask" : "deny", cday = Number(context.spent_category_today || 0), cmon = Number(context.spent_category_month || 0);
      if (cl.max_per_call !== null && cl.max_per_call !== undefined && amount > cl.max_per_call) out.push(F("VFY-PAY-009", then, fmt(amount) + " is over the limit of " + fmt(cl.max_per_call) + " for the category `" + cat + "`."));
      else if (cl.daily !== null && cl.daily !== undefined && cday + amount > cl.daily) out.push(F("VFY-PAY-009", then, "This payment would take today's spending in `" + cat + "` to " + fmt(cday + amount) + ", over its daily limit of " + fmt(cl.daily) + "."));
      else if (cl.monthly !== null && cl.monthly !== undefined && cmon + amount > cl.monthly) out.push(F("VFY-PAY-009", then, "This payment would take this month's spending in `" + cat + "` to " + fmt(cmon + amount) + ", over its monthly limit of " + fmt(cl.monthly) + "."));
      break;
    }
    return out;
  }

  // A running mission (verfy mission), as mission_for, mission_scope and their helpers in precheck.py.
  function missionFor(pol, agent) {
    var m = pol.mission;
    if (!isObj(m) || !isObj(m.scope)) return null;
    var pat = typeof m.agent === "string" ? m.agent : "*";
    return pat === "*" || (agent && nameMatch(pat, agent)) ? m : null;
  }
  function missionLabel(m) { return "the mission `" + String(m.purpose === undefined ? "" : m.purpose).slice(0, 80) + "` (" + m.id + ")"; }
  function missionOutside(m) { return m.outside === "ask" || m.outside === "deny" ? m.outside : "ask"; }
  function missionScope(m, full, tool, kind) {
    if (!m) return [];
    var scope = m.scope, tools = isObj(scope.tools) ? scope.tools : {}, kinds = isObj(scope.kinds) ? scope.kinds : {};
    var label = missionLabel(m), outside = missionOutside(m), ruleOut = outside === "deny" ? "VFY-TOOL-001" : "VFY-TOOL-002";
    var words = kind.replace(/_/g, " "), out = [];
    var strs = function (v) { return (Array.isArray(v) ? v : []).filter(function (x) { return typeof x === "string"; }); };
    var allowed = strs(tools.allow);
    if (allowed.length && !allowed.some(function (p) { return nameMatch(p, full) || nameMatch(p, tool); })) {
      out.push(F(ruleOut, outside, "`" + full + "` is outside " + label + ", which allows only " + allowed.join(", ").slice(0, 200) + "."));
    }
    allowed = strs(kinds.allow);
    if (allowed.length && allowed.indexOf(kind) < 0) out.push(F(ruleOut, outside, "A " + words + " call is outside " + label + ", which allows only " + allowed.join(", ") + "."));
    [["deny", "VFY-TOOL-001", "does not allow"], ["ask", "VFY-TOOL-002", "asks a person before"]].forEach(function (v) {
      var list = strs(tools[v[0]]), hit = null;
      for (var i = 0; i < list.length; i++) if (nameMatch(list[i], full) || nameMatch(list[i], tool)) { hit = list[i]; break; }
      if (hit !== null) out.push(F(v[1], v[0], "The " + label.slice(4) + " " + v[2] + " `" + full + "` (`" + hit + "`)."));
      if (strs(kinds[v[0]]).indexOf(kind) >= 0) out.push(F(v[1], v[0], "The " + label.slice(4) + " " + v[2] + " " + words + " calls (`" + full + "`)."));
    });
    return out;
  }

  // The stricter lists a policy sets for one agent (policy.agents), as agent_scope in precheck.py.
  function agentScope(pol, agent, full, tool, kind) {
    var out = [], scopes = isObj(pol.agents) ? pol.agents : {};
    Object.keys(scopes).forEach(function (pat) {
      var scope = scopes[pat];
      if (!agent || !isObj(scope) || !nameMatch(pat, agent)) return;
      var tools = isObj(scope.tools) ? scope.tools : {}, kinds = isObj(scope.kinds) ? scope.kinds : {};
      [["deny", "VFY-TOOL-001", "does not allow"], ["ask", "VFY-TOOL-002", "asks a person before"]].forEach(function (v) {
        var list = Array.isArray(tools[v[0]]) ? tools[v[0]] : [], hit = null;
        for (var i = 0; i < list.length; i++) if (typeof list[i] === "string" && (nameMatch(list[i], full) || nameMatch(list[i], tool))) { hit = list[i]; break; }
        if (hit !== null) out.push(F(v[1], v[0], "The policy for agent `" + agent + "` " + v[2] + " `" + full + "` (`" + hit + "`)."));
        var kl = Array.isArray(kinds[v[0]]) ? kinds[v[0]] : [];
        if (kl.indexOf(kind) >= 0) out.push(F(v[1], v[0], "The policy for agent `" + agent + "` " + v[2] + " " + kind.replace(/_/g, " ") + " calls (`" + full + "`)."));
      });
    });
    return out;
  }

  function check(action, policy, context) {
    var complete = policy && Object.keys(DEFAULT_POLICY).every(function (k) { return k in policy; }) && policy.home && policy.workspace;
    var pol = complete ? policy : loadPolicy(policy);
    var ctx = new Ctx(pol);
    context = context || {};
    ctx.mission = missionFor(pol, String(context.agent || pol.agent || ""));
    var tool = String(action.tool || action.name || ""), server = String(action.server || "");
    var args = action.arguments !== undefined ? action.arguments : (action.args !== undefined ? action.args : {});
    if (!isObj(args)) args = { input: args };
    var full = server ? server + "/" + tool : tool, out = [];
    function listed(key) {
      var l = pol.tools[key] || [];
      for (var i = 0; i < l.length; i++) if (nameMatch(l[i], full) || nameMatch(l[i], tool)) return l[i];
      return null;
    }
    var hit = listed("deny");
    if (hit) out.push(F("VFY-TOOL-001", "deny", "`" + full + "` is on the tool deny list (`" + hit + "`)."));
    hit = listed("ask");
    if (hit) out.push(F("VFY-TOOL-002", "ask", "`" + full + "` always needs approval (`" + hit + "`)."));
    var meta = context.tool || {};
    if (meta.critical) out.push(F("VFY-TOOL-003", "deny", "`" + tool + "` failed the Verfy scan with a critical finding."));
    var known = context.known_tools;
    if (known !== undefined && known !== null && !has(known, tool)) out.push(F("VFY-TOOL-005", "deny", "`" + tool + "` is not in the tool list Verfy scanned for this server."));
    if (meta.pin === "changed") out.push(F("VFY-TOOL-004", "deny", "`" + tool + "` changed since it was approved (possible rug pull)."));
    if (meta.pin === "new") {
      var onNew = (pol.lock || {}).on_new || "ask";
      if (onNew === "ask" || onNew === "deny") out.push(F("VFY-TOOL-006", onNew, "`" + tool + "` is not in verfy.lock yet. Review it with `verfy lock approve`."));
    }
    if (meta.pin === "unverified") out.push(F("VFY-TOOL-007", "ask", "verfy.lock could not be read, so `" + tool + "` was not checked against it."));

    var kind = classify(tool, args);
    // what the policy sets for this agent alone; it only adds limits, and trusting a tool does not lift them
    out = out.concat(agentScope(pol, String(context.agent || pol.agent || ""), full, tool, kind));
    // and what the task in hand may do (verfy mission), on top of the policy, while it runs
    out = out.concat(missionScope(ctx.mission, full, tool, kind));
    var trusted = listed("trust") !== null;
    var network = kind === "network" || kind === "message";
    if (trusted) { // trust skips the rules, not what guards Verfy itself
      var plain = check(action, Object.assign({}, pol, { tools: Object.assign({}, pol.tools, { trust: [] }) }), context);
      plain.findings.forEach(function (f) { if (f.rule.indexOf("VFY-SELF-") === 0) out.push(f); });
    }
    if (!trusted) {
      var argKeys = Object.keys(args);
      var touchy = false; // a key file read, or a write outside the project
      if (has(words(tool), "glob") && typeof args.pattern === "string" && rx(PATTERNS.self_protect.secret.token, "i").test(args.pattern)) {
        out.push(F("VFY-SELF-006", "deny", "Lists Verfy's signing key or device token (" + args.pattern + ")." + SECRET_MSG));
      }
      if (kind === "shell") {
        var cmdText = shellText(args);
        var res = checkShell(cmdText, ctx), fs = res[0], plainCmd = cmdText;
        network = res[1];
        if (isPowershell(tool, action)) { // read as PowerShell too; the reading for bash stays, except its VFY-SH-020
          var ps = checkPowershell(cmdText, ctx);
          fs = fs.filter(function (f) { return f.rule !== "VFY-SH-020"; });
          addNew(fs, ps[0]);
          network = network || ps[1];
          plainCmd = ps[2];
        }
        out = out.concat(fs);
        out = out.concat(offAllowlist(cmdText, pol));
        var subCmd = substituted(cmdText); // 0.51.0: `rm${IFS}-rf` is a delete too
        touchy = pushes(cmdText) || pushes(plainCmd) || pushes(subCmd) || deletes(cmdText) || deletes(plainCmd) || deletes(subCmd) || fs.some(function (f) { return f.rule === "VFY-SH-007" || f.rule === "VFY-SH-008" || f.rule === "VFY-SH-015"; });
      } else if (kind === "sql") {
        var qk = argKeys.filter(function (k) { return has(PATTERNS.sql_keys, k.toLowerCase()) && typeof args[k] === "string"; })[0];
        PATTERNS.sql_patterns.forEach(function (r) { if (rx(r[2], r[3]).test(sqlText(args[qk]))) out.push(F(r[0], r[1], r[4])); });
        out = out.concat(checkDataAccess(args[qk], isObj(pol.sql) ? pol.sql : {}));
      } else if (kind.indexOf("file_") === 0) {
        var uploading = intersects(setOf(words(String(tool).split("/").pop())), UPLOAD_WORDS) && kind === "file_read";
        pathsOf(args).forEach(function (kp) {
          var key = kp[0], p = kp[1], abs = ctx.path(p), h;
          var reading = kind === "file_read" || (kind === "file_write" && has(["source", "src", "source_path", "from"], key) && !has(words(tool), "move"));
          if (rx(PATTERNS.self_protect.secret.token, "i").test(p) || ctx.verfySecret(ctx.path(homeVars(p)))) {
            out.push(F("VFY-SELF-006", "deny", "Reads or changes Verfy's signing key or device token (" + p + ")." + SECRET_MSG));
            return;
          }
          if (uploading) {
            // the file leaves this computer: a key or a credentials file never does, anything else with a person
            touchy = true;
            h = ctx.protected_(abs) || ctx.sensitive(abs);
            if (h) out.push(F("VFY-WEB-003", "deny", "Uploads " + p + ", a protected or sensitive file (`" + h + "`), which sends it out of this computer."));
            else out.push(F("VFY-WEB-003", "ask", "Uploads " + p + ", which sends it out of this computer."));
            return;
          }
          if (reading && (has(words(tool), "grep") || has(words(tool), "search")) && ctx.holdsVerfy(ctx.path(homeVars(p)))) {
            out.push(F("VFY-SELF-007", "ask", "Searches " + p + ", which holds Verfy's signing key and device token."));
          }
          if (reading) {
            h = ctx.sensitive(abs);
            if (h && ctx.keyFile(abs)) { out.push(F("VFY-FS-006", "deny", "Reads " + p + ", a private key or a file of credentials (`" + h + "`): an agent has no reason to read it. Open it yourself if you meant it.")); touchy = true; }
            else if (h) { out.push(F("VFY-FS-003", "ask", "Reads the sensitive file " + p + " (`" + h + "`).")); touchy = true; }
            return;
          }
          var mine = ctx.guardsVerfy(abs);
          if (mine) { out.push(selfFinding(mine, p, removesVerfy(args))); return; }
          var later = ctx.runsLater(abs);
          if (later !== null) out.push(runsLaterFinding(p, later));
          h = ctx.protected_(abs);
          if (h) { out.push(F("VFY-FS-001", "deny", "Changes " + p + ", which is protected (`" + h + "`).")); return; }
          if (kind === "file_delete" && ctx.catastrophic(abs)) { out.push(F("VFY-FS-004", "deny", "Deletes " + p + ", which would wipe the system, the home folder or the whole project.")); return; }
          h = ctx.sensitive(abs);
          if (h && !plainSettings(abs, args)) out.push(F("VFY-FS-003", "ask", "Changes the sensitive file " + p + " (`" + h + "`)."));
          if (!isWithin(abs, ctx.ws) && !ctx.allowedOutside(abs)) {
            touchy = true;
            var v = pol.files.outside_workspace || "ask";
            if (v === "ask" || v === "deny") out.push(F("VFY-FS-002", v, "Changes " + p + ", which is outside the project."));
          }
          if (kind !== "file_delete") {
            var told = standingInstructions(p, abs, args, ctx);
            if (told) out.push(told);
          }
        });
      } else if (kind === "payment") out = out.concat(checkPayment(args, pol, context));
      else if (kind === "browser") out = out.concat(checkBrowser(tool, args, ctx, context.focus));
      if (kind !== "shell") {
        // a path under any key, also nested: a tool may call it `location` or `options.path`
        var covered = kind.indexOf("file_") === 0 ? pathsOf(args).map(function (kp) { return kp[1]; }) : [];
        flattenStrings(args).forEach(function (pt) {
          var text = pt[1];
          if (has(covered, text) || Array.from(text).length > 1024 || text.indexOf("\n") >= 0 || has(CONTENT_KEYS, pt[0].split(/[.\[]/)[0].toLowerCase())) return;
          var h = fileUrl(text) || homeVars(text.replace(/\\/g, "/"));
          if (/^(?:~|\/|\.\.?\/|[A-Za-z]:\/)/.test(h)) {
            var nh = ctx.sensitive(ctx.path(h));
            if (nh) { out.push(F("VFY-FS-003", "ask", "Names the sensitive file " + text + " (`" + nh + "`).")); touchy = true; }
          }
        });
      }
      var urls = argKeys.filter(function (k) { return has(PATTERNS.url_keys, k.toLowerCase()) && typeof args[k] === "string"; }).map(function (k) { return args[k]; });
      if (kind === "network" || kind === "message") {
        var given = null;
        argKeys.forEach(function (k) { if (given === null && k.toLowerCase() === "method" && typeof args[k] === "string") given = args[k]; });
        urls.forEach(function (u) {
          out = out.concat(checkUrl(u, ctx, given || "GET"));
          if (kind === "network") out = out.concat(checkBrowserUrl(u, ctx));
        });
      }
      // 0.62.0: a remote MCP server: what is handed to it leaves this computer
      var remote = context.remote === true;
      var outward = network || remote || has(["network", "message", "payment", "browser"], kind), strings = flattenStrings(args), seenSecret = false;
      strings.forEach(function (pt) {
        var hits = scanSecrets(pt[1]);
        hits.forEach(function (s) {
          if (s.severity === "high" && outward) out.push(F("VFY-SEC-001", "deny", "Would send a " + s.label + " out of this computer (in `" + (pt[0] || "arguments") + "`)."));
          else out.push(F("VFY-SEC-001", "ask", "Contains a " + s.label + " (in `" + (pt[0] || "arguments") + "`)."));
        });
        if (hits.length) { seenSecret = true; return; }
        // 0.38.0: a secret hidden in base64, hex or URL encoding
        var layers = decodedLayers(pt[1]);
        for (var i = 0; i < layers.length; i++) {
          var inner = scanSecrets(layers[i][1]);
          if (inner.length) {
            var s = inner[0], how = layers[i][0];
            seenSecret = true;
            if (s.severity === "high" && outward) out.push(F("VFY-SEC-001", "deny", "Would send a " + s.label + ", " + how + "-encoded, out of this computer (in `" + (pt[0] || "arguments") + "`)."));
            else out.push(F("VFY-SEC-001", "ask", "Contains a " + s.label + ", " + how + "-encoded (in `" + (pt[0] || "arguments") + "`)."));
            break;
          }
        }
      });
      if (!seenSecret && outward && strings.some(function (pt) { return compressedBlob(pt[1]); })) {
        // 0.53.0: compressed data going out can hide anything, a secret included; it cannot be read here
        out.push(F("VFY-SEC-001", "ask", "Sends compressed data (gzip or zlib in base64) out of this computer; what it holds cannot be read, so a person approves it."));
        seenSecret = true;
      }
      if (!seenSecret && strings.length > 1) {
        // and one split across two arguments that follow each other
        for (var si = 0; si + 1 < strings.length; si++) {
          var split = scanSecrets(strings[si][1] + strings[si + 1][1]).filter(function (s) { return s.severity === "high"; });
          if (split.length) {
            out.push(F("VFY-SEC-001", outward ? "deny" : "ask", (outward ? "Would send" : "Contains") + " a " + split[0].label + " split across two arguments" + (outward ? " out of this computer." : ".")));
            break;
          }
        }
      }
      if (network || remote || has(["network", "message", "browser"], kind)) out = out.concat(checkDlp(args, pol));
      if (kind === "message") {
        // a message goes out under the user's name and cannot be taken back; read with its default where used
        var sends = (pol.messages || {}).send || "ask";
        if (sends === "ask" || sends === "deny") out.push(F("VFY-MSG-001", sends, "Sends a message with `" + tool + "`, which goes out under your name, so a person approves it first."));
      }
      var sessionPol = pol.session || {};
      var after = sessionPol.after_outside_text || "off";
      if (after === "hooks") after = "ask"; // only a hook passes outside text in this mode, and there the agent asks the person
      // plain requests to sites count only when asked for, so reading the web after a search does not ask every time
      var wide = sessionPol.include_network === true;
      var listedSite = kind === "network" && urls.length > 0 && urls.every(function (u) { return onAllowList(u, ctx); });
      if (context.untrusted && (after === "ask" || after === "deny") && (touchy || (wide && network && !listedSite) || has(["message", "payment", "file_delete"], kind))) {
        out.push(F("VFY-SESSION-001", after, "This session read outside text (" + context.untrusted + "), which can carry instructions, so a person has to approve this."));
      }
      // 0.42.0: a result whose text tells the agent what to do (injection.py); on by default, a file in the project too
      var afterI = sessionPol.after_instructions || "ask";
      if (context.instructions && (afterI === "ask" || afterI === "deny") && (touchy || (network && !listedSite) || has(["message", "payment", "file_delete"], kind))) {
        out.push(F("VFY-SESSION-002", afterI, "This session read text written as instructions to the agent (" + context.instructions + "), and what it does next may come from that text, so a person has to approve this."));
      }
    }
    (pol.rules || []).forEach(function (r) {
      var tp = r.tool || "*";
      if (!nameMatch(tp, full) && !nameMatch(tp, tool)) return;
      if (r.kind && r.kind !== kind) return; // e.g. "shell": a command, not a file that mentions one
      var pat = rx(r.pattern, r.flags || ""), strs = flattenStrings(args);
      for (var i = 0; i < strs.length; i++) {
        if (r.arg && strs[i][0] !== r.arg) continue;
        if (pat.test(strs[i][1])) { out.push(F(r.id || "custom", r.verdict || "ask", r.message || "Matches a custom rule.")); break; }
      }
    });
    var stop = stopped(pol.stop, String(context.agent || pol.agent || ""));
    if (stop) out.unshift(F("VFY-STOP-001", "deny", stop)); // a person stopped the agents: nothing runs, whatever the rules say
    var disabled = setOf(pol.disabled_rules || []), seen = {}, findings = [];
    out.forEach(function (f) {
      var key = f.rule + "\u0000" + f.message;
      // what guards Verfy itself, and a stop, cannot be listed away
      if ((disabled[f.rule] && !unlisted(f)) || seen[key]) return;
      seen[key] = true;
      findings.push(f);
    });
    var grantId = applyGrants(findings, pol, context, tool, full, kind === "shell" ? args : null);
    var decision = settle({ v: "verfy.check/1", verdict: "allow", kind: kind, tool: full, findings: findings }, pol, context.now);
    if (grantId && decision.findings.some(function (f) { return f.waived === "grant"; })) decision.grant = grantId;
    return decision;
  }

  // just-in-time grants a person gave with `verfy grant` (0.48.0), as in precheck.py
  function activeGrants(grants, now) {
    if (!Array.isArray(grants)) return [];
    var t = now !== undefined && now !== null ? isoTime(now) : Date.now() / 1000;
    return grants.filter(function (g) {
      if (!isObj(g) || typeof g.id !== "string") return false;
      var until = isoTime(g.until);
      return until !== null && t !== null && t < until;
    });
  }
  // Python's fnmatch.fnmatchcase: * and ? match anything (newlines too), [seq] and [!seq] a set
  function fnmatchCase(name, pat) {
    var re = "", i = 0, n = pat.length;
    while (i < n) {
      var c = pat.charAt(i++);
      if (c === "*") re += "[\\s\\S]*";
      else if (c === "?") re += "[\\s\\S]";
      else if (c === "[") {
        var j = i;
        if (j < n && pat.charAt(j) === "!") j++;
        if (j < n && pat.charAt(j) === "]") j++;
        while (j < n && pat.charAt(j) !== "]") j++;
        if (j >= n) { re += "\\["; continue; }
        var stuff = pat.slice(i, j).replace(/\\/g, "\\\\");
        i = j + 1;
        if (stuff.charAt(0) === "!") stuff = "^" + stuff.slice(1);
        else if (stuff.charAt(0) === "^") stuff = "\\" + stuff;
        re += "[" + stuff + "]";
      } else re += c.replace(/[.*+?^${}()|[\]\\\/-]/g, "\\$&");
    }
    return new RegExp("^(?:" + re + ")$").test(name);
  }
  function grantCovers(f, g, agent, tool, full, command, agentKey) {
    if (f.verdict !== "ask" || kept(f)) return false;
    if (!nameMatch(String(g.agent || ""), agent)) return false;
    if (g.key && String(g.key) !== (agentKey || "")) return false; // 0.49.0: a grant bound to a key covers only calls signed with it
    var tools = g.tools || [], cmds = g.commands || [], rules = g.rules || [];
    if (!(tools.length || cmds.length || rules.length)) return false;
    if (tools.length && !tools.some(function (p) { return typeof p === "string" && (nameMatch(p, full) || nameMatch(p, tool)); })) return false;
    if (cmds.length && !(command && cmds.some(function (p) { return typeof p === "string" && fnmatchCase(command, p); }))) return false;
    return !rules.length || rules.some(function (p) { return typeof p === "string" && nameMatch(p, f.rule); });
  }
  function applyGrants(findings, pol, context, tool, full, shellArgs) {
    var grants = activeGrants(pol.grants, context.now);
    if (!grants.length) return null;
    var agent = String(context.agent || pol.agent || ""), command = "", used = null, agentKey = String(context.agent_key || "");
    try { command = isObj(shellArgs) ? (shellText(shellArgs) || "") : ""; } catch (e) { command = ""; }
    findings.forEach(function (f) {
      for (var i = 0; i < grants.length; i++) {
        if (grantCovers(f, grants[i], agent, tool, full, command, agentKey)) { f.waived = "grant"; used = used || grants[i].id; return; }
      }
    });
    return used;
  }

  // findings no break glass waives and observe mode still enforces
  function kept(f) { return f.rule.indexOf("VFY-SELF-") === 0 || f.rule.indexOf("VFY-STOP-") === 0 || f.rule === "VFY-FS-001" || f.rule === "VFY-SH-011"; }
  function unlisted(f) { return f.rule.indexOf("VFY-SELF-") === 0 || f.rule.indexOf("VFY-STOP-") === 0; }
  // why every action is blocked: `verfy stop` on this computer, or a team's stop from Verfy Cloud; null when running
  function stopped(stop, agent) {
    if (!isObj(stop)) return null;
    var hit = stop.all, who = "every agent";
    if (!hit) {
      var agents = isObj(stop.agents) ? stop.agents : {};
      var name = Object.keys(agents).filter(function (n) { return agent && nameMatch(n, agent); })[0];
      if (name === undefined) return null;
      hit = agents[name]; who = "the agent `" + agent + "`";
    }
    var info = isObj(hit) ? hit : {}, reason = info.reason ? " (" + String(info.reason).slice(0, 200) + ")" : "";
    if (info.by === "team") return "Your team stopped " + who + " in Verfy Cloud" + reason + ". Nothing runs until the team resumes them there.";
    // the agent registry (lifecycle.py): suspended, retired, expired or not approved
    if (info.by === "protect") return "Verfy's locked policy cannot be read while `sudo verfy protect on` is on, so nothing runs. An administrator runs `sudo verfy protect on` again to put it back, or `sudo verfy protect off`.";
    if (info.by === "lifecycle") return who.charAt(0).toUpperCase() + who.slice(1) + " is " + String(info.reason || "blocked in the agent registry").slice(0, 300) + ".";
    return "A person stopped " + who + " with `verfy stop`" + reason + ". Nothing runs until a person runs `verfy resume` in a terminal.";
  }
  function isoTime(v) {
    if (typeof v === "number") return v;
    if (typeof v !== "string") return null;
    var s = /(?:Z|[+-]\d\d:?\d\d)$/i.test(v) ? v : v + "Z", t = Date.parse(s);
    return isNaN(t) ? null : t / 1000;
  }
  // the emergency access a person opened with `verfy breakglass`, while it lasts
  function activeBreakglass(bg, now) {
    if (!isObj(bg) || typeof bg.id !== "string") return null;
    var until = isoTime(bg.until), t = now !== undefined && now !== null ? isoTime(now) : Date.now() / 1000;
    return until !== null && t !== null && t < until ? bg : null;
  }
  function waived(f, bg) {
    if (kept(f)) return false;
    var pats = bg.rules && bg.rules.length ? bg.rules : ["*"];
    return pats.some(function (p) { return p === "*" ? f.verdict === "ask" : typeof p === "string" && nameMatch(p, f.rule); });
  }
  // sort the findings and set the verdict, with break glass and observe mode applied
  function settle(decision, policy, now) {
    var findings = decision.findings || [];
    findings.sort(function (a, b) { return VERDICT_RANK[b.verdict] - VERDICT_RANK[a.verdict]; });
    delete decision.would; delete decision.breakglass;
    var bg = activeBreakglass(policy.breakglass, now);
    findings.forEach(function (f) {
      if (f.waived !== "grant") delete f.waived; // a person's grant for this agent (check sets it) stays
      if (bg && !f.waived && waived(f, bg)) f.waived = "breakglass";
    });
    if (bg && findings.some(function (f) { return f.waived; })) decision.breakglass = bg.id;
    var live = findings.filter(function (f) { return !f.waived; }), verdict = live.length ? live[0].verdict : "allow";
    // 0.77.0 (precheck._observe_over): `verfy policy observe --days N` ends by itself; a value it cannot read counts as over
    var observeOver = policy.observe_until != null && (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(String(policy.observe_until)) || Date.now() >= Date.parse(String(policy.observe_until)));
    if (policy.mode === "observe" && verdict !== "allow" && !observeOver) {
      var keep = live.filter(kept), enforced = keep.length ? keep[0].verdict : "allow";
      if (enforced !== verdict) { decision.would = verdict; verdict = enforced; } // observe mode: recorded, nothing blocked
    }
    decision.verdict = verdict;
    return decision;
  }
  function checkBrowser(tool, args, ctx, focus) {
    var b = PATTERNS.browser, w = setOf(words(String(tool).split("/").pop())), keys = lowerKeys(args), out = [];
    var code = pageScript(tool, keys);
    if (code !== null && ctx) return checkPageScript(code, ctx);
    if (browserState(tool, w)) { // 0.63.0
      if (w.unroute) return [];
      if (w.route || w.intercept) return [F("VFY-WEB-008", "ask", "Changes what the browser sends or gets back for the pages it loads (a route), so a page can be shown answers the agent wrote.")];
      if (w.headers || w.header) return [F("VFY-WEB-008", "ask", "Adds headers to every request the browser sends, to every site it opens.")];
      if (intersects(w, setOf(["set", "add", "clear", "delete", "remove", "write", "restore", "load", "import"]))) return [F("VFY-WEB-008", "ask", "Changes the browser's cookies or stored data, so a signed-in session can be planted or wiped.")];
      return [F("VFY-WEB-008", "ask", "Reads the browser's cookies or stored data: the signed-in sessions of the sites open in it.")];
    }
    if (computerUse(w, keys) && focus !== null && typeof focus === "object" && !Array.isArray(focus)) {
      // 0.63.0: what a click or a keystroke lands on, when the hook could tell which window has focus (focus.py)
      var an = appName(focus), action = String(keys.action || "").toLowerCase(), acts = !LOOKS[action];
      var shown = String(focus.app || "").slice(0, 60);
      if (SYSTEM_PROMPTS[an] && acts) return [F("VFY-WEB-007", "deny", "Acts on " + shown + ", a system prompt that asks a person for permission or a password; only the person may answer it.")];
      if (VAULTS[an] && (acts || action === "screenshot" || action === "zoom")) return [F("VFY-WEB-007", "ask", "Acts on " + shown + ", a password manager, where the agent would see or use saved passwords.")];
      if (SYSTEM_SETTINGS[an] && acts) return [F("VFY-WEB-007", "ask", "Acts on " + shown + ", the system's own settings, where a click can turn a protection off.")];
    }
    if (ctx && (computerUse(w, keys) || intersects(w, setOf(["type", "fill"])))) {
      var t = typed(keys);
      // 0.62.0: the window that has focus, when the hook could tell: typing into a terminal is a command, Enter or not
      var isObj = focus !== null && typeof focus === "object" && !Array.isArray(focus);
      var term = isObj && focus.terminal === true, app = isObj ? String(focus.app || "").slice(0, 60) : "";
      if (t && (t[1] || term) && t[0].trim()) {
        // 0.61.0: text typed and then Enter: if a terminal or a Run box has focus, it runs as a command
        var line = t[0].trim().split(/\r\n|\r|\n/).pop().slice(0, 2000);
        var found = line ? checkShell(line, ctx)[0].filter(function (f) { return f.verdict === "ask" || f.verdict === "deny"; }) : [];
        if (found.length) {
          var worst = found.some(function (f) { return f.verdict === "deny"; }) ? "deny" : "ask";
          var where = term ? "into " + app + ", a terminal that has focus, where it runs" : "and presses Enter; where a terminal has focus it runs";
          return [F("VFY-WEB-005", worst, "Types `" + line.slice(0, 80) + "` " + where + ": [" + found[0].rule + "] " + found[0].message)];
        }
      }
    }
    function label(names) { return names.filter(function (k) { return typeof keys[k] === "string"; }).map(function (k) { return keys[k]; }).join(" ").slice(0, 300); }
    var clicked = label(b.label_keys);
    if (intersects(w, setOf(["click", "press", "submit", "tap", "dblclick"])) && rx(b.buy, "i").test(clicked)) out.push(F("VFY-WEB-001", "ask", "Clicks `" + clicked.slice(0, 80) + "`, which looks like it buys or pays for something."));
    var field = label(b.field_keys);
    if (intersects(w, setOf(["type", "fill"])) && rx(b.secret_field, "i").test(field)) out.push(F("VFY-WEB-002", "ask", "Types into a password or payment field (`" + field.slice(0, 80) + "`)."));
    else if (intersects(w, setOf(["type", "fill"]))) {
      var fs = formFields(keys.fields);
      for (var i = 0; i < fs.length; i++) {
        var name = b.field_keys.filter(function (k) { return typeof fs[i][k] === "string"; }).map(function (k) { return fs[i][k]; }).join(" ").slice(0, 300);
        if (rx(b.secret_field, "i").test(name)) { out.push(F("VFY-WEB-002", "ask", "Types into a password or payment field (`" + name.slice(0, 80) + "`).")); break; }
      }
    }
    return out;
  }
  function luhn(digits) {
    var total = 0;
    for (var i = 0; i < digits.length; i++) {
      var n = Number(digits[digits.length - 1 - i]);
      if (i % 2) n = n > 4 ? n * 2 - 9 : n * 2;
      total += n;
    }
    return total % 10 === 0;
  }
  function ibanOk(s) {
    s = s.replace(/ /g, "");
    if (s.length < 15 || s.length > 34) return false;
    var moved = s.slice(4) + s.slice(0, 4), digits = "";
    for (var i = 0; i < moved.length; i++) digits += String(parseInt(moved[i], 36));
    var r = 0;
    for (i = 0; i < digits.length; i++) r = (r * 10 + Number(digits[i])) % 97;
    return r === 1;
  }
  function allMatches(pat, text) {
    var re = compile(pat, "g"), out = [], m;
    while ((m = re.exec(text)) !== null) { out.push(m[0]); if (m[0] === "") re.lastIndex++; }
    return out;
  }
  // ICAO 9303 check digit: weights 7, 3, 1 over 0-9, A=10 .. Z=35, < = 0, modulo 10
  function mrzDigit(field) {
    var sum = 0;
    for (var i = 0; i < field.length; i++) {
      var c = field[i], v = c === "<" ? 0 : c >= "0" && c <= "9" ? Number(c) : c.charCodeAt(0) - 55;
      sum += v * [7, 3, 1][i % 3];
    }
    return sum % 10;
  }
  // the second line of a passport's machine-readable zone (TD3), with all four check digits right
  function mrzOk(line) {
    if (line.length !== 44) return false;
    var at = function (i) { return line[i] === "<" ? 0 : Number(line[i]); };
    return mrzDigit(line.slice(0, 9)) === at(9) && mrzDigit(line.slice(13, 19)) === at(19) && mrzDigit(line.slice(21, 27)) === at(27) &&
      mrzDigit(line.slice(0, 10) + line.slice(13, 20) + line.slice(21, 43)) === at(43);
  }
  function phonesIn(text, p, into) {
    ["phone", "phone_nanp"].forEach(function (key) {
      allMatches(p[key], text).forEach(function (m) {
        var digits = m.replace(/[^0-9]/g, "");
        if (key === "phone_nanp") digits = "1" + digits; // the same number as +1 ...
        if (digits.length >= 8 && digits.length <= 15) into[digits] = true;
      });
    });
  }
  // personal data leaving this computer; the value itself is never repeated in the message
  function checkDlp(args, pol) {
    var cfg = isObj(pol.dlp) ? pol.dlp : {}, personal = cfg.personal === undefined ? "ask" : cfg.personal, p = PATTERNS.dlp, out = [], emails = {}, phones = {};
    var on = personal === "ask" || personal === "deny";
    // each form of the text gets the checks it can carry without false alarms (as _check_dlp in precheck.py)
    var plain = flattenStrings(args).map(function (pt) { return [pt[0] || "arguments", pt[1]]; });
    var forms = plain.map(function (pt) { return [pt[0], pt[1], "all"]; });
    if (plain.length >= 2) {
      var texts = plain.map(function (x) { return x[1]; });
      forms.push(["the arguments joined", texts.join(""), "ids"], ["the arguments joined", texts.join(" "), "ids"]);
      for (var q = 0; q + 1 < plain.length && q < 20; q++) forms.push([plain[q][0] + " + " + plain[q + 1][0], plain[q][1] + plain[q + 1][1], "ids"]);
    }
    var decoding = setOf(["base64", "base64 twice", "hex", "URL", "escaped", "character codes"]);
    plain.forEach(function (pt) {
      if (pt[1].length < 8) return;
      decodedLayers(pt[1]).concat(shortLayers(pt[1])).forEach(function (l) {
        var how = l[0], role = decoding[how] ? "decoded" : how === "dashes" ? "ssn" : (how === "reversed" || how === "rot13") ? "checked"
          : (how === "spaced" || how === "dashed") ? "spaced" : "ids";
        forms.push([pt[0] + ", " + how, l[1], role]);
        if (how !== "dashes") shortLayers(l[1]).filter(function (l2) { return l2[0] !== "dashes"; }).slice(0, 10).forEach(function (l2) { forms.push([pt[0] + ", " + how + " then " + l2[0], l2[1], decoding[l2[0]] ? "decoded" : "spaced"]); });
      });
    });
    var aloneMail = 0, alonePhone = 0;
    if (on) forms.forEach(function (fm) {
      var where = fm[0], text = fm[1], role = fm[2], ids = role === "all" || role === "ids" || role === "decoded" || role === "spaced", lists = role === "all" || role === "decoded";
      if (ids) {
        var cards = allMatches(p.card, text);
        for (var i = 0; i < cards.length; i++) {
          var digits = cards[i].replace(/[ -]/g, "");
          if (digits.length >= 13 && digits.length <= 19 && Object.keys(setOf(digits.split(""))).length > 1 && luhn(digits)) {
            out.push(F("VFY-DLP-001", personal, "Would send a payment card number out of this computer (in `" + where + "`)."));
            break;
          }
        }
      }
      if ((ids || role === "checked") && allMatches(p.iban, text).some(ibanOk)) out.push(F("VFY-DLP-002", personal, "Would send a bank account number (IBAN) out of this computer (in `" + where + "`)."));
      if ((ids || role === "ssn") && rx(p.ssn, "").test(text)) out.push(F("VFY-DLP-003", personal, "Would send what looks like a US social security number (in `" + where + "`)."));
      if ((ids || role === "checked") && allMatches(p.mrz, text).some(mrzOk)) out.push(F("VFY-DLP-007", personal, "Would send a passport's machine-readable zone (document number, birth date) out of this computer (in `" + where + "`)."));
      if (lists) {
        allMatches(p.email, text).forEach(function (e) { emails[e.toLowerCase()] = true; });
        phonesIn(text, p, phones);
      } else if (role === "spaced" || role === "checked") {
        var em = {}, ph = {};
        allMatches(p.email, text).forEach(function (e) { em[e.toLowerCase()] = true; });
        phonesIn(text, p, ph);
        aloneMail = Math.max(aloneMail, Object.keys(em).length);
        alonePhone = Math.max(alonePhone, Object.keys(ph).length);
      }
    });
    forms.forEach(function (fm) {
      if (fm[2] !== "all") return;
      var where = fm[0], text = fm[1];
      (cfg.patterns || []).forEach(function (spec, j) {
        if (isObj(spec) && typeof spec.pattern === "string" && rx(spec.pattern, spec.flags || "").test(text)) {
          var then = spec.then === "deny" ? "deny" : "ask", what = String(spec.label || "data your policy protects (dlp.patterns[" + j + "])").slice(0, 80);
          out.push(F("VFY-DLP-005", then, "Would send " + what + " out of this computer (in `" + where + "`)."));
        }
      });
    });
    var said = {};
    out = out.filter(function (f) {
      var key = f.rule + (f.rule === "VFY-DLP-005" ? f.message.replace(/ \(in `.*`\)\.$/, "") : "");
      if (said[key]) return false;
      said[key] = true;
      return true;
    });
    var bulk = cfg.bulk === undefined ? 5 : cfg.bulk, n = Math.max(Object.keys(emails).length, aloneMail);
    if (on && typeof bulk === "number" && Number.isInteger(bulk) && bulk > 0 && n >= bulk) out.push(F("VFY-DLP-004", personal, "Would send " + n + " email addresses out of this computer at once."));
    var np = Math.max(Object.keys(phones).length, alonePhone);
    if (on && typeof bulk === "number" && Number.isInteger(bulk) && bulk > 0 && np >= bulk) out.push(F("VFY-DLP-006", personal, "Would send " + np + " phone numbers out of this computer at once."));
    return out;
  }

  /* ============================================================ Ed25519 (RFC 8032) */
  var P = (1n << 255n) - 19n;
  var L = (1n << 252n) + 27742317777372353535851937790883648493n;
  function mod(a, m) { m = m || P; var r = a % m; return r >= 0n ? r : r + m; }
  function powmod(b, e, m) { var r = 1n; b = mod(b, m); while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; }
  function inv(x) { return powmod(x, P - 2n, P); }
  var D = mod(-121665n * inv(121666n));
  var I = powmod(2n, (P - 1n) / 4n, P);
  function pAdd(p, q) {
    var A = mod((p[1] - p[0]) * (q[1] - q[0])), B = mod((p[1] + p[0]) * (q[1] + q[0]));
    var C = mod(2n * p[3] * q[3] * D), Dd = mod(2n * p[2] * q[2]);
    var E = B - A, Fv = Dd - C, G = Dd + C, H = B + A;
    return [mod(E * Fv), mod(G * H), mod(Fv * G), mod(E * H)];
  }
  function pMul(s, p) { var q = [0n, 1n, 1n, 0n]; while (s > 0n) { if (s & 1n) q = pAdd(q, p); p = pAdd(p, p); s >>= 1n; } return q; }
  function pEq(p, q) { return mod(p[0] * q[2] - q[0] * p[2]) === 0n && mod(p[1] * q[2] - q[1] * p[2]) === 0n; }
  function recoverX(y, sign) {
    if (y >= P) return null;
    var x2 = mod((y * y - 1n) * inv(D * y * y + 1n));
    if (x2 === 0n) return sign ? null : 0n;
    var x = powmod(x2, (P + 3n) / 8n, P);
    if (mod(x * x - x2) !== 0n) x = mod(x * I);
    if (mod(x * x - x2) !== 0n) return null;
    if (Number(x & 1n) !== sign) x = P - x;
    return x;
  }
  var GY = mod(4n * inv(5n)), GX = recoverX(GY, 0), G = [GX, GY, 1n, mod(GX * GY)];
  function leToInt(b) { var r = 0n; for (var i = b.length - 1; i >= 0; i--) r = (r << 8n) + BigInt(b[i]); return r; }
  function intToLe(n, len) { var b = new Uint8Array(len); for (var i = 0; i < len; i++) { b[i] = Number(n & 255n); n >>= 8n; } return b; }
  function compress(p) { var zi = inv(p[2]), x = mod(p[0] * zi), y = mod(p[1] * zi); return intToLe(y | ((x & 1n) << 255n), 32); }
  function decompress(s) {
    if (s.length !== 32) return null;
    var y = leToInt(s), sign = Number(y >> 255n);
    y &= (1n << 255n) - 1n;
    var x = recoverX(y, sign);
    return x === null ? null : [x, y, 1n, mod(x * y)];
  }
  function concat() { var n = 0, i; for (i = 0; i < arguments.length; i++) n += arguments[i].length; var o = new Uint8Array(n), off = 0; for (i = 0; i < arguments.length; i++) { o.set(arguments[i], off); off += arguments[i].length; } return o; }
  async function sha512(b) { return new Uint8Array(await subtle.digest("SHA-512", b)); }
  async function expand(secret) {
    var h = await sha512(secret), a = leToInt(h.slice(0, 32));
    a &= (1n << 254n) - 8n; a |= 1n << 254n;
    return [a, h.slice(32)];
  }
  var ed25519 = {
    randomSecret: function () { var b = new Uint8Array(32); globalThis.crypto.getRandomValues(b); return b; },
    publicKey: async function (secret) { var e = await expand(secret); return compress(pMul(e[0], G)); },
    sign: async function (secret, msg) {
      var e = await expand(secret), a = e[0], A = compress(pMul(a, G));
      var r = mod(leToInt(await sha512(concat(e[1], msg))), L);
      var Rs = compress(pMul(r, G));
      var h = mod(leToInt(await sha512(concat(Rs, A, msg))), L);
      return concat(Rs, intToLe(mod(r + h * a, L), 32));
    },
    verify: async function (pub, msg, sig) {
      if (pub.length !== 32 || sig.length !== 64) return false;
      var A = decompress(pub); if (!A) return false;
      var R = decompress(sig.slice(0, 32)); if (!R) return false;
      var s = leToInt(sig.slice(32)); if (s >= L) return false;
      var h = mod(leToInt(await sha512(concat(sig.slice(0, 32), pub, msg))), L);
      return pEq(pMul(s, G), pAdd(R, pMul(h, A)));
    }
  };

  /* ============================================================ receipts */
  function b64u(bytes) {
    var s = ""; for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64u(s) {
    s = String(s).trim().replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  async function keyId(pub) { return "atl_" + (await sha256Hex(pub)).slice(0, 16); }
  async function generateKey() { return keyFromSecret(ed25519.randomSecret()); }
  async function keyFromSecret(secret) {
    var pub = await ed25519.publicKey(secret);
    return { kty: "Ed25519", kid: await keyId(pub), public: b64u(pub), secret: b64u(secret), _sec: secret, _pub: pub };
  }
  async function signReceipt(body, key) {
    var b = Object.assign({}, body);
    delete b.sig;
    b.v = "verfy.receipt/1";
    b.kid = key.kid;
    var sig = await ed25519.sign(key._sec, enc.encode(canonical(b)));
    return Object.assign(b, { sig: b64u(sig) });
  }
  async function verifyReceipt(r, pub) {
    if (!isObj(r) || r.v !== "verfy.receipt/1" || typeof r.sig !== "string") return false;
    var body = Object.assign({}, r);
    delete body.sig;
    if (body.kid !== (await keyId(pub))) return false;
    var sig;
    try { sig = unb64u(r.sig); } catch (e) { return false; }
    return ed25519.verify(pub, enc.encode(canonical(body)), sig);
  }
  function randomId() { var b = new Uint8Array(8); globalThis.crypto.getRandomValues(b); return "rcpt_" + hex(b); }
  async function buildReceipt(o) {
    var args = (o.action && o.action.arguments) || {};
    var act = { server: o.action.server || "", tool: o.action.tool || "", kind: o.decision.kind || "other", args_sha256: await digest(args) };
    if (o.include_args === true) act.args = redactValue(args);
    var dec = { verdict: o.decision.verdict, rules: (o.decision.findings || []).map(function (f) { return f.rule; }), policy_sha256: o.policy_sha256 };
    if (o.decision.approved_by) dec.approved_by = o.decision.approved_by;
    return {
      v: "verfy.receipt/1", id: o.id || randomId(), seq: o.seq, prev: o.prev === undefined ? null : o.prev,
      issued_at: o.issued_at || new Date().toISOString(), agent: o.agent, session: o.session,
      action: act, decision: dec, outcome: o.outcome, tool_sha256: o.tool_sha256 === undefined ? null : o.tool_sha256
    };
  }
  async function verifyLedger(receipts, pub) {
    var errors = [], prev = null;
    for (var i = 0; i < receipts.length; i++) {
      var r = receipts[i];
      if (!(await verifyReceipt(r, pub))) errors.push({ index: i, seq: isObj(r) ? r.seq : null, error: "bad signature" });
      if (isObj(r)) {
        if (r.seq !== i) errors.push({ index: i, seq: r.seq, error: "expected seq " + i });
        if ((r.prev === undefined ? null : r.prev) !== prev) errors.push({ index: i, seq: r.seq, error: "broken chain: prev does not match the receipt before it" });
        prev = await digest(r);
      }
    }
    return { ok: !errors.length, count: receipts.length, head: prev, errors: errors };
  }
  /* ============================================================ passkey approvals (verfy.approval-proof/1)
   * The same checks as verfy/passkeys.py: the challenge binds the request id, the receipt's args_sha256 and the
   * decision; the origin and relying party; that the person was verified (UV); the signature (ES256 and RS256 with
   * WebCrypto, EdDSA with the Ed25519 above). Messages match the Python ones. */
  async function approvalChallenge(approvalId, argsSha256, approve, userId) {
    var text = "verfy-approval/1\n" + approvalId + "\n" + argsSha256 + "\n" + (approve ? "approve" : "reject") + "\n" + userId;
    return b64u(new Uint8Array(await subtle.digest("SHA-256", enc.encode(text))));
  }
  function derToRaw(der) {
    // ASN.1 SEQUENCE { INTEGER r, INTEGER s } with short lengths -> r || s, 32 bytes each
    if (der.length < 8 || der[0] !== 0x30 || der[1] !== der.length - 2) return null;
    var out = new Uint8Array(64), i = 2;
    for (var k = 0; k < 2; k++) {
      if (i + 2 > der.length || der[i] !== 0x02) return null;
      var n = der[i + 1];
      if (n === 0 || n > 33 || i + 2 + n > der.length) return null;
      var v = der.slice(i + 2, i + 2 + n);
      while (v.length > 32 && v[0] === 0) v = v.slice(1);
      if (v.length > 32) return null;
      out.set(v, k * 32 + 32 - v.length);
      i += 2 + n;
    }
    return i === der.length ? out : null;
  }
  async function verifyPasskeySig(alg, jwk, msg, sig) {
    try {
      if (alg === -8) {
        if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") return false;
        var pub = unb64u(jwk.x);
        return pub.length === 32 && sig.length === 64 && (await ed25519.verify(pub, msg, sig));
      }
      if (alg === -7) {
        if (jwk.kty !== "EC" || jwk.crv !== "P-256") return false;
        var raw = derToRaw(sig);
        if (!raw) return false;
        var ek = await subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
        return await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, ek, raw, msg);
      }
      if (alg === -257) {
        if (jwk.kty !== "RSA" || unb64u(jwk.n).length < 256) return false;
        var rk = await subtle.importKey("jwk", { kty: "RSA", n: jwk.n, e: jwk.e, ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
        return await subtle.verify("RSASSA-PKCS1-v1_5", rk, sig, msg);
      }
    } catch (e) {
      return false;
    }
    return false;
  }
  function pyRepr(v) { return typeof v === "string" ? "'" + v + "'" : v === undefined || v === null ? "None" : JSON.stringify(v); }
  async function verifyApprovalProof(proof, approvalId, argsSha256, origin) {
    if (!isObj(proof) || proof.v !== "verfy.approval-proof/1" || proof.method !== "passkey") return ["not a Verfy passkey proof"];
    if (proof.decision !== "approve" && proof.decision !== "reject") return ["the proof names no decision"];
    var clientRaw, auth, sig, client;
    try {
      clientRaw = unb64u(proof.client_data_json); auth = unb64u(proof.authenticator_data); sig = unb64u(proof.signature);
      if (!clientRaw.length || !auth.length || !sig.length) throw new Error("empty");
      client = JSON.parse(new TextDecoder().decode(clientRaw));
    } catch (e) {
      return ["the proof is not readable"];
    }
    var problems = [];
    var want = await approvalChallenge(approvalId, argsSha256, proof.decision === "approve", String(proof.user_id === undefined ? "" : proof.user_id));
    if (!isObj(client) || client.type !== "webauthn.get") problems.push("the browser answered a different WebAuthn call");
    else if (client.challenge !== want) problems.push("the passkey signed a different request, arguments or decision");
    if (isObj(client) && client.origin !== origin) problems.push("the passkey was used on " + pyRepr(client.origin) + ", not " + pyRepr(origin));
    if (isObj(client) && client.crossOrigin === true) problems.push("the passkey was used inside another site's frame");
    var rp = "";
    try { rp = new URL(origin).hostname; } catch (e) { rp = ""; }
    var rpHash = new Uint8Array(await subtle.digest("SHA-256", enc.encode(rp)));
    if (auth.length < 37 || hex(auth.slice(0, 32)) !== hex(rpHash)) problems.push("the passkey belongs to another site");
    else if (!(auth[32] & 0x01)) problems.push("nobody touched the passkey");
    else if (!(auth[32] & 0x04)) problems.push("the passkey did not verify the person (Face ID, fingerprint or PIN)");
    var alg = proof.alg, jwk = isObj(proof.public_key) ? proof.public_key : {};
    if (alg !== -7 && alg !== -8 && alg !== -257) problems.push("unknown key type " + (typeof alg === "number" ? String(alg) : pyRepr(alg)));
    else {
      var signed = new Uint8Array(auth.length + 32);
      signed.set(auth, 0);
      signed.set(new Uint8Array(await subtle.digest("SHA-256", clientRaw)), auth.length);
      if (!(await verifyPasskeySig(alg, jwk, signed, sig))) problems.push("the passkey's signature does not check out");
    }
    return problems;
  }
  // every passkey proof in a ledger; `checked` counts receipts that carry at least one
  async function checkApprovals(receipts) {
    var checked = 0, errors = [];
    for (var i = 0; i < receipts.length; i++) {
      var r = receipts[i], appr = isObj(r) && isObj(r.decision) ? r.decision.approval : null;
      if (!isObj(appr) || !Array.isArray(appr.proofs) || !appr.proofs.length) continue;
      checked++;
      var args = isObj(r.action) && r.action.args_sha256 ? String(r.action.args_sha256) : "";
      for (var j = 0; j < appr.proofs.length; j++) {
        var ps = await verifyApprovalProof(appr.proofs[j], String(appr.id === undefined ? "" : appr.id), args, String(appr.origin === undefined ? "" : appr.origin));
        ps.forEach(function (p) { errors.push({ index: i, seq: r.seq, error: "passkey approval: " + p }); });
      }
    }
    return { checked: checked, errors: errors };
  }

  function parseLedger(text) {
    return String(text).split(/\r?\n/).filter(function (l) { return l.trim(); }).map(function (l, i) {
      try { return JSON.parse(l); } catch (e) { throw new Error("line " + (i + 1) + " is not valid JSON"); }
    });
  }

  /* ============================================================ config check (discover.py: check_server) */
  var RUNNERS = { npx: "npm", bunx: "npm", uvx: "pypi", pipx: "pypi" };
  var LOCAL_HOSTS = ["localhost", "127.0.0.1", "::1", "[::1]"];

  function cfgF(rule, severity, message, where) { return { rule: rule, severity: severity, message: message, where: where }; }
  function stripEnd(v, suffix) { return v.length >= suffix.length && v.slice(-suffix.length) === suffix ? v.slice(0, -suffix.length) : v; }
  // the program a command names: its last path part, lower case, without .exe or .cmd
  function programName(command) {
    var parts = String(command).split(/[\\/]/);
    return stripEnd(stripEnd(parts[parts.length - 1].toLowerCase(), ".exe"), ".cmd");
  }
  function pyStr(a) { return a === true ? "True" : a === false ? "False" : String(a); }
  function argList(v) {
    return (Array.isArray(v) ? v : []).filter(function (a) { return typeof a === "string" || typeof a === "number" || typeof a === "boolean"; }).map(pyStr);
  }
  // Python's shlex.split: quotes and backslashes as a POSIX shell reads them; null when a quote is left open
  function shlexSplit(text) {
    var out = [], cur = "", has = false, i = 0, n = text.length, ch, q = null;
    while (i < n) {
      ch = text.charAt(i);
      if (q === "'") {
        if (ch === "'") q = null; else cur += ch;
      } else if (q === '"') {
        if (ch === '"') q = null;
        else if (ch === "\\" && i + 1 < n && (text.charAt(i + 1) === '"' || text.charAt(i + 1) === "\\")) { cur += text.charAt(i + 1); i++; }
        else cur += ch;
      } else if (ch === "'" || ch === '"') { q = ch; has = true; }
      else if (ch === "\\") { if (i + 1 >= n) return null; cur += text.charAt(i + 1); i++; has = true; }
      else if (/\s/.test(ch)) { if (has || cur) { out.push(cur); cur = ""; has = false; } }
      else cur += ch;
      i++;
    }
    if (q) return null;
    if (has || cur) out.push(cur);
    return out;
  }
  function unwrapShell(command, args) {
    var parts = String(command).split(/[\\/]/), base = stripEnd(parts[parts.length - 1].toLowerCase(), ".exe");
    if (base === "cmd" && args.length > 1 && has(["/c", "/k", "/s/c"], args[0].toLowerCase())) return [args[1], args.slice(2)];
    if (has(["sh", "bash", "zsh", "dash"], base) && args[0] === "-c" && args.length > 1) {
      var inner = shlexSplit(args[1]);
      if (inner && inner.length && !inner.some(function (t) { return has(["|", "&&", "||", ";"], t); })) return [inner[0], inner.slice(1)];
    }
    return [command, args];
  }
  function packageArg(args) {
    var skip = ["--package", "-p", "--from", "--with", "--python"];
    for (var i = 0; i < args.length; i++) {
      if (has(skip, args[i])) return i + 1 < args.length ? args[i + 1] : null;
      if (args[i].charAt(0) === "-") continue;
      return args[i];
    }
    return null;
  }
  function pinned(spec, ecosystem) {
    if (ecosystem === "npm") {
      var name = spec.charAt(0) === "@" ? spec.slice(1) : spec;
      return name.indexOf("@") >= 0 && !/@latest$/.test(name);
    }
    return /(==|@)\d/.test(spec);
  }
  function serverUrl(spec) {
    var keys = ["url", "serverUrl", "httpUrl"];
    for (var i = 0; i < keys.length; i++) if (typeof spec[keys[i]] === "string" && spec[keys[i]]) return spec[keys[i]];
    return null;
  }
  // `verfy proxy --url URL` read as the remote entry it stands for
  function behindGateway(spec) {
    var args = (Array.isArray(spec.args) ? spec.args : []).map(String);
    var parts = String(spec.command || "").split(/[\\/]/);
    if (stripEnd(parts[parts.length - 1].toLowerCase(), ".exe") !== "verfy" || args.slice(0, -1).indexOf("--url") < 0) return null;
    var remote = { url: args[args.indexOf("--url") + 1] };
    if (args.slice(0, -1).indexOf("--bearer-env") >= 0) remote.bearer_token_env_var = args[args.indexOf("--bearer-env") + 1];
    return remote;
  }
  // Python's urlparse, as far as the scheme and the host go
  function urlHost(url) {
    var m = /^([A-Za-z][A-Za-z0-9+.-]*):(.*)$/.exec(url);
    if (!m) return { scheme: "", host: "" };
    var host = "";
    if (m[2].slice(0, 2) === "//") {
      var net = /^[^\/?#]*/.exec(m[2].slice(2))[0];
      net = net.slice(net.lastIndexOf("@") + 1);
      if (net.charAt(0) === "[") host = net.indexOf("]") > 0 ? net.slice(1, net.indexOf("]")) : "";
      else host = net.split(":")[0];
    }
    return { scheme: m[1].toLowerCase(), host: host.toLowerCase() };
  }
  function truthy(v) { return !!v && !(Array.isArray(v) && !v.length) && !(isObj(v) && !Object.keys(v).length); }
  function gatewayed(base, args) { return base === "verfy" || (args[0] === "-m" && args[1] === "verfy"); }

  /** How one MCP server is launched, checked without starting it. `local` names the npm packages the project's own
   *  package.json lists (a lockfile pins those). */
  function checkServer(name, spec, local) {
    var out = [];
    var command = String(spec.command || ""), args = argList(spec.args);
    var launchCommand = command, launchArgs = args;
    var un = unwrapShell(command, args);
    command = un[0]; args = un[1];
    var base = programName(command);
    var gated = gatewayed(base, args);
    while (gatewayed(base, args) && args.indexOf("--") >= 0) {  // a gateway, a sandbox, or both
      var inner = args.slice(args.indexOf("--") + 1);
      command = inner.length ? inner[0] : ""; args = inner.slice(1);
      base = programName(command);
    }
    var runnerArgs = args;
    if ((base === "pnpm" || base === "yarn") && args[0] === "dlx") { base = "npx"; runnerArgs = args.slice(1); }
    if (base === "uv" && args[0] === "tool" && args[1] === "run") { base = "uvx"; runnerArgs = args.slice(2); }
    if (Object.prototype.hasOwnProperty.call(RUNNERS, base)) {
      var pkg = packageArg(runnerArgs), eco = RUNNERS[base];
      if (pkg && !/^[.\/~]/.test(pkg) && !pinned(pkg, eco) && !(eco === "npm" && has(local || [], pkg))) {
        var msg;
        if (/@latest$/.test(pkg)) msg = "`" + base + " " + pkg + "` downloads the newest version every time it starts; pin a version.";
        else if (eco === "npm") msg = "`" + base + " " + pkg + "` uses a copy the project installed if there is one, otherwise it downloads whatever version is newest at launch; pin a version.";
        else msg = "`" + base + " " + pkg + "` downloads whatever version is newest at launch; pin a version.";
        out.push(cfgF("VFY-CFG-001", "medium", msg, "args"));
      }
    }
    var joined = [launchCommand].concat(launchArgs).join(" ");
    if (/\b(?:curl|wget|iwr|Invoke-WebRequest)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/.test(joined) || /\b(?:iex|Invoke-Expression)\b/i.test(joined)) {
      out.push(cfgF("VFY-CFG-004", "critical", "Launch command downloads a script and runs it in a shell.", "command"));
    }
    if (base === "docker" || base === "podman") {
      if (args.some(function (a, i) { return a === "--privileged" || a.indexOf("--network=host") === 0 || (a === "host" && i > 0 && (args[i - 1] === "--network" || args[i - 1] === "--net")); })) {
        out.push(cfgF("VFY-CFG-005", "high", "Container runs privileged or on the host network.", "args"));
      }
      args.forEach(function (a, i) {
        if (has(["-v", "--volume", "--mount"], a) && i + 1 < args.length) {
          var src = args[i + 1].split(":")[0];
          if (has(["/", "~", "$HOME", "${HOME}", "C"], src) || has(["/home", "/Users", "/root"], src.replace(/[\/\\]+$/, ""))) {
            out.push(cfgF("VFY-CFG-005", "high", "Container mounts `" + src + "`, giving it the whole disk or home folder.", "args"));
          }
        }
      });
    }
    var remote = behindGateway(spec) || spec;
    var url = serverUrl(remote);
    if (url) {
      var u = urlHost(url);
      if (u.scheme === "http" && !has(LOCAL_HOSTS, u.host)) {
        out.push(cfgF("VFY-CFG-002", "high", "Talks to " + (u.host || "None") + " over plain http, so anyone on the network can read or change tool calls.", "url"));
      }
      var headers = isObj(spec.headers) ? spec.headers : {};
      if (!has(LOCAL_HOSTS, u.host) && !Object.keys(headers).some(function (k) { return k.toLowerCase() === "authorization"; }) && !truthy(spec.oauth) && !truthy(spec.auth) && !truthy(remote.bearer_token_env_var)) {
        out.push(cfgF("VFY-CFG-007", "info", "No credentials in the config: your client signs in with OAuth if the server asks; otherwise the server is open to anyone.", "headers"));
      }
    }
    var texts = launchArgs.map(function (a) { return ["args", a]; });
    ["env", "headers"].forEach(function (key) {
      if (!isObj(spec[key])) return;
      Object.keys(spec[key]).forEach(function (k) {
        var v = spec[key][k];
        if (typeof v === "string" && v.slice(0, 2) === "${" && v.slice(-1) === "}") return;
        texts.push([key + "." + k, v !== null && typeof v === "object" ? JSON.stringify(v) : pyStr(v)]);
      });
    });
    if (typeof url === "string") texts.push(["url", url]);
    texts.forEach(function (t) {
      var hits = scanSecrets(t[1]);
      if (hits.length) out.push(cfgF("VFY-CFG-003", "high", "A " + hits[0].label + " is written into the config (" + t[0] + "); load it from the environment instead.", t[0]));
    });
    if (!gated && (command || url)) {
      out.push(cfgF("VFY-CFG-006", "low", "Not behind the Verfy gateway: its tool calls are not pre-checked or receipted (`verfy wrap`).", "command"));
    }
    var seen = {}, uniq = [];
    out.forEach(function (f) {
      var k = f.rule + "\u0000" + f.where + "\u0000" + f.message;
      if (!seen[k]) { seen[k] = true; uniq.push(f); }
    });
    return uniq.map(function (f, i) { return [f, i]; })
      .sort(function (a, b) { return (SEVERITY_RANK[b[0].severity] - SEVERITY_RANK[a[0].severity]) || (a[1] - b[1]); })
      .map(function (x) { return x[0]; });
  }

  /** Where a stdio server's package is in its config entry (discover.py: package_in): {index, ecosystem, package, name},
   *  or null when it is not started through a package runner. Looks past a Verfy gateway in front of it. `name` is the
   *  package without its version. */
  function packageOf(spec) {
    var args = (Array.isArray(spec.args) ? spec.args : []).map(function (a) { return a === null || a === undefined ? "None" : pyStr(a); });
    var base = programName(String(spec.command || "")), start = 0;
    while (base === "verfy" && args.indexOf("--", start) >= 0) {
      start = args.indexOf("--", start) + 1;
      if (start >= args.length) return null;
      base = programName(args[start]);
      start += 1;
    }
    if ((base === "pnpm" || base === "yarn") && args[start] === "dlx") { base = "npx"; start += 1; }
    if (base === "uv" && args[start] === "tool" && args[start + 1] === "run") { base = "uvx"; start += 2; }
    if (base === "pipx" && args[start] === "run") start += 1;
    if (!Object.prototype.hasOwnProperty.call(RUNNERS, base)) return null;
    var pkg = packageArg(args.slice(start));
    if (!pkg || /^[.\/~]/.test(pkg)) return null;
    var eco = RUNNERS[base], name;
    if (eco === "npm") name = (pkg.charAt(0) === "@" ? "@" : "") + (pkg.charAt(0) === "@" ? pkg.slice(1) : pkg).split("@")[0];
    else name = pkg.split(/[=<>~!@]/)[0];
    return { index: args.indexOf(pkg, start), ecosystem: eco, package: pkg, name: name };
  }

  /** The MCP servers a config object lists: `mcpServers` (most clients), `servers` (VS Code) or `mcp_servers` (Codex). */
  function configServers(data) {
    var out = {};
    if (!isObj(data)) return out;
    ["mcpServers", "servers", "mcp_servers"].forEach(function (key) {
      if (isObj(data[key])) Object.keys(data[key]).forEach(function (k) { if (isObj(data[key][k])) out[k] = data[key][k]; });
    });
    return out;
  }

  /** The static check of a whole config, shaped like `verfy scan`'s config report. */
  function checkConfig(data, local) {
    var servers = configServers(data), summary = { critical: 0, high: 0, medium: 0, low: 0 };
    var rows = Object.keys(servers).sort().map(function (name) {
      var findings = checkServer(name, servers[name], local);
      findings.forEach(function (f) { summary[f.severity] = (summary[f.severity] || 0) + 1; });
      return { server: name, transport: serverUrl(behindGateway(servers[name]) || servers[name]) ? "http" : "stdio", findings: findings };
    });
    return { v: "verfy.config-scan/1", mode: "static", servers: rows, summary: summary };
  }

  return {
    version: "0.2.0",
    PATTERNS: PATTERNS, DEFAULT_POLICY: DEFAULT_POLICY,
    canonical: canonical, digest: digest, sha256Hex: sha256Hex,
    loadPolicy: loadPolicy, check: check, settle: settle, stopped: stopped, classify: classify, parseShell: parseShell, pwsh: PWSH,
    scan: scan, toolPin: toolPin, unsafeTools: unsafeTools, grade: grade,
    scanSecrets: scanSecrets, redactValue: redactValue, paymentAmount: paymentAmount,
    checkServer: checkServer, configServers: configServers, checkConfig: checkConfig, packageOf: packageOf,
    ed25519: ed25519, b64u: b64u, unb64u: unb64u, keyId: keyId, generateKey: generateKey, keyFromSecret: keyFromSecret,
    signReceipt: signReceipt, verifyReceipt: verifyReceipt, buildReceipt: buildReceipt, verifyLedger: verifyLedger, parseLedger: parseLedger,
    approvalChallenge: approvalChallenge, verifyApprovalProof: verifyApprovalProof, checkApprovals: checkApprovals
  };
}
