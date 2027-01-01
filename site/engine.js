/* NetBlock Validator browser demo. Load rules.js first. No DOM, storage, or network I/O. */
(() => {
  "use strict";

  const { messages, version, ...groups } = globalThis.NetBlockRules;
  const sets = Object.fromEntries(
    Object.entries(groups).map(([key, names]) => [key, new Set(names.split(" "))])
  );
  const heading = /^#{2,}(?:[ \t]|$)/;
  const cosmetic = /^#@?(?:#|[?%$]#)/;
  const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

  // Strip only horizontal ASCII whitespace, even if the input contains a BOM or controls.
  function trim(text) {
    let a = 0;
    let b = text.length;
    while (a < b && (text[a] === " " || text[a] === "\t")) a++;
    while (b > a && (text[b - 1] === " " || text[b - 1] === "\t")) b--;
    return text.slice(a, b);
  }

  function domain(text) {
    const name = text.replace(/\.$/, "").toLowerCase();
    if (!name || name.length > 253) return null;
    const labels = name.split(".");
    if (/^(?:[0-9]+|0x[0-9a-f]+)$/.test(labels.at(-1))) return null;
    for (const label of labels) {
      if (!labelPattern.test(label)) return null;
      if (label.startsWith("xn--")) {
        // URL parses locally. A Unicode dot forces IDNA processing even in engines
        // whose ASCII fast path accepts malformed A-labels without validating them.
        try {
          if (new URL("https://" + label + "\u3002example").hostname !== label + ".example") {
            return null;
          }
        } catch {
          return null;
        }
      }
    }
    return name;
  }

  function ipMarker(text) {
    if (text.includes(":")) {
      if (text.length > 45 || !/^[a-f0-9:.]+$/i.test(text)) return false;
      try {
        new URL("https://[" + text + "]/");
        return true;
      } catch {
        return false;
      }
    }
    const octets = text.split(".");
    return octets.length === 4 &&
      octets.every(s => /^(?:0|[1-9][0-9]{0,2})$/.test(s) && Number(s) <= 255);
  }

  function hosts([marker, ...aliases]) {
    const sink = sets.sinks.has(marker);
    if (!aliases.length || (!sink && !ipMarker(marker))) return { issue: "invalid-hosts" };
    // A single malformed alias invalidates the entire row.
    const normalized = aliases.map(domain);
    if (normalized.includes(null)) return { issue: "invalid-hosts" };
    const names = normalized.filter(name => !sets.local.has(name));
    if (names.length && !sink) return { issue: "hosts-redirect" };
    return { names };
  }

  function one(text, allow = false) {
    const name = domain(text);
    return name ? { names: [name], allow } : { issue: "invalid-domain" };
  }

  function parseLine(raw) {
    let line = trim(raw);
    if (/[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]/.test(line)) {
      return { issue: "invalid-character" };
    }
    if (!line || /^\[[a-zA-Z][a-zA-Z0-9_. +-]*\]$/.test(line) || heading.test(line)) return {};
    const unsupported = { issue: "unsupported-rule" };
    if (line.startsWith("!#") || cosmetic.test(line)) return unsupported;
    if (/^[#!;]/.test(line)) return {};

    const start = line.search(/[ \t]#/);
    if (start >= 0) {
      const comment = line.slice(start + 1);
      if (cosmetic.test(comment) && !heading.test(comment)) return unsupported;
      line = trim(line.slice(0, start));
    }
    if (/[^\x00-\x7f]/.test(line)) return { issue: "invalid-domain" };

    if (line.startsWith("||") || line.startsWith("@@||")) {
      const allow = line.startsWith("@@");
      const body = line.slice(allow ? 4 : 2);
      if (/[$*\/:?#|]/.test(body)) return unsupported;
      if (!/^[^^]+\^$/.test(body)) return { issue: "invalid-rule" };
      return one(body.slice(0, -1), allow);
    }
    const parts = line.split(/[ \t]+/);
    if (sets.sinks.has(parts[0])) return hosts(parts);
    if (line.includes(",")) {
      const fields = line.split(",").map(trim);
      if (!/^DOMAIN(?:-SUFFIX)?$/i.test(fields[0])) return unsupported;
      if (fields.length !== 3 || fields.includes("")) return { issue: "invalid-rule" };
      if (fields[2].toLowerCase() !== "reject") return unsupported;
      return one(fields[1]);
    }
    if (/[$*\/?#|@^]/.test(line)) return unsupported;
    return parts.length > 1 ? hosts(parts) : one(line);
  }

  function policyIssue(name, allow) {
    const dot = name.indexOf(".");
    if (dot === -1 || (!sets.exceptions.has(name) &&
        (sets.suffixes.has(name) || sets.wildcards.has(name) ||
         sets.wildcards.has(name.slice(dot + 1))))) {
      return "public-suffix";
    }
    if (allow) return null;
    if (sets.apex.has(name)) return "protected-apex";
    if (sets.exact.has(name)) return "protected";
    for (let part = name; part.includes("."); part = part.slice(part.indexOf(".") + 1)) {
      if (sets.trees.has(part)) return "protected";
    }
    return null;
  }

  function physicalLines(text, source) {
    if (typeof text !== "string") throw new TypeError("Expected plain text for the " + source + ".");
    if (text.length > 65536 || new TextEncoder().encode(text).length > 65536) {
      throw new RangeError("The " + source + " exceeds 64 KiB. Use a smaller sample or the CLI.");
    }
    if (/[\uD800-\uDFFF]/u.test(text)) throw new Error("Invalid UTF-8 text in the " + source + ".");
    const rows = text.split(/\r\n?|\n/);
    if (rows.at(-1) === "") rows.pop();
    if (rows.length > 1000) {
      throw new RangeError("The " + source + " exceeds 1,000 lines. Use a smaller sample or the CLI.");
    }
    if (rows.length) rows[0] = rows[0].replace(/^\uFEFF/, "");
    return rows;
  }

  function scan(text, source, add, trackDuplicates) {
    const rows = physicalLines(text, source);
    const summary = { lines: rows.length, blocks: 0, exceptions: 0, duplicates: 0, conflicts: 0 };
    // Positive = block, negative = exception, zero = already reported conflict.
    const markers = new Map();
    const repeated = new Map();
    rows.forEach((row, index) => {
      const line = index + 1;
      const { issue, names = [], allow = false } = parseLine(row);
      if (issue) add(source, line, issue);
      for (const name of names) {
        const code = policyIssue(name, allow);
        if (code) {
          add(source, line, code, name);
          continue;
        }
        const previous = markers.get(name);
        if (previous === undefined) {
          markers.set(name, allow ? -line : line);
        } else if (previous !== 0 && (previous < 0) !== allow) {
          summary.conflicts++;
          markers.set(name, 0);
          add(source, line, "conflict", name, "error",
            `Block and exception disagree. Review line ${Math.abs(previous)} too.`);
        } else if (previous !== 0) {
          summary.duplicates++;
          if (trackDuplicates) {
            // Keep extra copies by normalized rule, even when warnings are omitted.
            const key = allow ? "@@" + name : name;
            repeated.set(key, (repeated.get(key) ?? 0) + 1);
          }
          add(source, line, "duplicate", name, "warning",
            `Already present on line ${Math.abs(previous)}. Keep one copy.`);
        }
      }
    });
    for (const marker of markers.values()) {
      if (marker > 0) summary.blocks++;
      if (marker < 0) summary.exceptions++;
    }
    if (!summary.blocks) {
      add(source, null, "empty-list", null, "error", "Expected at least one usable block entry.");
    }
    return { summary, markers, repeated };
  }

  function difference(left, right) {
    let blocks = 0;
    let exceptions = 0;
    const sample = [];
    for (const [name, marker] of left.markers) {
      const other = right.markers.get(name) ?? 0;
      if (marker > 0 && other <= 0) {
        blocks++;
        if (sample.length < 5) sample.push(name);
      } else if (marker < 0 && other >= 0) {
        exceptions++;
      }
    }
    return { blocks, exceptions, sample };
  }

  function percent(n, total) {
    // Six decimal places, rounding exact halfway cases to the nearest even digit.
    const scaled = n * 100000000 / total;
    const floor = Math.floor(scaled);
    return (scaled - floor === 0.5 && floor % 2 === 0 ? floor : Math.round(scaled)) / 1000000;
  }

  function compare(old, current, maxDrop, maxRemoved, add) {
    const plus = difference(current, old);
    const minus = difference(old, current);
    let existing = 0;
    for (const [rule, copies] of current.repeated) {
      existing += Math.min(copies, old.repeated.get(rule) ?? 0);
    }
    const total = old.summary.blocks;
    const drop = Math.max(0, total - current.summary.blocks);
    // Compare integer counts before rounding percentages for display.
    if (100 * drop > maxDrop * total) {
      add("comparison", null, "size-drop", null, "error",
        `Lost ${drop} net blocks out of ${total}, above the ${maxDrop}% drop limit.`);
    }
    if (maxRemoved !== null && 100 * minus.blocks > maxRemoved * total) {
      add("comparison", null, "removed-limit", null, "error",
        `Removed ${minus.blocks} of ${total} original blocks, above the ${maxRemoved}% removal limit.`);
    }
    return {
      added: plus.blocks, removed: minus.blocks,
      added_sample: plus.sample, removed_sample: minus.sample,
      exceptions_added: plus.exceptions, exceptions_removed: minus.exceptions,
      drop_percent: percent(drop, total), removed_percent: percent(minus.blocks, total),
      duplicates_new: current.summary.duplicates - existing,
      duplicates_existing: existing,
      duplicates_resolved: old.summary.duplicates - existing,
    };
  }

  function validate(candidate, {
    baseline = null, maxDrop = 50, maxRemoved = null, strict = false, maxFindings = 100,
  } = {}) {
    if (typeof strict !== "boolean") throw new TypeError("strict must be a boolean.");
    for (const [field, value, max] of [
      ["maxDrop", maxDrop, 100], ["maxRemoved", maxRemoved ?? 0, 100], ["maxFindings", maxFindings, 1000],
    ]) {
      if (!Number.isInteger(value) || value < 0 || value > max) {
        throw new RangeError(`${field} must be an integer from 0 through ${max}.`);
      }
    }
    if (baseline === null && (maxRemoved !== null || maxDrop !== 50)) {
      throw new Error("Comparison limits require a baseline.");
    }
    const buckets = { error: [], warning: [] };
    const counts = { error: 0, warning: 0 };
    function add(source, line, code, domain = null, severity, message) {
      if (!severity) [severity, message] = messages[code];
      counts[severity]++;
      if (buckets[severity].length < maxFindings) {
        buckets[severity].push({ source, line, severity, code, message, domain });
      }
    }

    const old = baseline !== null ? scan(baseline, "baseline", add, true) : null;
    const comparable = old && counts.error === 0;
    const current = scan(candidate, "candidate", add, comparable);
    const comparison = comparable ? compare(old, current, maxDrop, maxRemoved, add) : null;
    const findings = [...buckets.error, ...buckets.warning].slice(0, maxFindings);
    return {
      passed: !counts.error && (!strict || !counts.warning),
      errors: counts.error, warnings: counts.warning,
      candidate: current.summary, baseline: old?.summary ?? null, comparison, findings,
      omitted: counts.error + counts.warning - findings.length,
      max_drop: maxDrop, max_removed: maxRemoved, strict, schema_version: 1,
    };
  }

  globalThis.NetBlockDemo = Object.freeze({ validate, version });
})();
