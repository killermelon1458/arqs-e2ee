#!/usr/bin/env python3
"""Validate the Appendix A CDDL and the fixture CBOR instances with two maintained tools.

    python3 -I spec/cddl/validate.py            # from the repository root

Tools (run in throwaway docker containers built from spec/cddl/docker/):
  * Ruby `cddl` gem 0.12.14 (C. Bormann), image arqs-tools-ruby-cddl
  * Rust `cddl` crate 0.10.7 (A. Rodriguez), image arqs-tools-rust-cddl

For every instance listed in test-vectors/v1/cddl-instances/index.json a
wrapper grammar `start = <entry>` + the verbatim Appendix A text is used, so the
named entry point is the root rule. Results are written to
spec/cddl/results/{ruby,rust}.json and summarised on stdout.

Generic CDDL validators do NOT check deterministic encoding (shortest
heads, definite lengths, map ordering, duplicate keys); instances that differ
only in encoding are therefore *expected* to validate.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CDDL = os.path.join(ROOT, "spec", "cddl", "arqs-e2ee-v1.cddl")
INST = os.path.join(ROOT, "test-vectors", "v1", "cddl-instances")
OUT = os.path.join(ROOT, "spec", "cddl", "results")

RUBY_IMG = "arqs-tools-ruby-cddl"
RUST_IMG = "arqs-tools-rust-cddl"


def rust_parse_workaround(text: str) -> str:
    # cddl-rs 0.10.7 rejects lowercase hex digits in h'...' literals (RFC 8610 ABNF
    # literals are case-insensitive). Uppercasing the literal is semantically identical.
    return text.replace("h'a10132'", "h'A10132'")


def rust_workaround(text: str) -> str:
    # cddl-rs 0.10.7 additionally PANICS (validator/cbor.rs:4957 unwrap on None) when a
    # byte-string literal is used as a type inside an array, so for instance validation the
    # literal is replaced by the weaker `bstr .size 3`. Documented in spec/cddl/README.md;
    # the protected-header literal is therefore only checked by the Ruby tool.
    out = text.replace("protected = h'a10132'", "protected = bstr .size 3  ; cddl-rs workaround (literal h'a10132')")
    assert out != text
    return out


def run_batch(image: str, script: str, mounts: dict) -> str:
    args = ["docker", "run", "--rm", "--network", "none"]
    for host, cont in mounts.items():
        args += ["-v", "%s:%s:ro" % (host, cont)]
    args += [image, "sh", "-c", script]
    r = subprocess.run(args, capture_output=True, text=True)
    return r.stdout + r.stderr


def main() -> int:
    with open(CDDL) as f:
        grammar = f.read()
    with open(os.path.join(INST, "index.json")) as f:
        index = json.load(f)
    entries = sorted({r["entry"] for r in index})
    os.makedirs(OUT, exist_ok=True)
    results = {}
    with tempfile.TemporaryDirectory() as td:
        for e in entries:
            with open(os.path.join(td, "ruby-%s.cddl" % e), "w") as f:
                f.write("start = %s\n" % e + grammar)
            with open(os.path.join(td, "rust-%s.cddl" % e), "w") as f:
                f.write("start = %s\n" % e + rust_workaround(grammar))
        with open(os.path.join(td, "rust-verbatim.cddl"), "w") as f:
            f.write(rust_parse_workaround(grammar))
        # grammar-only checks
        gram = {}
        gram["ruby"] = run_batch(RUBY_IMG, "cddl /g/arqs.cddl generate 1 >/dev/null 2>/tmp/e; echo rc=$?; cat /tmp/e",
                                 {CDDL: "/g/arqs.cddl"})
        gram["rust_verbatim"] = run_batch(RUST_IMG, "cddl compile-cddl --cddl /g/arqs.cddl; echo rc=$?", {CDDL: "/g/arqs.cddl"})
        gram["rust_workaround"] = run_batch(RUST_IMG, "cddl compile-cddl --cddl /t/rust-verbatim.cddl; echo rc=$?", {td: "/t"})
        for e in entries:
            gram["ruby_generate_%s" % e] = run_batch(
                RUBY_IMG, "cddl /t/ruby-%s.cddl generate 1 2>&1 | head -c 600; echo; echo rc=$?" % e, {td: "/t"})
        # per-instance validation in one container per tool
        lines_rb, lines_rs = [], []
        for r in index:
            lines_rb.append("cddl /t/ruby-%s.cddl validate /i/%s >/tmp/o 2>&1; echo \"@@ %s rc=$?\"; head -c 400 /tmp/o; echo"
                            % (r["entry"], r["file"], r["file"]))
            lines_rs.append("cddl validate --cddl /t/rust-%s.cddl --cbor /i/%s >/tmp/o 2>&1; echo \"@@ %s rc=$?\"; head -c 400 /tmp/o; echo"
                            % (r["entry"], r["file"], r["file"]))
        out_rb = run_batch(RUBY_IMG, "\n".join(lines_rb), {td: "/t", INST: "/i"})
        out_rs = run_batch(RUST_IMG, "\n".join(lines_rs), {td: "/t", INST: "/i"})

    def parse(out):
        res, cur = {}, None
        for line in out.splitlines():
            if line.startswith("@@ "):
                fn, rc = line[3:].rsplit(" rc=", 1)
                cur = fn
                res[fn] = {"rc": int(rc), "log": ""}
            elif cur:
                res[cur]["log"] += line + "\n"
        return res

    summary = {"grammar": gram}
    for tool, out in (("ruby", out_rb), ("rust", out_rs)):
        res = parse(out)
        rows, agree, disagree = [], 0, []
        for r in index:
            got = res.get(r["file"])
            if got is None or "panicked" in got["log"]:
                valid = None  # tool crashed / no result
            else:
                # cddl-rs exits 0 even when it prints "[ERROR] Validation ... failed"
                valid = got["rc"] == 0 and "[ERROR]" not in got["log"] and "error" not in got["log"].lower().replace("[info]", "")
            ok = valid == r["expect_valid"]
            agree += ok
            if not ok:
                disagree.append({"file": r["file"], "entry": r["entry"], "expect_valid": r["expect_valid"], "tool_valid": valid,
                                 "log": (got or {}).get("log", "")[:400]})
            rows.append({"file": r["file"], "entry": r["entry"], "expect_valid": r["expect_valid"], "tool_valid": valid})
        with open(os.path.join(OUT, "%s.json" % tool), "w", newline="\n") as f:
            json.dump({"tool": tool, "results": rows, "disagreements": disagree}, f, indent=1)
            f.write("\n")
        crashed = sum(1 for x in rows if x["tool_valid"] is None)
        summary[tool] = {"instances": len(index), "agree": agree, "disagree": len(disagree), "crashed": crashed,
                         "disagreements": [(d["file"], d["expect_valid"], d["tool_valid"]) for d in disagree]}
    with open(os.path.join(OUT, "summary.json"), "w", newline="\n") as f:
        json.dump(summary, f, indent=1)
        f.write("\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "grammar"}, indent=1))
    for k, v in gram.items():
        print("== %s\n%s" % (k, v.strip()[:800]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
