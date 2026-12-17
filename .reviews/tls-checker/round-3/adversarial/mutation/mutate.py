#!/usr/bin/env python3
"""Mutation probe for checker.classifyHandshake (test-engineer, round 3).
Each mutant is a copy of checker.go/observe.go in a temp dir, swapped in with `go test -overlay`
(the application files are never modified). Prints KILLED/SURVIVED per mutant."""
import json, os, subprocess, sys, tempfile
here = os.path.dirname(os.path.abspath(__file__))
mod = os.path.normpath(os.path.join(here, "../../../../../workers/tls"))
chk = os.path.join(mod, "internal/checker/checker.go")
obs = os.path.join(mod, "internal/checker/observe.go")
src = {chk: open(chk).read(), obs: open(obs).read()}
M = [
  ("drop !certSeen", chk, "case !f.certSeen && isParameterAlert(err):", "case isParameterAlert(err):"),
  ("drop alert 71", chk, "{40: true, 70: true, 71: true}", "{40: true, 70: true}"),
  ("drop alert 70", chk, "{40: true, 70: true, 71: true}", "{40: true, 71: true}"),
  ("add alert 47", chk, "{40: true, 70: true, 71: true}", "{40: true, 70: true, 71: true, 47: true}"),
  ("drop oversized->not_tls", chk, "case conn.exceeded.Load() || isOversizedHandshakeMessage(err):", "case conn.exceeded.Load():"),
  ("drop read-cap->not_tls", chk, "case conn.exceeded.Load() || isOversizedHandshakeMessage(err):", "case isOversizedHandshakeMessage(err):"),
  ("drop ctx.Err in timeout", chk, "case isTimeout(err) || ctx.Err() != nil:", "case isTimeout(err):"),
  ("drop Op==remote check", chk, 'oe.Op != "remote error" ||', ""),
  ("drop record-header rule", chk, "case !conn.looksLikeTLSRecord():\n\t\treturn ErrNotTLS", "case false:\n\t\treturn ErrNotTLS"),
  ("drop ssl3 rule", chk, "case serverVersionBelowTLS10(err):", "case false:"),
  ("default -> not_tls (round 2)", chk, "\treturn ErrHandshakeAborted\n}", "\treturn ErrNotTLS\n}"),
  ("default -> no_common_params", chk, "\treturn ErrHandshakeAborted\n}", "\treturn ErrNoCommonParams\n}"),
  ("client cert after alerts", chk, "\tcase f.clientCertRequested:\n\t\treturn ErrClientCertRequired\n", ""),
  ("closed_after_hello: drop written>0", chk, "case conn.written.Load() > 0 && conn.bytesRead() == 0:", "case conn.bytesRead() == 0:"),
  ("tls record: drop major check", obs, "if c.nfirst >= 2 && c.first[1] != 0x03 {", "if false {"),
  ("tls record: 0x14 -> 0x15", obs, "c.first[0] < 0x14", "c.first[0] < 0x15"),
  ("tls record: 0x17 -> 0x16", obs, "c.first[0] > 0x17", "c.first[0] > 0x16"),
  ("version: < -> <=", chk, "v < tls.VersionTLS10", "v <= tls.VersionTLS10"),
  ("certSeen always false", chk, "certSeen = len(cs.PeerCertificates) > 0", "certSeen = false"),
]
only = sys.argv[1:] 
for name, f, a, b in M:
    if only and name not in only: continue
    assert src[f].count(a) == 1, (name, src[f].count(a))
    d = tempfile.mkdtemp()
    mp = os.path.join(d, os.path.basename(f)); open(mp, "w").write(src[f].replace(a, b))
    ov = os.path.join(d, "o.json"); json.dump({"Replace": {f: mp}}, open(ov, "w"))
    r = subprocess.run(["go", "test", "-count=1", "-overlay", ov, "./internal/checker/"], cwd=mod, capture_output=True, text=True)
    fails = [l.strip() for l in r.stdout.splitlines() if l.strip().startswith("--- FAIL")][:3]
    print(f"{'KILLED  ' if r.returncode else 'SURVIVED'} {name}: {fails if fails else (r.stdout+r.stderr).strip().splitlines()[-1:]}")
